package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"blackbox/internal/analyzer"
	"blackbox/internal/compare"
	"blackbox/internal/dns"
	"blackbox/internal/http"
	"blackbox/internal/model"
	"blackbox/internal/output"
	"blackbox/internal/target"
	tlsPkg "blackbox/internal/tls"
	"blackbox/internal/transport"
)

const MaxRedirectHops = 5

type timingReader struct {
	r             io.Reader
	firstByteTime time.Time
}

func (tr *timingReader) Read(p []byte) (int, error) {
	n, err := tr.r.Read(p)
	if n > 0 && tr.firstByteTime.IsZero() {
		tr.firstByteTime = time.Now()
	}
	return n, err
}

// InspectTarget executes the pipeline for a target URL across redirects (up to 5 hops max).
func InspectTarget(ctx context.Context, rawURL string, caCertPEM []byte) *model.InspectResult {
	return InspectTargetWithProto(ctx, rawURL, caCertPEM, "auto")
}

// InspectTargetWithProto executes the pipeline for a target URL with protocol selection (auto, h2, http1.1, h3).
func InspectTargetWithProto(ctx context.Context, rawURL string, caCertPEM []byte, protoChoice string) *model.InspectResult {
	res := &model.InspectResult{
		Target:    rawURL,
		Redirects: []model.RedirectHop{},
		ExitCode:  0,
	}

	parsedTarget, parseErr := target.Parse(rawURL)
	if parseErr != nil {
		res.Err = parseErr
		res.ExitCode = 2
		return res
	}

	if protoChoice == "h3" {
		res = InspectTargetWithProto(ctx, rawURL, caCertPEM, "auto")
		h3Res := &model.HTTP3Result{
			UDPAddr: net.JoinHostPort(parsedTarget.Host, parsedTarget.Port),
		}
		if res.HTTP != nil {
			h3Res.H3Supported, h3Res.AltSvcHeader = http.CheckAltSvc(res.HTTP.Headers)
		}
		udpDialMS, probeMS, probeErr := http.ProbeQUIC(ctx, parsedTarget.Host, parsedTarget.Port)
		h3Res.UDPDialMS = udpDialMS
		h3Res.ProbeMS = probeMS
		if probeErr != nil {
			h3Res.QUICReachable = false
			h3Res.ProbeError = probeErr.Error()
			h3Res.Err = probeErr
		} else {
			h3Res.QUICReachable = true
		}
		res.HTTP3 = h3Res
		return res
	}

	if (protoChoice == "h2" || protoChoice == "auto") && parsedTarget.IsTLS {
		httpRes, tlsRes, peerCerts, timing, redirects, finalURL, schemeDowngrade, err := http.ExecuteHTTP2(ctx, rawURL, caCertPEM, MaxRedirectHops)
		if err != nil && protoChoice == "h2" {
			res.Err = err
			res.ExitCode = 1
			res.Redirects = redirects
			res.SchemeDowngrade = schemeDowngrade
			return res
		}
		if err == nil && httpRes != nil && ((tlsRes != nil && tlsRes.NegotiatedProtocol == "h2") || protoChoice == "h2") {
			res.Status = httpRes.StatusCode
			res.Redirects = redirects
			res.SchemeDowngrade = schemeDowngrade
			if tlsRes != nil {
				res.ALPNProtocol = tlsRes.NegotiatedProtocol
			}
			if res.ALPNProtocol == "" && (tlsRes != nil || parsedTarget.IsTLS) && !schemeDowngrade {
				res.ALPNProtocol = "h2"
			}
			res.BodyBytes = httpRes.BodyBytes
			res.BodyTruncated = httpRes.BodyTruncated
			res.HTTP = httpRes
			res.TLS = tlsRes

			res.TimingsMS = model.TimingsMS{
				DNS:      analyzer.DurationToMS(timing.DNS),
				TCP:      analyzer.DurationToMS(timing.TCP),
				TLS:      analyzer.DurationToMS(timing.TLS),
				TTFB:     analyzer.DurationToMS(timing.TTFB),
				Download: analyzer.DurationToMS(timing.Download),
				Total:    analyzer.DurationToMS(timing.Total),
			}

			diag := analyzer.DiagnoseBottleneckDurations(timing.DNS, timing.TCP, timing.TLS)
			res.Bottleneck = diag.Name
			res.BottleneckPct = diag.Percent

			finalTarget := parsedTarget
			if finalURL != "" {
				if ft, ftErr := target.Parse(finalURL); ftErr == nil {
					finalTarget = ft
				}
			}

			if finalTarget != nil && finalTarget.IsTLS && tlsRes != nil {
				trusted, expired, hostMatch, expires, trustSource := tlsPkg.VerifyCertificateChain(peerCerts, finalTarget.Host, caCertPEM)
				res.TLS.CertChainTrusted = trusted
				res.TLS.CertExpired = expired
				res.TLS.CertHostnameMatch = hostMatch
				res.TLS.CertExpires = expires
				res.TLS.TrustSource = trustSource
			}

			secReport, findings := analyzer.AnalyzeSecurityWithDowngrade(finalTarget, httpRes, res.TLS, res.SchemeDowngrade)
			res.Security = secReport
			res.Findings = findings

			for _, f := range findings {
				if f.Severity == model.SeverityHigh && !f.Pass {
					res.ExitCode = 3
					break
				}
			}
			return res
		}
	}

	currentTarget, err := target.Parse(rawURL)
	if err != nil {
		res.Err = err
		res.ExitCode = 2
		return res
	}

	var cumulativeDNS time.Duration
	var cumulativeTCP time.Duration
	var cumulativeTLS time.Duration
	var cumulativeTTFB time.Duration
	var cumulativeDownload time.Duration
	var cumulativeTotal time.Duration

	var finalHTTPRes *model.HTTPResult
	var finalTLSRes *model.TLSResult
	var finalPeerCerts []*x509.Certificate
	var finalTarget *target.Target

	var activeConn net.Conn
	var prevTarget *target.Target

	defer func() {
		if activeConn != nil {
			_ = activeConn.Close()
		}
	}()

	for hop := 0; hop <= MaxRedirectHops; hop++ {
		// Check context before starting hop
		if ctx.Err() != nil {
			res.Err = fmt.Errorf("context deadline exceeded: %w", ctx.Err())
			res.ExitCode = 1
			return res
		}

		hopStartT0 := time.Now()

		// Determine if connection can be reused (same host, port, and scheme)
		canReuseConn := (activeConn != nil && prevTarget != nil &&
			currentTarget.Host == prevTarget.Host &&
			currentTarget.Port == prevTarget.Port &&
			currentTarget.Scheme == prevTarget.Scheme)

		if !canReuseConn {
			// Close any previous connection
			if activeConn != nil {
				_ = activeConn.Close()
				activeConn = nil
			}

			// 1. DNS Resolution
			t0 := time.Now()
			dnsRes, err := dns.Resolve(ctx, currentTarget.Host)
			t1 := time.Now()
			if hop == 0 {
				res.DNS = dnsRes
			}
			if err != nil {
				res.Err = err
				res.ExitCode = 1
				return res
			}

			dnsDur := t1.Sub(t0)
			cumulativeDNS += dnsDur

			// 2. TCP Dial across resolved IPs (fallback if first IP is unreachable)
			t2 := time.Now()
			var rawConn net.Conn
			var tcpRes *model.TCPResult
			var dialErr error
			for _, ip := range dnsRes.ResolvedIPs {
				if ctx.Err() != nil {
					dialErr = ctx.Err()
					break
				}
				rawConn, tcpRes, dialErr = transport.Dial(ctx, ip, currentTarget.Port)
				if dialErr == nil {
					break
				}
			}
			t3 := time.Now()
			if hop == 0 {
				res.TCP = tcpRes
			}
			if dialErr != nil {
				res.Err = dialErr
				res.ExitCode = 1
				return res
			}

			tcpDur := t3.Sub(t2)
			cumulativeTCP += tcpDur
			activeConn = rawConn

			// 3. TLS Handshake if HTTPS
			if currentTarget.IsTLS {
				t4 := time.Now()
				tlsConn, tlsRes, err := tlsPkg.Handshake(ctx, rawConn, currentTarget.Host)
				t5 := time.Now()
				finalTLSRes = tlsRes
				if err != nil {
					res.Err = err
					res.ExitCode = 1
					return res
				}

				tlsDur := t5.Sub(t4)
				cumulativeTLS += tlsDur
				activeConn = tlsConn
				finalPeerCerts = tlsConn.ConnectionState().PeerCertificates
				res.ALPNProtocol = tlsRes.NegotiatedProtocol
			}
		}

		// Set deadline from context on active socket
		if deadline, ok := ctx.Deadline(); ok {
			_ = activeConn.SetDeadline(deadline)
		}

		// 4. HTTP Request (T6)
		reqBytes := http.BuildGetRequest(currentTarget.Path, currentTarget.Host, currentTarget.Port, nil)
		t6 := time.Now()

		if _, err := activeConn.Write(reqBytes); err != nil {
			// If write failed on reused connection, try one reconnect
			if canReuseConn {
				_ = activeConn.Close()
				activeConn = nil
				prevTarget = nil
				hop-- // retry this hop with fresh connection
				continue
			}
			res.Err = fmt.Errorf("failed to write HTTP request: %w", err)
			res.ExitCode = 1
			return res
		}

		// 5. HTTP Response (T7, T8)
		tr := &timingReader{r: activeConn}
		httpRes, err := http.ParseResponse(tr)
		t8 := time.Now()

		t7 := tr.firstByteTime
		if t7.IsZero() {
			t7 = t8
		}

		ttfbDur := t7.Sub(t6)
		downloadDur := t8.Sub(t7)
		hopTotalDur := t8.Sub(hopStartT0)

		if err != nil {
			if canReuseConn {
				_ = activeConn.Close()
				activeConn = nil
				prevTarget = nil
				hop-- // retry this hop with a fresh connection
				continue
			}
			res.Err = fmt.Errorf("failed to parse HTTP response: %w", err)
			res.ExitCode = 1
			return res
		}

		cumulativeTTFB += ttfbDur
		cumulativeDownload += downloadDur
		cumulativeTotal += hopTotalDur

		// Check for redirect status
		isRedirect := (httpRes.StatusCode == 301 || httpRes.StatusCode == 302 ||
			httpRes.StatusCode == 303 || httpRes.StatusCode == 307 || httpRes.StatusCode == 308)

		locationHeaders := http.GetHeaderCaseInsensitive(httpRes.Headers, "Location")

		if isRedirect && len(locationHeaders) > 0 {
			loc := strings.TrimSpace(locationHeaders[0])
			res.Redirects = append(res.Redirects, model.RedirectHop{
				URL:        currentTarget.RawURL,
				StatusCode: httpRes.StatusCode,
			})

			if hop >= MaxRedirectHops {
				res.Err = fmt.Errorf("redirect limit exceeded: exceeded %d hops", MaxRedirectHops)
				res.ExitCode = 1
				return res
			}

			nextTarget, err := currentTarget.ResolveLocation(loc)
			if err != nil {
				res.Err = fmt.Errorf("failed resolving redirect Location %q: %w", loc, err)
				res.ExitCode = 1
				return res
			}

			if currentTarget.IsTLS && !nextTarget.IsTLS {
				res.SchemeDowngrade = true
			}

			connHeaders := http.GetHeaderCaseInsensitive(httpRes.Headers, "Connection")
			serverRequestsClose := false
			for _, ch := range connHeaders {
				if strings.EqualFold(strings.TrimSpace(ch), "close") {
					serverRequestsClose = true
					break
				}
			}

			if serverRequestsClose && activeConn != nil {
				_ = activeConn.Close()
				activeConn = nil
				prevTarget = nil
			} else {
				prevTarget = currentTarget
			}

			currentTarget = nextTarget
			continue // Follow next hop
		}

		// Non-redirect response: destination reached
		finalHTTPRes = httpRes
		finalTarget = currentTarget
		break
	}

	if finalHTTPRes == nil {
		res.Err = fmt.Errorf("redirect limit exceeded: exceeded %d hops", MaxRedirectHops)
		res.ExitCode = 1
		return res
	}

	// Store cumulative timings across all hops
	res.TimingsMS = model.TimingsMS{
		DNS:      analyzer.DurationToMS(cumulativeDNS),
		TCP:      analyzer.DurationToMS(cumulativeTCP),
		TLS:      analyzer.DurationToMS(cumulativeTLS),
		TTFB:     analyzer.DurationToMS(cumulativeTTFB),
		Download: analyzer.DurationToMS(cumulativeDownload),
		Total:    analyzer.DurationToMS(cumulativeTotal),
	}

	// Compute bottleneck diagnosis on cumulative setup time
	diag := analyzer.DiagnoseBottleneckDurations(cumulativeDNS, cumulativeTCP, cumulativeTLS)
	res.Bottleneck = diag.Name
	res.BottleneckPct = diag.Percent

	res.Status = finalHTTPRes.StatusCode
	res.HTTP = finalHTTPRes
	res.BodyTruncated = finalHTTPRes.BodyTruncated
	res.BodyBytes = finalHTTPRes.BodyBytes
	if finalTarget.IsTLS {
		res.TLS = finalTLSRes
	} else {
		res.TLS = nil
	}

	// Certificate Analysis
	if finalTarget.IsTLS && res.TLS != nil {
		trusted, expired, hostMatch, expires, trustSource := tlsPkg.VerifyCertificateChain(finalPeerCerts, finalTarget.Host, caCertPEM)
		res.TLS.CertChainTrusted = trusted
		res.TLS.CertExpired = expired
		res.TLS.CertHostnameMatch = hostMatch
		res.TLS.CertExpires = expires
		res.TLS.TrustSource = trustSource
	}

	// Security Posture Analysis
	secReport, findings := analyzer.AnalyzeSecurityWithDowngrade(finalTarget, finalHTTPRes, res.TLS, res.SchemeDowngrade)
	res.Security = secReport
	res.Findings = findings

	// Check if any HIGH severity finding failed
	hasHighFinding := false
	for _, f := range findings {
		if f.Severity == model.SeverityHigh && !f.Pass {
			hasHighFinding = true
			break
		}
	}

	if hasHighFinding {
		res.ExitCode = 3
	} else {
		res.ExitCode = 0
	}

	return res
}

// Run is the main entry point.
// Launching ./blackbox without arguments enters the interactive REPL shell environment.
// Passing subcommands (e.g. ./blackbox inspect ...) executes the subcommand directly.
func Run(args []string) int {
	if len(args) <= 1 {
		return StartInteractiveShell(os.Stdin, os.Stdout)
	}

	return executeSubcommand(os.Stdout, args)
}

// StartInteractiveShell clears the terminal, displays the ASCII art header, and enters the prompt loop.
func StartInteractiveShell(r io.Reader, w io.Writer) int {
	if w == nil {
		w = os.Stdout
	}
	output.ClearScreenAndPrintBanner(w)
	fmt.Fprintln(w, "Welcome to BlackBox Interactive Console.")
	fmt.Fprintln(w, "Type 'help' for available commands, 'clear' to clear screen, or 'exit' to quit.")

	scanner := bufio.NewScanner(r)
	for {
		fmt.Fprint(w, "blackbox > ")
		if !scanner.Scan() {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		tokens := parseCommandTokens(line)
		if len(tokens) == 0 {
			continue
		}

		cmdName := strings.ToLower(tokens[0])
		switch cmdName {
		case "exit", "quit":
			output.ClearScreen(w)
			return 0
		case "clear", "cls":
			output.ClearScreenAndPrintBanner(w)
			fmt.Fprintln(w, "Type 'help' for available commands, 'clear' to clear screen, or 'exit' to quit.")
		case "help", "-h", "--help":
			printInteractiveHelp(w)
		case "inspect", "compare":
			fullArgs := append([]string{"blackbox"}, tokens...)
			executeSubcommand(w, fullArgs)
		default:
			fmt.Fprintf(w, "unknown command %q. Type 'help' for available commands.\n", tokens[0])
		}
	}

	return 0
}

func executeSubcommand(w io.Writer, args []string) int {
	switch strings.ToLower(args[1]) {
	case "help", "-h", "--help":
		printInteractiveHelp(w)
		return 0
	case "inspect":
		inspectCmd := flag.NewFlagSet("inspect", flag.ContinueOnError)
		timeout := inspectCmd.Duration("timeout", 5*time.Second, "per-target timeout duration (e.g. 5s, 10s)")
		jsonOutput := inspectCmd.Bool("json", false, "output machine-readable JSON format")
		savePath := inspectCmd.String("save", "", "file path to save JSON report")
		caCertPath := inspectCmd.String("ca-cert", "", "path to custom CA certificate PEM file")
		protoFlag := inspectCmd.String("proto", "auto", "protocol mode: auto, h2, http1.1, h3")
		failOnInsecure := inspectCmd.Bool("fail-on-insecure", false, "exit 4 if any HIGH severity security finding fails")
		minCertDays := inspectCmd.Int("min-cert-days", 0, "exit 4 if TLS certificate expires in fewer than N days")
		maxTTFB := inspectCmd.Duration("max-ttfb", 0, "exit 4 if TTFB exceeds this duration (e.g. 500ms)")

		// Rearrange args so flags precede positional arguments
		rawArgs := args[2:]
		var flagArgs []string
		var posArgs []string
		for i := 0; i < len(rawArgs); i++ {
			if strings.HasPrefix(rawArgs[i], "-") {
				flagArgs = append(flagArgs, rawArgs[i])
				if !strings.Contains(rawArgs[i], "=") && (rawArgs[i] == "--timeout" || rawArgs[i] == "-timeout" ||
					rawArgs[i] == "--save" || rawArgs[i] == "-save" ||
					rawArgs[i] == "--ca-cert" || rawArgs[i] == "-ca-cert" ||
					rawArgs[i] == "--proto" || rawArgs[i] == "-proto" ||
					rawArgs[i] == "--min-cert-days" || rawArgs[i] == "-min-cert-days" ||
					rawArgs[i] == "--max-ttfb" || rawArgs[i] == "-max-ttfb") {
					if i+1 < len(rawArgs) && !strings.HasPrefix(rawArgs[i+1], "-") {
						i++
						flagArgs = append(flagArgs, rawArgs[i])
					}
				}
			} else {
				posArgs = append(posArgs, rawArgs[i])
			}
		}

		if err := inspectCmd.Parse(append(flagArgs, posArgs...)); err != nil {
			return 2
		}

		targets := inspectCmd.Args()
		if len(targets) == 0 {
			fmt.Fprintln(w, "error: no target URL provided for inspect")
			return 2
		}

		var caCertPEM []byte
		if *caCertPath != "" {
			pemBytes, err := os.ReadFile(*caCertPath)
			if err != nil {
				fmt.Fprintf(w, "error reading --ca-cert file %s: %v\n", *caCertPath, err)
				return 2
			}
			caCertPEM = pemBytes
		}

		// Bounded concurrent fan-out (max 8 workers) with deterministic input-order result storage
		const maxConcurrentTargets = 8
		sem := make(chan struct{}, maxConcurrentTargets)
		results := make([]*model.InspectResult, len(targets))
		var wg sync.WaitGroup

		for i, t := range targets {
			wg.Add(1)
			go func(idx int, targetURL string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				targetCtx, cancel := context.WithTimeout(context.Background(), *timeout)
				defer cancel()

				res := InspectTargetWithProto(targetCtx, targetURL, caCertPEM, *protoFlag)
				results[idx] = res
			}(i, t)
		}

		wg.Wait()

		// Output Rendering
		if *jsonOutput {
			_ = output.RenderJSON(w, results)
		} else {
			for _, res := range results {
				output.RenderTerminal(w, res)
			}
		}

		// Save report to file if --save was specified
		if *savePath != "" {
			var jsonBuf bytes.Buffer
			if err := output.RenderJSON(&jsonBuf, results); err == nil {
				if writeErr := os.WriteFile(*savePath, jsonBuf.Bytes(), 0644); writeErr != nil {
					fmt.Fprintf(w, "error saving report to %s: %v\n", *savePath, writeErr)
				}
			}
		}

		overallExit := 0
		policyFailed := false
		for _, res := range results {
			if res.ExitCode == 1 {
				return 1
			}
			if *failOnInsecure {
				for _, f := range res.Findings {
					if f.Severity == model.SeverityHigh && !f.Pass {
						policyFailed = true
						break
					}
				}
			}
			if *minCertDays > 0 && res.TLS != nil {
				minDur := time.Duration(*minCertDays) * 24 * time.Hour
				if res.TLS.CertExpired || res.TLS.CertExpires.IsZero() || time.Until(res.TLS.CertExpires) < minDur {
					policyFailed = true
				}
			}
			if *maxTTFB > 0 && res.Err == nil && res.TimingsMS.TTFB > (*maxTTFB).Milliseconds() {
				policyFailed = true
			}
			if res.ExitCode == 3 && overallExit == 0 {
				overallExit = 3
			}
			if res.ExitCode == 2 && overallExit == 0 {
				overallExit = 2
			}
		}
		if policyFailed {
			return 4
		}
		return overallExit

	case "compare":
		if len(args) < 4 {
			fmt.Fprintln(w, "error: compare requires before.json and after.json file paths")
			fmt.Fprintln(w, "usage: compare <before.json> <after.json>")
			return 2
		}

		beforeFile := args[2]
		afterFile := args[3]

		if err := compare.CompareFiles(w, beforeFile, afterFile); err != nil {
			fmt.Fprintf(w, "compare error: %v\n", err)
			return 1
		}
		return 0

	default:
		fmt.Fprintf(w, "unknown command %q\n", args[1])
		printInteractiveHelp(w)
		return 2
	}
}

func printInteractiveHelp(w io.Writer) {
	fmt.Fprintf(w, `Available Commands inside BlackBox Shell:
  inspect [flags] <targets...>   Inspect web/network performance & security posture
  compare <before> <after>      Compare two saved JSON reports
  clear                          Clear the terminal screen and display banner
  help                           Display command usage and options
  exit                           Exit the interactive shell

Flags for inspect:
  --timeout <duration>   Per-target timeout budget (default 5s)
  --proto <mode>         Protocol mode: auto, h2, http1.1, h3 (H3/QUIC capability probe) (default auto)
  --json                 Output machine-readable JSON format
  --save <path>          Save JSON report to file
  --ca-cert <path>       Custom CA certificate PEM path
  --fail-on-insecure     Exit 4 if any HIGH severity security finding fails
  --min-cert-days <N>    Exit 4 if certificate expires in fewer than N days
  --max-ttfb <duration>  Exit 4 if TTFB exceeds this duration

Exit Codes:
  0  Clean success
  1  Connection or protocol failure
  2  Malformed input or invalid usage
  3  Completed with HIGH security finding
  4  CI/CD policy assertion failed
`)
}

// parseCommandTokens splits a command string into token arguments respecting quotes.
func parseCommandTokens(line string) []string {
	var tokens []string
	var current strings.Builder
	inQuote := false
	var quoteChar rune

	for _, r := range line {
		switch {
		case (r == '"' || r == '\'') && !inQuote:
			inQuote = true
			quoteChar = r
		case r == quoteChar && inQuote:
			inQuote = false
			quoteChar = 0
		case (r == ' ' || r == '\t') && !inQuote:
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(r)
		}
	}
	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}
	return tokens
}
