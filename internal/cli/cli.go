package cli

import (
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

// InspectTarget executes the pipeline for a target URL across redirects (up to 5 hops max),
// reusing active socket connections when host+scheme+port remain unchanged, maintaining
// a single context budget, and computing cumulative timing totals.
func InspectTarget(ctx context.Context, rawURL string, caCertPEM []byte) *model.InspectResult {
	res := &model.InspectResult{
		Target:    rawURL,
		Redirects: []model.RedirectHop{},
		ExitCode:  0,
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
			resolvedIP := dnsRes.ResolvedIPs[0]

			// 2. TCP Dial to resolved IP only
			t2 := time.Now()
			rawConn, tcpRes, err := transport.Dial(ctx, resolvedIP, currentTarget.Port)
			t3 := time.Now()
			if hop == 0 {
				res.TCP = tcpRes
			}
			if err != nil {
				res.Err = err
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

		cumulativeTTFB += ttfbDur
		cumulativeDownload += downloadDur
		cumulativeTotal += hopTotalDur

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

		// Check for redirect status
		isRedirect := (httpRes.StatusCode == 301 || httpRes.StatusCode == 302 ||
			httpRes.StatusCode == 303 || httpRes.StatusCode == 307 || httpRes.StatusCode == 308)

		locationHeaders := httpRes.Headers["Location"]
		if len(locationHeaders) == 0 {
			locationHeaders = httpRes.Headers["location"]
		}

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

			connHeaders := httpRes.Headers["Connection"]
			if len(connHeaders) == 0 {
				connHeaders = httpRes.Headers["connection"]
			}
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
	res.TLS = finalTLSRes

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
	secReport, findings := analyzer.AnalyzeSecurity(finalTarget, finalHTTPRes, res.TLS)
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

// Run parses CLI flags and executes the inspect or compare subcommand.
func Run(args []string) int {
	if len(args) < 2 {
		printUsage()
		return 2
	}

	switch args[1] {
	case "inspect":
		inspectCmd := flag.NewFlagSet("inspect", flag.ContinueOnError)
		timeout := inspectCmd.Duration("timeout", 5*time.Second, "per-target timeout duration (e.g. 5s, 10s)")
		jsonOutput := inspectCmd.Bool("json", false, "output machine-readable JSON format")
		savePath := inspectCmd.String("save", "", "file path to save JSON report")
		caCertPath := inspectCmd.String("ca-cert", "", "path to custom CA certificate PEM file")

		// Rearrange args so flags precede positional arguments
		rawArgs := args[2:]
		var flagArgs []string
		var posArgs []string
		for i := 0; i < len(rawArgs); i++ {
			if strings.HasPrefix(rawArgs[i], "-") {
				flagArgs = append(flagArgs, rawArgs[i])
				if !strings.Contains(rawArgs[i], "=") && (rawArgs[i] == "--timeout" || rawArgs[i] == "-timeout" ||
					rawArgs[i] == "--save" || rawArgs[i] == "-save" ||
					rawArgs[i] == "--ca-cert" || rawArgs[i] == "-ca-cert") {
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
			fmt.Fprintln(os.Stderr, "error: no target URL provided for inspect")
			return 2
		}

		var caCertPEM []byte
		if *caCertPath != "" {
			pemBytes, err := os.ReadFile(*caCertPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error reading --ca-cert file %s: %v\n", *caCertPath, err)
				return 2
			}
			caCertPEM = pemBytes
		}

		// Concurrent fan-out with deterministic input-order result storage
		results := make([]*model.InspectResult, len(targets))
		var wg sync.WaitGroup

		for i, t := range targets {
			wg.Add(1)
			go func(idx int, targetURL string) {
				defer wg.Done()
				targetCtx, cancel := context.WithTimeout(context.Background(), *timeout)
				defer cancel()

				res := InspectTarget(targetCtx, targetURL, caCertPEM)
				results[idx] = res
			}(i, t)
		}

		wg.Wait()

		// Output Rendering
		if *jsonOutput {
			_ = output.RenderJSON(os.Stdout, results)
		} else {
			for _, res := range results {
				output.RenderTerminal(os.Stdout, res)
			}
		}

		// Save report to file if --save was specified
		if *savePath != "" {
			var jsonBuf bytes.Buffer
			if err := output.RenderJSON(&jsonBuf, results); err == nil {
				if writeErr := os.WriteFile(*savePath, jsonBuf.Bytes(), 0644); writeErr != nil {
					fmt.Fprintf(os.Stderr, "error saving report to %s: %v\n", *savePath, writeErr)
				}
			}
		}

		// Exit Code Determination across all results
		overallExit := 0
		for _, res := range results {
			if res.ExitCode == 1 {
				return 1 // Connection / protocol failure is highest priority failure
			}
			if res.ExitCode == 3 && overallExit == 0 {
				overallExit = 3 // Security finding failure
			}
			if res.ExitCode == 2 && overallExit == 0 {
				overallExit = 2 // Malformed URL
			}
		}

		return overallExit

	case "compare":
		if len(args) < 4 {
			fmt.Fprintln(os.Stderr, "error: compare requires before.json and after.json file paths")
			fmt.Fprintln(os.Stderr, "usage: blackbox compare <before.json> <after.json>")
			return 2
		}

		beforeFile := args[2]
		afterFile := args[3]

		if err := compare.CompareFiles(os.Stdout, beforeFile, afterFile); err != nil {
			fmt.Fprintf(os.Stderr, "compare error: %v\n", err)
			return 1
		}
		return 0

	case "-h", "--help", "help":
		printUsage()
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", args[1])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `BlackBox — Zero-Dependency Web & Network Diagnostics

Usage:
  blackbox inspect [flags] <targets...>
  blackbox compare <before.json> <after.json>

Flags for inspect:
  --timeout <duration>   Per-target timeout duration (default 5s)
  --json                 Output machine-readable JSON
  --save <path>          Save JSON report to file
  --ca-cert <path>       Custom CA certificate PEM path
`)
}
