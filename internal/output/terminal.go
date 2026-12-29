package output

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"blackbox/internal/model"
)

const ASCIIArtBanner = `
  ____   _        _      ____  _  __  ____    ___   __  __ 
 | __ ) | |      / \    / ___|| |/ / | __ )  / _ \  \ \/ / 
 |  _ \ | |     / _ \  | |    | ' /  |  _ \ | | | |  \  /  
 | |_) || |___ / ___ \ | |___ | . \  | |_) || |_| |  /  \  
 |____/ |_____/_/   \_\ \____||_|\_\ |____/  \___/  /_/\_\ 
        Zero-Dependency Web & Network Diagnostics
`

// PrintBanner prints the ASCII art header without clearing the screen.
func PrintBanner(w io.Writer) {
	if w == nil {
		w = os.Stdout
	}
	fmt.Fprintln(w, strings.TrimPrefix(ASCIIArtBanner, "\n"))
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

// ClearScreen clears the terminal screen without printing the banner.
// When output is not a terminal (e.g., redirected pipe or buffer), it is a no-op.
func ClearScreen(w io.Writer) {
	if w == nil {
		w = os.Stdout
	}
	if !isTerminal(w) {
		return
	}
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd", "/c", "cls")
		if f, ok := w.(*os.File); ok {
			cmd.Stdout = f
		} else {
			cmd.Stdout = os.Stdout
		}
		_ = cmd.Run()
	} else {
		fmt.Fprintf(w, "\033[2J\033[H\033[3J")
	}
}

// ClearScreenAndPrintBanner clears the terminal screen and prints the ASCII art header.
func ClearScreenAndPrintBanner(w io.Writer) {
	ClearScreen(w)
	PrintBanner(w)
}


// RenderTerminal formats and prints an InspectResult in human-readable terminal format.
func RenderTerminal(w io.Writer, res *model.InspectResult) {
	if w == nil {
		w = os.Stdout
	}

	fmt.Fprintf(w, "================================================================================\n")
	fmt.Fprintf(w, "TARGET: %s\n", res.Target)
	fmt.Fprintf(w, "================================================================================\n")

	if res.Err != nil {
		fmt.Fprintf(w, "STATUS: FAILED — %v\n", res.Err)
		if res.DNS != nil && len(res.DNS.ResolvedIPs) > 0 {
			fmt.Fprintf(w, "DNS Resolved: %s\n", res.DNS.ResolvedIPs[0])
		}
		if res.TCP != nil && res.TCP.RemoteAddr != "" {
			fmt.Fprintf(w, "TCP Dialed:   %s\n", res.TCP.RemoteAddr)
		}
		fmt.Fprintln(w)
		return
	}

	fmt.Fprintf(w, "STATUS: %d\n", res.Status)
	if res.SchemeDowngrade {
		fmt.Fprintf(w, "WARNING:     HTTPS-to-HTTP scheme downgrade detected across redirect chain\n")
	}
	if res.DNS != nil && len(res.DNS.ResolvedIPs) > 0 {
		fmt.Fprintf(w, "RESOLVED IP: %s\n", res.DNS.ResolvedIPs[0])
	}
	if res.ALPNProtocol != "" {
		fmt.Fprintf(w, "ALPN PROTO:  %s\n", res.ALPNProtocol)
	}
	if res.BodyBytes > 0 {
		truncNotice := ""
		if res.BodyTruncated {
			truncNotice = " (drained & truncated to 10 MiB in-memory buffer)"
		}
		fmt.Fprintf(w, "BODY BYTES:  %d bytes received%s\n", res.BodyBytes, truncNotice)
	}

	fmt.Fprintf(w, "\nTIMING BREAKDOWN:\n")
	total := res.TimingsMS.Total
	renderTimingRow := func(name string, ms int64) {
		bar := ""
		if total > 0 && ms > 0 {
			barLen := int((float64(ms) / float64(total)) * 20.0)
			if barLen < 1 {
				barLen = 1
			}
			bar = strings.Repeat("█", barLen) + " "
		}
		fmt.Fprintf(w, "  %-12s %6d ms  %s\n", name, ms, bar)
	}

	renderTimingRow("DNS", res.TimingsMS.DNS)
	renderTimingRow("TCP", res.TimingsMS.TCP)
	if res.RawTimings.TLS() > 0 || res.TimingsMS.TLS > 0 || res.TLS != nil {
		renderTimingRow("TLS", res.TimingsMS.TLS)
	}
	renderTimingRow("TTFB", res.TimingsMS.TTFB)
	renderTimingRow("Download", res.TimingsMS.Download)
	fmt.Fprintf(w, "  -----------------------\n")
	fmt.Fprintf(w, "  %-12s %6d ms\n", "Total", res.TimingsMS.Total)

	if res.Bottleneck != "" {
		fmt.Fprintf(w, "\nDIAGNOSIS (Largest Connection Setup Phase):\n")
		fmt.Fprintf(w, "  Primary time sink: %s — %d%% of connection setup time\n", res.Bottleneck, res.BottleneckPct)
	}

	if res.TLS != nil && (res.TLS.TLSVersion != "" || res.TLS.CertSubject != "") {
		fmt.Fprintf(w, "\nTLS FORENSICS:\n")
		if res.TLS.TLSVersion != "" {
			fmt.Fprintf(w, "  %-22s : %s\n", "TLS Version", res.TLS.TLSVersion)
		}
		if res.TLS.CipherSuite != "" {
			fmt.Fprintf(w, "  %-22s : %s\n", "Cipher Suite", res.TLS.CipherSuite)
		}
		if res.TLS.CertSubject != "" {
			fmt.Fprintf(w, "  %-22s : %s\n", "Cert Subject (CN)", res.TLS.CertSubject)
		}
		if res.TLS.CertIssuer != "" {
			fmt.Fprintf(w, "  %-22s : %s\n", "Cert Issuer", res.TLS.CertIssuer)
		}
		if res.TLS.CertChainLength > 0 {
			fmt.Fprintf(w, "  %-22s : %d\n", "Cert Chain Length", res.TLS.CertChainLength)
		}
		if res.TLS.CertSANCount > 0 {
			fmt.Fprintf(w, "  %-22s : %d\n", "Cert SAN Count", res.TLS.CertSANCount)
		}
		if res.TLS.CertFingerprintSHA256 != "" {
			fmt.Fprintf(w, "  %-22s : %s\n", "Cert SHA-256 Fingerprint", res.TLS.CertFingerprintSHA256)
		}
	}

	if len(res.Security.Findings) > 0 {
		fmt.Fprintf(w, "\nSECURITY POSTURE FINDINGS:\n")
		for _, f := range res.Security.Findings {
			statusIcon := "[PASS]"
			if !f.Pass {
				statusIcon = "[FAIL]"
			}
			fmt.Fprintf(w, "  %-6s [%-4s] %-23s : %s\n", statusIcon, f.Severity, f.Name, f.Detail)
		}
	}

	if res.HTTP3 != nil {
		fmt.Fprintf(w, "\nHTTP/3 & QUIC CAPABILITY PROBE:\n")
		fmt.Fprintf(w, "  %-22s : %t\n", "Alt-Svc H3 Advertised", res.HTTP3.H3Supported)
		if res.HTTP3.AltSvcHeader != "" {
			fmt.Fprintf(w, "  %-22s : %s\n", "Alt-Svc Header", res.HTTP3.AltSvcHeader)
		}
		if res.HTTP3.UDPAddr != "" {
			fmt.Fprintf(w, "  %-22s : %s\n", "UDP Target", res.HTTP3.UDPAddr)
		}
		fmt.Fprintf(w, "  %-22s : %t\n", "QUIC UDP Reachable", res.HTTP3.QUICReachable)
		fmt.Fprintf(w, "  %-22s : %d ms\n", "UDP Dial Latency", res.HTTP3.UDPDialMS)
		fmt.Fprintf(w, "  %-22s : %d ms\n", "QUIC Probe RTT", res.HTTP3.ProbeMS)
		if res.HTTP3.ProbeError != "" {
			fmt.Fprintf(w, "  %-22s : %s\n", "Probe Detail", res.HTTP3.ProbeError)
		}
	}

	fmt.Fprintln(w)
}
