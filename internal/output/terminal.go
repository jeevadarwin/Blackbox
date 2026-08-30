package output

import (
	"fmt"
	"io"
	"os"

	"blackbox/internal/model"
)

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
	fmt.Fprintf(w, "  %-12s %6d ms\n", "DNS", res.TimingsMS.DNS)
	fmt.Fprintf(w, "  %-12s %6d ms\n", "TCP", res.TimingsMS.TCP)
	if res.RawTimings.TLS() > 0 || res.TimingsMS.TLS > 0 || res.TLS != nil {
		fmt.Fprintf(w, "  %-12s %6d ms\n", "TLS", res.TimingsMS.TLS)
	}
	fmt.Fprintf(w, "  %-12s %6d ms\n", "TTFB", res.TimingsMS.TTFB)
	fmt.Fprintf(w, "  %-12s %6d ms\n", "Download", res.TimingsMS.Download)
	fmt.Fprintf(w, "  -----------------------\n")
	fmt.Fprintf(w, "  %-12s %6d ms\n", "Total", res.TimingsMS.Total)

	if res.Bottleneck != "" {
		fmt.Fprintf(w, "\nDIAGNOSIS (Largest Connection Setup Phase):\n")
		fmt.Fprintf(w, "  Primary time sink: %s — %d%% of connection setup time\n", res.Bottleneck, res.BottleneckPct)
	}

	if len(res.Security.Findings) > 0 {
		fmt.Fprintf(w, "\nSECURITY POSTURE FINDINGS:\n")
		for _, f := range res.Security.Findings {
			statusIcon := "[PASS]"
			if !f.Pass {
				statusIcon = "[FAIL]"
			}
			fmt.Fprintf(w, "  %-6s [%-4s] %-20s : %s\n", statusIcon, f.Severity, f.Name, f.Detail)
		}
	}

	fmt.Fprintln(w)
}
