package analyzer

import (
	"fmt"
	"math"
	"time"

	"blackbox/internal/model"
)

// SetupBottleneck holds the largest-phase setup-time breakdown results.
type SetupBottleneck struct {
	Phase   string // "dns", "tcp", or "tls"
	Name    string // "DNS resolution", "TCP connect", or "TLS handshake"
	Percent int
	Message string
}

// DiagnoseBottleneckDurations identifies which connection-setup phase (DNS, TCP, TLS) took the largest share of time directly from durations.
func DiagnoseBottleneckDurations(dnsDur, tcpDur, tlsDur time.Duration) SetupBottleneck {
	setupTotal := dnsDur + tcpDur + tlsDur
	if setupTotal <= 0 {
		return SetupBottleneck{
			Phase:   "none",
			Name:    "None",
			Percent: 0,
			Message: "Connection setup completed in < 1ms",
		}
	}

	maxDur := dnsDur
	phase := "dns"
	name := "DNS resolution"

	if tcpDur > maxDur {
		maxDur = tcpDur
		phase = "tcp"
		name = "TCP connection"
	}

	if tlsDur > maxDur {
		maxDur = tlsDur
		phase = "tls"
		name = "TLS handshake"
	}

	pct := int(math.Round(float64(maxDur) / float64(setupTotal) * 100))
	if pct > 100 {
		pct = 100
	}

	return SetupBottleneck{
		Phase:   phase,
		Name:    name,
		Percent: pct,
		Message: fmt.Sprintf("Primary time sink: %s — %d%% of connection setup time", name, pct),
	}
}

// DiagnoseBottleneck identifies which connection-setup phase (DNS, TCP, TLS) took the largest share of time.
// Note: This is strictly a time breakdown with the largest phase flagged, not a root-cause diagnosis.
func DiagnoseBottleneck(raw model.Timing) SetupBottleneck {
	return DiagnoseBottleneckDurations(raw.DNS(), raw.TCP(), raw.TLS())
}

// Ensure unused import warning prevention if duration math changes
var _ = time.Nanosecond
