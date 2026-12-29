package output

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"blackbox/internal/model"
)

// JSONReport models the exact locked JSON schema specified for --json output.
type JSONReport struct {
	Target          string               `json:"target"`
	Status          int                  `json:"status"`
	Redirects       []model.RedirectHop  `json:"redirects"`
	SchemeDowngrade bool                 `json:"scheme_downgrade,omitempty"`
	TimingsMS       model.TimingsMS      `json:"timings_ms"`
	Bottleneck      string               `json:"bottleneck"`
	BottleneckPct   int                  `json:"bottleneck_pct"`
	ALPNProtocol    string               `json:"alpn_protocol"`
	Security        JSONSecurityReport   `json:"security"`
	TLSForensics    *JSONTLSForensics    `json:"tls_forensics,omitempty"`
	HTTP3           *model.HTTP3Result   `json:"http3,omitempty"`
	BodyTruncated   bool                 `json:"body_truncated"`
	Error           *string              `json:"error"`
}

// JSONTLSForensics models optional TLS telemetry in the JSON report.
type JSONTLSForensics struct {
	TLSVersion            string `json:"tls_version,omitempty"`
	CipherSuite           string `json:"cipher_suite,omitempty"`
	CertSubject           string `json:"cert_subject,omitempty"`
	CertIssuer            string `json:"cert_issuer,omitempty"`
	CertChainLength       int    `json:"cert_chain_length,omitempty"`
	CertSANCount          int    `json:"cert_san_count,omitempty"`
	CertFingerprintSHA256 string `json:"cert_fingerprint_sha256,omitempty"`
}

// JSONSecurityReport models the security section of the JSON report.
type JSONSecurityReport struct {
	HSTS              bool                    `json:"hsts"`
	CSP               bool                    `json:"csp"`
	CookieFlagsOK     bool                    `json:"cookie_flags_ok"`
	CertChainTrusted  bool                    `json:"cert_chain_trusted"`
	CertHostnameMatch bool                    `json:"cert_hostname_match"`
	CertExpired       bool                    `json:"cert_expired"`
	CertExpires       *time.Time              `json:"cert_expires"`
	CertTrustSource   string                  `json:"cert_trust_source"`
	Findings          []model.SecurityFinding `json:"findings"`
}

// ToJSONReport converts an InspectResult into the locked schema representation.
func ToJSONReport(res *model.InspectResult) JSONReport {
	var errStr *string
	if res.Err != nil {
		s := res.Err.Error()
		errStr = &s
	}

	redirects := res.Redirects
	if redirects == nil {
		redirects = []model.RedirectHop{}
	}

	findings := res.Security.Findings
	if findings == nil {
		findings = []model.SecurityFinding{}
	}

	bottleneck := strings.ToLower(res.Bottleneck)
	if strings.Contains(bottleneck, "dns") {
		bottleneck = "dns"
	} else if strings.Contains(bottleneck, "tcp") {
		bottleneck = "tcp"
	} else if strings.Contains(bottleneck, "tls") {
		bottleneck = "tls"
	} else if bottleneck == "" {
		bottleneck = "none"
	}

	var certExpires *time.Time
	if !res.Security.CertExpires.IsZero() {
		certExpires = &res.Security.CertExpires
	}

	sec := JSONSecurityReport{
		HSTS:              res.Security.HSTS,
		CSP:               res.Security.CSP,
		CookieFlagsOK:     res.Security.CookieFlagsOK,
		CertChainTrusted:  res.Security.CertChainTrusted,
		CertHostnameMatch: res.Security.CertHostnameMatch,
		CertExpired:       res.Security.CertExpired,
		CertExpires:       certExpires,
		CertTrustSource:   res.Security.CertTrustSource,
		Findings:          findings,
	}
	if sec.CertTrustSource == "" {
		sec.CertTrustSource = "system"
	}

	var tlsForensics *JSONTLSForensics
	if res.TLS != nil && (res.TLS.TLSVersion != "" || res.TLS.CertSubject != "") {
		tlsForensics = &JSONTLSForensics{
			TLSVersion:            res.TLS.TLSVersion,
			CipherSuite:           res.TLS.CipherSuite,
			CertSubject:           res.TLS.CertSubject,
			CertIssuer:            res.TLS.CertIssuer,
			CertChainLength:       res.TLS.CertChainLength,
			CertSANCount:          res.TLS.CertSANCount,
			CertFingerprintSHA256: res.TLS.CertFingerprintSHA256,
		}
	}

	return JSONReport{
		Target:          res.Target,
		Status:          res.Status,
		Redirects:       redirects,
		SchemeDowngrade: res.SchemeDowngrade,
		TimingsMS:       res.TimingsMS,
		Bottleneck:      bottleneck,
		BottleneckPct:   res.BottleneckPct,
		ALPNProtocol:    res.ALPNProtocol,
		Security:        sec,
		TLSForensics:    tlsForensics,
		HTTP3:           res.HTTP3,
		BodyTruncated:   res.BodyTruncated,
		Error:           errStr,
	}
}

// RenderJSON serializes a list of InspectResults to JSON.
// If exactly one result is given, outputs a JSON object; if multiple, outputs an array.
func RenderJSON(w io.Writer, results []*model.InspectResult) error {
	if w == nil {
		w = os.Stdout
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")

	if len(results) == 1 {
		rep := ToJSONReport(results[0])
		return enc.Encode(rep)
	}

	reports := make([]JSONReport, len(results))
	for i, r := range results {
		reports[i] = ToJSONReport(r)
	}
	return enc.Encode(reports)
}
