package model

import (
	"time"
)

// Severity represents the severity level of a security finding.
type Severity string

const (
	SeverityHigh Severity = "HIGH"
	SeverityMed  Severity = "MED"
	SeverityLow  Severity = "LOW"
)

// Timing holds timestamps T0 through T8 for connection and request lifecycle.
// Derived per hop: DNS=T1-T0, TCP=T3-T2, TLS=T5-T4, TTFB=T7-T6, Download=T8-T7, Total=T8-T0.
type Timing struct {
	T0 time.Time `json:"t0,omitempty"` // DNS resolution start
	T1 time.Time `json:"t1,omitempty"` // DNS resolution complete
	T2 time.Time `json:"t2,omitempty"` // TCP connect start
	T3 time.Time `json:"t3,omitempty"` // TCP connected
	T4 time.Time `json:"t4,omitempty"` // TLS handshake start
	T5 time.Time `json:"t5,omitempty"` // TLS handshake complete
	T6 time.Time `json:"t6,omitempty"` // HTTP request written
	T7 time.Time `json:"t7,omitempty"` // First response byte received (TTFB start)
	T8 time.Time `json:"t8,omitempty"` // Response fully read
}

// DNS returns the duration spent in DNS resolution (T1 - T0).
func (t Timing) DNS() time.Duration {
	if t.T0.IsZero() || t.T1.IsZero() {
		return 0
	}
	return t.T1.Sub(t.T0)
}

// TCP returns the duration spent establishing TCP connection (T3 - T2).
func (t Timing) TCP() time.Duration {
	if t.T2.IsZero() || t.T3.IsZero() {
		return 0
	}
	return t.T3.Sub(t.T2)
}

// TLS returns the duration spent in TLS handshake (T5 - T4).
func (t Timing) TLS() time.Duration {
	if t.T4.IsZero() || t.T5.IsZero() {
		return 0
	}
	return t.T5.Sub(t.T4)
}

// TTFB returns the time to first byte (T7 - T6).
func (t Timing) TTFB() time.Duration {
	if t.T6.IsZero() || t.T7.IsZero() {
		return 0
	}
	return t.T7.Sub(t.T6)
}

// Download returns the duration spent reading the response body (T8 - T7).
func (t Timing) Download() time.Duration {
	if t.T7.IsZero() || t.T8.IsZero() {
		return 0
	}
	return t.T8.Sub(t.T7)
}

// Total returns the total connection and request duration (T8 - T0).
func (t Timing) Total() time.Duration {
	if t.T0.IsZero() || t.T8.IsZero() {
		return 0
	}
	return t.T8.Sub(t.T0)
}

// DNSResult captures the outcome of host resolution.
type DNSResult struct {
	Host        string        `json:"host"`
	ResolvedIPs []string      `json:"resolved_ips"`
	StartTime   time.Time     `json:"start_time"`
	EndTime     time.Time     `json:"end_time"`
	Duration    time.Duration `json:"duration_ms"`
	Err         error         `json:"error,omitempty"`
}

// TCPResult captures raw TCP connection details to the resolved IP.
type TCPResult struct {
	RemoteAddr string        `json:"remote_addr"` // Dialed IP + port, never a hostname
	StartTime  time.Time     `json:"start_time"`
	EndTime    time.Time     `json:"end_time"`
	Duration   time.Duration `json:"duration_ms"`
	Err        error         `json:"error,omitempty"`
}

// TLSResult captures TLS handshake outcome, forensics, and independent certificate verification.
type TLSResult struct {
	NegotiatedProtocol    string        `json:"negotiated_protocol"` // e.g. "http/1.1"
	TLSVersion            string        `json:"tls_version,omitempty"`
	CipherSuite           string        `json:"cipher_suite,omitempty"`
	CertSubject           string        `json:"cert_subject,omitempty"`
	CertIssuer            string        `json:"cert_issuer,omitempty"`
	CertChainLength       int           `json:"cert_chain_length,omitempty"`
	CertSANCount          int           `json:"cert_san_count,omitempty"`
	CertFingerprintSHA256 string        `json:"cert_fingerprint_sha256,omitempty"`
	CertChainTrusted      bool          `json:"cert_chain_trusted"`
	CertExpired           bool          `json:"cert_expired"`
	CertHostnameMatch     bool          `json:"cert_hostname_match"`
	CertExpires           time.Time     `json:"cert_expires"`
	TrustSource           string        `json:"trust_source"` // "system" or "ca-cert"
	StartTime             time.Time     `json:"start_time"`
	EndTime               time.Time     `json:"end_time"`
	Duration              time.Duration `json:"duration_ms"`
	Err                   error         `json:"error,omitempty"` // Protocol-level failure only
}

// HTTPResult captures HTTP status, headers, body metrics, and framing details.
type HTTPResult struct {
	StatusCode         int                 `json:"status_code"`
	Headers            map[string][]string `json:"headers"`
	BodyBytes          int64               `json:"body_bytes"`
	BodyTruncated      bool                `json:"body_truncated"` // True if body exceeded 10 MiB cap
	RequestWrittenTime time.Time           `json:"request_written_time"`
	FirstByteTime      time.Time           `json:"first_byte_time"`
	FullyReadTime      time.Time           `json:"fully_read_time"`
	Err                error               `json:"error,omitempty"`
}

// RedirectHop records an individual redirect step in a chain.
type RedirectHop struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status"`
}

// SecurityFinding captures a single security check outcome.
type SecurityFinding struct {
	Name     string   `json:"name"`
	Severity Severity `json:"severity"`
	Detail   string   `json:"detail"`
	Pass     bool     `json:"pass"`
}

// TimingsMS represents duration breakdown in integer milliseconds for reporting.
type TimingsMS struct {
	DNS      int64 `json:"dns"`
	TCP      int64 `json:"tcp"`
	TLS      int64 `json:"tls"`
	TTFB     int64 `json:"ttfb"`
	Download int64 `json:"download"`
	Total    int64 `json:"total"`
}

// SecurityReport models the security section of the final JSON report.
type SecurityReport struct {
	HSTS              bool              `json:"hsts"`
	CSP               bool              `json:"csp"`
	CookieFlagsOK     bool              `json:"cookie_flags_ok"`
	CertChainTrusted  bool              `json:"cert_chain_trusted"`
	CertHostnameMatch bool              `json:"cert_hostname_match"`
	CertExpired       bool              `json:"cert_expired"`
	CertExpires       time.Time         `json:"cert_expires"`
	CertTrustSource   string            `json:"cert_trust_source"`
	Findings          []SecurityFinding `json:"findings"`
}

// HTTP3Result holds HTTP/3 Alt-Svc advertisement and UDP QUIC capability probe details.
type HTTP3Result struct {
	AltSvcHeader string `json:"alt_svc_header,omitempty"`
	H3Supported  bool   `json:"h3_supported"`
	QUICReachable bool  `json:"quic_reachable"`
	UDPAddr      string `json:"udp_addr,omitempty"`
	UDPDialMS    int64  `json:"udp_dial_ms"`
	ProbeMS      int64  `json:"probe_ms"`
	ProbeError   string `json:"probe_error,omitempty"`
	Err          error  `json:"-"`
}

// InspectResult represents the full inspection result for a target URL.
type InspectResult struct {
	Target          string            `json:"target"`
	Status          int               `json:"status"`
	Redirects       []RedirectHop     `json:"redirects"`
	SchemeDowngrade bool              `json:"scheme_downgrade,omitempty"`
	TimingsMS       TimingsMS         `json:"timings_ms"`
	Bottleneck      string            `json:"bottleneck"`
	BottleneckPct   int               `json:"bottleneck_pct"`
	ALPNProtocol    string            `json:"alpn_protocol"`
	Security        SecurityReport    `json:"security"`
	HTTP3           *HTTP3Result      `json:"http3,omitempty"`
	BodyTruncated   bool              `json:"body_truncated"`
	BodyBytes       int64             `json:"-"`
	DNS             *DNSResult        `json:"-"`
	TCP             *TCPResult        `json:"-"`
	TLS             *TLSResult        `json:"-"`
	HTTP            *HTTPResult       `json:"-"`
	RawTimings      Timing            `json:"-"`
	Findings        []SecurityFinding `json:"-"`
	Err             error             `json:"error"`
	ExitCode        int               `json:"-"`
}
