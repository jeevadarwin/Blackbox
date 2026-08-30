package analyzer

import (
	"testing"
	"time"

	"blackbox/internal/model"
	"blackbox/internal/target"
)

func TestAnalyzeSecurity(t *testing.T) {
	tgt, _ := target.Parse("https://localhost:8443/ok")
	httpRes := &model.HTTPResult{
		StatusCode: 200,
		Headers: map[string][]string{
			"Strict-Transport-Security": {"max-age=31536000"},
			"Content-Security-Policy":   {"default-src 'self'"},
			"Set-Cookie":                {"sess=123; Secure; HttpOnly; SameSite=Strict"},
			"X-Frame-Options":           {"DENY"},
			"X-Content-Type-Options":    {"nosniff"},
			"Referrer-Policy":           {"no-referrer"},
		},
	}
	tlsRes := &model.TLSResult{
		NegotiatedProtocol: "http/1.1",
		CertChainTrusted:   true,
		CertHostnameMatch:  true,
		CertExpired:        false,
		CertExpires:        time.Now().Add(24 * time.Hour),
		TrustSource:        "ca-cert",
	}

	report, findings := AnalyzeSecurity(tgt, httpRes, tlsRes)

	if !report.HSTS || !report.CSP || !report.CookieFlagsOK || !report.CertChainTrusted {
		t.Fatalf("expected all checks to pass, got report: %+v", report)
	}

	if len(findings) != 10 {
		t.Fatalf("expected 10 findings, got %d", len(findings))
	}

	for _, f := range findings {
		if !f.Pass {
			t.Errorf("expected finding %s to pass, got failed: %s", f.Name, f.Detail)
		}
	}
}

func TestDiagnoseBottleneck(t *testing.T) {
	t0 := time.Now()
	t1 := t0.Add(20 * time.Millisecond) // DNS: 20ms
	t2 := t1
	t3 := t2.Add(30 * time.Millisecond) // TCP: 30ms
	t4 := t3
	t5 := t4.Add(50 * time.Millisecond) // TLS: 50ms (Largest setup phase: 50/(20+30+50) = 50%)

	timing := model.Timing{
		T0: t0,
		T1: t1,
		T2: t2,
		T3: t3,
		T4: t4,
		T5: t5,
	}

	diag := DiagnoseBottleneck(timing)
	if diag.Phase != "tls" {
		t.Fatalf("expected bottleneck phase 'tls', got %s", diag.Phase)
	}
	if diag.Percent != 50 {
		t.Fatalf("expected bottleneck percent 50, got %d", diag.Percent)
	}

	// Test directly with durations (e.g. DNS=70ms, TCP=36ms, TLS=48ms -> Total=154ms -> DNS is 70/154 = 45%)
	diag2 := DiagnoseBottleneckDurations(70*time.Millisecond, 36*time.Millisecond, 48*time.Millisecond)
	if diag2.Phase != "dns" {
		t.Fatalf("expected bottleneck phase 'dns', got %s", diag2.Phase)
	}
	if diag2.Percent != 45 {
		t.Fatalf("expected bottleneck percent 45 (70/154), got %d", diag2.Percent)
	}
}
