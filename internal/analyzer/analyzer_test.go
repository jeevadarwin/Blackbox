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
		TLSVersion:         "TLS 1.3",
		CipherSuite:        "TLS_AES_128_GCM_SHA256",
		CertChainTrusted:   true,
		CertHostnameMatch:  true,
		CertExpired:        false,
		CertExpires:        time.Now().Add(90 * 24 * time.Hour),
		TrustSource:        "ca-cert",
	}

	report, findings := AnalyzeSecurity(tgt, httpRes, tlsRes)

	if !report.HSTS || !report.CSP || !report.CookieFlagsOK || !report.CertChainTrusted {
		t.Fatalf("expected all checks to pass, got report: %+v", report)
	}

	if len(findings) != 12 {
		t.Fatalf("expected 12 findings, got %d", len(findings))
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

func TestDeepTLSAndDowngradeFindings(t *testing.T) {
	tgt, _ := target.Parse("https://example.com/ok")
	httpRes := &model.HTTPResult{StatusCode: 200, Headers: map[string][]string{}}

	findByName := func(findings []model.SecurityFinding, name string) (model.SecurityFinding, bool) {
		for _, f := range findings {
			if f.Name == name {
				return f, true
			}
		}
		return model.SecurityFinding{}, false
	}

	// 1. Deprecated TLS 1.0 + weak RC4 cipher + <7d expiry + scheme downgrade
	tlsWeak := &model.TLSResult{
		TLSVersion:        "TLS 1.0",
		CipherSuite:       "TLS_RSA_WITH_RC4_128_SHA",
		CertChainTrusted:  true,
		CertHostnameMatch: true,
		CertExpired:       false,
		CertExpires:       time.Now().Add(48 * time.Hour),
		TrustSource:       "system",
	}
	_, findings := AnalyzeSecurityWithDowngrade(tgt, httpRes, tlsWeak, true)

	if f, ok := findByName(findings, "TLS Version"); !ok || f.Pass || f.Severity != model.SeverityHigh {
		t.Fatalf("expected HIGH FAIL for TLS 1.0, got %+v (ok=%v)", f, ok)
	}
	if f, ok := findByName(findings, "Cipher Suite"); !ok || f.Pass || f.Severity != model.SeverityHigh {
		t.Fatalf("expected HIGH FAIL for RC4 cipher, got %+v (ok=%v)", f, ok)
	}
	if f, ok := findByName(findings, "Cert Expiry"); !ok || f.Pass || f.Severity != model.SeverityHigh {
		t.Fatalf("expected HIGH FAIL for <7d cert expiry, got %+v (ok=%v)", f, ok)
	}
	if f, ok := findByName(findings, "Scheme Downgrade"); !ok || f.Pass || f.Severity != model.SeverityHigh {
		t.Fatalf("expected HIGH FAIL for scheme downgrade, got %+v (ok=%v)", f, ok)
	}

	// 2. Non-AEAD CBC cipher + <30d expiry
	tlsMed := &model.TLSResult{
		TLSVersion:        "TLS 1.2",
		CipherSuite:       "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		CertChainTrusted:  true,
		CertHostnameMatch: true,
		CertExpired:       false,
		CertExpires:       time.Now().Add(15 * 24 * time.Hour),
		TrustSource:       "system",
	}
	_, findingsMed := AnalyzeSecurityWithDowngrade(tgt, httpRes, tlsMed, false)
	if f, ok := findByName(findingsMed, "Cipher Suite"); !ok || f.Pass || f.Severity != model.SeverityMed {
		t.Fatalf("expected MED FAIL for CBC cipher, got %+v (ok=%v)", f, ok)
	}
	if f, ok := findByName(findingsMed, "Cert Expiry"); !ok || f.Pass || f.Severity != model.SeverityMed {
		t.Fatalf("expected MED FAIL for <30d cert expiry, got %+v (ok=%v)", f, ok)
	}
}
