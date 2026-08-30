package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"blackbox/internal/model"
)

func TestRenderJSONSchema(t *testing.T) {
	now := time.Now()
	res := &model.InspectResult{
		Target:        "https://example.com",
		Status:        200,
		Redirects:     []model.RedirectHop{},
		TimingsMS:     model.TimingsMS{DNS: 21, TCP: 32, TLS: 110, TTFB: 137, Download: 18, Total: 318},
		Bottleneck:    "TLS handshake",
		BottleneckPct: 57,
		ALPNProtocol:  "http/1.1",
		Security: model.SecurityReport{
			HSTS:              true,
			CSP:               false,
			CookieFlagsOK:     false,
			CertChainTrusted:  true,
			CertHostnameMatch: true,
			CertExpired:       false,
			CertExpires:       now.Add(24 * time.Hour),
			CertTrustSource:   "system",
			Findings: []model.SecurityFinding{
				{
					Name:     "CSP",
					Severity: model.SeverityMed,
					Detail:   "Content-Security-Policy header is missing",
					Pass:     false,
				},
			},
		},
		BodyTruncated: false,
		Err:           nil,
	}

	var buf bytes.Buffer
	err := RenderJSON(&buf, []*model.InspectResult{res})
	if err != nil {
		t.Fatalf("failed to render JSON: %v", err)
	}

	jsonStr := buf.String()

	// Parse back into raw map to verify schema structure
	var parsed map[string]any
	if err := json.Unmarshal([]byte(jsonStr), &parsed); err != nil {
		t.Fatalf("rendered output is not valid JSON: %v\nOutput:\n%s", err, jsonStr)
	}

	// Verify required top-level keys
	requiredKeys := []string{
		"target", "status", "redirects", "timings_ms", "bottleneck",
		"bottleneck_pct", "alpn_protocol", "security", "body_truncated", "error",
	}
	for _, key := range requiredKeys {
		if _, exists := parsed[key]; !exists {
			t.Errorf("missing required JSON key %q in rendered output", key)
		}
	}

	// Verify security sub-keys
	sec, ok := parsed["security"].(map[string]any)
	if !ok {
		t.Fatalf("security field is not a map: %v", parsed["security"])
	}
	secRequiredKeys := []string{
		"hsts", "csp", "cookie_flags_ok", "cert_chain_trusted", "cert_hostname_match",
		"cert_expired", "cert_expires", "cert_trust_source", "findings",
	}
	for _, key := range secRequiredKeys {
		if _, exists := sec[key]; !exists {
			t.Errorf("missing required security key %q in rendered output", key)
		}
	}

	// Verify findings array
	findings, ok := sec["findings"].([]any)
	if !ok || len(findings) != 1 {
		t.Fatalf("expected 1 finding in findings array, got %v", sec["findings"])
	}

	fMap := findings[0].(map[string]any)
	if fMap["name"] != "CSP" || fMap["severity"] != "MED" || fMap["pass"] != false {
		t.Errorf("unexpected finding content: %+v", fMap)
	}

	if !strings.Contains(jsonStr, `"alpn_protocol": "http/1.1"`) {
		t.Errorf("missing alpn_protocol in json string: %s", jsonStr)
	}
}
