package cli

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInspectTargetSuccess(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Hello from test server"))
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	result := InspectTarget(ctx, ts.URL, nil)
	if result.ExitCode != 0 {
		t.Fatalf("expected ExitCode 0, got %d, err: %v", result.ExitCode, result.Err)
	}

	if result.Status != 200 {
		t.Fatalf("expected Status 200, got %d", result.Status)
	}

	if result.TimingsMS.Total < 0 {
		t.Fatalf("unexpected negative total timing: %d", result.TimingsMS.Total)
	}
}

func TestInspectTargetTimeout(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	// Timeout shorter than server sleep
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	result := InspectTarget(ctx, ts.URL, nil)
	if result.ExitCode == 0 {
		t.Fatal("expected non-zero ExitCode on timeout, got 0")
	}

	if result.Err == nil {
		t.Fatal("expected non-nil Err on timeout")
	}
}

func TestParseCommandTokens(t *testing.T) {
	tokens := parseCommandTokens(`inspect "https://example.com" --save "my report.json"`)
	expected := []string{"inspect", "https://example.com", "--save", "my report.json"}

	if len(tokens) != len(expected) {
		t.Fatalf("expected %d tokens, got %d: %v", len(expected), len(tokens), tokens)
	}

	for i := range expected {
		if tokens[i] != expected[i] {
			t.Errorf("token %d: expected %q, got %q", i, expected[i], tokens[i])
		}
	}
}

func TestDirectExecution(t *testing.T) {
	if code := Run([]string{"blackbox", "help"}); code != 0 {
		t.Fatalf("expected ExitCode 0 for direct help, got %d", code)
	}

	if code := Run([]string{"blackbox", "unknown-cmd"}); code != 2 {
		t.Fatalf("expected ExitCode 2 for unknown direct subcommand, got %d", code)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	if code := Run([]string{"blackbox", "inspect", "--json", ts.URL}); code != 0 {
		t.Fatalf("expected ExitCode 0 for direct inspect, got %d", code)
	}
}

func TestHTTP2TLSForensicsAndRedirects(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/step2", http.StatusFound)
		case "/step2":
			http.Redirect(w, r, "/final", http.StatusMovedPermanently)
		case "/final":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("h2 ok"))
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ts.Certificate().Raw,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	res := InspectTargetWithProto(ctx, ts.URL+"/", certPEM, "h2")
	if res.Err != nil {
		t.Fatalf("expected no error on HTTP/2 inspect, got: %v", res.Err)
	}
	if res.Status != http.StatusOK {
		t.Fatalf("expected status 200 after redirects, got %d", res.Status)
	}
	if res.ALPNProtocol != "h2" {
		t.Fatalf("expected ALPN protocol 'h2', got %q", res.ALPNProtocol)
	}
	if len(res.Redirects) != 2 {
		t.Fatalf("expected 2 redirect hops, got %d: %+v", len(res.Redirects), res.Redirects)
	}
	if res.TLS == nil {
		t.Fatal("expected non-nil TLS result")
	}
	if res.TLS.TLSVersion == "" || res.TLS.CipherSuite == "" || res.TLS.CertFingerprintSHA256 == "" {
		t.Fatalf("expected populated TLS forensics, got %+v", res.TLS)
	}
	if res.TLS.CertChainLength == 0 || !res.TLS.CertChainTrusted || !res.TLS.CertHostnameMatch || res.TLS.CertExpired {
		t.Fatalf("unexpected cert verification state: %+v", res.TLS)
	}

	// Verify MaxRedirectHops enforcement on HTTP/2
	loopRes := InspectTargetWithProto(ctx, ts.URL+"/loop", certPEM, "h2")
	if loopRes.Err == nil || loopRes.ExitCode != 1 {
		t.Fatalf("expected redirect limit error with exit code 1, got exit=%d err=%v", loopRes.ExitCode, loopRes.Err)
	}
}

func TestHTTP2SchemeDowngradeAndProtoH3(t *testing.T) {
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("plain http"))
	}))
	defer plainSrv.Close()

	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainSrv.URL, http.StatusFound)
	}))
	tlsSrv.EnableHTTP2 = true
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: tlsSrv.Certificate().Raw,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	downgradeRes := InspectTargetWithProto(ctx, tlsSrv.URL, certPEM, "h2")
	if downgradeRes.Err != nil {
		t.Fatalf("expected no error on HTTPS->HTTP redirect, got: %v", downgradeRes.Err)
	}
	if !downgradeRes.SchemeDowngrade {
		t.Fatal("expected SchemeDowngrade to be true")
	}
	if downgradeRes.Status != http.StatusOK {
		t.Fatalf("expected status 200, got %d", downgradeRes.Status)
	}

	h3Ctx, h3Cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer h3Cancel()
	h3Res := InspectTargetWithProto(h3Ctx, plainSrv.URL, nil, "h3")
	if h3Res.HTTP3 == nil {
		t.Fatal("expected non-nil HTTP3 probe result for --proto h3")
	}
	if !h3Res.HTTP3.H3Supported {
		t.Fatalf("expected Alt-Svc h3 support to be detected, got %+v", h3Res.HTTP3)
	}
	if h3Res.HTTP3.QUICReachable {
		t.Fatal("expected QUICReachable to be false for plain TCP httptest server")
	}
}

func TestHTTP2TimingNoDoubleCounting(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, "/hop2", http.StatusFound)
		case "/hop2":
			time.Sleep(15 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("timing ok"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("timing ok"))
		}
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ts.Certificate().Raw,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	res := InspectTargetWithProto(ctx, ts.URL, certPEM, "h2")
	if res.Err != nil {
		t.Fatalf("unexpected error: %v", res.Err)
	}
	if res.TimingsMS.DNS != 0 {
		t.Fatalf("expected 0ms DNS for 127.0.0.1 literal, got %d", res.TimingsMS.DNS)
	}
	phaseSum := res.TimingsMS.DNS + res.TimingsMS.TCP + res.TimingsMS.TLS + res.TimingsMS.TTFB + res.TimingsMS.Download
	if phaseSum > res.TimingsMS.Total+5 {
		t.Fatalf("phase sum (%d ms) significantly exceeded Total (%d ms)", phaseSum, res.TimingsMS.Total)
	}

	redirRes := InspectTargetWithProto(ctx, ts.URL+"/redir", certPEM, "h2")
	if redirRes.Err != nil {
		t.Fatalf("unexpected error on multi-hop h2: %v", redirRes.Err)
	}
	if len(redirRes.Redirects) != 1 {
		t.Fatalf("expected 1 redirect hop, got %d", len(redirRes.Redirects))
	}
	redirPhaseSum := redirRes.TimingsMS.DNS + redirRes.TimingsMS.TCP + redirRes.TimingsMS.TLS + redirRes.TimingsMS.TTFB + redirRes.TimingsMS.Download
	if redirPhaseSum > redirRes.TimingsMS.Total+10 {
		t.Fatalf("multi-hop phase sum (%d ms) exceeded Total (%d ms)", redirPhaseSum, redirRes.TimingsMS.Total)
	}
}

func TestCIPolicyAssertionFlags(t *testing.T) {
	// 1. --fail-on-insecure against untrusted TLS server -> exit 4
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tlsSrv.EnableHTTP2 = true
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	// Without --fail-on-insecure: exit 3 (HIGH cert trust finding)
	if code := Run([]string{"blackbox", "inspect", "--json", tlsSrv.URL}); code != 3 {
		t.Fatalf("expected exit 3 without --fail-on-insecure, got %d", code)
	}
	// With --fail-on-insecure: exit 4
	if code := Run([]string{"blackbox", "inspect", "--json", "--fail-on-insecure", tlsSrv.URL}); code != 4 {
		t.Fatalf("expected exit 4 with --fail-on-insecure, got %d", code)
	}

	// Write server cert to temp file for --ca-cert
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, certPEM, 0600); err != nil {
		t.Fatalf("failed writing temp ca file: %v", err)
	}

	// 2. --min-cert-days: httptest cert is valid for ~10 years, so 10 days passes (0) and 100000 days fails (4)
	if code := Run([]string{"blackbox", "inspect", "--json", "--ca-cert", caFile, "--min-cert-days", "10", tlsSrv.URL}); code != 0 {
		t.Fatalf("expected exit 0 when cert validity exceeds --min-cert-days, got %d", code)
	}
	if code := Run([]string{"blackbox", "inspect", "--json", "--ca-cert", caFile, "--min-cert-days", "100000", tlsSrv.URL}); code != 4 {
		t.Fatalf("expected exit 4 when cert validity is below --min-cert-days, got %d", code)
	}

	// 3. --max-ttfb against slow HTTP server
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(80 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slowSrv.Close()

	if code := Run([]string{"blackbox", "inspect", "--json", "--max-ttfb", "20ms", slowSrv.URL}); code != 4 {
		t.Fatalf("expected exit 4 when TTFB exceeds --max-ttfb, got %d", code)
	}
	if code := Run([]string{"blackbox", "inspect", "--json", "--max-ttfb", "2s", slowSrv.URL}); code != 0 {
		t.Fatalf("expected exit 0 when TTFB is within --max-ttfb, got %d", code)
	}
}
