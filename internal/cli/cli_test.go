package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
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
