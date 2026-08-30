package dns

import (
	"context"
	"testing"
	"time"
)

func TestResolveHostname(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	result, err := Resolve(ctx, "localhost")
	if err != nil {
		t.Fatalf("expected localhost resolution to succeed, got error: %v", err)
	}

	if len(result.ResolvedIPs) == 0 {
		t.Fatal("expected at least one resolved IP for localhost")
	}

	if result.Duration <= 0 {
		t.Logf("DNS resolution duration for localhost: %v", result.Duration)
	}
}

func TestResolveLiteralIPv4(t *testing.T) {
	ctx := context.Background()
	result, err := Resolve(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("unexpected error resolving IPv4 literal: %v", err)
	}

	if len(result.ResolvedIPs) != 1 || result.ResolvedIPs[0] != "127.0.0.1" {
		t.Fatalf("expected [127.0.0.1], got %v", result.ResolvedIPs)
	}

	if !result.StartTime.Equal(result.EndTime) {
		t.Fatalf("expected StartTime == EndTime for IP literal, got %v and %v", result.StartTime, result.EndTime)
	}
}

func TestResolveLiteralIPv6(t *testing.T) {
	ctx := context.Background()
	result, err := Resolve(ctx, "::1")
	if err != nil {
		t.Fatalf("unexpected error resolving IPv6 literal: %v", err)
	}

	if len(result.ResolvedIPs) != 1 || result.ResolvedIPs[0] != "::1" {
		t.Fatalf("expected [::1], got %v", result.ResolvedIPs)
	}

	if !result.StartTime.Equal(result.EndTime) {
		t.Fatalf("expected StartTime == EndTime for IPv6 literal, got %v and %v", result.StartTime, result.EndTime)
	}
}

func TestResolveNonExistentHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	result, err := Resolve(ctx, "invalid.test.nonexistent.domain.blackbox")
	if err == nil {
		t.Fatalf("expected error for non-existent domain, got result: %v", result)
	}

	if result.Err == nil {
		t.Fatalf("expected result.Err to be populated on error")
	}
}

func TestResolveContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, err := Resolve(ctx, "example.com")
	if err == nil {
		t.Fatal("expected error with canceled context, got nil")
	}
}
