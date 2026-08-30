package transport

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestDialSuccess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer ln.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("failed to split host port: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, result, err := Dial(ctx, "127.0.0.1", port)
	if err != nil {
		t.Fatalf("expected successful dial, got error: %v", err)
	}
	defer conn.Close()

	if result.RemoteAddr != net.JoinHostPort("127.0.0.1", port) {
		t.Fatalf("unexpected remote addr: %s", result.RemoteAddr)
	}

	if result.Duration <= 0 {
		t.Logf("TCP dial duration: %v", result.Duration)
	}
}

func TestDialConnectionRefused(t *testing.T) {
	// Find an unused port by listening and immediately closing
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	port := strings.Split(ln.Addr().String(), ":")[1]
	_ = ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	conn, result, err := Dial(ctx, "127.0.0.1", port)
	if err == nil {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatal("expected connection refused error, got nil")
	}

	if result.Err == nil {
		t.Fatal("expected result.Err to be populated")
	}
}

func TestDialTimeout(t *testing.T) {
	// 192.0.2.1 is reserved for documentation (TEST-NET-1), typically blackholed/non-routable
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_, result, err := Dial(ctx, "192.0.2.1", "80")
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}

	if result.Err == nil {
		t.Fatal("expected result.Err to be populated")
	}
}
