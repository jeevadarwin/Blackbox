package tls

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func startTLSServer(t *testing.T, certPEM, keyPEM []byte) (net.Listener, string) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("failed to parse x509 keypair: %v", err)
	}

	config := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatalf("failed to create TLS listener: %v", err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
			}(conn)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return ln, port
}

func TestTLSValidAndTrusted(t *testing.T) {
	caPair, caCert, caKey, err := GenerateCA("Test Root CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate CA: %v", err)
	}

	serverPair, err := GenerateCert([]string{"localhost", "127.0.0.1"}, time.Now().Add(-1*time.Hour), time.Now().Add(24*time.Hour), caCert, caKey)
	if err != nil {
		t.Fatalf("failed to generate server cert: %v", err)
	}

	ln, port := startTLSServer(t, serverPair.CertPEM, serverPair.KeyPEM)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("failed to dial: %v", err)
	}
	defer conn.Close()

	tlsConn, result, err := Handshake(ctx, conn, "localhost")
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	defer tlsConn.Close()

	trusted, expired, hostMatch, _, trustSource := VerifyCertificateChain(tlsConn.ConnectionState().PeerCertificates, "localhost", caPair.CertPEM)

	if !trusted {
		t.Fatal("expected cert chain to be trusted")
	}
	if expired {
		t.Fatal("expected cert NOT to be expired")
	}
	if !hostMatch {
		t.Fatal("expected hostname to match")
	}
	if trustSource != "ca-cert" {
		t.Fatalf("expected trust source 'ca-cert', got %s", trustSource)
	}
	if result.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("expected ALPN protocol 'http/1.1', got %s", result.NegotiatedProtocol)
	}
}

func TestTLSUntrustedCertHandshakeSucceeds(t *testing.T) {
	// Generate untrusted CA
	_, caCert, caKey, err := GenerateCA("Untrusted Root CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate CA: %v", err)
	}

	serverPair, err := GenerateCert([]string{"localhost"}, time.Now().Add(-1*time.Hour), time.Now().Add(24*time.Hour), caCert, caKey)
	if err != nil {
		t.Fatalf("failed to generate server cert: %v", err)
	}

	ln, port := startTLSServer(t, serverPair.CertPEM, serverPair.KeyPEM)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("failed to dial: %v", err)
	}
	defer conn.Close()

	tlsConn, _, err := Handshake(ctx, conn, "localhost")
	if err != nil {
		t.Fatalf("handshake itself MUST succeed even if untrusted, got error: %v", err)
	}
	defer tlsConn.Close()

	trusted, expired, hostMatch, _, _ := VerifyCertificateChain(tlsConn.ConnectionState().PeerCertificates, "localhost", nil)

	if trusted {
		t.Fatal("expected cert chain to be UNTRUSTED")
	}
	if expired {
		t.Fatal("expected cert NOT to be expired")
	}
	if !hostMatch {
		t.Fatal("expected hostname to match")
	}
}

func TestTLSExpiredButTrustedIndependence(t *testing.T) {
	caPair, caCert, caKey, err := GenerateCA("Test Root CA", 365*24*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate CA: %v", err)
	}

	// Cert was valid in the past, but expired 2 hours ago
	serverPair, err := GenerateCert([]string{"localhost"}, time.Now().Add(-48*time.Hour), time.Now().Add(-2*time.Hour), caCert, caKey)
	if err != nil {
		t.Fatalf("failed to generate server cert: %v", err)
	}

	ln, port := startTLSServer(t, serverPair.CertPEM, serverPair.KeyPEM)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("failed to dial: %v", err)
	}
	defer conn.Close()

	tlsConn, _, err := Handshake(ctx, conn, "localhost")
	if err != nil {
		t.Fatalf("handshake itself MUST succeed for expired cert, got error: %v", err)
	}
	defer tlsConn.Close()

	trusted, expired, hostMatch, _, _ := VerifyCertificateChain(tlsConn.ConnectionState().PeerCertificates, "localhost", caPair.CertPEM)

	// PROVES GENUINE INDEPENDENCE:
	// Chain Trust = PASS (cryptographically signed by trusted root CA)
	// Expiry = FAIL (past NotAfter date)
	// Hostname = PASS (matches localhost)
	if !trusted {
		t.Fatal("expected chain trust to PASS for expired cert properly signed by CA in trust pool")
	}
	if !expired {
		t.Fatal("expected cert to be EXPIRED")
	}
	if !hostMatch {
		t.Fatal("expected hostname match to PASS")
	}
}

func TestTLSHostnameMismatchIndependence(t *testing.T) {
	caPair, caCert, caKey, err := GenerateCA("Test Root CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate CA: %v", err)
	}

	// Issued for "different.example.com", NOT localhost
	serverPair, err := GenerateCert([]string{"different.example.com"}, time.Now().Add(-1*time.Hour), time.Now().Add(24*time.Hour), caCert, caKey)
	if err != nil {
		t.Fatalf("failed to generate server cert: %v", err)
	}

	ln, port := startTLSServer(t, serverPair.CertPEM, serverPair.KeyPEM)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("failed to dial: %v", err)
	}
	defer conn.Close()

	tlsConn, _, err := Handshake(ctx, conn, "localhost")
	if err != nil {
		t.Fatalf("handshake itself MUST succeed for mismatched hostname, got error: %v", err)
	}
	defer tlsConn.Close()

	trusted, expired, hostMatch, _, _ := VerifyCertificateChain(tlsConn.ConnectionState().PeerCertificates, "localhost", caPair.CertPEM)

	if !trusted {
		t.Fatal("expected chain trust to PASS")
	}
	if expired {
		t.Fatal("expected cert NOT to be expired")
	}
	if hostMatch {
		t.Fatal("expected hostname match to FAIL because cert was issued for different.example.com")
	}
}

func TestTLSProtocolFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	_, port, _ := net.SplitHostPort(ln.Addr().String())

	go func() {
		conn, _ := ln.Accept()
		if conn != nil {
			_ = conn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	conn, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("failed to dial: %v", err)
	}
	defer conn.Close()

	_, result, err := Handshake(ctx, conn, "localhost")
	if err == nil {
		t.Fatal("expected protocol-level handshake failure against plain TCP listener, got nil")
	}

	if result.Err == nil {
		t.Fatal("expected result.Err to capture protocol-level error")
	}
}
