package testserver

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	tlsPkg "blackbox/internal/tls"
)

// Server encapsulates the demo/test server running HTTP and multiple HTTPS listeners.
type Server struct {
	httpServer           *http.Server
	httpsServer          *http.Server
	untrustedHttpsServer *http.Server
	expiredHttpsServer   *http.Server

	httpListener           net.Listener
	httpsListener          net.Listener
	untrustedHttpsListener net.Listener
	expiredHttpsListener   net.Listener

	HTTPAddr           string
	HTTPSAddr          string
	UntrustedHTTPSAddr string
	ExpiredHTTPSAddr   string
	CAPath             string
	CAPEM              []byte
}

// NewHandler constructs the comprehensive HTTP routing handler for the test server.
func NewHandler() http.Handler {
	mux := http.NewServeMux()

	// 1. Standard /ok route
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "OK")
	})

	// 2. /slow route: sleeps for specified or default duration
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		delayStr := r.URL.Query().Get("delay")
		delay := 2 * time.Second
		if delayStr != "" {
			if d, err := time.ParseDuration(delayStr); err == nil {
				delay = d
			}
		}

		time.Sleep(delay)

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "Slept for %v", delay)
	})

	// 3. /redirect route: redirects to /ok or specified target
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		if target == "" {
			target = "/ok"
		}
		http.Redirect(w, r, target, http.StatusFound) // 302 Found
	})

	// 4. /missing-security-headers: 200 OK without HSTS or CSP
	mux.HandleFunc("/missing-security-headers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "Missing security headers")
	})

	// 5. /chunked: chunked response with extensions and trailers
	mux.HandleFunc("/chunked", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Transfer-Encoding", "chunked")
		w.WriteHeader(http.StatusOK)

		flusher, ok := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "Chunk 1: Hello ")
		if ok {
			flusher.Flush()
		}
		time.Sleep(20 * time.Millisecond)
		_, _ = fmt.Fprint(w, "Chunk 2: from BlackBox Chunked Demo!")
		if ok {
			flusher.Flush()
		}
	})

	// 6. /large-response: streams an 11 MiB payload (> 10 MiB cap)
	mux.HandleFunc("/large-response", func(w http.ResponseWriter, r *http.Request) {
		totalSize := 11 * 1024 * 1024 // 11 MiB
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(totalSize))
		w.WriteHeader(http.StatusOK)

		chunk := make([]byte, 64*1024)
		for i := range chunk {
			chunk[i] = 'B'
		}

		remaining := totalSize
		for remaining > 0 {
			toWrite := len(chunk)
			if toWrite > remaining {
				toWrite = remaining
			}
			_, _ = w.Write(chunk[:toWrite])
			remaining -= toWrite
		}
	})

	// 7. /cookie: sets multiple cookies with varying security flags
	mux.HandleFunc("/cookie", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:     "secure_sess",
			Value:    "abc123secret",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			Path:     "/",
		})
		http.SetCookie(w, &http.Cookie{
			Name:     "insecure_pref",
			Value:    "dark_mode",
			Secure:   false,
			HttpOnly: false,
			Path:     "/",
		})
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "Cookies Set")
	})

	// 8. /redir-rel: relative Location header ("ok")
	mux.HandleFunc("/redir-rel", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "ok")
		w.WriteHeader(http.StatusFound)
	})

	// 9. /redir-proto: protocol-relative Location header ("//localhost:<port>/ok")
	mux.HandleFunc("/redir-proto", func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if host == "" {
			host = "localhost:8080"
		}
		w.Header().Set("Location", "//"+host+"/ok")
		w.WriteHeader(http.StatusFound)
	})

	// 10. /redir-chain: chain of redirects. If hop < max, redirects to next hop
	mux.HandleFunc("/redir-chain", func(w http.ResponseWriter, r *http.Request) {
		hopStr := r.URL.Query().Get("hop")
		hop, _ := strconv.Atoi(hopStr)
		limitStr := r.URL.Query().Get("limit")
		limit, _ := strconv.Atoi(limitStr)
		if limit == 0 {
			limit = 3 // default 3 hops
		}

		if hop >= limit {
			w.Header().Set("Location", "/ok")
			w.WriteHeader(http.StatusFound)
			return
		}

		nextHop := hop + 1
		w.Header().Set("Location", fmt.Sprintf("/redir-chain?hop=%d&limit=%d", nextHop, limit))
		w.WriteHeader(http.StatusFound)
	})

	return mux
}

// NewServerConfig creates a multi-listener demo server.
func NewServerConfig(httpAddr, httpsAddr, untrustedHttpsAddr, expiredHttpsAddr, caPath string) (*Server, error) {
	if httpAddr == "" {
		httpAddr = ":8080"
	}
	if httpsAddr == "" {
		httpsAddr = ":8443"
	}
	if untrustedHttpsAddr == "" {
		untrustedHttpsAddr = ":8444"
	}
	if expiredHttpsAddr == "" {
		expiredHttpsAddr = ":8445"
	}
	if caPath == "" {
		caPath = filepath.Join(".", "internal", "testserver", "ca.pem")
	}

	// 1. Generate Demo Root CA
	caPair, caCert, caKey, err := tlsPkg.GenerateCA("BlackBox Local Demo Root CA", 365*24*time.Hour)
	if err != nil {
		return nil, fmt.Errorf("failed to generate demo CA: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(caPath), 0755); err == nil {
		_ = os.WriteFile(caPath, caPair.CertPEM, 0644)
	}

	// 2. Generate clean cert for HTTPS signed by Demo CA
	cleanPair, err := tlsPkg.GenerateCert([]string{"localhost", "127.0.0.1", "::1"}, time.Now().Add(-1*time.Hour), time.Now().Add(365*24*time.Hour), caCert, caKey)
	if err != nil {
		return nil, fmt.Errorf("failed to generate clean server cert: %w", err)
	}

	cleanX509, err := tls.X509KeyPair(cleanPair.CertPEM, cleanPair.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse clean keypair: %w", err)
	}

	cleanTLSConfig := &tls.Config{
		Certificates: []tls.Certificate{cleanX509},
		NextProtos:   []string{"http/1.1"},
	}

	// 3. Generate deliberately UNTRUSTED cert (signed by throwaway CA)
	_, untrustedCACert, untrustedCAKey, err := tlsPkg.GenerateCA("Untrusted Throwaway Root CA", 24*time.Hour)
	if err != nil {
		return nil, fmt.Errorf("failed to generate untrusted CA: %w", err)
	}

	untrustedPair, err := tlsPkg.GenerateCert([]string{"localhost", "127.0.0.1", "::1"}, time.Now().Add(-1*time.Hour), time.Now().Add(24*time.Hour), untrustedCACert, untrustedCAKey)
	if err != nil {
		return nil, fmt.Errorf("failed to generate untrusted cert: %w", err)
	}

	untrustedX509, err := tls.X509KeyPair(untrustedPair.CertPEM, untrustedPair.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse untrusted keypair: %w", err)
	}

	untrustedTLSConfig := &tls.Config{
		Certificates: []tls.Certificate{untrustedX509},
		NextProtos:   []string{"http/1.1"},
	}

	// 4. Generate deliberately EXPIRED cert (signed by Demo CA, but expired)
	expiredPair, err := tlsPkg.GenerateCert([]string{"localhost", "127.0.0.1", "::1"}, time.Now().Add(-48*time.Hour), time.Now().Add(-2*time.Hour), caCert, caKey)
	if err != nil {
		return nil, fmt.Errorf("failed to generate expired cert: %w", err)
	}

	expiredX509, err := tls.X509KeyPair(expiredPair.CertPEM, expiredPair.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse expired keypair: %w", err)
	}

	expiredTLSConfig := &tls.Config{
		Certificates: []tls.Certificate{expiredX509},
		NextProtos:   []string{"http/1.1"},
	}

	handler := NewHandler()

	s := &Server{
		HTTPAddr:           httpAddr,
		HTTPSAddr:          httpsAddr,
		UntrustedHTTPSAddr: untrustedHttpsAddr,
		ExpiredHTTPSAddr:   expiredHttpsAddr,
		CAPath:             caPath,
		CAPEM:              caPair.CertPEM,
		httpServer: &http.Server{
			Addr:    httpAddr,
			Handler: handler,
		},
		httpsServer: &http.Server{
			Addr:      httpsAddr,
			Handler:   handler,
			TLSConfig: cleanTLSConfig,
		},
		untrustedHttpsServer: &http.Server{
			Addr:      untrustedHttpsAddr,
			Handler:   handler,
			TLSConfig: untrustedTLSConfig,
		},
		expiredHttpsServer: &http.Server{
			Addr:      expiredHttpsAddr,
			Handler:   handler,
			TLSConfig: expiredTLSConfig,
		},
	}

	return s, nil
}

// StartAll starts all four listeners (HTTP, Clean HTTPS, Untrusted HTTPS, Expired HTTPS).
func (s *Server) StartAll() error {
	// 1. Plain HTTP
	httpLn, err := net.Listen("tcp", s.HTTPAddr)
	if err != nil {
		return fmt.Errorf("failed listening on http %s: %w", s.HTTPAddr, err)
	}
	s.httpListener = httpLn
	s.HTTPAddr = httpLn.Addr().String()
	go func() { _ = s.httpServer.Serve(httpLn) }()

	// 2. Clean HTTPS
	httpsLn, err := tls.Listen("tcp", s.HTTPSAddr, s.httpsServer.TLSConfig)
	if err != nil {
		_ = httpLn.Close()
		return fmt.Errorf("failed listening on https %s: %w", s.HTTPSAddr, err)
	}
	s.httpsListener = httpsLn
	s.HTTPSAddr = httpsLn.Addr().String()
	go func() { _ = s.httpsServer.Serve(httpsLn) }()

	// 3. Untrusted HTTPS
	untrustedLn, err := tls.Listen("tcp", s.UntrustedHTTPSAddr, s.untrustedHttpsServer.TLSConfig)
	if err != nil {
		_ = httpLn.Close()
		_ = httpsLn.Close()
		return fmt.Errorf("failed listening on untrusted https %s: %w", s.UntrustedHTTPSAddr, err)
	}
	s.untrustedHttpsListener = untrustedLn
	s.UntrustedHTTPSAddr = untrustedLn.Addr().String()
	go func() { _ = s.untrustedHttpsServer.Serve(untrustedLn) }()

	// 4. Expired HTTPS
	expiredLn, err := tls.Listen("tcp", s.ExpiredHTTPSAddr, s.expiredHttpsServer.TLSConfig)
	if err != nil {
		_ = httpLn.Close()
		_ = httpsLn.Close()
		_ = untrustedLn.Close()
		return fmt.Errorf("failed listening on expired https %s: %w", s.ExpiredHTTPSAddr, err)
	}
	s.expiredHttpsListener = expiredLn
	s.ExpiredHTTPSAddr = expiredLn.Addr().String()
	go func() { _ = s.expiredHttpsServer.Serve(expiredLn) }()

	return nil
}

// Close shuts down all servers.
func (s *Server) Close() {
	if s.httpServer != nil {
		_ = s.httpServer.Shutdown(context.Background())
	}
	if s.httpsServer != nil {
		_ = s.httpsServer.Shutdown(context.Background())
	}
	if s.untrustedHttpsServer != nil {
		_ = s.untrustedHttpsServer.Shutdown(context.Background())
	}
	if s.expiredHttpsServer != nil {
		_ = s.expiredHttpsServer.Shutdown(context.Background())
	}
}

// Backward-compatible constructor for simple test usage
func New(addr string) *Server {
	srv, _ := NewServerConfig(addr, "", "", "", "")
	return srv
}

func (s *Server) Run() error {
	if err := s.StartAll(); err != nil {
		return err
	}
	fmt.Printf("Test server started:\n  HTTP:             http://%s\n  HTTPS (Clean):    https://%s\n  HTTPS (Untrusted):https://%s\n  HTTPS (Expired):  https://%s\n  CA PEM File:      %s\n",
		s.HTTPAddr, s.HTTPSAddr, s.UntrustedHTTPSAddr, s.ExpiredHTTPSAddr, s.CAPath)

	select {}
}
