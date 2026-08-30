package http

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"time"

	"blackbox/internal/model"
)

// ExecuteHTTP2 executes an HTTP/2 request using standard library net/http.Transport
// with httptrace timing hooks to capture DNS, TCP, TLS (h2), TTFB, and Download metrics.
func ExecuteHTTP2(ctx context.Context, rawURL string, caCertPEM []byte) (*model.HTTPResult, *model.TLSResult, []*x509.Certificate, model.Timing, error) {
	var timing model.Timing
	var tlsRes model.TLSResult
	var peerCerts []*x509.Certificate

	t0 := time.Now()
	timing.T0 = t0

	var lastErr error
	var tlsState *tls.ConnectionState

	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if timing.T2.IsZero() {
				timing.T2 = time.Now()
			}
			c, err := net.DialTimeout(network, addr, 5*time.Second)
			if err != nil {
				return nil, err
			}
			if timing.T3.IsZero() {
				timing.T3 = time.Now()
			}
			return c, nil
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
			}

			if timing.T2.IsZero() {
				timing.T2 = time.Now()
			}
			rawConn, err := net.DialTimeout(network, addr, 5*time.Second)
			if err != nil {
				return nil, err
			}
			if timing.T3.IsZero() {
				timing.T3 = time.Now()
			}

			tlsConfig := &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         host,
				NextProtos:         []string{"h2", "http/1.1"},
			}

			tlsConn := tls.Client(rawConn, tlsConfig)
			t4 := time.Now()
			timing.T4 = t4

			if err := tlsConn.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			t5 := time.Now()
			timing.T5 = t5

			cs := tlsConn.ConnectionState()
			tlsState = &cs
			tlsRes.NegotiatedProtocol = cs.NegotiatedProtocol
			tlsRes.StartTime = t4
			tlsRes.EndTime = t5
			tlsRes.Duration = t5.Sub(t4)

			return tlsConn, nil
		},
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   0, // Controlled by context
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Let BlackBox handle redirects
		},
	}

	trace := &httptrace.ClientTrace{
		DNSStart: func(info httptrace.DNSStartInfo) {
			if timing.T0.IsZero() {
				timing.T0 = time.Now()
			}
		},
		DNSDone: func(info httptrace.DNSDoneInfo) {
			timing.T1 = time.Now()
		},
		ConnectStart: func(network, addr string) {
			if timing.T2.IsZero() {
				timing.T2 = time.Now()
			}
		},
		ConnectDone: func(network, addr string, err error) {
			if err == nil {
				timing.T3 = time.Now()
			}
		},
		TLSHandshakeStart: func() {
			if timing.T4.IsZero() {
				timing.T4 = time.Now()
			}
		},
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			timing.T5 = time.Now()
			if err == nil {
				tlsState = &cs
				tlsRes.NegotiatedProtocol = cs.NegotiatedProtocol
			}
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			timing.T6 = time.Now()
		},
		GotFirstResponseByte: func() {
			timing.T7 = time.Now()
		},
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", rawURL, nil)
	if err != nil {
		return nil, nil, nil, timing, fmt.Errorf("failed creating HTTP/2 request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, nil, timing, fmt.Errorf("HTTP/2 request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.TLS != nil {
		peerCerts = resp.TLS.PeerCertificates
	}

	if timing.T7.IsZero() {
		timing.T7 = time.Now()
	}

	// Read response body up to MaxBodyBytes
	var bodyBuf bytes.Buffer
	buf := make([]byte, 32*1024)
	var totalRead int64
	var truncated bool

	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			totalRead += int64(n)
			if int64(bodyBuf.Len()) < MaxBodyBytes {
				avail := MaxBodyBytes - int64(bodyBuf.Len())
				if int64(n) <= avail {
					bodyBuf.Write(buf[:n])
				} else {
					bodyBuf.Write(buf[:avail])
					truncated = true
				}
			} else {
				truncated = true
			}
		}
		if rErr != nil {
			if rErr != io.EOF {
				lastErr = rErr
			}
			break
		}
	}

	timing.T8 = time.Now()
	if timing.T1.IsZero() {
		timing.T1 = timing.T0
	}

	headers := make(map[string][]string)
	for k, v := range resp.Header {
		headers[k] = v
	}

	httpRes := &model.HTTPResult{
		StatusCode:         resp.StatusCode,
		Headers:            headers,
		BodyBytes:          totalRead,
		BodyTruncated:      truncated,
		RequestWrittenTime: timing.T6,
		FirstByteTime:      timing.T7,
		FullyReadTime:      timing.T8,
		Err:                lastErr,
	}

	if tlsState != nil && tlsRes.NegotiatedProtocol == "" {
		tlsRes.NegotiatedProtocol = tlsState.NegotiatedProtocol
	}
	if tlsRes.NegotiatedProtocol == "" {
		tlsRes.NegotiatedProtocol = strings.ToLower(resp.Proto)
	}

	return httpRes, &tlsRes, peerCerts, timing, nil
}
