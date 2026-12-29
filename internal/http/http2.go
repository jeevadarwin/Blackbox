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
	"net/url"
	"strings"
	"sync"
	"time"

	"blackbox/internal/model"
	tlsPkg "blackbox/internal/tls"
)

// HTTP2Timings holds cumulative per-phase durations across all HTTP/2 hops and overall wall-clock Total.
type HTTP2Timings struct {
	DNS      time.Duration
	TCP      time.Duration
	TLS      time.Duration
	TTFB     time.Duration
	Download time.Duration
	Total    time.Duration
}

// ExecuteHTTP2 executes an HTTP/2 request using standard library net/http.Transport
// with per-hop timing accumulation across redirects (up to maxRedirects).
func ExecuteHTTP2(ctx context.Context, rawURL string, caCertPEM []byte, maxRedirects int) (*model.HTTPResult, *model.TLSResult, []*x509.Certificate, HTTP2Timings, []model.RedirectHop, string, bool, error) {
	var cum HTTP2Timings
	var tlsRes model.TLSResult
	var peerCerts []*x509.Certificate
	var redirects []model.RedirectHop
	var schemeDowngrade bool

	overallStart := time.Now()

	var mu sync.Mutex
	var activeTiming *model.Timing
	var tlsState *tls.ConnectionState

	dialTCP := func(ctx context.Context, network, addr string) (net.Conn, string, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}

		var ips []string
		if ip := net.ParseIP(host); ip != nil {
			ips = []string{host}
			mu.Lock()
			if activeTiming != nil && activeTiming.T0.IsZero() {
				now := time.Now()
				activeTiming.T0 = now
				activeTiming.T1 = now
			}
			mu.Unlock()
		} else {
			dnsStart := time.Now()
			ipAddrs, dnsErr := net.DefaultResolver.LookupIPAddr(ctx, host)
			dnsEnd := time.Now()
			mu.Lock()
			if activeTiming != nil && activeTiming.T0.IsZero() {
				activeTiming.T0 = dnsStart
				activeTiming.T1 = dnsEnd
			}
			mu.Unlock()
			if dnsErr != nil {
				return nil, host, dnsErr
			}
			if len(ipAddrs) == 0 {
				return nil, host, fmt.Errorf("no IP addresses found for %s", host)
			}
			for _, a := range ipAddrs {
				ips = append(ips, a.IP.String())
			}
		}

		tcpStart := time.Now()
		var conn net.Conn
		var dialErr error
		dialer := &net.Dialer{}
		for _, ip := range ips {
			if ctx.Err() != nil {
				dialErr = ctx.Err()
				break
			}
			targetAddr := ip
			if port != "" {
				targetAddr = net.JoinHostPort(ip, port)
			}
			conn, dialErr = dialer.DialContext(ctx, network, targetAddr)
			if dialErr == nil {
				break
			}
		}
		if dialErr != nil {
			return nil, host, dialErr
		}
		tcpEnd := time.Now()
		mu.Lock()
		if activeTiming != nil && activeTiming.T2.IsZero() {
			activeTiming.T2 = tcpStart
			activeTiming.T3 = tcpEnd
		}
		mu.Unlock()
		return conn, host, nil
	}

	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, _, err := dialTCP(ctx, network, addr)
			return c, err
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rawConn, host, err := dialTCP(ctx, network, addr)
			if err != nil {
				return nil, err
			}

			tlsConfig := &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         host,
				NextProtos:         []string{"h2", "http/1.1"},
			}

			tlsConn := tls.Client(rawConn, tlsConfig)
			t4 := time.Now()

			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			t5 := time.Now()

			cs := tlsConn.ConnectionState()
			mu.Lock()
			if activeTiming != nil && activeTiming.T4.IsZero() {
				activeTiming.T4 = t4
				activeTiming.T5 = t5
			}
			tlsState = &cs
			tlsPkg.PopulateTLSResultFromState(&tlsRes, cs)
			tlsRes.StartTime = t4
			tlsRes.EndTime = t5
			tlsRes.Duration = t5.Sub(t4)
			mu.Unlock()

			return tlsConn, nil
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   0, // Controlled by context
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	currentURL := rawURL
	var finalHTTPRes *model.HTTPResult
	var finalURL string
	var isFinalHTTPS bool

	for hop := 0; hop <= maxRedirects; hop++ {
		if ctx.Err() != nil {
			return nil, nil, nil, cum, redirects, "", schemeDowngrade, fmt.Errorf("context deadline exceeded: %w", ctx.Err())
		}

		hopTiming := &model.Timing{}
		mu.Lock()
		activeTiming = hopTiming
		mu.Unlock()

		trace := &httptrace.ClientTrace{
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				mu.Lock()
				if activeTiming != nil && activeTiming.T6.IsZero() {
					activeTiming.T6 = time.Now()
				}
				mu.Unlock()
			},
			GotFirstResponseByte: func() {
				mu.Lock()
				if activeTiming != nil && activeTiming.T7.IsZero() {
					activeTiming.T7 = time.Now()
				}
				mu.Unlock()
			},
		}

		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", currentURL, nil)
		if err != nil {
			return nil, nil, nil, cum, redirects, "", schemeDowngrade, fmt.Errorf("failed creating HTTP/2 request: %w", err)
		}

		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, nil, cum, redirects, "", schemeDowngrade, fmt.Errorf("HTTP/2 request failed: %w", err)
		}

		// Read response body up to MaxBodyBytes (drain redirect bodies too so connection can be reused)
		var bodyBuf bytes.Buffer
		buf := make([]byte, 32*1024)
		var totalRead int64
		var truncated bool
		var lastErr error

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
		_ = resp.Body.Close()

		t8 := time.Now()
		mu.Lock()
		if hopTiming.T7.IsZero() {
			hopTiming.T7 = t8
		}
		hopTiming.T8 = t8
		cum.DNS += hopTiming.DNS()
		cum.TCP += hopTiming.TCP()
		cum.TLS += hopTiming.TLS()
		cum.TTFB += hopTiming.TTFB()
		cum.Download += hopTiming.Download()
		mu.Unlock()

		isRedirect := (resp.StatusCode == 301 || resp.StatusCode == 302 ||
			resp.StatusCode == 303 || resp.StatusCode == 307 || resp.StatusCode == 308)
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		if isRedirect && loc != "" {
			redirects = append(redirects, model.RedirectHop{
				URL:        currentURL,
				StatusCode: resp.StatusCode,
			})
			if hop >= maxRedirects {
				return nil, nil, nil, cum, redirects, "", schemeDowngrade, fmt.Errorf("redirect limit exceeded: exceeded %d hops", maxRedirects)
			}
			baseU, bErr := url.Parse(currentURL)
			relU, rErr := url.Parse(loc)
			if bErr != nil || rErr != nil {
				return nil, nil, nil, cum, redirects, "", schemeDowngrade, fmt.Errorf("failed resolving redirect Location %q", loc)
			}
			nextU := baseU.ResolveReference(relU)
			if strings.EqualFold(baseU.Scheme, "https") && strings.EqualFold(nextU.Scheme, "http") {
				schemeDowngrade = true
			}
			currentURL = nextU.String()
			continue
		}

		finalURL = currentURL
		isFinalHTTPS = req.URL != nil && strings.EqualFold(req.URL.Scheme, "https")

		if resp.TLS != nil {
			peerCerts = resp.TLS.PeerCertificates
			if tlsState == nil {
				tlsPkg.PopulateTLSResultFromState(&tlsRes, *resp.TLS)
			}
		} else if !isFinalHTTPS {
			tlsRes = model.TLSResult{}
			tlsState = nil
			peerCerts = nil
		} else if tlsState != nil {
			peerCerts = tlsState.PeerCertificates
		}

		headers := make(map[string][]string)
		for k, v := range resp.Header {
			headers[k] = v
		}

		finalHTTPRes = &model.HTTPResult{
			StatusCode:         resp.StatusCode,
			Headers:            headers,
			BodyBytes:          totalRead,
			BodyTruncated:      truncated,
			RequestWrittenTime: hopTiming.T6,
			FirstByteTime:      hopTiming.T7,
			FullyReadTime:      hopTiming.T8,
			Err:                lastErr,
		}

		if tlsState != nil && tlsRes.NegotiatedProtocol == "" {
			tlsRes.NegotiatedProtocol = tlsState.NegotiatedProtocol
		}
		if tlsRes.NegotiatedProtocol == "" && isFinalHTTPS {
			tlsRes.NegotiatedProtocol = strings.ToLower(resp.Proto)
		}
		break
	}

	cum.Total = time.Since(overallStart)

	var outTLS *model.TLSResult
	if isFinalHTTPS || tlsRes.TLSVersion != "" || tlsRes.NegotiatedProtocol != "" {
		outTLS = &tlsRes
	}

	return finalHTTPRes, outTLS, peerCerts, cum, redirects, finalURL, schemeDowngrade, nil
}
