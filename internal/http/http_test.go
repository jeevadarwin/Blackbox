package http

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBuildGetRequestIPv6AndHeaders(t *testing.T) {
	// IPv6 host
	req := BuildGetRequest("/api/v1/test", "::1", "8080", map[string]string{
		"X-Custom": "TestValue",
	})
	reqStr := string(req)

	if !strings.Contains(reqStr, "GET /api/v1/test HTTP/1.1\r\n") {
		t.Fatalf("missing GET line in request: %s", reqStr)
	}
	if !strings.Contains(reqStr, "Host: [::1]:8080\r\n") {
		t.Fatalf("expected bracketed IPv6 Host header [::1]:8080, got: %s", reqStr)
	}
	if !strings.Contains(reqStr, "X-Custom: TestValue\r\n") {
		t.Fatalf("missing custom header: %s", reqStr)
	}
}

func TestParseNormalResponse(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\n\r\nHello, World!"
	res, err := ParseResponse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if res.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", res.StatusCode)
	}
	if res.BodyBytes != 13 {
		t.Fatalf("expected 13 body bytes, got %d", res.BodyBytes)
	}
	if res.BodyTruncated {
		t.Fatal("expected body NOT to be truncated")
	}
}

func TestParseChunkedWithExtensionsAndTrailers(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"5;extension=foo\r\nHello\r\n" +
		"7;other=bar\r\n, World\r\n" +
		"1\r\n!\r\n" +
		"0\r\n" +
		"X-Trailer: TrailerValue\r\n" +
		"\r\n"

	res, err := ParseResponse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("unexpected error parsing chunked response: %v", err)
	}

	if res.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", res.StatusCode)
	}
	if res.BodyBytes != 13 {
		t.Fatalf("expected 13 total bytes from chunks, got %d", res.BodyBytes)
	}
}

func TestParse204And304IgnoresBody(t *testing.T) {
	// 204 No Content with Content-Length header present
	raw204 := "HTTP/1.1 204 No Content\r\nContent-Length: 100\r\n\r\n"
	res204, err := ParseResponse(strings.NewReader(raw204))
	if err != nil {
		t.Fatalf("unexpected error on 204: %v", err)
	}
	if res204.StatusCode != 204 {
		t.Fatalf("expected 204, got %d", res204.StatusCode)
	}
	if res204.BodyBytes != 0 {
		t.Fatalf("expected 0 body bytes for 204, got %d", res204.BodyBytes)
	}

	// 304 Not Modified with Content-Length header present
	raw304 := "HTTP/1.1 304 Not Modified\r\nContent-Length: 50\r\n\r\n"
	res304, err := ParseResponse(strings.NewReader(raw304))
	if err != nil {
		t.Fatalf("unexpected error on 304: %v", err)
	}
	if res304.StatusCode != 304 {
		t.Fatalf("expected 304, got %d", res304.StatusCode)
	}
	if res304.BodyBytes != 0 {
		t.Fatalf("expected 0 body bytes for 304, got %d", res304.BodyBytes)
	}
}

func TestTransferEncodingPrecedenceOverContentLength(t *testing.T) {
	// Both Transfer-Encoding: chunked and Content-Length: 99999 present
	raw := "HTTP/1.1 200 OK\r\nContent-Length: 99999\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"4\r\nWiki\r\n" +
		"5\r\npedia\r\n" +
		"0\r\n\r\n"

	res, err := ParseResponse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Chunked decoder should have decoded "Wikipedia" = 9 bytes
	if res.BodyBytes != 9 {
		t.Fatalf("expected 9 bytes decoded by chunked processor, got %d", res.BodyBytes)
	}
}

func TestHeaderSizeCapExceeded(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("HTTP/1.1 200 OK\r\n")
	// Generate headers exceeding 64 KiB without blank line terminator
	for buf.Len() < 70*1024 {
		buf.WriteString("X-Long-Header: " + strings.Repeat("A", 1024) + "\r\n")
	}

	_, err := ParseResponse(&buf)
	if err == nil {
		t.Fatal("expected error exceeding 64 KiB header cap, got nil")
	}
	if !strings.Contains(err.Error(), "headers too large") {
		t.Fatalf("expected 'headers too large' error message, got %v", err)
	}
}

func TestBodySizeCap10MiBTruncation(t *testing.T) {
	// Generate an 11 MiB stream with Content-Length
	size := int64(11 * 1024 * 1024)
	header := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", size)

	// Combine header with an 11 MiB byte stream
	reader := io.MultiReader(strings.NewReader(header), io.LimitReader(&zeroReader{}, size))

	res, err := ParseResponse(reader)
	if err != nil {
		t.Fatalf("unexpected error parsing 11 MiB response: %v", err)
	}

	if res.BodyBytes != size {
		t.Fatalf("expected total drained bytes %d, got %d", size, res.BodyBytes)
	}
	if !res.BodyTruncated {
		t.Fatal("expected BodyTruncated to be TRUE for > 10 MiB body")
	}
}

func TestMalformedChunkHex(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"ZZZZ\r\nInvalid\r\n0\r\n\r\n"

	_, err := ParseResponse(strings.NewReader(raw))
	if err == nil {
		t.Fatal("expected error on malformed chunk hex, got nil")
	}
}

func TestCookieSecurityParsing(t *testing.T) {
	headers := map[string][]string{
		"Set-Cookie": {
			"session=abc123; Secure; HttpOnly; SameSite=Strict",
			"pref=dark; SameSite=Lax",
			"tracking=xyz; SameSite=None",
			"legacy=old",
		},
	}

	cookies := ParseCookies(headers)
	if len(cookies) != 4 {
		t.Fatalf("expected 4 cookies, got %d", len(cookies))
	}

	// Cookie 1
	if cookies[0].Name != "session" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != "Strict" {
		t.Fatalf("unexpected parsing for session cookie: %+v", cookies[0])
	}

	// Cookie 2
	if cookies[1].Name != "pref" || cookies[1].Secure || cookies[1].HttpOnly || cookies[1].SameSite != "Lax" {
		t.Fatalf("unexpected parsing for pref cookie: %+v", cookies[1])
	}

	// Cookie 3
	if cookies[2].Name != "tracking" || cookies[2].SameSite != "None" {
		t.Fatalf("unexpected parsing for tracking cookie: %+v", cookies[2])
	}

	// Cookie 4
	if cookies[3].Name != "legacy" || cookies[3].SameSite != "Unspecified" {
		t.Fatalf("unexpected parsing for legacy cookie: %+v", cookies[3])
	}
}

type zeroReader struct{}

func (z *zeroReader) Read(p []byte) (n int, err error) {
	for i := range p {
		p[i] = 'A'
	}
	return len(p), nil
}

func TestMixedCaseHeaders(t *testing.T) {
	raw := "HTTP/1.1 302 Found\r\n" +
		"LOCATION: https://example.com/next\r\n" +
		"CONTENT-LENGTH: 5\r\n" +
		"cOnNeCtIoN: close\r\n" +
		"sEt-CoOkIe: sid=xyz; Secure; HttpOnly; SameSite=Lax\r\n" +
		"\r\nHello"

	res, err := ParseResponse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.BodyBytes != 5 {
		t.Fatalf("expected 5 body bytes from CONTENT-LENGTH, got %d", res.BodyBytes)
	}

	loc := GetHeaderCaseInsensitive(res.Headers, "location")
	if len(loc) != 1 || loc[0] != "https://example.com/next" {
		t.Fatalf("expected Location header, got %v", loc)
	}

	conn := GetHeaderCaseInsensitive(res.Headers, "CONNECTION")
	if len(conn) != 1 || conn[0] != "close" {
		t.Fatalf("expected Connection header, got %v", conn)
	}

	cookies := ParseCookies(res.Headers)
	if len(cookies) != 1 || cookies[0].Name != "sid" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != "Lax" {
		t.Fatalf("expected parsed cookie from mixed-case header, got %+v", cookies)
	}

	chunkedRaw := "HTTP/1.1 200 OK\r\ntRaNsFeR-eNcOdInG: CHUNKED\r\n\r\n2\r\nok\r\n0\r\n\r\n"
	chunkedRes, err := ParseResponse(strings.NewReader(chunkedRaw))
	if err != nil {
		t.Fatalf("unexpected error parsing mixed-case chunked response: %v", err)
	}
	if chunkedRes.BodyBytes != 2 {
		t.Fatalf("expected 2 chunked bytes, got %d", chunkedRes.BodyBytes)
	}
}

func TestCheckAltSvc(t *testing.T) {
	supported, val := CheckAltSvc(map[string][]string{
		"alt-svc": {`h3=":443"; ma=86400`},
	})
	if !supported || !strings.Contains(val, "h3") {
		t.Fatalf("expected h3 Alt-Svc to be detected, got supported=%v val=%q", supported, val)
	}

	supportedNone, _ := CheckAltSvc(map[string][]string{
		"Alt-Svc": {`h2=":443"; ma=3600`},
	})
	if supportedNone {
		t.Fatal("expected h2-only Alt-Svc not to report h3 support")
	}
}

func TestProbeQUICTimeoutAndError(t *testing.T) {
	// Bind an unused local UDP port that never responds
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind local UDP socket: %v", err)
	}
	defer pc.Close()

	_, port, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("failed splitting UDP addr: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_, _, probeErr := ProbeQUIC(ctx, "127.0.0.1", port)
	if probeErr == nil {
		t.Fatal("expected ProbeQUIC to return timeout error when no UDP response is sent")
	}

	if pkt := buildQUICInitialPacket(); len(pkt) < 1200 {
		t.Fatalf("expected QUIC Initial packet >= 1200 bytes per RFC 9000 §14.1, got %d", len(pkt))
	}
}
