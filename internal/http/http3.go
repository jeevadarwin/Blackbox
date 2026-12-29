package http

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"blackbox/internal/model"
)

// HTTP3Result holds HTTP/3 Alt-Svc advertisement and UDP QUIC probe details.
type HTTP3Result = model.HTTP3Result

// CheckAltSvc inspects response headers for HTTP/3 (h3) Alt-Svc advertisements.
func CheckAltSvc(headers map[string][]string) (bool, string) {
	altValues := GetHeaderCaseInsensitive(headers, "Alt-Svc")
	for _, val := range altValues {
		lower := strings.ToLower(val)
		if strings.Contains(lower, "h3") || strings.Contains(lower, "quic") {
			return true, val
		}
	}
	return false, ""
}

// MinQUICInitialSize is the minimum QUIC v1 Initial UDP datagram size per RFC 9000 §14.1.
const MinQUICInitialSize = 1200

// buildQUICInitialPacket constructs a minimal QUIC v1 Initial packet padded to at least 1200 bytes.
func buildQUICInitialPacket() []byte {
	quicInitialPacket := make([]byte, MinQUICInitialSize)
	quicInitialPacket[0] = 0xC0
	quicInitialPacket[1] = 0x00
	quicInitialPacket[2] = 0x00
	quicInitialPacket[3] = 0x00
	quicInitialPacket[4] = 0x01
	quicInitialPacket[5] = 0x08
	for i := 6; i < 14; i++ {
		quicInitialPacket[i] = byte(i)
	}
	quicInitialPacket[14] = 0x08
	for i := 15; i < 23; i++ {
		quicInitialPacket[i] = byte(i + 10)
	}
	return quicInitialPacket
}

// ProbeQUIC performs a zero-dependency UDP QUIC Initial probe to measure UDP socket dial
// and QUIC handshake response latency to UDP port 443.
func ProbeQUIC(ctx context.Context, host string, port string) (int64, int64, error) {
	if port == "" {
		port = "443"
	}
	targetAddr := net.JoinHostPort(host, port)

	t0 := time.Now()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", targetAddr)
	t1 := time.Now()
	if err != nil {
		return 0, 0, fmt.Errorf("failed UDP dial to %s: %w", targetAddr, err)
	}
	defer conn.Close()

	udpDialMS := t1.Sub(t0).Milliseconds()

	quicInitialPacket := buildQUICInitialPacket()

	t2 := time.Now()
	deadline := t2.Add(2 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(quicInitialPacket); err != nil {
		return udpDialMS, 0, fmt.Errorf("failed sending QUIC probe packet: %w", err)
	}

	respBuf := make([]byte, 1500)
	_, readErr := conn.Read(respBuf)
	t3 := time.Now()

	probeMS := t3.Sub(t2).Milliseconds()
	if readErr != nil {
		return udpDialMS, probeMS, fmt.Errorf("QUIC probe read failed: %w", readErr)
	}
	return udpDialMS, probeMS, nil
}
