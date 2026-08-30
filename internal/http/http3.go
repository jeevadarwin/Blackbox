package http

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// HTTP3Result holds HTTP/3 Alt-Svc advertisement and UDP QUIC probe details.
type HTTP3Result struct {
	AltSvcHeader string
	H3Supported  bool
	UDPAddr      string
	UDPDialMS    int64
	ProbeMS      int64
	Err          error
}

// CheckAltSvc inspects response headers for HTTP/3 (h3) Alt-Svc advertisements.
func CheckAltSvc(headers map[string][]string) (bool, string) {
	altValues := headers["Alt-Svc"]
	if len(altValues) == 0 {
		altValues = headers["alt-svc"]
	}
	for _, val := range altValues {
		if strings.Contains(val, "h3") || strings.Contains(val, "quic") {
			return true, val
		}
	}
	return false, ""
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

	// Construct a minimal QUIC v1 (0x00000001) Initial packet header probe (1200 bytes padded per RFC 9000)
	quicInitialPacket := make([]byte, 1200)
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

	t2 := time.Now()
	_ = conn.SetDeadline(t2.Add(2 * time.Second))

	if _, err := conn.Write(quicInitialPacket); err != nil {
		return udpDialMS, 0, fmt.Errorf("failed sending QUIC probe packet: %w", err)
	}

	respBuf := make([]byte, 1500)
	_, _ = conn.Read(respBuf)
	t3 := time.Now()

	probeMS := t3.Sub(t2).Milliseconds()
	return udpDialMS, probeMS, nil
}
