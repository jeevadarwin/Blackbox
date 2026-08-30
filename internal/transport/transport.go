package transport

import (
	"context"
	"fmt"
	"net"
	"time"

	"blackbox/internal/model"
)

// Dial establishes a raw TCP connection to the specified resolved IP address and port.
// Notice: resolvedIP MUST be an IP address (IPv4 or IPv6), never a hostname, to prevent hidden DNS re-resolution.
func Dial(ctx context.Context, resolvedIP string, port string) (net.Conn, *model.TCPResult, error) {
	remoteAddr := net.JoinHostPort(resolvedIP, port)

	t2 := time.Now()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", remoteAddr)
	t3 := time.Now()

	result := &model.TCPResult{
		RemoteAddr: remoteAddr,
		StartTime:  t2,
		EndTime:    t3,
		Duration:   t3.Sub(t2),
	}

	if err != nil {
		result.Err = fmt.Errorf("tcp dial to %s failed: %w", remoteAddr, err)
		return nil, result, result.Err
	}

	return conn, result, nil
}
