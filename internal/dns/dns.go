package dns

import (
	"context"
	"fmt"
	"net"
	"time"

	"blackbox/internal/model"
)

// Resolve resolves a host name to IP addresses using Go's standard library resolver.
// If host is already an IPv4 or IPv6 literal, DNS lookup is skipped and T0 equals T1.
func Resolve(ctx context.Context, host string) (*model.DNSResult, error) {
	// If host is an IP literal, skip lookup
	if ip := net.ParseIP(host); ip != nil {
		now := time.Now()
		return &model.DNSResult{
			Host:        host,
			ResolvedIPs: []string{host},
			StartTime:   now,
			EndTime:     now,
			Duration:    0,
		}, nil
	}

	t0 := time.Now()
	ipAddrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	t1 := time.Now()

	result := &model.DNSResult{
		Host:      host,
		StartTime: t0,
		EndTime:   t1,
		Duration:  t1.Sub(t0),
	}

	if err != nil {
		result.Err = fmt.Errorf("dns resolution failed for %s: %w", host, err)
		return result, result.Err
	}

	if len(ipAddrs) == 0 {
		result.Err = fmt.Errorf("no IP addresses found for %s", host)
		return result, result.Err
	}

	ips := make([]string, 0, len(ipAddrs))
	for _, addr := range ipAddrs {
		ips = append(ips, addr.IP.String())
	}
	result.ResolvedIPs = ips

	return result, nil
}
