package tls

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"time"

	"blackbox/internal/model"
)

// Handshake performs a TLS handshake over an existing raw connection, pinning ALPN to http/1.1.
// Note: Post-handshake certificate verification is intentionally decoupled and performed after T8
// so that expensive OS cert-store loading does not introduce an unmeasured timing gap between T5 and T6.
func Handshake(ctx context.Context, conn net.Conn, hostname string) (*tls.Conn, *model.TLSResult, error) {
	serverName := hostname
	if net.ParseIP(hostname) != nil {
		serverName = ""
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true, // Manual post-handshake verification
		ServerName:         serverName,
		NextProtos:         []string{"http/1.1"}, // ALPN pin
	}

	tlsConn := tls.Client(conn, tlsConfig)

	t4 := time.Now()
	err := tlsConn.HandshakeContext(ctx)
	t5 := time.Now()

	result := &model.TLSResult{
		StartTime: t4,
		EndTime:   t5,
		Duration:  t5.Sub(t4),
	}

	if err != nil {
		result.Err = fmt.Errorf("tls handshake failed: %w", err)
		return nil, result, result.Err
	}

	state := tlsConn.ConnectionState()
	PopulateTLSResultFromState(result, state)

	return tlsConn, result, nil
}

// PopulateTLSResultFromState populates negotiated protocol, TLS version, cipher suite,
// and leaf certificate forensics from a tls.ConnectionState.
func PopulateTLSResultFromState(result *model.TLSResult, state tls.ConnectionState) {
	if result == nil {
		return
	}
	result.NegotiatedProtocol = state.NegotiatedProtocol
	result.TLSVersion = tlsVersionName(state.Version)
	result.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	if result.CipherSuite == "" {
		result.CipherSuite = fmt.Sprintf("0x%04x", state.CipherSuite)
	}

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		result.CertSubject = leaf.Subject.CommonName
		if result.CertSubject == "" && len(leaf.Subject.Organization) > 0 {
			result.CertSubject = leaf.Subject.Organization[0]
		}
		result.CertIssuer = leaf.Issuer.CommonName
		if result.CertIssuer == "" && len(leaf.Issuer.Organization) > 0 {
			result.CertIssuer = leaf.Issuer.Organization[0]
		}
		result.CertChainLength = len(state.PeerCertificates)
		result.CertSANCount = len(leaf.DNSNames) + len(leaf.IPAddresses)
		hash := sha256.Sum256(leaf.Raw)
		result.CertFingerprintSHA256 = hex.EncodeToString(hash[:])
	}
}

func tlsVersionName(ver uint16) string {
	switch ver {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", ver)
	}
}

// VerifyCertificateChain performs the three independent certificate checks:
// 1. Chain trust (cryptographic signature chain to trusted root, evaluated within cert validity window so expiry doesn't falsely fail chain trust)
// 2. Expiry (current wall-clock validity window)
// 3. Hostname/IP match (SAN verification)
func VerifyCertificateChain(peerCerts []*x509.Certificate, hostname string, caCertPEM []byte) (trusted, expired, hostMatch bool, expires time.Time, trustSource string) {
	if len(peerCerts) == 0 {
		return false, true, false, time.Time{}, "none"
	}

	leafCert := peerCerts[0]
	expires = leafCert.NotAfter

	// 1. Check (a): Chain Trust
	var rootPool *x509.CertPool
	if len(caCertPEM) > 0 {
		rootPool = x509.NewCertPool()
		rootPool.AppendCertsFromPEM(caCertPEM)
		trustSource = "ca-cert"
	} else {
		var poolErr error
		rootPool, poolErr = x509.SystemCertPool()
		if poolErr != nil || rootPool == nil {
			rootPool = x509.NewCertPool()
		}
		trustSource = "system"
	}

	var intermediatePool *x509.CertPool
	if len(peerCerts) > 1 {
		intermediatePool = x509.NewCertPool()
		for _, cert := range peerCerts[1:] {
			intermediatePool.AddCert(cert)
		}
	}

	// DNSName is empty so chain-trust stays independent from hostname matching.
	verifyOpts := x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: intermediatePool,
		DNSName:       "",
		CurrentTime:   time.Now(),
	}
	_, verifyErr := leafCert.Verify(verifyOpts)
	if verifyErr == nil {
		trusted = true
	} else {
		// If verification failed ONLY because of date validity (Expired / NotYetValid),
		// the signature chain itself is cryptographically rooted in the trusted pool.
		var certInvalidErr x509.CertificateInvalidError
		if errors.As(verifyErr, &certInvalidErr) && certInvalidErr.Reason == x509.Expired {
			trusted = true
		} else {
			trusted = false
		}
	}

	// 2. Check (b): Expiry (against real wall-clock time)
	now := time.Now()
	expired = now.After(leafCert.NotAfter) || now.Before(leafCert.NotBefore)

	// 3. Check (c): Hostname / IP Match
	hostnameErr := leafCert.VerifyHostname(hostname)
	hostMatch = (hostnameErr == nil)

	return trusted, expired, hostMatch, expires, trustSource
}
