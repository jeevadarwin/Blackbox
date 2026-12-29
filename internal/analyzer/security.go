package analyzer

import (
	"fmt"
	"strings"
	"time"

	"blackbox/internal/http"
	"blackbox/internal/model"
	"blackbox/internal/target"
)

// AnalyzeSecurity evaluates security headers, cookie flags, and TLS certificate posture.
func AnalyzeSecurity(tgt *target.Target, httpRes *model.HTTPResult, tlsRes *model.TLSResult) (model.SecurityReport, []model.SecurityFinding) {
	return AnalyzeSecurityWithDowngrade(tgt, httpRes, tlsRes, false)
}

// AnalyzeSecurityWithDowngrade evaluates security headers, cookie flags, TLS posture, and scheme downgrades.
func AnalyzeSecurityWithDowngrade(tgt *target.Target, httpRes *model.HTTPResult, tlsRes *model.TLSResult, schemeDowngrade bool) (model.SecurityReport, []model.SecurityFinding) {
	var findings []model.SecurityFinding
	headers := make(map[string][]string)
	if httpRes != nil && httpRes.Headers != nil {
		headers = httpRes.Headers
	}

	// 1. HSTS Check
	hstsValues := getHeaderCaseInsensitive(headers, "Strict-Transport-Security")
	hstsPresent := len(hstsValues) > 0
	if tgt.IsTLS {
		if hstsPresent {
			findings = append(findings, model.SecurityFinding{
				Name:     "HSTS",
				Severity: model.SeverityMed,
				Detail:   "Strict-Transport-Security header is present",
				Pass:     true,
			})
		} else {
			findings = append(findings, model.SecurityFinding{
				Name:     "HSTS",
				Severity: model.SeverityMed,
				Detail:   "Strict-Transport-Security header is missing",
				Pass:     false,
			})
		}
	}

	// 2. CSP Check
	cspValues := getHeaderCaseInsensitive(headers, "Content-Security-Policy")
	cspPresent := len(cspValues) > 0
	if cspPresent {
		findings = append(findings, model.SecurityFinding{
			Name:     "CSP",
			Severity: model.SeverityMed,
			Detail:   "Content-Security-Policy header is present",
			Pass:     true,
		})
	} else {
		findings = append(findings, model.SecurityFinding{
			Name:     "CSP",
			Severity: model.SeverityMed,
			Detail:   "Content-Security-Policy header is missing",
			Pass:     false,
		})
	}

	// 3. Cookie Flags Check
	cookies := http.ParseCookies(headers)
	cookieFlagsOK := true
	var cookieIssues []string
	for _, c := range cookies {
		var missing []string
		if tgt.IsTLS && !c.Secure {
			missing = append(missing, "Secure")
		}
		if !c.HttpOnly {
			missing = append(missing, "HttpOnly")
		}
		if c.SameSite == "Unspecified" || c.SameSite == "None" {
			missing = append(missing, "SameSite")
		}
		if len(missing) > 0 {
			cookieFlagsOK = false
			cookieIssues = append(cookieIssues, fmt.Sprintf("cookie %q missing %s", c.Name, strings.Join(missing, "/")))
		}
	}

	if len(cookies) == 0 {
		findings = append(findings, model.SecurityFinding{
			Name:     "Cookies",
			Severity: model.SeverityMed,
			Detail:   "No Set-Cookie headers in response",
			Pass:     true,
		})
	} else if cookieFlagsOK {
		findings = append(findings, model.SecurityFinding{
			Name:     "Cookies",
			Severity: model.SeverityMed,
			Detail:   fmt.Sprintf("All %d cookie(s) have Secure, HttpOnly, and SameSite set", len(cookies)),
			Pass:     true,
		})
	} else {
		findings = append(findings, model.SecurityFinding{
			Name:     "Cookies",
			Severity: model.SeverityMed,
			Detail:   strings.Join(cookieIssues, "; "),
			Pass:     false,
		})
	}

	// 4. Server / Fingerprint Exposure Check
	serverValues := getHeaderCaseInsensitive(headers, "Server")
	poweredByValues := getHeaderCaseInsensitive(headers, "X-Powered-By")
	if len(serverValues) > 0 || len(poweredByValues) > 0 {
		var exposed []string
		if len(serverValues) > 0 {
			exposed = append(exposed, fmt.Sprintf("Server: %s", serverValues[0]))
		}
		if len(poweredByValues) > 0 {
			exposed = append(exposed, fmt.Sprintf("X-Powered-By: %s", poweredByValues[0]))
		}
		findings = append(findings, model.SecurityFinding{
			Name:     "Server Header",
			Severity: model.SeverityLow,
			Detail:   fmt.Sprintf("Server fingerprint exposed (%s)", strings.Join(exposed, ", ")),
			Pass:     false,
		})
	} else {
		findings = append(findings, model.SecurityFinding{
			Name:     "Server Header",
			Severity: model.SeverityLow,
			Detail:   "No server fingerprint headers exposed",
			Pass:     true,
		})
	}

	// 5. X-Frame-Options Check
	xfoValues := getHeaderCaseInsensitive(headers, "X-Frame-Options")
	if len(xfoValues) > 0 {
		findings = append(findings, model.SecurityFinding{
			Name:     "X-Frame-Options",
			Severity: model.SeverityLow,
			Detail:   fmt.Sprintf("X-Frame-Options header is present (%s)", xfoValues[0]),
			Pass:     true,
		})
	} else {
		findings = append(findings, model.SecurityFinding{
			Name:     "X-Frame-Options",
			Severity: model.SeverityLow,
			Detail:   "X-Frame-Options header is missing",
			Pass:     false,
		})
	}

	// 6. X-Content-Type-Options Check
	nosniffValues := getHeaderCaseInsensitive(headers, "X-Content-Type-Options")
	if len(nosniffValues) > 0 && strings.EqualFold(strings.TrimSpace(nosniffValues[0]), "nosniff") {
		findings = append(findings, model.SecurityFinding{
			Name:     "X-Content-Type-Options",
			Severity: model.SeverityLow,
			Detail:   "X-Content-Type-Options nosniff is set",
			Pass:     true,
		})
	} else {
		findings = append(findings, model.SecurityFinding{
			Name:     "X-Content-Type-Options",
			Severity: model.SeverityLow,
			Detail:   "X-Content-Type-Options header is missing or not set to nosniff",
			Pass:     false,
		})
	}

	// 7. Referrer-Policy Check
	refPolicyValues := getHeaderCaseInsensitive(headers, "Referrer-Policy")
	if len(refPolicyValues) > 0 {
		findings = append(findings, model.SecurityFinding{
			Name:     "Referrer-Policy",
			Severity: model.SeverityLow,
			Detail:   fmt.Sprintf("Referrer-Policy header is present (%s)", refPolicyValues[0]),
			Pass:     true,
		})
	} else {
		findings = append(findings, model.SecurityFinding{
			Name:     "Referrer-Policy",
			Severity: model.SeverityLow,
			Detail:   "Referrer-Policy header is missing",
			Pass:     false,
		})
	}

	// 5. TLS Certificate Checks (if HTTPS)
	certChainTrusted := false
	certHostnameMatch := false
	certExpired := false
	var certExpires time.Time
	certTrustSource := "none"

	if tlsRes != nil {
		certChainTrusted = tlsRes.CertChainTrusted
		certHostnameMatch = tlsRes.CertHostnameMatch
		certExpired = tlsRes.CertExpired
		certExpires = tlsRes.CertExpires
		certTrustSource = tlsRes.TrustSource

		// Chain trust finding
		if certChainTrusted {
			findings = append(findings, model.SecurityFinding{
				Name:     "Cert Chain Trust",
				Severity: model.SeverityHigh,
				Detail:   fmt.Sprintf("Certificate chain trusted via %s pool", certTrustSource),
				Pass:     true,
			})
		} else {
			findings = append(findings, model.SecurityFinding{
				Name:     "Cert Chain Trust",
				Severity: model.SeverityHigh,
				Detail:   fmt.Sprintf("Certificate chain untrusted by %s pool", certTrustSource),
				Pass:     false,
			})
		}

		// Expiry finding (expired, <7d HIGH, <30d MED)
		if certExpired {
			findings = append(findings, model.SecurityFinding{
				Name:     "Cert Expiry",
				Severity: model.SeverityHigh,
				Detail:   fmt.Sprintf("Certificate is expired or not yet valid (expired %s)", certExpires.Format(time.RFC3339)),
				Pass:     false,
			})
		} else {
			remaining := time.Until(certExpires)
			switch {
			case remaining < 7*24*time.Hour:
				findings = append(findings, model.SecurityFinding{
					Name:     "Cert Expiry",
					Severity: model.SeverityHigh,
					Detail:   fmt.Sprintf("Certificate expires in less than 7 days (%s)", certExpires.Format(time.RFC3339)),
					Pass:     false,
				})
			case remaining < 30*24*time.Hour:
				findings = append(findings, model.SecurityFinding{
					Name:     "Cert Expiry",
					Severity: model.SeverityMed,
					Detail:   fmt.Sprintf("Certificate expires in less than 30 days (%s)", certExpires.Format(time.RFC3339)),
					Pass:     false,
				})
			default:
				findings = append(findings, model.SecurityFinding{
					Name:     "Cert Expiry",
					Severity: model.SeverityHigh,
					Detail:   fmt.Sprintf("Certificate is currently valid (expires %s)", certExpires.Format(time.RFC3339)),
					Pass:     true,
				})
			}
		}

		// TLS Version finding
		if tlsRes.TLSVersion != "" {
			if tlsRes.TLSVersion == "TLS 1.0" || tlsRes.TLSVersion == "TLS 1.1" {
				findings = append(findings, model.SecurityFinding{
					Name:     "TLS Version",
					Severity: model.SeverityHigh,
					Detail:   fmt.Sprintf("Deprecated TLS version negotiated (%s); TLS 1.2+ required", tlsRes.TLSVersion),
					Pass:     false,
				})
			} else {
				findings = append(findings, model.SecurityFinding{
					Name:     "TLS Version",
					Severity: model.SeverityHigh,
					Detail:   fmt.Sprintf("Modern TLS version negotiated (%s)", tlsRes.TLSVersion),
					Pass:     true,
				})
			}
		}

		// Cipher Suite finding
		if tlsRes.CipherSuite != "" {
			csUpper := strings.ToUpper(tlsRes.CipherSuite)
			switch {
			case strings.Contains(csUpper, "RC4") || strings.Contains(csUpper, "3DES") || strings.Contains(csUpper, "NULL") || strings.Contains(csUpper, "EXPORT"):
				findings = append(findings, model.SecurityFinding{
					Name:     "Cipher Suite",
					Severity: model.SeverityHigh,
					Detail:   fmt.Sprintf("Weak legacy cipher suite negotiated (%s)", tlsRes.CipherSuite),
					Pass:     false,
				})
			case strings.Contains(csUpper, "CBC"):
				findings = append(findings, model.SecurityFinding{
					Name:     "Cipher Suite",
					Severity: model.SeverityMed,
					Detail:   fmt.Sprintf("Non-AEAD CBC cipher suite negotiated (%s)", tlsRes.CipherSuite),
					Pass:     false,
				})
			default:
				findings = append(findings, model.SecurityFinding{
					Name:     "Cipher Suite",
					Severity: model.SeverityMed,
					Detail:   fmt.Sprintf("AEAD cipher suite negotiated (%s)", tlsRes.CipherSuite),
					Pass:     true,
				})
			}
		}

		// Hostname match finding
		if certHostnameMatch {
			findings = append(findings, model.SecurityFinding{
				Name:     "Cert Hostname Match",
				Severity: model.SeverityHigh,
				Detail:   fmt.Sprintf("Certificate matches host %s", tgt.Host),
				Pass:     true,
			})
		} else {
			findings = append(findings, model.SecurityFinding{
				Name:     "Cert Hostname Match",
				Severity: model.SeverityHigh,
				Detail:   fmt.Sprintf("Certificate SAN does not match host %s", tgt.Host),
				Pass:     false,
			})
		}
	}

	if schemeDowngrade {
		findings = append(findings, model.SecurityFinding{
			Name:     "Scheme Downgrade",
			Severity: model.SeverityHigh,
			Detail:   "HTTPS request was downgraded to plain HTTP across redirect chain",
			Pass:     false,
		})
	}

	report := model.SecurityReport{
		HSTS:              hstsPresent,
		CSP:               cspPresent,
		CookieFlagsOK:     cookieFlagsOK,
		CertChainTrusted:  certChainTrusted,
		CertHostnameMatch: certHostnameMatch,
		CertExpired:       certExpired,
		CertExpires:       certExpires,
		CertTrustSource:   certTrustSource,
		Findings:          findings,
	}

	return report, findings
}

func getHeaderCaseInsensitive(headers map[string][]string, targetKey string) []string {
	for k, v := range headers {
		if strings.EqualFold(k, targetKey) {
			return v
		}
	}
	return nil
}
