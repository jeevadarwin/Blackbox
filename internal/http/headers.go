package http

import (
	"net/textproto"
	"strings"
)

// CookieInfo captures analyzed flags from a Set-Cookie header.
type CookieInfo struct {
	Raw      string `json:"raw"`
	Name     string `json:"name"`
	Value    string `json:"value"`
	Secure   bool   `json:"secure"`
	HttpOnly bool   `json:"http_only"`
	SameSite string `json:"same_site"` // "Strict", "Lax", "None", or "Unspecified"
}

// ParseHeaders parses raw header lines into a map of slice strings with canonicalized MIME header keys.
func ParseHeaders(headerLines []string) map[string][]string {
	headers := make(map[string][]string)
	for _, line := range headerLines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		headers[key] = append(headers[key], val)
	}
	return headers
}

// GetHeaderCaseInsensitive retrieves header values matching targetKey regardless of key casing.
func GetHeaderCaseInsensitive(headers map[string][]string, targetKey string) []string {
	if len(headers) == 0 {
		return nil
	}
	canonical := textproto.CanonicalMIMEHeaderKey(targetKey)
	if vals, ok := headers[canonical]; ok {
		return vals
	}
	var merged []string
	for k, v := range headers {
		if strings.EqualFold(k, targetKey) {
			merged = append(merged, v...)
		}
	}
	return merged
}

// ParseCookies extracts and evaluates security flags from Set-Cookie headers.
func ParseCookies(headers map[string][]string) []CookieInfo {
	var cookies []CookieInfo
	for k, values := range headers {
		if strings.EqualFold(k, "Set-Cookie") {
			for _, v := range values {
				cookies = append(cookies, parseSingleCookie(v))
			}
		}
	}
	return cookies
}

func parseSingleCookie(raw string) CookieInfo {
	info := CookieInfo{
		Raw:      raw,
		SameSite: "Unspecified",
	}

	parts := strings.Split(raw, ";")
	if len(parts) > 0 {
		nv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
		info.Name = strings.TrimSpace(nv[0])
		if len(nv) == 2 {
			info.Value = strings.TrimSpace(nv[1])
		}
	}

	for _, attr := range parts[1:] {
		attr = strings.TrimSpace(attr)
		if strings.EqualFold(attr, "Secure") {
			info.Secure = true
		} else if strings.EqualFold(attr, "HttpOnly") {
			info.HttpOnly = true
		} else if strings.HasPrefix(strings.ToLower(attr), "samesite=") {
			ssVal := strings.TrimSpace(attr[len("samesite="):])
			if strings.EqualFold(ssVal, "Strict") {
				info.SameSite = "Strict"
			} else if strings.EqualFold(ssVal, "Lax") {
				info.SameSite = "Lax"
			} else if strings.EqualFold(ssVal, "None") {
				info.SameSite = "None"
			}
		}
	}

	return info
}
