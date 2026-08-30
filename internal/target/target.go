package target

import (
	"fmt"
	"net/url"
	"strings"
)

// Target holds parsed and validated URL connection components.
type Target struct {
	RawURL string
	Scheme string
	Host   string
	Port   string
	Path   string
	IsTLS  bool
}

// Parse parses and validates an input URL string.
func Parse(rawURL string) (*Target, error) {
	if rawURL == "" {
		return nil, fmt.Errorf("empty URL provided")
	}

	// Add scheme if missing
	if !strings.Contains(rawURL, "://") && !strings.HasPrefix(rawURL, "//") {
		rawURL = "http://" + rawURL
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL format %q: %w", rawURL, err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q: only http and https are supported", scheme)
	}

	if u.Host == "" {
		return nil, fmt.Errorf("missing host in URL %q", rawURL)
	}

	host := u.Hostname()
	port := u.Port()

	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	// Clean IPv6 brackets from host if present
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")

	return &Target{
		RawURL: rawURL,
		Scheme: scheme,
		Host:   host,
		Port:   port,
		Path:   path,
		IsTLS:  (scheme == "https"),
	}, nil
}

// ResolveLocation resolves a redirect Location header against the current target base URL.
// Correctly handles:
// 1. Absolute URL ("https://example.com/new")
// 2. Absolute path ("/new")
// 3. Relative path ("../login" or "ok")
// 4. Protocol-relative URL ("//other.example.com/path")
func (t *Target) ResolveLocation(location string) (*Target, error) {
	baseURL, err := url.Parse(t.RawURL)
	if err != nil {
		return nil, fmt.Errorf("failed parsing base URL %q: %w", t.RawURL, err)
	}

	relURL, err := url.Parse(location)
	if err != nil {
		return nil, fmt.Errorf("failed parsing Location header %q: %w", location, err)
	}

	resolved := baseURL.ResolveReference(relURL)
	return Parse(resolved.String())
}
