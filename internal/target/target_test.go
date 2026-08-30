package target

import (
	"testing"
)

func TestParseTargets(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected Target
		wantErr  bool
	}{
		{
			name:  "plain http default port",
			input: "http://example.com/test",
			expected: Target{
				RawURL: "http://example.com/test",
				Scheme: "http",
				Host:   "example.com",
				Port:   "80",
				Path:   "/test",
				IsTLS:  false,
			},
		},
		{
			name:  "https explicit port",
			input: "https://example.com:8443/api?q=1",
			expected: Target{
				RawURL: "https://example.com:8443/api?q=1",
				Scheme: "https",
				Host:   "example.com",
				Port:   "8443",
				Path:   "/api?q=1",
				IsTLS:  true,
			},
		},
		{
			name:  "IPv6 literal with port",
			input: "http://[::1]:8080/ok",
			expected: Target{
				RawURL: "http://[::1]:8080/ok",
				Scheme: "http",
				Host:   "::1",
				Port:   "8080",
				Path:   "/ok",
				IsTLS:  false,
			},
		},
		{
			name:    "unsupported scheme",
			input:   "ftp://example.com",
			wantErr: true,
		},
		{
			name:    "empty string",
			input:   "",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Parse(%q) error = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
			if err == nil {
				if got.Host != tc.expected.Host {
					t.Errorf("Host: got %s, want %s", got.Host, tc.expected.Host)
				}
				if got.Port != tc.expected.Port {
					t.Errorf("Port: got %s, want %s", got.Port, tc.expected.Port)
				}
				if got.Scheme != tc.expected.Scheme {
					t.Errorf("Scheme: got %s, want %s", got.Scheme, tc.expected.Scheme)
				}
				if got.Path != tc.expected.Path {
					t.Errorf("Path: got %s, want %s", got.Path, tc.expected.Path)
				}
				if got.IsTLS != tc.expected.IsTLS {
					t.Errorf("IsTLS: got %v, want %v", got.IsTLS, tc.expected.IsTLS)
				}
			}
		})
	}
}

func TestResolveLocationFormats(t *testing.T) {
	base, err := Parse("http://example.com:8080/auth/login")
	if err != nil {
		t.Fatalf("failed parsing base target: %v", err)
	}

	// 1. Absolute URL
	t1, err := base.ResolveLocation("https://other.com:8443/welcome")
	if err != nil || t1.Scheme != "https" || t1.Host != "other.com" || t1.Port != "8443" || t1.Path != "/welcome" {
		t.Fatalf("unexpected absolute resolution: %+v, err: %v", t1, err)
	}

	// 2. Absolute path
	t2, err := base.ResolveLocation("/dashboard")
	if err != nil || t2.Scheme != "http" || t2.Host != "example.com" || t2.Port != "8080" || t2.Path != "/dashboard" {
		t.Fatalf("unexpected absolute path resolution: %+v, err: %v", t2, err)
	}

	// 3. Relative path
	t3, err := base.ResolveLocation("../home")
	if err != nil || t3.Scheme != "http" || t3.Host != "example.com" || t3.Port != "8080" || t3.Path != "/home" {
		t.Fatalf("unexpected relative path resolution: %+v, err: %v", t3, err)
	}

	// 4. Protocol-relative URL
	t4, err := base.ResolveLocation("//cdn.example.com/assets/main.css")
	if err != nil || t4.Scheme != "http" || t4.Host != "cdn.example.com" || t4.Port != "80" || t4.Path != "/assets/main.css" {
		t.Fatalf("unexpected protocol-relative resolution: %+v, err: %v", t4, err)
	}
}
