package compare

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareFiles(t *testing.T) {
	beforeJSON := `{
  "target": "https://example.com",
  "status": 200,
  "timings_ms": {
    "dns": 20,
    "tcp": 30,
    "tls": 100,
    "ttfb": 200,
    "download": 10,
    "total": 360
  }
}`

	afterJSON := `{
  "target": "https://example.com",
  "status": 200,
  "timings_ms": {
    "dns": 10,
    "tcp": 30,
    "tls": 50,
    "ttfb": 100,
    "download": 10,
    "total": 200
  }
}`

	tmpDir := t.TempDir()
	beforePath := filepath.Join(tmpDir, "before.json")
	afterPath := filepath.Join(tmpDir, "after.json")

	if err := os.WriteFile(beforePath, []byte(beforeJSON), 0644); err != nil {
		t.Fatalf("failed writing before file: %v", err)
	}
	if err := os.WriteFile(afterPath, []byte(afterJSON), 0644); err != nil {
		t.Fatalf("failed writing after file: %v", err)
	}

	var buf bytes.Buffer
	if err := CompareFiles(&buf, beforePath, afterPath); err != nil {
		t.Fatalf("CompareFiles failed: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "BLACKBOX COMPARE") {
		t.Errorf("missing header in output: %s", out)
	}
	if !strings.Contains(out, "DNS") || !strings.Contains(out, "TLS") || !strings.Contains(out, "TTFB") {
		t.Errorf("missing phase rows in output: %s", out)
	}
	if !strings.Contains(out, "Overall: 44.4% faster") {
		t.Errorf("unexpected overall calculation: %s", out)
	}
	if !strings.Contains(out, "Biggest improvement: TLS (down 50.0%)") && !strings.Contains(out, "Biggest improvement: DNS (down 50.0%)") {
		t.Errorf("unexpected biggest improvement line: %s", out)
	}
}
