package http

import (
	"bytes"
	"fmt"
	"net"
)

// BuildGetRequest crafts raw HTTP/1.1 GET request bytes.
// Host header is constructed with net.JoinHostPort to ensure IPv6 literals are properly bracketed (e.g. [::1]:8080).
func BuildGetRequest(path string, host string, port string, customHeaders map[string]string) []byte {
	if path == "" {
		path = "/"
	}

	hostHeader := net.JoinHostPort(host, port)
	// If standard port, some servers prefer host only, but net.JoinHostPort ensures valid syntax.
	// For 80/443 we can keep host or host:port; net.JoinHostPort works universally.

	var buf bytes.Buffer
	buf.WriteString(fmt.Sprintf("GET %s HTTP/1.1\r\n", path))
	buf.WriteString(fmt.Sprintf("Host: %s\r\n", hostHeader))
	buf.WriteString("User-Agent: BlackBox/1.0\r\n")
	buf.WriteString("Accept: */*\r\n")
	buf.WriteString("Connection: keep-alive\r\n")

	for k, v := range customHeaders {
		buf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
	}

	buf.WriteString("\r\n")
	return buf.Bytes()
}
