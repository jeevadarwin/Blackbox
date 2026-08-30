package http

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// DecodeChunked decodes HTTP chunked transfer encoding from the reader.
// It ignores chunk extensions, drains/discards trailers, and enforces maxCap storage.
func DecodeChunked(r *bufio.Reader, maxCap int64) ([]byte, bool, int64, error) {
	var body []byte
	var totalBytes int64
	var truncated bool

	for {
		// Read chunk size line
		line, err := r.ReadString('\n')
		if err != nil {
			return body, truncated, totalBytes, fmt.Errorf("failed reading chunk size: %w", err)
		}

		line = strings.TrimRight(line, "\r\n")
		// Ignore chunk extensions after semicolon
		if idx := strings.IndexByte(line, ';'); idx != -1 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)

		chunkSize, err := strconv.ParseInt(line, 16, 64)
		if err != nil {
			return body, truncated, totalBytes, fmt.Errorf("malformed chunk size hex %q: %w", line, err)
		}

		// Terminating chunk
		if chunkSize == 0 {
			// Read and discard trailers until empty line
			for {
				trailer, err := r.ReadString('\n')
				if err != nil {
					if err == io.EOF {
						break
					}
					return body, truncated, totalBytes, fmt.Errorf("error reading chunk trailers: %w", err)
				}
				trailer = strings.TrimRight(trailer, "\r\n")
				if trailer == "" {
					break
				}
			}
			break
		}

		// Read chunk data
		remainingToRead := chunkSize
		for remainingToRead > 0 {
			chunkBufSize := int64(32 * 1024)
			if chunkBufSize > remainingToRead {
				chunkBufSize = remainingToRead
			}

			tmp := make([]byte, chunkBufSize)
			n, err := io.ReadFull(r, tmp)
			if err != nil {
				return body, truncated, totalBytes, fmt.Errorf("unexpected EOF reading chunk payload: %w", err)
			}

			totalBytes += int64(n)
			if int64(len(body)) < maxCap {
				available := maxCap - int64(len(body))
				if int64(n) <= available {
					body = append(body, tmp[:n]...)
				} else {
					body = append(body, tmp[:available]...)
					truncated = true
				}
			} else {
				truncated = true
			}

			remainingToRead -= int64(n)
		}

		// Read trailing CRLF after chunk data
		crlf, err := r.ReadString('\n')
		if err != nil {
			return body, truncated, totalBytes, fmt.Errorf("missing CRLF after chunk data: %w", err)
		}
		crlf = strings.TrimRight(crlf, "\r\n")
		if crlf != "" {
			return body, truncated, totalBytes, fmt.Errorf("expected empty line after chunk data, got %q", crlf)
		}
	}

	return body, truncated, totalBytes, nil
}
