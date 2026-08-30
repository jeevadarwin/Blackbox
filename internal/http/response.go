package http

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"blackbox/internal/model"
)

const (
	MaxHeaderBytes = 64 * 1024        // 64 KiB
	MaxBodyBytes   = 10 * 1024 * 1024 // 10 MiB
)

// ParseResponse parses an HTTP/1.1 or HTTP/1.0 response from a raw byte stream.
// Enforces 64 KiB header cap and 10 MiB in-memory body buffer limit.
func ParseResponse(r io.Reader) (*model.HTTPResult, error) {
	bufr := bufio.NewReader(r)

	// 1. Read header block up to 64 KiB
	var headerBuf bytes.Buffer
	var headerEndIdx int = -1
	var delimiterLen int

	for headerBuf.Len() < MaxHeaderBytes {
		b, err := bufr.ReadByte()
		if err != nil {
			if err == io.EOF && headerBuf.Len() > 0 {
				break
			}
			return nil, fmt.Errorf("failed reading response headers: %w", err)
		}
		headerBuf.WriteByte(b)

		currBytes := headerBuf.Bytes()
		// Check for \r\n\r\n or \n\n
		if len(currBytes) >= 4 && bytes.Equal(currBytes[len(currBytes)-4:], []byte("\r\n\r\n")) {
			headerEndIdx = len(currBytes) - 4
			delimiterLen = 4
			break
		} else if len(currBytes) >= 2 && bytes.Equal(currBytes[len(currBytes)-2:], []byte("\n\n")) {
			headerEndIdx = len(currBytes) - 2
			delimiterLen = 2
			break
		}
	}

	if headerEndIdx == -1 {
		return nil, fmt.Errorf("headers too large: exceeded %d bytes limit without finding header boundary", MaxHeaderBytes)
	}

	headerText := string(headerBuf.Bytes()[:headerEndIdx])
	_ = delimiterLen
	lines := strings.Split(headerText, "\n")
	if len(lines) == 0 {
		return nil, fmt.Errorf("empty response received")
	}

	// 2. Parse status line
	statusLine := strings.TrimSpace(lines[0])
	statusParts := strings.SplitN(statusLine, " ", 3)
	if len(statusParts) < 2 {
		return nil, fmt.Errorf("malformed status line: %q", statusLine)
	}

	statusCode, err := strconv.Atoi(statusParts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid HTTP status code %q: %w", statusParts[1], err)
	}

	// 3. Parse headers
	headers := ParseHeaders(lines[1:])

	result := &model.HTTPResult{
		StatusCode: statusCode,
		Headers:    headers,
	}

	// 4. Evaluate body-framing rules

	// Rule A: 204 No Content, 304 Not Modified, 1xx Informational have NO body
	if statusCode == 204 || statusCode == 304 || (statusCode >= 100 && statusCode < 200) {
		return result, nil
	}

	// Rule B: Check Transfer-Encoding vs Content-Length
	teValues := headers["Transfer-Encoding"]
	if len(teValues) == 0 {
		teValues = headers["transfer-encoding"]
	}
	isChunked := false
	for _, val := range teValues {
		if strings.Contains(strings.ToLower(val), "chunked") {
			isChunked = true
			break
		}
	}

	// Rule C: Transfer-Encoding chunked takes precedence
	if isChunked {
		body, truncated, totalBytes, err := DecodeChunked(bufr, MaxBodyBytes)
		if err != nil {
			result.Err = err
			return result, err
		}
		result.BodyBytes = totalBytes
		result.BodyTruncated = truncated
		_ = body
		return result, nil
	}

	// Rule D: Content-Length specified
	clValues := headers["Content-Length"]
	if len(clValues) == 0 {
		clValues = headers["content-length"]
	}
	if len(clValues) > 0 {
		contentLength, err := strconv.ParseInt(strings.TrimSpace(clValues[0]), 10, 64)
		if err == nil && contentLength >= 0 {
			var body []byte
			var totalRead int64
			var truncated bool

			remaining := contentLength
			for remaining > 0 {
				chunkSize := int64(32 * 1024)
				if chunkSize > remaining {
					chunkSize = remaining
				}

				tmp := make([]byte, chunkSize)
				n, readErr := io.ReadFull(bufr, tmp)
				if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
					result.Err = readErr
					return result, readErr
				}

				totalRead += int64(n)
				if int64(len(body)) < MaxBodyBytes {
					avail := MaxBodyBytes - int64(len(body))
					if int64(n) <= avail {
						body = append(body, tmp[:n]...)
					} else {
						body = append(body, tmp[:avail]...)
						truncated = true
					}
				} else {
					truncated = true
				}

				remaining -= int64(n)
				if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
					break
				}
			}

			result.BodyBytes = totalRead
			result.BodyTruncated = truncated
			return result, nil
		}
	}

	// Rule E: No framing header -> read until connection EOF (close-delimited)
	var body []byte
	var totalRead int64
	var truncated bool
	tmp := make([]byte, 32*1024)

	for {
		n, err := bufr.Read(tmp)
		if n > 0 {
			totalRead += int64(n)
			if int64(len(body)) < MaxBodyBytes {
				avail := MaxBodyBytes - int64(len(body))
				if int64(n) <= avail {
					body = append(body, tmp[:n]...)
				} else {
					body = append(body, tmp[:avail]...)
					truncated = true
				}
			} else {
				truncated = true
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			result.Err = err
			return result, err
		}
	}

	result.BodyBytes = totalRead
	result.BodyTruncated = truncated
	return result, nil
}
