# Standard Library Substitutions & Zero-Dependency Architecture

BlackBox is engineered with **zero third-party dependencies** (`require` count: 0 in `go.mod`). Every capability is implemented from scratch using Go standard library primitives (`go 1.27`).

---

## Architectural Decision: `net/http` & `httptrace` Evaluation

> **Design Choice**: `net/http` and `net/http/httptrace` were evaluated. Both would provide equivalent timing hooks with less implementation effort. We chose not to use them because this project's goal is to own the full HTTP/1.1 wire-level request/response format ourselves, which `httptrace`'s higher-level hooks would not require us to implement.

---

## Standard Library Architecture Map (11 Verified Substitutions)

| # | External Package Studied | Functionality Needed | Go Stdlib Primitive Used | What We Built Ourselves | Trade-off Accepted |
|---|---|---|---|---|---|
| 1 | `github.com/miekg/dns` | DNS Resolution with isolated timing | `net.DefaultResolver.LookupIPAddr` | Custom single-resolution context pipeline (`internal/dns/dns.go`), literal IP bypass | No manual UDP/TCP DNS wire construction; leverages OS resolver semantics |
| 2 | `net/http/httptrace` / `net/http` client | HTTP Wire Engine & Phase Timing | `net.Dialer`, `tls.Client`, `bufio.Reader`, `io.ReadFull` | Hand-rolled HTTP/1.1 wire parser (`internal/http`), 64 KiB header cap, 10 MiB body cap, framing precedence, chunk extensions/trailers decoder | No HTTP/2 multiplexing in MVP (ALPN pinned strictly to HTTP/1.1) |
| 3 | Third-party Cert Validation / Inspection Utility | Decoupled TLS Handshake & Certificate Verification | `crypto/tls.Client` (`InsecureSkipVerify: true`), `crypto/x509.Verify`, `VerifyHostname` | Manual TLS pipeline (`internal/tls/tls.go`) decoupling raw wire handshake (T4–T5) from post-T8 independent cert analysis (Chain Trust, Expiry, Hostname SANs) | Must perform manual certificate verification post-handshake rather than relying on automatic verification during handshake |
| 4 | Naive Hostname Dialing / `net.Dial(hostname)` | DNS-Resolves-Once Guarantee (No Secondary Lookups) | `net.Resolver`, `net.JoinHostPort`, `net.Dialer.DialContext` | Two-phase resolution and connect (`internal/dns/dns.go`, `internal/transport/transport.go`): DNS resolves hostname once to IP, TCP dials literal IP only | Requires passing resolved IP string to transport layer instead of single-step dial |
| 5 | `github.com/valyala/fasthttp` (Chunked Parser) | Chunked Transfer-Encoding Decoder | `bufio.Reader`, `strconv.ParseInt(line, 16, 64)` | Streaming chunk decoder (`internal/http/chunked.go`) ignoring chunk extensions, draining trailers, and enforcing 10 MiB memory buffer cap | Discards trailer header values into /dev/null rather than building trailer map |
| 6 | `github.com/gorilla/securecookie` (Cookie Inspector) | Cookie Security Posture Auditing | `strings.Split`, `strings.EqualFold` | Set-Cookie parser (`internal/http/headers.go`) evaluating `Secure`, `HttpOnly`, and `SameSite` flags across response cookies | Evaluates cookie attributes for security posture only; does not store cookie jar across sessions |
| 7 | `github.com/spf13/cobra` / `pflag` | CLI argument parsing & subcommands | `flag.FlagSet`, `os.Args` | Custom subcommand dispatcher and flag rearranger (`internal/cli/cli.go`) supporting positional URLs and arbitrary flag ordering | Hand-rolled CLI routing logic instead of reflection-based command trees |
| 8 | `github.com/olekukonko/tablewriter` / `fatih/color` | Formatted CLI output & comparison tables | `fmt.Fprintf`, `io.Writer` | ANSI terminal table formatter and Before/After delta comparison engine (`internal/output/terminal.go`, `internal/compare/compare.go`) | Hand-crafted columnar padding logic without external formatting dependencies |
| 9 | `github.com/tidwall/gjson` | Locked JSON Schema serialization | `encoding/json` | Typed locked-schema serializers (`internal/output/json.go`) with pointer semantics for nullable errors and dates | Explicit struct definitions matching schema exactly |
| 10 | High-level HTTP Redirect Follower | Multi-Hop Redirect Engine with Socket Reuse | `net/url.Parse`, `url.URL.ResolveReference`, `net.Conn` | RFC 3986 relative/protocol-relative reference resolver (`internal/target/target.go`) and same-origin keep-alive socket reuse loop (`internal/cli/cli.go`) | Maximum 5 redirect hops enforced per target budget |
| 11 | `github.com/stretchr/testify` / Mocking Frameworks | In-Memory PKI CA & Multi-Listener Test Server | `crypto/rsa`, `crypto/x509`, `crypto/rand`, `encoding/pem`, `net/http` | Built-in test server (`internal/testserver/server.go`, `internal/tls/certgen.go`) generating ephemeral CAs and clean/untrusted/expired certificates | Testserver uses `net/http` strictly as mock harness, completely isolated from core binary |

---

## Detailed Standard Library Package Justifications

- **`bufio`**: Used in `internal/http/response.go` and `chunked.go` for buffered byte reading, line scanning of HTTP/1.1 streams, and byte-by-byte delimiter searching.
- **`bytes`**: Used in `internal/http` for delimiter matching (`\r\n\r\n`, `\n\n`) and memory buffer accumulation.
- **`context`**: Used across all packages (`dns`, `transport`, `tls`, `cli`) to enforce timeouts and cancellation per target across multi-hop redirect chains.
- **`crypto/rand`**, **`crypto/rsa`**, **`crypto/x509`**, **`crypto/x509/pkix`**: Used in `internal/tls` and `internal/testserver` for certificate verification, SAN parsing, and ephemeral CA/leaf certificate generation.
- **`crypto/tls`**: Used for raw client TLS handshakes with ALPN negotiation (`internal/tls`) and multi-listener test servers (`internal/testserver`).
- **`encoding/json`**: Used in `internal/output` and `internal/compare` for encoding locked-schema reports and decoding comparison files.
- **`encoding/pem`**: Used for encoding and decoding root CA certificates.
- **`errors`**: Used for error unnesting and inspection (`errors.As` for `x509.CertificateInvalidError`).
- **`flag`**: Used in `internal/cli` and `cmd/` for command-line option parsing.
- **`fmt`**: Used for string formatting, error wrapping, and CLI output rendering.
- **`io`**: Used for streaming reader/writer abstractions, `io.ReadFull`, and socket draining.
- **`math`**: Used in `internal/compare` and `internal/analyzer` for rounding and absolute value calculations.
- **`net`**: Used in `internal/dns` and `internal/transport` for raw TCP dials (`net.Dialer.DialContext`), IP literal checks, and socket connection management.
- **`net/http`**: Used strictly in `internal/testserver` to host demo HTTP/HTTPS endpoints.
- **`net/url`**: Used in `internal/target` for RFC 3986 URL parsing and relative reference resolution (`base.ResolveReference`).
- **`os`**: Used for process exit codes (`os.Exit`), file reading (`os.ReadFile`), file saving (`os.WriteFile`), and stdio streams (`os.Stdout`, `os.Stderr`).
- **`path/filepath`**: Used for cross-platform file path resolution.
- **`strconv`**: Used for parsing integer status codes, content lengths, chunk hex lengths, and ports.
- **`strings`**: Used for header parsing, cookie token splitting, case-insensitive comparisons, and string trimming.
- **`sync`**: Used in `internal/cli` (`sync.WaitGroup`) for concurrent multi-target dispatching.
- **`time`**: Used for high-resolution timing points (`T0`–`T8`), timeouts, duration conversions, and certificate validity checking.
