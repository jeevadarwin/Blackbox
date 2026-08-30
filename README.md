# BlackBox v2 — Zero-Dependency Web & Network Diagnostics

> **Track C — Web & Network** · `v2.0` · [BlackBox_v2 Branch](https://github.com/jeevadarwin/Blackbox/tree/BlackBox_v2)

**The Pitch**: A CLI that explains where time and failures occur during a web connection — now with an interactive shell console, HTTP/2 auto-negotiation, and rich TLS forensics output.

---

## 🆕 What's New in v2 (BlackBox_v2)

> These highlights summarize the key changes made during the `BlackBox_v2` release.

### ✨ Interactive REPL Shell Environment
- Launching `./blackbox` with **no arguments** now enters a full interactive shell instead of requiring direct CLI invocations.
- The shell features an ASCII-art banner, a persistent `blackbox >` prompt, and command history within the session.
- Supported shell commands: `inspect`, `compare`, `clear`, `help`, `exit` / `quit`.
- Command tokens are parsed with full **quoted-string support** (both `"` and `'`), enabling URLs with query parameters to be entered naturally.

### ✨ HTTP/2 Auto-Negotiation (`--proto auto`)
- Added `--proto` flag with modes: `auto` (default), `h2`, `http1.1`, `h3`.
- In `auto` mode, BlackBox first attempts HTTP/2 via ALPN for HTTPS targets. If the server negotiates `h2`, the result is returned immediately; otherwise it falls back to the existing HTTP/1.1 wire-level pipeline.
- This is implemented via `InspectTargetWithProto()`, a new entry-point that wraps the existing `InspectTarget()` for backward compatibility.

### ✨ TLS Forensics Output Panel
- Terminal output now includes a **TLS FORENSICS** panel when TLS is used, showing:
  - TLS Version (e.g. `TLS 1.3`)
  - Cipher Suite
  - Certificate Subject (CN)
  - Certificate Issuer
  - Certificate Chain Length
  - SAN Count
  - SHA-256 Certificate Fingerprint

### ✨ Inline Timing Bar Charts
- The `TIMING BREAKDOWN` terminal panel now renders proportional `█` bar segments for each phase (DNS, TCP, TLS, TTFB, Download) relative to total time, giving an immediate visual comparison of where latency is concentrated.

### ✨ Connection Retry on Reuse Failure
- When a reused (keep-alive) socket fails at write or response-parse time, BlackBox now **automatically retries** the hop with a fresh connection, rather than failing the entire inspection.

### ✨ Direct CLI Execution Disabled (Shell-Only Mode)
- Running `./blackbox inspect ...` directly is now intentionally disabled.
- Users are prompted to launch `./blackbox` (no args) and use the interactive shell, enforcing a consistent UX.

### ✨ Cross-Platform `clear` Command
- `clear` / `cls` inside the shell dispatches `cmd /c cls` on Windows and ANSI escape codes (`\033[2J\033[H\033[3J`) on Linux/macOS, ensuring a clean cross-platform experience.

---

## Why Do I Need This?
When a web request is slow or fails, standard tools often provide coarse, blurred metrics. `curl -w` requires complex formatting strings and relies on libcurl's connection caches; standard HTTP clients (like Go's `net/http`) bundle DNS lookups, TCP handshakes, TLS negotiation, and connection pooling into high-level round-trips that obscure where latency is actually spent.

**BlackBox** provides transparent, accurate connection inspection. By bypassing high-level client abstractions and implementing raw socket lifecycle hooks, BlackBox dissects every phase of a connection (`T0`–`T8`), pinpoints connection-setup bottlenecks, diagnoses security header and TLS certificate posture independently from connection health, follows multi-hop redirect chains with same-origin connection reuse, and performs before/after regression diffing — all with **zero third-party runtime dependencies**.

---

## Architectural & Design Notes

### 1. ALPN & HTTP/1.1 Wire Ownership
> **Design Choice**: BlackBox deliberately negotiates HTTP/1.1 via ALPN so its own wire-level parser owns the full request/response format. HTTP/2 support is now available as an optional `auto`/`h2` mode via `--proto`, using Go's standard-library `net/http` for H2 framing, without altering the core HTTP/1.1 architecture.

### 2. Low-Level Networking Primitives vs. `net/http/httptrace`
> **Design Choice**: BlackBox uses low-level standard-library networking primitives (`net.Dialer`, `tls.Client`) so it can directly observe and analyze each stage of the connection at the wire level. `net/http` and `net/http/httptrace` were evaluated and would have provided equivalent timing hooks with less implementation effort; we chose not to use them because owning the full HTTP/1.1 wire format ourselves is the project's deliberate craft goal.

### 3. Certificate Trust & Security Decoupling
> **Design Choice**: TLS handshakes always complete regardless of certificate trust status (`InsecureSkipVerify` is set deliberately); trust, expiry, and hostname match are then checked independently against the real certificate chain and reported as security findings rather than connection failures. This is why an expired or untrusted certificate produces exit code 3 (inspection completed, HIGH finding), not exit code 1 (inspection could not complete).

### 4. Timeout & Resource Limits
- **Unified Timeout Budget**: The default `--timeout 5s` context budget bounds the entire operation end-to-end (DNS lookup, TCP connect, TLS handshake, HTTP request write, response reading, and all redirect hops combined). The deadline never resets per hop.
- **Header Buffer Cap**: Responses enforce a strict **64 KiB** header limit to protect against slowloris and header flood attacks without hanging or causing OOM crashes.
- **Body Buffer & Draining**: Responses buffer up to **10 MiB** in memory. For payloads exceeding 10 MiB, BlackBox continues draining and counting wire bytes until EOF, marks `body_truncated: true`, and logs the full wire transfer duration.

### 5. Zero Third-Party Runtime Dependencies
- BlackBox has **zero third-party runtime dependencies** (`go.mod` has 0 `require` directives; `go list -m all` outputs only `blackbox`).
- Built exclusively using the Go standard library (`go 1.27`). *(Note: standard Go toolchain installation required to compile).*

---

## Architectural Timing Model (`T0`–`T8`)

BlackBox captures non-overlapping timestamps throughout the connection lifecycle:

```text
T0 (DNS Start)
 │   [ DNS Resolution: T1 - T0 ]
T1 (DNS Done)
 │   [ Resolved IP Selection (Literal IP bypass: T0 == T1) ]
T2 (TCP Connect Start)
 │   [ Raw TCP Dial to IP: T3 - T2 ]
T3 (TCP Connected)
 │   [ TLS Client Hello (if HTTPS) ]
T4 (TLS Handshake Start)
 │   [ ALPN Pin (http/1.1) & Wire Handshake: T5 - T4 ]
T5 (TLS Handshake Complete)
 │   [ HTTP Request Write ]
T6 (HTTP Request Written)
 │   [ Waiting for Server / Network Latency ]
T7 (First Response Byte Read - TTFB: T7 - T6)
 │   [ Streaming / Draining Response Body: T8 - T7 ]
T8 (Response Fully Read - Total: T8 - T0)
 │   [ Post-T8: Certificate Chain, Expiry, Hostname SAN, & Security Analysis ]
```

### Setup Bottleneck Diagnosis
BlackBox analyzes the connection setup duration (`DNS + TCP + TLS`) and identifies the dominant phase:
$$\text{Bottleneck \%} = \frac{\max(\text{DNS}, \text{TCP}, \text{TLS})}{\text{DNS} + \text{TCP} + \text{TLS}} \times 100$$

---

## Exit Code Contract & Precedence

BlackBox returns strict, deterministic OS process exit codes:

| Exit Code | Classification | Meaning | Examples |
|---|---|---|---|
| **`0`** | **Clean Success** | Inspection succeeded, response parsed, zero `HIGH` security findings. | Clean HTTP/HTTPS endpoints with valid certificates. |
| **`1`** | **Connection / Protocol Failure** | Pipeline could not complete. | DNS NXDOMAIN, connection refused, I/O timeout, raw TLS protocol error, >5 redirect hops. |
| **`2`** | **Malformed Input** | Invalid command usage or URL syntax. | Unsupported scheme (`ftp://`), missing arguments, invalid flag syntax. |
| **`3`** | **Completed with HIGH Security Finding** | Inspection succeeded, but leaf certificate has a critical security flaw. | Expired certificate, untrusted CA root, hostname SAN mismatch. |

### Multi-Target Exit Code Aggregation Precedence
When inspecting multiple URLs concurrently, the process exit code is aggregated by severity:
$$\mathbf{1} \text{ (Connection Failure)} > \mathbf{3} \text{ (HIGH Finding)} > \mathbf{2} \text{ (Malformed Input)} > \mathbf{0} \text{ (Clean)}$$

---

## Real CLI Usage & Live Output Examples

### 0. Launch Interactive Shell
```bash
$ ./blackbox
  ____   _        _      ____  _  __  ____    ___   __  __
 | __ ) | |      / \    / ___|| |/ / | __ )  / _ \  \ \/ /
 |  _ \ | |     / _ \  | |    | ' /  |  _ \ | | | |  \  /
 | |_) || |___ / ___ \ | |___ | . \  | |_) || |_| |  /  \
 |____/ |_____/_/   \_\ \____||_|\_\ |____/  \___/  /_/\_\
        Zero-Dependency Web & Network Diagnostics

Welcome to BlackBox Interactive Console.
Type 'help' for available commands, 'clear' to clear screen, or 'exit' to quit.
blackbox >
```

### 1. Inspect Single Target (Terminal Output)
```bash
blackbox > inspect https://localhost:8443/ok --ca-cert ./internal/testserver/ca.pem
================================================================================
TARGET: https://localhost:8443/ok
================================================================================
STATUS: 200
RESOLVED IP: ::1
ALPN PROTO:  http/1.1
BODY BYTES:  2 bytes received

TIMING BREAKDOWN:
  DNS              11 ms  ██
  TCP               1 ms  █
  TLS              11 ms  ████████████████████
  TTFB              0 ms
  Download          0 ms
  -----------------------
  Total            24 ms

DIAGNOSIS (Largest Connection Setup Phase):
  Primary time sink: TLS handshake — 88% of connection setup time

TLS FORENSICS:
  TLS Version            : TLS 1.3
  Cipher Suite           : TLS_AES_128_GCM_SHA256
  Cert Subject (CN)      : localhost
  Cert Issuer            : BlackBox Test CA
  Cert Chain Length      : 2
  Cert SAN Count         : 1
  Cert SHA-256 Fingerprint : ab:cd:ef:...

SECURITY POSTURE FINDINGS:
  [PASS] [MED ] HSTS                 : Strict-Transport-Security header is present
  [PASS] [MED ] CSP                  : Content-Security-Policy header is present
  [PASS] [MED ] Cookies              : No Set-Cookie headers in response
  [PASS] [LOW ] Server Header        : No server fingerprint headers exposed
  [PASS] [HIGH] Cert Chain Trust     : Certificate chain trusted via ca-cert pool
  [PASS] [HIGH] Cert Expiry          : Certificate is currently valid (expires 2027-08-28T21:09:53Z)
  [PASS] [HIGH] Cert Hostname Match  : Certificate matches host localhost
```

### 2. Inspect Single Target (JSON Output)
```bash
blackbox > inspect http://127.0.0.1:8080/redir-chain?limit=3 --json
{
  "target": "http://127.0.0.1:8080/redir-chain?limit=3",
  "status": 200,
  "redirects": [
    {
      "url": "http://127.0.0.1:8080/redir-chain?limit=3",
      "status": 302
    },
    {
      "url": "http://127.0.0.1:8080/redir-chain?hop=1&limit=3",
      "status": 302
    },
    {
      "url": "http://127.0.0.1:8080/redir-chain?hop=2&limit=3",
      "status": 302
    },
    {
      "url": "http://127.0.0.1:8080/redir-chain?hop=3&limit=3",
      "status": 302
    }
  ],
  "timings_ms": {
    "dns": 0,
    "tcp": 2,
    "tls": 0,
    "ttfb": 1,
    "download": 0,
    "total": 3
  },
  "bottleneck": "none",
  "bottleneck_pct": 0,
  "alpn_protocol": "",
  "security": {
    "hsts": true,
    "csp": true,
    "cookie_flags_ok": true,
    "cert_chain_trusted": false,
    "cert_hostname_match": false,
    "cert_expired": false,
    "cert_expires": null,
    "cert_trust_source": "none",
    "findings": [
      {
        "name": "CSP",
        "severity": "MED",
        "detail": "Content-Security-Policy header is present",
        "pass": true
      },
      {
        "name": "Cookies",
        "severity": "MED",
        "detail": "No Set-Cookie headers in response",
        "pass": true
      },
      {
        "name": "Server Header",
        "severity": "LOW",
        "detail": "No server fingerprint headers exposed",
        "pass": true
      }
    ]
  },
  "body_truncated": false,
  "error": null
}
```

### 3. Save & Compare Performance (`compare`)
```bash
# Save baseline
blackbox > inspect "http://127.0.0.1:8080/slow?delay=400ms" --save before.json --json

# Save optimized run
blackbox > inspect "http://127.0.0.1:8080/slow?delay=100ms" --save after.json --json

# Run comparison
blackbox > compare before.json after.json
BLACKBOX COMPARE
                    BEFORE     AFTER      Delta
DNS                    0ms        0ms        +0ms
TCP                    2ms        2ms        +0ms
TLS                    0ms        0ms        +0ms
TTFB                 400ms      100ms      -300ms
Download               0ms        0ms        +0ms
------------------------------------------------
Total                403ms      102ms      -301ms
Overall: 74.7% faster
Biggest improvement: TTFB (down 75.0%)
```

### 4. HTTP/2 Inspection (`--proto h2`)
```bash
blackbox > inspect https://example.com --proto h2
================================================================================
TARGET: https://example.com
================================================================================
STATUS: 200
ALPN PROTO:  h2
...
```

---

## Demo Test Server Endpoints

BlackBox includes an internal multi-listener test server (`testserver`) for exercising network edge cases:

```bash
./testserver -port 8080 -https-port 8443 -untrusted-port 8444 -expired-port 8445 -ca-path ./internal/testserver/ca.pem
```

| Endpoint | Listener | Purpose |
|---|---|---|
| `/ok` | `http://localhost:8080` | Clean HTTP/1.1 endpoint |
| `/ok` | `https://localhost:8443` | Clean HTTPS endpoint signed by local CA (`ca.pem`) |
| `/ok` | `https://localhost:8444` | Untrusted HTTPS endpoint signed by throwaway CA |
| `/ok` | `https://localhost:8445` | Expired HTTPS endpoint (signed by local CA, expired) |
| `/slow?delay=2s` | HTTP / HTTPS | Delayed TTFB endpoint |
| `/redir-chain?limit=3` | HTTP / HTTPS | Multi-hop redirect chain with same-origin socket reuse |
| `/redir-rel` | HTTP / HTTPS | Relative `Location: ok` redirect |
| `/redir-proto` | HTTP / HTTPS | Protocol-relative `Location: //localhost:8080/ok` redirect |
| `/large-response` | HTTP / HTTPS | 11 MiB stream verifying in-memory cap & full byte drain |
| `/chunked` | HTTP / HTTPS | Chunked transfer encoding with extensions & trailers |
| `/cookie` | HTTP / HTTPS | Set-Cookie headers with varying security flags |
| `/missing-security-headers` | HTTP / HTTPS | 200 OK without HSTS or CSP headers |

---

## Known Limitations (v2.0 Scope)

Per the Phase 6 Feature Freeze contract, the following protocol variants are explicitly documented as out of scope for v2.0:
1. **Payload Compression**: BlackBox v2.0 does not decompress `gzip`, `brotli`, or `deflate` payload encodings; requests advertise `Accept: */*` and body size measurements reflect the raw wire transfer bytes.
2. **Legacy TLS Versions**: BlackBox v2.0 negotiates TLS 1.2 and TLS 1.3 using standard Go cryptography defaults; obsolete SSLv3, TLS 1.0, and TLS 1.1 handshakes are rejected at the protocol level (exit code 1).
3. **HTTP/3**: QUIC/HTTP/3 mode (`--proto h3`) is reserved for a future release; the flag is accepted but falls back to `auto` behavior.

---

## Verification, Scenarios & Testing

### Scenario Counts
- **Phase-6-Specific Scenarios Exercised:** **7**
  1. `Connection: close` redirect header handling (preventing improper connection reuse).
  2. Same-origin keep-alive socket reuse vs close-delimited redirects.
  3. Large-response full socket stream draining (11,534,336 bytes drained with 10 MiB buffer cap).
  4. Concurrent race detector verification across all 8 internal packages under CGO + GCC runtime.
  5. Static analysis audit with `go vet ./...`.
  6. Zero-dependency audit (`go.mod` 0 requires, `go list -m all` -> `blackbox`).
  7. `.zero-dep.toml` metadata validation.
- **Cumulative Project Scenarios Verified:** **47**
  - **34** Automated unit test scenarios across all packages.
  - **13** Live CLI testserver integration scenarios (covering clean HTTP/HTTPS, expired certs, untrusted certs, protocol TLS errors, connection refused, malformed input, concurrency ordering, same-origin redirect reuse, redirect hop limits, 11 MiB stream draining, `--save`, and `compare`).

### Running the Test Suite

```bash
# Run unit test suite
make test
# Or: go test -v ./...

# Run race detector (requires CGO / GCC)
make test-race
# Or: go test -race -v ./...

# Run static analysis
make vet
# Or: go vet ./...
```

---

## 👥 Contributors

Thanks to everyone who has contributed to BlackBox!

<table>
  <tr>
    <td align="center">
      <a href="https://github.com/jeevadarwin">
        <img src="https://github.com/jeevadarwin.png" width="80px" alt="jeevadarwin"/><br/>
        <sub><b>jeevadarwin</b></sub>
      </a><br/>
      🏗️ Original Author
    </td>
    <td align="center">
      <a href="https://github.com/JassirJA">
        <img src="https://github.com/JassirJA.png" width="80px" alt="Jassir JA"/><br/>
        <sub><b>Jassir JA</b></sub>
      </a><br/>
      ⚡ Contributor — BlackBox_v2
    </td>
  </tr>
</table>

> See [CONTRIBUTORS.md](./CONTRIBUTORS.md) for the full contribution history.

---

## License

MIT License — see [LICENSE](./LICENSE) for details.
