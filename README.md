<div align="center">
  <img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=0:0d1117,50:1f2937,100:374151&height=160&section=header&text=BlackBox%20v2&fontSize=48&fontColor=e5e7eb&fontAlignY=38&desc=Zero-Dependency%20Web%20%26%20Network%20Diagnostics&descAlignY=62&descSize=16" alt="BlackBox v2 banner" />
</div>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.27-111827?style=flat-square&logo=go&logoColor=white" alt="Go 1.27" />
  <img src="https://img.shields.io/badge/Dependencies-Zero-374151?style=flat-square" alt="Zero dependencies" />
  <img src="https://img.shields.io/badge/Track_C-v2.0_(BlackBox__v2)-374151?style=flat-square" alt="BlackBox v2" />
  <img src="https://img.shields.io/badge/License-MIT-1f2937?style=flat-square" alt="MIT License" />
</p>

> A CLI that explains where time and failures occur during a web connection — now with an interactive shell console, HTTP/2 auto-negotiation, and rich TLS forensics output.

---

## What's New in v2 (`BlackBox_v2`)

- **Interactive REPL & Direct CLI Execution** — Launching `./blackbox` with no arguments opens a persistent `blackbox >` console with an ASCII banner, quoted-string parsing (`"` and `'`), and commands (`inspect`, `compare`, `clear`, `help`, `exit` / `quit`). Passing subcommands directly (`./blackbox inspect ...`, `./blackbox compare ...`, `./blackbox help`) executes immediately and returns structured exit codes for CI/CD.
- **HTTP/2 Auto-Negotiation (`--proto auto`) & H3/QUIC Probe (`--proto h3`)** — Supports `auto` (default), `h2`, `http1.1`, and `h3` (HTTP/3 `Alt-Svc` + UDP QUIC capability probe). In `auto` mode, HTTPS targets attempt HTTP/2 via ALPN first and fall back to the HTTP/1.1 wire-level pipeline otherwise (`InspectTargetWithProto()` wraps `InspectTarget()` for backward compatibility).
- **TLS Forensics & Deep Security Findings** — Reports TLS version, cipher suite, certificate subject (CN), issuer, chain length, SAN count, and SHA-256 fingerprint, plus findings for deprecated TLS 1.0/1.1, weak/CBC cipher suites, `<7d`/`<30d` certificate expiry, and HTTPS-to-HTTP scheme downgrades.
- **Inline Timing Bar Charts** — `TIMING BREAKDOWN` renders proportional `█` segments for DNS, TCP, TLS, TTFB, and Download relative to total duration.
- **Connection Retry on Reuse Failure** — Automatically retries a hop on a fresh socket if a reused keep-alive connection fails during write or response parse.
- **CI/CD Policy Assertion Flags** — `inspect` supports `--fail-on-insecure`, `--min-cert-days <N>`, and `--max-ttfb <duration>` (exiting `4` on policy violation).
- **TTY-Safe `clear` Command** — `clear` / `cls` dispatches `cmd /c cls` on Windows and ANSI escape codes (`\033[2J\033[H\033[3J`) on Linux/macOS only when stdout is a terminal (`os.ModeCharDevice`).

## Why BlackBox?

Standard tools blur connection diagnostics: `curl -w` relies on complex format strings and libcurl connection caches, while Go's high-level `net/http` bundles DNS, TCP, TLS, and pooling into a single round-trip.

BlackBox bypasses high-level client abstractions using raw socket lifecycle hooks to dissect every phase (`T0`–`T8`), pinpoint connection-setup bottlenecks, separate security posture findings from transport health, follow multi-hop redirects with same-origin socket reuse, and diff before/after JSON snapshots — with **zero third-party runtime dependencies**.

## Architectural & Design Notes

1. **ALPN & HTTP/1.1 Wire Ownership** — BlackBox pins `http/1.1` via ALPN for its custom wire-level parser. Optional `auto`/`h2` modes via `--proto` use Go's stdlib `net/http` for HTTP/2 framing without altering the HTTP/1.1 pipeline.
2. **Low-Level Primitives vs. `net/http/httptrace`** — Built on `net.Dialer` and `tls.Client` rather than `httptrace` so the parser directly owns the full HTTP/1.1 wire format.
3. **Certificate Trust & Security Decoupling** — TLS handshakes intentionally complete with `InsecureSkipVerify` set; trust, expiry, and hostname SAN match are evaluated independently and reported as security findings (exit code `3` rather than connection failure `1`).
4. **Timeout & Resource Limits** —
   - **Unified Timeout Budget:** Default `--timeout 5s` bounds the entire end-to-end operation across DNS, TCP, TLS, HTTP write/read, and all redirect hops (the deadline never resets per hop).
   - **Header Buffer Cap:** Enforces a strict `64 KiB` header limit against slowloris and header-flood payloads.
   - **Body Buffer & Draining:** Buffers up to `10 MiB` in memory; larger payloads continue draining wire bytes until EOF, set `body_truncated: true`, and record full transfer duration.
5. **Zero Third-Party Runtime Dependencies** — `go.mod` contains `0` `require` directives (`go list -m all` outputs only `blackbox`), built strictly with the **Go 1.27** standard library.

## Architectural Timing Model (`T0`–`T8`)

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

Setup bottleneck percentage is calculated across connection setup phases (`DNS + TCP + TLS`):

$$\text{Bottleneck (\%)} = \frac{\max(\text{DNS},\ \text{TCP},\ \text{TLS})}{\text{DNS} + \text{TCP} + \text{TLS}} \times 100$$

## Exit Code Contract & Precedence

| Exit Code | Classification | Meaning | Examples |
| :---: | :--- | :--- | :--- |
| `0` | Clean Success | Inspection succeeded, response parsed, zero `HIGH` findings | Clean HTTP/HTTPS endpoints with valid certs |
| `1` | Connection / Protocol Failure | Pipeline could not complete | DNS NXDOMAIN, connection refused, I/O timeout, raw TLS error, `>5` redirect hops |
| `2` | Malformed Input | Invalid command usage or URL syntax | Unsupported scheme (`ftp://`), missing args, invalid flag syntax |
| `3` | Completed with `HIGH` Security Finding | Inspection succeeded, leaf certificate or protocol posture has a critical flaw | Expired or `<7d` cert, untrusted CA root, hostname SAN mismatch, TLS 1.0/1.1, weak cipher, HTTPS→HTTP downgrade |
| `4` | CI/CD Policy Assertion Failed | One or more policy thresholds failed | `--fail-on-insecure` triggered, `--min-cert-days <N>` violated, or `--max-ttfb <duration>` exceeded |

**Multi-Target Aggregation Precedence:** `1` (Connection Failure) > `4` (Policy Assertion Failed) > `3` (`HIGH` Finding) > `2` (Malformed Input) > `0` (Clean)

## Build & Run

```bash
git clone https://github.com/jeevadarwin/Blackbox.git
cd Blackbox
go build -o blackbox ./cmd/blackbox
./blackbox                              # interactive REPL
./blackbox inspect https://example.com  # direct CLI execution
```

### `inspect` Flags

- `--timeout <duration>`: Per-target timeout budget (default `5s`)
- `--proto <mode>`: Protocol mode: `auto`, `h2`, `http1.1`, `h3` (H3/QUIC capability probe) (default `auto`)
- `--json`: Output machine-readable JSON format
- `--save <path>`: Save JSON report to file
- `--ca-cert <path>`: Custom CA certificate PEM path
- `--fail-on-insecure`: Exit `4` if any `HIGH` severity security finding fails
- `--min-cert-days <N>`: Exit `4` if certificate expires in fewer than `N` days
- `--max-ttfb <duration>`: Exit `4` if TTFB exceeds this duration

## Real Usage & Output Examples

### 0. Launch Interactive Shell

```text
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

```text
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

```json
blackbox > inspect [http://127.0.0.1:8080/redir-chain?limit=3](http://127.0.0.1:8080/redir-chain?limit=3) --json
{
  "target": "[http://127.0.0.1:8080/redir-chain?limit=3](http://127.0.0.1:8080/redir-chain?limit=3)",
  "status": 200,
  "redirects": [
    { "url": "[http://127.0.0.1:8080/redir-chain?limit=3](http://127.0.0.1:8080/redir-chain?limit=3)", "status": 302 },
    { "url": "[http://127.0.0.1:8080/redir-chain?hop=1&limit=3](http://127.0.0.1:8080/redir-chain?hop=1&limit=3)", "status": 302 },
    { "url": "[http://127.0.0.1:8080/redir-chain?hop=2&limit=3](http://127.0.0.1:8080/redir-chain?hop=2&limit=3)", "status": 302 },
    { "url": "[http://127.0.0.1:8080/redir-chain?hop=3&limit=3](http://127.0.0.1:8080/redir-chain?hop=3&limit=3)", "status": 302 }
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
      { "name": "CSP", "severity": "MED", "detail": "Content-Security-Policy header is present", "pass": true },
      { "name": "Cookies", "severity": "MED", "detail": "No Set-Cookie headers in response", "pass": true },
      { "name": "Server Header", "severity": "LOW", "detail": "No server fingerprint headers exposed", "pass": true }
    ]
  },
  "body_truncated": false,
  "error": null
}
```

### 3. Save & Compare Performance (`compare`)

```text
# Save baseline
blackbox > inspect "[http://127.0.0.1:8080/slow?delay=400ms](http://127.0.0.1:8080/slow?delay=400ms)" --save before.json --json

# Save optimized run
blackbox > inspect "[http://127.0.0.1:8080/slow?delay=100ms](http://127.0.0.1:8080/slow?delay=100ms)" --save after.json --json

# Compare runs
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

```text
blackbox > inspect [https://example.com](https://example.com) --proto h2
================================================================================
TARGET: [https://example.com](https://example.com)
================================================================================
STATUS: 200
ALPN PROTO:  h2
...
```

## Demo Test Server Endpoints

BlackBox includes an internal multi-listener test server (`testserver`):

```bash
./testserver -port 8080 -https-port 8443 -untrusted-port 8444 -expired-port 8445 -ca-path ./internal/testserver/ca.pem
```

| Endpoint | Listener | Purpose |
| :--- | :--- | :--- |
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
| `/cookie` | HTTP / HTTPS | `Set-Cookie` headers with varying security flags |
| `/missing-security-headers` | HTTP / HTTPS | `200 OK` without HSTS or CSP headers |

## Known Limitations (v2.0 Scope)

Per the Phase 6 Feature Freeze contract:

- **Payload Compression** — Does not decompress `gzip`, `brotli`, or `deflate`; requests send `Accept: */*` and body sizes reflect raw wire transfer bytes.
- **Legacy TLS Versions** — Negotiates TLS 1.2 and TLS 1.3 via Go defaults; obsolete SSLv3, TLS 1.0, and TLS 1.1 handshakes are rejected (exit code `1`).
- **HTTP/3** — `--proto h3` performs an HTTP probe (`Alt-Svc` header inspection) combined with a zero-dependency UDP QUIC v1 Initial packet reachability probe (`ProbeQUIC`), rather than a full HTTP/3 QPACK/stream transport.

## Verification & Testing

- **7 Phase-6-Specific Scenarios:** `Connection: close` redirect handling, same-origin keep-alive vs. close-delimited redirects, `11,534,336`-byte full stream draining under a `10 MiB` cap, race detector checks across 8 internal packages (CGO + GCC), `go vet ./...`, zero-dependency audit (`go.mod` `0` requires, `go list -m all` → `blackbox`), and `.zero-dep.toml` validation.
- **47 Cumulative Scenarios Verified:** `34` automated unit test scenarios across all packages + `13` live CLI `testserver` integration scenarios.

```bash
# Unit tests
make test            # or: go test -v ./...

# Race detector (requires CGO / GCC)
make test-race       # or: go test -race -v ./...

# Static analysis
make vet             # or: go vet ./...
```

## Contributors

- **Jassir JA** — Original Author
- **jeevadarwin** ([@jeevadarwin](https://github.com/jeevadarwin)) — Contributor (`BlackBox_v2`)

See `CONTRIBUTORS.md` for full contribution history.

## License

MIT License — see `LICENSE` for details.
