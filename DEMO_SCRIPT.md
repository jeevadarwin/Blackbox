# BlackBox — 5-Minute Hackathon Live Demo Script

This script provides the focused 4-beat narrative designed to demonstrate BlackBox to hackathon judges.

---

## 4-Beat Judge Presentation Narrative

```text
1. Normal Inspection
   └─ Clean HTTPS (DNS, TCP, TLS, TTFB, Download, Setup Bottleneck, Security Posture)

2. The Exit Code Contract & Certificate Independence
   ├─ Expired Cert (:8445) → Handshake completes → Exit 3 (HIGH Security Finding)
   └─ TLS Protocol Failure (:8080) → Connection aborted → Exit 1 (Protocol Error)
   "BlackBox separates 'connection failed' from 'connection completed with bad certificate'."

3. The Zero-Dependency Craft Moment (Hand-Built HTTP/1.1 Wire Parser)
   ├─ Chunked Transfer Encoding (/chunked) → Decoded directly from wire bytes
   └─ Multi-Hop Redirects (/redir-chain) → Same-origin socket reuse (DNS/TCP/TLS = 0 on hop 2+)

4. The Developer Tool Moment (Performance Regression Diffing)
   └─ blackbox compare before.json after.json → Before/After/Delta + % Speedup
```

---

## Step-by-Step Terminal Execution

### Preparation: Launch Test Server (Terminal 1)
```powershell
.\testserver.exe
```

---

### Beat 1: Normal Inspection & Phase-Level Timing (Terminal 2)
```powershell
.\blackbox.exe inspect https://localhost:8443/ok --ca-cert ./internal/testserver/ca.pem
```
**Talking Points**:
- "Notice the discrete phase-level timing breakdown: DNS resolution, raw TCP connection, TLS wire handshake, Time-To-First-Byte, and Download duration."
- "The setup diagnosis calculates the dominant time sink without guessing — here, TLS handshake accounts for 88% of connection setup time."
- "Security posture findings evaluate HSTS, CSP, and certificate validity independently."

---

### Beat 2: The Exit Code Contract (Exit 3 vs. Exit 1)

#### A. Expired Certificate (Inspection completes -> Exit 3):
```powershell
.\blackbox.exe inspect https://localhost:8445/ok --ca-cert ./internal/testserver/ca.pem
echo "Exit Code: $LASTEXITCODE"
```
**Talking Points**:
- "Standard HTTP clients fail the entire connection on certificate errors. BlackBox completes the wire handshake, streams the response, and independently evaluates certificate validity, producing **Exit Code 3**."

#### B. TLS Protocol Failure (Connection cannot complete -> Exit 1):
```powershell
.\blackbox.exe inspect https://localhost:8080/ok --timeout 2s
echo "Exit Code: $LASTEXITCODE"
```
**Talking Points**:
- "When a genuine protocol-level error occurs, BlackBox reports **Exit Code 1**."
- *"This proves BlackBox can distinguish 'the connection failed' from 'the connection completed but the certificate is invalid'."*

---

### Beat 3: Hand-Built HTTP/1.1 Engine (Zero-Dependency Craft)

#### A. Chunked Transfer Encoding:
```powershell
.\blackbox.exe inspect http://localhost:8080/chunked
```
**Talking Points**:
- "This response is being parsed from raw HTTP/1.1 bytes by our own parser, decoding chunk hex lengths, discarding extensions, and draining trailers."

#### B. Multi-Hop Redirect with Same-Origin Socket Reuse:
```powershell
.\blackbox.exe inspect "http://127.0.0.1:8080/redir-chain?limit=3" --json
```
**Talking Points**:
- "BlackBox follows 3 redirect hops. Because host, port, and scheme remain identical, BlackBox reuses the existing socket connection — subsequent hops contribute 0ms to DNS, TCP, and TLS."

---

### Beat 4: Performance Regression Diffing (`compare`)

```powershell
# 1. Save baseline inspection (400ms delay)
.\blackbox.exe inspect "http://127.0.0.1:8080/slow?delay=400ms" --save before.json --json

# 2. Save optimized inspection (100ms delay)
.\blackbox.exe inspect "http://127.0.0.1:8080/slow?delay=100ms" --save after.json --json

# 3. Compare reports
.\blackbox.exe compare before.json after.json
```
**Expected Output**:
```text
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
**Talking Points**:
- "With `blackbox compare`, developers and CI/CD pipelines can diff connection latency before and after deployments or infrastructure changes."

---

### Beat 5: Zero-Dependency Proof
```powershell
go list -m all
Get-Content go.mod
```
**Talking Points**:
- "Zero third-party runtime dependencies. 0 require statements in go.mod. Everything built with standard library Go primitives."
