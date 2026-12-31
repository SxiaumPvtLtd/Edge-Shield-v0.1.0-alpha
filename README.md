# SXIAUM Edge Shield (`pqc-proxy` v0.1.0) — Demo Evaluation Guide

SXIAUM Edge Shield is a Layer 4 / Layer 7 reverse proxy and TLS 1.3 perimeter gateway with hybrid post-quantum key exchange (`X25519MLKEM768`, IANA `0x11EC`), strict post-quantum downgrade protection, HTTP/1.1 anti-smuggling controls, CycloneDX 1.6 CBOM export, tamper-evident audit logging, and an embedded operator console with Prometheus telemetry.

This guide covers the **Demo Company 30-day evaluation bundle** (`customer/`), the recorded verification log ([`TEST-RESULTS.txt`](./TEST-RESULTS.txt)), and the standalone packet tester (`packet_tester.py`), together with the [User Data, Privacy & Zero-Telemetry Policy](#11-user-data-privacy--zero-telemetry-policy) and [Evaluation Terms, Legal Disclaimers & Agreement](#12-evaluation-terms-legal-disclaimers--agreement).

> **Evaluation Disclosures (Read First)**
> - **Trial License**: Offline 30-day evaluation (`SXE-20261230-3A46`), valid `2026-12-30T07:55:30Z` to `2027-01-29T07:55:30Z` (compiled hard ceiling: expiry + 72h grace).
> - **Pilot TLS Certificate**: `pilot-server.crt` / `pilot-server.key` are **self-signed ECDSA P-256** certificates (`localhost`, `127.0.0.1`, 30 days) for local evaluation only — not CA-trusted and not for production traffic.
> - **FIPS Status**: `fips_validated: false` (not FIPS 140-3 CMVP validated).
> - **Windows Binary Signing**: Windows Authenticode status is `NOT_SIGNED` for this demo build. Verify authenticity with the included offline signature check (`verify-bundle`).
> - **Node Quota Scope**: `max_nodes = 1` is declarative per-node license metadata; fleet-wide seat enforcement requires an external coordinator.

---

## 1. Package Layout & Verification Hashes

Do **not** edit, delete, or add any files inside `customer/windows-x86_64/` or `customer/linux-x86_64/`. Both directories are protected by `SHA256SUMS.txt` and its offline post-quantum signature (`SHA256SUMS.txt.sxsig`).

```text
Demo-Company/
├── README.md                     # This guide (outside signed folders)
├── TEST-RESULTS.txt              # Recorded Windows + Linux WSL verification output
└── customer/
    ├── windows-x86_64/           # Signed Windows release bundle (7 files — do not modify)
    │   ├── pqc-proxy.exe
    │   ├── edge-shield.sxlic
    │   ├── pilot-server.crt
    │   ├── pilot-server.key
    │   ├── LICENSE-INFO.txt
    │   ├── SHA256SUMS.txt
    │   └── SHA256SUMS.txt.sxsig
    └── linux-x86_64/             # Signed Linux release bundle (7 files — do not modify)
        ├── pqc-proxy
        ├── edge-shield.sxlic
        ├── pilot-server.crt
        ├── pilot-server.key
        ├── LICENSE-INFO.txt
        ├── SHA256SUMS.txt
        └── SHA256SUMS.txt.sxsig
```

Run `packet_tester.py` (provided separately) from your own writable evaluation folder **outside** `customer/`.

### License Claims (`edge-shield.sxlic`)

| Field | Value |
| --- | --- |
| Customer | `Demo Company` |
| Contact | `SXIAUM PRIVATE LIMITED` (`praful@sxiaum.site`) |
| License ID | `SXE-20261230-3A46` |
| Product / Tier | `edge-shield` / `trial` (offline-only) |
| Validity | `2026-12-30T07:55:30Z` → `2027-01-29T07:55:30Z` (30 days) |
| Max Concurrent Connections | `256` |
| Max Nodes | `1` (declarative per-node metadata) |
| Allowed Hosts / SNIs | `localhost`, `127.0.0.1` |
| Hardware Binding | `*` (portable for this evaluation build) |
| Enabled Features | `l4`, `l7`, `strict-pqc`, `mtls`, `keystore`, `cbom`, `ui`, `hot-reload` |
| Minimum Proxy Version | `0.1.0` |
| Signature Algorithm | `ML-DSA-65` (NIST FIPS 204) |
| Watermark | `client=SXE-20261230-3A46` |

### Verified Artifact Digests

| Artifact | Size | SHA-256 |
| --- | ---: | --- |
| `windows-x86_64/pqc-proxy.exe` | 6,609,408 B | `828157cd6cea4bcb7d2cf5b654f6dc67af8de509946764dd6d028eed28e5b515` |
| `linux-x86_64/pqc-proxy` | 7,047,208 B | `70a4973affe9188ade46e86111977e6832f420852c79718c01ae2948181efa74` |
| `edge-shield.sxlic` (both) | 7,249 B | `53fd9ec7e7a22624825421314667102124f8aeecafa3233d5086813775cff4ca` |
| `pilot-server.crt` (both) | 704 B | `0d55d03ab4ec51b98fe5c93dd7136737c22b7a1120664ce7a6d3ded1f22b5364` |
| `pilot-server.key` (both) | 241 B | `4bd01bbc9af4cbcb336dd49629bb1cb6b1995c35991900bed84f5bd057bcd26b` |

- **Windows manifest SHA3-256**: `bc0628e1cff12837da159da08b3a5e23ded412e0fab8c45277f5b79694217b50`
- **Linux manifest SHA3-256**: `f09524a665f2a23cce3e470a966b324142dee88f473a9060c38e218712d3eba9`
- **Vendor public key SHA3-256**: `69609d895a40fc3afe41eace02d4fc08ec09061782f5d3544b6db59503845ec1`

---

## 2. Five Mandatory Setup Rules

1. **Keep `customer/<platform>/` read-only.** Never place logs, state files, tokens, CBOM exports, or `packet_tester.py` inside it — any extra or edited file invalidates `verify-bundle`.
2. **Always point `--license-state-dir` to a separate writable directory** outside `customer/<platform>/` (and keep logs/audit files/tokens in that external directory too). Never delete `.license_clock.json` once created.
3. **Linux private key permissions are fail-closed.** On Linux (including WSL), `pqc-proxy` refuses private keys readable/writable by group or others outside `0600`/`0400`/`0640`/`0440`. Copy `pilot-server.key` to a POSIX filesystem directory and run `chmod 0600`.
4. **Keep system clocks NTP-synchronized.** Backward clock jumps trigger fail-closed anti-rollback protection.
5. **Use least-privilege tokens.** Keep `--admin-token-file` and `--metrics-token-file` separate; never bind the control plane to a public interface without `--allowed-host` and a TLS ingress layer.

---

## 3. Features: What It Does, How to Use It & Why It Matters

SXIAUM Edge Shield protects network traffic against "harvest now, decrypt later" threats by terminating TLS 1.3 with hybrid post-quantum key exchange (`X25519MLKEM768` / `0x11EC`) enabled by default, rejecting classical-only (`0x001D`) and deprecated draft (`0x6399`) groups unless you explicitly opt into `--strict-pqc false --allow-classical-fallback`. To avoid blocking PKI migrations, certificate authentication is decoupled via `--sig-policy`: `strict-kx-only` (default) pairs `0x11EC` key exchange with standard classical certificates like the bundled ECDSA P-256 demo cert, `hybrid` allows classical fallback, `strict-pq-only` requires pure ML-DSA certificates, and optional `--tls-cert-pq` / `--tls-key-pq` flags support dual-chain listeners. Inbound mTLS (`--tls-client-ca`) and outbound upstream TLS 1.3 (`--upstream-tls-ca`, also strict `0x11EC` by default unless explicitly opted out for local tests) keep both client and backend hops encrypted and authenticated, while 0-RTT early data and stateless tickets remain disabled (`--tls-session-cache-capacity`, `--tls-session-ttl-secs`) to eliminate replay risks.

For traffic handling, `--mode l4` transparently splices raw TCP streams (ideal for binary protocols, HTTP/2, or end-to-end TLS with zero certificates), whereas `--mode l7` inspects HTTP/1.1 with strict anti-smuggling enforcement — blocking `CL+TE`/`TE+CL`, duplicate or leading-zero `Content-Length`, empty `Transfer-Encoding` tokens, header/trailer bombs, bad `Host`/URI mismatches, hop-by-hop smuggling, pre-`2xx` `CONNECT` payloads, and `101` mismatches, returning `413` up front when declared or streamed bodies exceed `--max-payload-bytes` and `502` on malformed upstream responses. Built-in concurrency caps, per-IP limits, rate limiting (`--rate-limit-bytes-per-sec`), pre-allocated buffer pools (`--slab-capacity`), non-resetting header-read and drain deadlines, and strict timeouts (`--idle-timeout-secs`, `--handshake-timeout-secs`, `--max-duration-secs`) keep memory and latency predictable under Slowloris, fuzzing, and single-node floods. Private keys can stay inside an encrypted filesystem keystore (`--keystore-dir`, `--keystore-password-file`) instead of loose PEM files.

For operations and compliance, enabling `--metrics-listen 127.0.0.1:9090` exposes a zero-dependency minimalist web console (`/ui`), an allowlisted operator terminal (`/api/v1/terminal`), unauthenticated health probes (`/healthz`, `/readyz`), and Prometheus metrics (`/metrics`), protected by separate least-privilege `--admin-token-file` and `--metrics-token-file` credentials. The proxy exports machine-readable CycloneDX 1.6 CBOM inventories (`--emit-cbom --license-file ... --license-state-dir ...`, `--cbom-out`, or `/api/v1/cbom`, honestly reporting `fips_validated: false`), writes optional tamper-evident local JSONL audit logs (`--audit-log-file`, checked via `verify-audit`), and supports zero-downtime reloads for TLS and `.sxlic` licenses (`POST /api/v1/tls/reload`, `POST /api/v1/license/reload`, `kill -HUP`, or `sc.exe control sxiaum-edge-shield paramchange`).

Before going live, `verify-bundle` checks `SHA256SUMS.txt` and its offline `ML-DSA-65` signature, `host-id` and `license check` confirm host binding and license validity (failing closed with `SX-E1xx` alerts on tampering or clock rollback), `--check-config` and `--print-effective-config` validate JSON/CLI settings safely without exposing secrets, and `healthcheck` plus `--windows-service` and `--log-file` simplify container, Linux, and Windows Server deployments. All descriptions above cover external, customer-facing behavior only.

---

## 4. Ready-to-Paste Commands — Windows (PowerShell)

Open PowerShell in the folder containing `README.md`, `customer/`, and (optionally) copy `packet_tester.py` into `$WORK`. Every command below leaves `customer\windows-x86_64\` untouched.

### 4.1 Set paths, create external work directory & generate separate tokens

```powershell
$BUNDLE = (Resolve-Path ".\customer\windows-x86_64").Path
$WORK   = Join-Path $env:TEMP "sxiaum-eval"
$STATE  = Join-Path $WORK "state"
$LOGS   = Join-Path $WORK "logs"
New-Item -ItemType Directory -Force -Path $WORK, $STATE, $LOGS | Out-Null

# Generate two separate 32-byte random bearer tokens (ASCII hex, no BOM/newline)
function New-HexTokenFile([string]$Path) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 32
    $rng.GetBytes($bytes)
    $hex = ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
    [System.IO.File]::WriteAllText($Path, $hex, [System.Text.Encoding]::ASCII)
}
New-HexTokenFile "$WORK\admin.token"
New-HexTokenFile "$WORK\metrics.token"

# Optional: inspect your generated tokens (keep private!)
$ADMIN_TOKEN   = (Get-Content -Raw "$WORK\admin.token").Trim()
$METRICS_TOKEN = (Get-Content -Raw "$WORK\metrics.token").Trim()
```

### 4.2 Verify bundle, check host ID, inspect license & export CBOM

```powershell
# 1. Verify SHA256SUMS.txt + offline ML-DSA-65 signature (strict: rejects unlisted files)
& "$BUNDLE\pqc-proxy.exe" verify-bundle `
  --manifest "$BUNDLE\SHA256SUMS.txt" `
  --sig "$BUNDLE\SHA256SUMS.txt.sxsig"

# 2. Print deterministic host fingerprint (needed when requesting node-locked licenses)
& "$BUNDLE\pqc-proxy.exe" host-id
& "$BUNDLE\pqc-proxy.exe" host-id --json

# 3. Validate license file (stores monotonic clock state outside the bundle!)
& "$BUNDLE\pqc-proxy.exe" license check `
  --license-file "$BUNDLE\edge-shield.sxlic" `
  --license-state-dir "$STATE"

# 4. Dry-run config validation & secret-redacted effective config
& "$BUNDLE\pqc-proxy.exe" `
  --mode l4 --listen 127.0.0.1:18080 --upstream 127.0.0.1:18081 `
  --license-file "$BUNDLE\edge-shield.sxlic" --license-state-dir "$STATE" `
  --check-config

& "$BUNDLE\pqc-proxy.exe" `
  --mode l4 --listen 127.0.0.1:18080 --upstream 127.0.0.1:18081 `
  --license-file "$BUNDLE\edge-shield.sxlic" --license-state-dir "$STATE" `
  --print-effective-config

# 5. Export CycloneDX 1.6 CBOM JSON (requires --license-file & --license-state-dir on commercial builds)
& "$BUNDLE\pqc-proxy.exe" --emit-cbom `
  --license-file "$BUNDLE\edge-shield.sxlic" `
  --license-state-dir "$STATE" | Out-File -Encoding utf8 "$WORK\cbom.json"
```

### 4.3 Run Mode A — L4 Transparent TCP Proxy (zero certs needed)

```powershell
& "$BUNDLE\pqc-proxy.exe" `
  --mode l4 `
  --listen 127.0.0.1:18080 `
  --upstream 127.0.0.1:18081 `
  --license-file "$BUNDLE\edge-shield.sxlic" `
  --license-state-dir "$STATE" `
  --metrics-listen 127.0.0.1:9090 `
  --metrics-interval-secs 0 `
  --admin-token-file "$WORK\admin.token" `
  --metrics-token-file "$WORK\metrics.token" `
  --audit-log-file "$LOGS\audit-l4.jsonl" `
  --log-file "$LOGS\proxy-l4.log" `
  --ui-enabled true
```

Open the console at `http://127.0.0.1:9090/ui` and paste `$ADMIN_TOKEN` to unlock live telemetry and terminal commands.

### 4.4 Run Mode B — L7 Plaintext HTTP/1.1 Evaluation (loopback only)

```powershell
& "$BUNDLE\pqc-proxy.exe" `
  --mode l7 `
  --listen 127.0.0.1:18180 `
  --upstream 127.0.0.1:18181 `
  --allow-insecure-l7 `
  --upstream-tls false `
  --allow-insecure-upstream `
  --license-file "$BUNDLE\edge-shield.sxlic" `
  --license-state-dir "$STATE" `
  --metrics-listen 127.0.0.1:9090 `
  --metrics-interval-secs 0 `
  --admin-token-file "$WORK\admin.token" `
  --metrics-token-file "$WORK\metrics.token" `
  --audit-log-file "$LOGS\audit-http.jsonl" `
  --log-file "$LOGS\proxy-http.log" `
  --ui-enabled true
```

### 4.5 Run Mode C — L7 TLS 1.3 Strict-PQC (`0x11EC`) with Bundled Pilot Cert

The self-signed ECDSA P-256 pilot cert runs under the default `--sig-policy strict-kx-only` (hybrid `0x11EC` key exchange locked, classical-only `0x001D` and draft `0x6399` rejected). For local evaluation with a plaintext HTTP test backend on `127.0.0.1:8080`:

```powershell
& "$BUNDLE\pqc-proxy.exe" `
  --mode l7 `
  --listen 127.0.0.1:8443 `
  --upstream 127.0.0.1:8080 `
  --tls-cert "$BUNDLE\pilot-server.crt" `
  --tls-key "$BUNDLE\pilot-server.key" `
  --upstream-tls false `
  --allow-insecure-upstream `
  --allowed-host localhost `
  --license-file "$BUNDLE\edge-shield.sxlic" `
  --license-state-dir "$STATE" `
  --metrics-listen 127.0.0.1:9090 `
  --metrics-interval-secs 0 `
  --admin-token-file "$WORK\admin.token" `
  --metrics-token-file "$WORK\metrics.token" `
  --audit-log-file "$LOGS\audit-tls.jsonl" `
  --log-file "$LOGS\proxy-tls.log" `
  --ui-enabled true
```

> **Production encrypted backend:** Remove `--upstream-tls false --allow-insecure-upstream` and add `--upstream-tls true --upstream-tls-strict-pqc true --upstream-tls-ca <path-to-upstream-ca.pem> --upstream-tls-sni <backend-host>`.

### 4.6 Run `packet_tester.py` (in a second PowerShell window)

Set `$TESTER` to the path where you placed `packet_tester.py` (outside `customer\`):

```powershell
$TESTER        = ".\packet_tester.py"   # update if stored elsewhere
$METRICS_TOKEN = (Get-Content -Raw "$env:TEMP\sxiaum-eval\metrics.token").Trim()

# Against Mode A (L4 on 18080 -> built-in echo upstream on 18081)
python $TESTER --start-echo --proxy 127.0.0.1:18080 --upstream 127.0.0.1:18081 `
  --suite l4,fuzz --count 40 --concurrency 8 `
  --metrics http://127.0.0.1:9090 --metrics-token $METRICS_TOKEN

# Against Mode B (L7 HTTP on 18180 -> built-in HTTP upstream on 18181)
python $TESTER --start-http --proxy 127.0.0.1:18180 --upstream 127.0.0.1:18181 `
  --suite http,fuzz --count 25 `
  --metrics http://127.0.0.1:9090 --metrics-token $METRICS_TOKEN

# Against Mode C (L7 TLS 1.3 strict-PQC on 8443 -> built-in HTTP upstream on 8080)
python $TESTER --start-http --proxy 127.0.0.1:8443 --upstream 127.0.0.1:8080 `
  --suite pqc,fuzz --sni localhost --count 25 `
  --metrics http://127.0.0.1:9090 --metrics-token $METRICS_TOKEN
```

### 4.7 Healthcheck, API Queries, Terminal & Hot Reload (PowerShell)

*(Note: in Windows PowerShell 5.1, use `Invoke-RestMethod` instead of `curl`, which is an alias.)*

```powershell
$BUNDLE        = (Resolve-Path ".\customer\windows-x86_64").Path
$ADMIN_TOKEN   = (Get-Content -Raw "$env:TEMP\sxiaum-eval\admin.token").Trim()
$METRICS_TOKEN = (Get-Content -Raw "$env:TEMP\sxiaum-eval\metrics.token").Trim()

# Built-in readiness probe
& "$BUNDLE\pqc-proxy.exe" healthcheck --url http://127.0.0.1:9090/readyz

# Liveness / readiness JSON (unauthenticated)
Invoke-RestMethod http://127.0.0.1:9090/healthz
Invoke-RestMethod http://127.0.0.1:9090/readyz

# Prometheus metrics (dedicated read-only metrics token)
Invoke-RestMethod http://127.0.0.1:9090/metrics `
  -Headers @{ Authorization = "Bearer $METRICS_TOKEN" }

# Admin telemetry & CBOM (admin token)
Invoke-RestMethod http://127.0.0.1:9090/api/v1/telemetry `
  -Headers @{ Authorization = "Bearer $ADMIN_TOKEN" }
Invoke-RestMethod http://127.0.0.1:9090/api/v1/cbom `
  -Headers @{ Authorization = "Bearer $ADMIN_TOKEN" }

# Run an allowlisted terminal command via API
Invoke-RestMethod -Method Post http://127.0.0.1:9090/api/v1/terminal `
  -Headers @{ Authorization = "Bearer $ADMIN_TOKEN" } `
  -ContentType "application/json" `
  -Body '{"command":"status"}'

# Zero-downtime TLS or license reload
Invoke-RestMethod -Method Post http://127.0.0.1:9090/api/v1/tls/reload `
  -Headers @{ Authorization = "Bearer $ADMIN_TOKEN" }
Invoke-RestMethod -Method Post http://127.0.0.1:9090/api/v1/license/reload `
  -Headers @{ Authorization = "Bearer $ADMIN_TOKEN" }
```

*(If installed as a Windows Service with `--windows-service`: trigger hot reload with `sc.exe control sxiaum-edge-shield paramchange`.)*

---

## 5. Ready-to-Paste Commands — Linux (Bash)

Run from the directory containing `README.md` and `customer/`. All commands work on native Linux (`x86_64`, `glibc >= 2.34` — e.g. Ubuntu 22.04+, Debian 12+, RHEL 9+; not musl/Alpine) and WSL Ubuntu.

### 5.1 Set paths, ensure execute bit, copy pilot key (`0600`) & generate tokens

```bash
BUNDLE="$(pwd)/customer/linux-x86_64"
WORK="/tmp/sxiaum-eval"
STATE="$WORK/state"
LOGS="$WORK/logs"
mkdir -p "$STATE" "$LOGS"
chmod 0700 "$WORK" "$STATE" "$LOGS"

# Ensure executable bit if extracted without permissions
chmod +x "$BUNDLE/pqc-proxy"

# Copy pilot key to a POSIX filesystem with strict 0600 permissions (never edit customer/)
cp "$BUNDLE/pilot-server.key" "$WORK/pilot-server.key"
chmod 0600 "$WORK/pilot-server.key"

# Generate two separate least-privilege bearer tokens (owner-only 0400)
openssl rand -hex 32 | tr -d '\n' > "$WORK/admin.token"
openssl rand -hex 32 | tr -d '\n' > "$WORK/metrics.token"
chmod 0400 "$WORK/admin.token" "$WORK/metrics.token"
```

### 5.2 Verify bundle, check host ID, inspect license & export CBOM

```bash
# 1. Verify SHA256SUMS.txt + offline ML-DSA-65 signature
"$BUNDLE/pqc-proxy" verify-bundle \
  --manifest "$BUNDLE/SHA256SUMS.txt" \
  --sig "$BUNDLE/SHA256SUMS.txt.sxsig"

# 2. Print deterministic host fingerprint (for node-locked license issuance)
"$BUNDLE/pqc-proxy" host-id
"$BUNDLE/pqc-proxy" host-id --json

# 3. Validate license file (state stays outside the signed bundle!)
"$BUNDLE/pqc-proxy" license check \
  --license-file "$BUNDLE/edge-shield.sxlic" \
  --license-state-dir "$STATE"

# 4. Dry-run config validation & secret-redacted effective config
"$BUNDLE/pqc-proxy" \
  --mode l4 --listen 127.0.0.1:18080 --upstream 127.0.0.1:18081 \
  --license-file "$BUNDLE/edge-shield.sxlic" --license-state-dir "$STATE" \
  --check-config

"$BUNDLE/pqc-proxy" \
  --mode l4 --listen 127.0.0.1:18080 --upstream 127.0.0.1:18081 \
  --license-file "$BUNDLE/edge-shield.sxlic" --license-state-dir "$STATE" \
  --print-effective-config

# 5. Export CycloneDX 1.6 CBOM JSON (requires --license-file & --license-state-dir on commercial builds)
"$BUNDLE/pqc-proxy" --emit-cbom \
  --license-file "$BUNDLE/edge-shield.sxlic" \
  --license-state-dir "$STATE" > "$WORK/cbom.json"
```

### 5.3 Run Mode A — L4 Transparent TCP Proxy (zero certs needed)

```bash
"$BUNDLE/pqc-proxy" \
  --mode l4 \
  --listen 127.0.0.1:18080 \
  --upstream 127.0.0.1:18081 \
  --license-file "$BUNDLE/edge-shield.sxlic" \
  --license-state-dir "$STATE" \
  --metrics-listen 127.0.0.1:9090 \
  --metrics-interval-secs 0 \
  --admin-token-file "$WORK/admin.token" \
  --metrics-token-file "$WORK/metrics.token" \
  --audit-log-file "$LOGS/audit-l4.jsonl" \
  --log-file "$LOGS/proxy-l4.log" \
  --ui-enabled true
```

### 5.4 Run Mode B — L7 Plaintext HTTP/1.1 Evaluation (loopback only)

```bash
"$BUNDLE/pqc-proxy" \
  --mode l7 \
  --listen 127.0.0.1:18180 \
  --upstream 127.0.0.1:18181 \
  --allow-insecure-l7 \
  --upstream-tls false \
  --allow-insecure-upstream \
  --license-file "$BUNDLE/edge-shield.sxlic" \
  --license-state-dir "$STATE" \
  --metrics-listen 127.0.0.1:9090 \
  --metrics-interval-secs 0 \
  --admin-token-file "$WORK/admin.token" \
  --metrics-token-file "$WORK/metrics.token" \
  --audit-log-file "$LOGS/audit-http.jsonl" \
  --log-file "$LOGS/proxy-http.log" \
  --ui-enabled true
```

### 5.5 Run Mode C — L7 TLS 1.3 Strict-PQC (`0x11EC`) with Bundled Pilot Cert

```bash
"$BUNDLE/pqc-proxy" \
  --mode l7 \
  --listen 127.0.0.1:8443 \
  --upstream 127.0.0.1:8080 \
  --tls-cert "$BUNDLE/pilot-server.crt" \
  --tls-key "$WORK/pilot-server.key" \
  --upstream-tls false \
  --allow-insecure-upstream \
  --allowed-host localhost \
  --license-file "$BUNDLE/edge-shield.sxlic" \
  --license-state-dir "$STATE" \
  --metrics-listen 127.0.0.1:9090 \
  --metrics-interval-secs 0 \
  --admin-token-file "$WORK/admin.token" \
  --metrics-token-file "$WORK/metrics.token" \
  --audit-log-file "$LOGS/audit-tls.jsonl" \
  --log-file "$LOGS/proxy-tls.log" \
  --ui-enabled true
```

*(Production encrypted backend: remove `--upstream-tls false --allow-insecure-upstream` and pass `--upstream-tls true --upstream-tls-strict-pqc true --upstream-tls-ca /path/to/upstream-ca.pem --upstream-tls-sni backend.internal`.)*

### 5.6 Run `packet_tester.py` (in a second Bash terminal)

```bash
TESTER="./packet_tester.py"   # update path to where you placed packet_tester.py
METRICS_TOKEN="$(cat /tmp/sxiaum-eval/metrics.token)"

# Against Mode A (L4 on 18080 -> built-in echo upstream on 18081)
python3 "$TESTER" --start-echo --proxy 127.0.0.1:18080 --upstream 127.0.0.1:18081 \
  --suite l4,fuzz --count 40 --concurrency 8 \
  --metrics http://127.0.0.1:9090 --metrics-token "$METRICS_TOKEN"

# Against Mode B (L7 HTTP on 18180 -> built-in HTTP upstream on 18181)
python3 "$TESTER" --start-http --proxy 127.0.0.1:18180 --upstream 127.0.0.1:18181 \
  --suite http,fuzz --count 25 \
  --metrics http://127.0.0.1:9090 --metrics-token "$METRICS_TOKEN"

# Against Mode C (L7 TLS 1.3 strict-PQC on 8443 -> built-in HTTP upstream on 8080)
python3 "$TESTER" --start-http --proxy 127.0.0.1:8443 --upstream 127.0.0.1:8080 \
  --suite pqc,fuzz --sni localhost --count 25 \
  --metrics http://127.0.0.1:9090 --metrics-token "$METRICS_TOKEN"
```

### 5.7 Healthcheck, API Queries, Terminal, Hot Reload & OpenSSL 3.5 Check

```bash
BUNDLE="$(pwd)/customer/linux-x86_64"
ADMIN_TOKEN="$(cat /tmp/sxiaum-eval/admin.token)"
METRICS_TOKEN="$(cat /tmp/sxiaum-eval/metrics.token)"

# Built-in readiness probe
"$BUNDLE/pqc-proxy" healthcheck --url http://127.0.0.1:9090/readyz

# Liveness / readiness JSON (unauthenticated)
curl -fsS http://127.0.0.1:9090/healthz
curl -fsS http://127.0.0.1:9090/readyz

# Prometheus metrics (metrics token only)
curl -fsS -H "Authorization: Bearer $METRICS_TOKEN" http://127.0.0.1:9090/metrics | head -n 40

# Admin telemetry & CBOM (admin token)
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" http://127.0.0.1:9090/api/v1/telemetry
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" http://127.0.0.1:9090/api/v1/cbom

# Run an allowlisted terminal command via API
curl -fsS -X POST http://127.0.0.1:9090/api/v1/terminal \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"command":"status"}'

# Zero-downtime reload via API or SIGHUP
curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" http://127.0.0.1:9090/api/v1/tls/reload
curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" http://127.0.0.1:9090/api/v1/license/reload
kill -HUP "$(pidof pqc-proxy)"

# Optional: full interactive X25519MLKEM768 handshake (requires OpenSSL >= 3.5)
openssl s_client -connect 127.0.0.1:8443 -groups X25519MLKEM768 -tls1_3
```

---

## 6. Packet Tester (`packet_tester.py`) Reference

`packet_tester.py` uses **only the Python standard library** (zero third-party packages). It refuses non-loopback targets unless you explicitly pass `--allow-remote`.

| Suite / Command | What It Tests | Key Behavior |
| --- | --- | --- |
| `l4` | Binary TCP echo integrity & burst | Sends random payloads from `1 B` to `262,144 B` + concurrent burst (`--count`, `--concurrency`), checks SHA-256 byte-for-byte, reports `p50`/`p95`/`max` RTT and MiB/s |
| `pqc` | Real TLS 1.3 RFC 8446 wire probes | Offers `X25519MLKEM768` (`0x11EC`) expecting `HelloRetryRequest`/`ServerHello` for `0x11EC`; sends classical `X25519` (`0x001D`) expecting reject under default strict PQC (use `--allow-classical` for non-strict mode); sends deprecated draft `0x6399` expecting reject; runs full TLS 1.3 `GET` if local Python links OpenSSL ≥ 3.5 (otherwise reports `[SKIP]`) |
| `http` | L7 HTTP/1.1 & anti-smuggling | Verifies valid `GET` (`200 OK`) and verifies rejection of `CL+TE`, conflicting `Content-Length` (`2` vs `5`), bare `LF`, invalid HTTP version (`HTTP/9.9`), and missing `Host` |
| `fuzz` | Malformed & random packet resilience | Sends empty, zeroed, truncated TLS header, oversized TLS header claim, HTTP/2 preface, oversized header (`5 KB`), and random packets (`--count`) with periodic TCP RSTs, then verifies the proxy is still alive (and still echoes cleanly when `l4` is included) |
| `all` | Runs `l4,pqc,http,fuzz` | Use only against a listener compatible with each suite |
| `serve-echo` / `serve-http` | Standalone test upstreams | Run separately with `--bind 127.0.0.1:18081` (or pass `--start-echo` / `--start-http` to auto-start in-process) |

Additional useful flags: `--proxy`, `--upstream`, `--sni`, `--timeout`, `--metrics http://127.0.0.1:9090`, `--metrics-token <token>`, `--allow-remote`.

---

## 7. Control Console, API & Terminal Reference

### HTTP Endpoints (served on `--metrics-listen`)

| Endpoint | Method | Authentication | Purpose |
| --- | --- | --- | --- |
| `/` | `GET` | None | Compact JSON service summary & endpoint list |
| `/ui`, `/dashboard` | `GET` | None (HTML shell only) | Embedded minimalist operator console |
| `/healthz`, `/livez` | `GET` | None | Liveness probe (`200 OK`, includes `fips_validated: false`) |
| `/readyz` | `GET` | None | Readiness probe (`200 OK` when ready; `503` when draining or `LICENSE_INACTIVE`) |
| `/metrics` | `GET` | Metrics token (`--metrics-token-file`) | Prometheus scrape endpoint (least-privilege read-only) |
| `/api/v1/telemetry` | `GET` | Admin token (`--admin-token-file`) | Live JSON telemetry snapshot |
| `/api/v1/cbom`, `/cbom.json` | `GET` | Admin token | CycloneDX 1.6 CBOM JSON |
| `/api/v1/certs` | `GET` | Admin token | Active certificate metadata |
| `/api/v1/audit` | `GET` | Admin token | Tamper-evident audit records |
| `/api/v1/terminal` | `POST` | Admin token | Allowlisted operator terminal (`{"command":"..."}`) |
| `/api/v1/tls/reload` | `POST` | Admin token | Zero-downtime TLS & upstream credential reload |
| `/api/v1/license/reload` | `POST` | Admin token | Zero-downtime `.sxlic` license reload |

### Allowlisted Operator Terminal Commands

| Command | Action |
| --- | --- |
| `help` | List available commands |
| `clear` | Clear the terminal display |
| `status` | Proxy mode, readiness, active connections, and posture summary |
| `metrics` | Live counter/histogram summary |
| `cbom` | CycloneDX 1.6 CBOM summary and `0x11EC` posture |
| `certs` | Loaded TLS certificate details |
| `slab` | Pre-allocated buffer pool utilization |
| `upstream` | Upstream connection pool and failure counters |
| `audit [n]` | Show recent audit entries (optional count) |
| `verify-audit` | Verify audit log integrity chain |
| `license` | Current `.sxlic` license status summary |
| `reload-tls` | Trigger atomic hot reload of TLS credentials |

### License States

- `VALID`: Normal operation.
- `EXPIRING_SOON`: `≤ 14 days` remaining; traffic continues with warning alerts.
- `GRACE_PERIOD`: Up to `72 hours` past expiry; traffic continues with critical alerts (`pqc_proxy_license_grace == 1`).
- `EXPIRED` / `REVOKED` / `INVALID` (`LICENSE_INACTIVE` on `/readyz`): New proxy connections fail closed (`503` on `/readyz`, `pqc_proxy_license_valid == 0`).

---

## 8. Environment Variables & Key Options

| Variable | Equivalent Flag | Purpose |
| --- | --- | --- |
| `SXIAUM_LICENSE_FILE` | `--license-file` | Path to `.sxlic` license file |
| `SXIAUM_STATE_DIR` | `--license-state-dir` | Writable directory outside `customer/` for monotonic clock state |
| `SXIAUM_LOG_FILE` | `--log-file` | Runtime log file path (mode `0600` on Linux) |
| `PQC_ADMIN_TOKEN_FILE` | `--admin-token-file` | Bearer token file for `/api/v1/*` and terminal |
| `PQC_METRICS_TOKEN_FILE` | `--metrics-token-file` | Dedicated read-only bearer token file for `/metrics` |

Run `pqc-proxy --help` (or `pqc-proxy.exe --help`) for the full list of timeouts, rate limits, pooling, keystore, and service flags. If you omit `--admin-token-file`, the proxy provisions an ephemeral admin token file in a temporary directory and logs its path at startup; pinning your own token files is recommended for repeatable operations.

---

## 9. Verified Demo Test Summary (`TEST-RESULTS.txt`)

Recorded on `2026-12-30T08:02:51Z` against this exact rebuilt demo bundle (`SXE-20261230-3A46`) — full unedited output is in [`TEST-RESULTS.txt`](./TEST-RESULTS.txt).

| Check / Suite | Result | Verified Highlights |
| --- | --- | --- |
| Bundle Integrity (`verify-bundle`) | **PASS** | Windows (`5` files, `ML-DSA-65`) & Linux (`5` files, `ML-DSA-65`) |
| License Check (`license check`) | **PASS** | `state=VALID`, `tier=trial`, `max_nodes=1`, `max_connections=256` |
| Windows L4 + Fuzz + Metrics | **PASS** | `1 B`–`262,144 B` all `sha256=OK`; burst `40/40` (`concurrency=8`, `p50=11.15 ms`, `p95=22.94 ms`, `max=525.89 ms`, `0.61 MiB/s` echo RTT); `46/46` fuzz survived; post-fuzz echo `OK` (`14.47 ms`); `bytes_proxied: 0 -> 1180540`, `l4_splices_completed: 0 -> 52`, `RSS: 24.55 MiB` |
| Windows L7 HTTP + Hardening + Slowloris + Flood | **PASS** | `CL+TE` / `TE+CL` / duplicate identical CL / leading-zero CL / empty TE / `101` headers / abs-URI mismatch / bad `Host` / bad `CONNECT` / CRLF / null byte / bad chunk → `400`; oversized declared `CL` (`100 KB > 64 KB`) → **`413`**; `31/31` fuzz survived; **zero** `category="cryptography"` errors; Slowloris `40x`: legit `200`, reaped `40/40`; conn flood `300` vs `cap=256`: `active=256`, recovery `200`, `RSS: 25.31→28.91→28.96 MiB` |
| Control Plane Security Matrix | **PASS** | Auth separation `(401,401,401)`, `TRACE`/`DELETE` → `405`, cross-origin → `403`, `256 KB` body → `413`, plaintext `/tls/reload` → `409`, `/license/reload` → `200`, cross-scope lockout `adm6=429`, `/metrics` oracle blocked (`401×5`, `429×2`) |
| Windows L7 TLS 1.3 Strict-PQC (`0x11EC`) + Flood | **PASS** | `0x11EC` → `HelloRetryRequest cipher=0x1301 group=0x11ec`; `0x001D` & `0x6399` → `Alert 40`; `31/31` fuzz survived; `100/100` TLS flood rejected in `0.03 s`; post-flood `0x11EC` OK; live `/api/v1/tls/reload` → `200` |
| Chrome 159 Full `X25519MLKEM768` GET + `/ui` CDP | **PASS** | `TLS 1.3`, `AES_128_GCM`, `keyExchangeGroup=X25519MLKEM768`, `HTTP 200`, `SXIAUM_PQC_E2E_OK`; Windows `curl 8.23.0` (Schannel) rejected (`exit=35`); `/ui`: `0` CSP violations, `0` JS exceptions, `0` cookies/`localStorage`/`sessionStorage`, token unlock & `status` live |
| Linux WSL L7 TLS 1.3 Strict-PQC (`0x11EC`) + Hardening | **PASS** | `BUNDLE OK`, `0777` key rejected fail-closed, `--emit-cbom` with license OK, `0x11EC` `HelloRetryRequest`, `0x001D`/`0x6399` rejected, `21/21` fuzz survived, `PIE` / `Full RELRO` / `NX` / zero OpenSSL |
| Windows PE / CBOM / Tamper Checks | **PASS** | `HIGH_ENTROPY_VA`, `ASLR`, `DEP`, `CFG` (`Authenticode=NotSigned`); `--emit-cbom` (`no-lic exit=1`, `with-lic exit=0`, CycloneDX `1.6`, `48` components); `strict-pq-only` rejected ECDSA pilot cert; temp bundle extra/1-byte tamper rejected; `--print-effective-config` zero leaks |
| OpenSSL ≥ `3.5` CLI Full TLS 1.3 GET | **SKIP** | OpenSSL `3.5+` not installed on test host (Python OpenSSL `3.0.18` Windows / `3.0.13` WSL); end-to-end `0x11EC` GET verified via Chrome `159.0.8154.113` above |

---

## 10. Troubleshooting & Security Notes

- **Linux / WSL refuses `pilot-server.key`:** Files mounted from Windows drives (e.g. NTFS) often expose `0777` permissions. Copy `pilot-server.key` to a native POSIX directory (like `/tmp/sxiaum-eval/`) and run `chmod 0600`.
- **`verify-bundle` fails after running:** Make sure `--license-state-dir`, `--log-file`, `--audit-log-file`, `--cbom-out`, and token files all point **outside** `customer/<platform>/`.
- **`strict-pq-only` rejects `pilot-server.crt`:** Expected — the bundled pilot cert is ECDSA P-256. Omit `--sig-policy` (defaults to `strict-kx-only`) or pass `--sig-policy strict-kx-only` when testing with it; reserve `strict-pq-only` for pure ML-DSA certificates.
- **`packet_tester.py` skips full TLS GET:** Expected when Python links OpenSSL `< 3.5`. Wire-level `0x11EC` negotiation and `0x001D`/`0x6399` rejection probes still run in full; use OpenSSL ≥ `3.5` (`openssl s_client -groups X25519MLKEM768 -tls1_3`) for an interactive end-to-end TLS GET.
- **Host/SNI rejected:** This demo license permits `localhost` and `127.0.0.1` only. With mixed hostname + IP allowlists, TLS clients must send a matching SNI hostname — pass `--allowed-host localhost` and `--sni localhost`.
- **PowerShell `curl` errors & Windows `curl.exe` Schannel:** In Windows PowerShell 5.1, `curl` aliases `Invoke-WebRequest` — use the `Invoke-RestMethod` commands in [Section 4.7](#47-healthcheck-api-queries-terminal--hot-reload-powershell). In strict-PQC mode (`0x11EC`), Windows `curl.exe` (Schannel) fails with `SEC_E_ILLEGAL_MESSAGE` when Schannel does not offer `X25519MLKEM768` — use a `0x11EC`-capable client such as Chrome/Edge 131+ or OpenSSL ≥ `3.5`.
- **Security alert `SX-E101`–`SX-E108`:** Do not attempt to edit or repair binaries, `.sxlic`, `SHA256SUMS.txt`, `.sxsig`, or `.license_clock.json`. Verify NTP time sync and file integrity, and contact SXIAUM support with the alert code.
- **Host hardening reminders (from `LICENSE-INFO.txt`):** Disable core dumps / Windows Error Reporting (WER) crash dumps, enable full-disk and pagefile encryption on production keystore hosts, and restrict permissions on TLS private keys, `.sxlic`, and bearer token files.

---

## 11. User Data, Privacy & Zero-Telemetry Policy

This evaluation package (`pqc-proxy` v0.1.0, **offline-only** demo build) is designed to operate entirely within your own infrastructure with **zero user-data collection by SXIAUM**.

### 11.1 What Is NOT Collected, Used, or Sent
- **No traffic or personal data sent to SXIAUM or third parties:** Neither `pqc-proxy`, the embedded `/ui` console, nor `packet_tester.py` transmits, uploads, sells, rents, shares, or discloses your network payloads, HTTP headers/bodies, TLS certificates, private keys, bearer tokens, configuration files, logs, or end-user personal data to SXIAUM or any third party.
- **No telemetry, analytics, crash reporting, or "phone-home" calls:** This offline-only demo build contains no usage analytics, advertising trackers, crash-dump uploaders, remote logging agents, third-party SDKs, or background vendor check-ins (`Hybrid Online Lease: OFFLINE-ONLY`). *(Separate production tiers configured with an explicit online lease server perform pinned license check-ins only when contracted and disclosed in `LICENSE-INFO.txt`; this demo bundle has none configured.)*
- **No AI/ML training:** SXIAUM does not receive or use any Customer data, traffic, prompts, logs, or artifacts to train or fine-tune machine-learning or AI models.
- **No browser cookies, tracking, or external web assets:** The embedded `/ui` console loads no external fonts, scripts, CDNs, or stylesheets, sets no cookies (`document.cookie`), does not use `localStorage`, `sessionStorage`, or `indexedDB`, and communicates only with the same-origin `--metrics-listen` address you configured.

### 11.2 Exact Network Connections Made by This Build
- **Proxy data plane:** Connects only to the `--upstream` address you configure to forward your own traffic.
- **`healthcheck` subcommand:** Connects only to the `--url` endpoint you explicitly pass.
- **`packet_tester.py`:** Refuses non-loopback targets unless you explicitly pass `--allow-remote`; generates random synthetic payloads only and sends nothing to SXIAUM or third parties.
- **Zero other outbound network connections** are initiated by this offline-only build.

### 11.3 What Stays Strictly Local on Your Host
Because a proxy must handle traffic and operator diagnostics on the machine where you run it, the following items remain **solely under your control on your own host**:

| Item | Location | Notes |
| --- | --- | --- |
| Proxied traffic & payloads | In memory only (transient) | Forwarded directly to `--upstream`; not persisted by default |
| Operational logs | `--log-file` (optional) | Written locally if enabled; may include connection metadata such as peer IP, port, timestamp, and sanitized error messages |
| Audit log | `--audit-log-file` (optional) | Written locally in JSONL format if enabled; kept strictly on your host |
| License clock state | `--license-state-dir/.license_clock.json` | Local anti-rollback timestamp state only; contains no traffic or user content |
| CBOM / telemetry / metrics | `--cbom-out` or `--metrics-listen` | Local operational counters and cryptographic inventory only; not pushed externally |
| Ephemeral admin token | Temporary dir (only if `--admin-token-file` omitted) | Auto-generated locally for `--metrics-listen` authentication |

### 11.4 Role Boundary & Voluntary Support Disclosures
- **No Data-Processing Role for SXIAUM:** Because SXIAUM does not receive or access Customer traffic or end-user data during operation of this offline software, SXIAUM does not act as a data controller, processor, or sub-processor for traffic passing through your deployment. You remain solely responsible for data processed on your hosts and networks.
- **Voluntary Support Submissions:** If you choose to send logs, `host-id` output, configuration excerpts, or `SX-E1xx` alert reports to SXIAUM support by email or ticket, **redact all secrets, private keys, bearer tokens, hostnames, IP addresses, and any personal or confidential data** before sending.

---

## 12. Evaluation Terms, Legal Disclaimers & Agreement

> **Legal Notice:** This section summarizes key terms and risk boundaries for this evaluation package to support clarity alongside `customer/<platform>/LICENSE-INFO.txt`. It is **not legal advice**. Before production deployment or reliance on specific regulatory clauses, have qualified legal counsel review and execute a formal Master Software License Agreement (MSLA) / Terms of Use and, where applicable, jurisdiction-specific addenda.

### 12.1 Acceptance & Order of Precedence
By installing, copying, executing, verifying, or otherwise using `pqc-proxy`, `edge-shield.sxlic`, or the pilot files (`Software`), you ("Customer" / "Evaluator") accept the terms in `customer/<platform>/LICENSE-INFO.txt` and this section. If a separate written commercial agreement is signed between you and SXIAUM, **the signed agreement supersedes this summary** in the event of any conflict.

### 12.2 Evaluation Scope & Synthetic-Data Restriction
- **Limited, non-exclusive, non-transferable, revocable evaluation grant** solely for internal, non-production testing within the licensed validity window (`2026-12-30T07:55:30Z` to `2027-01-29T07:55:30Z`), allowed hosts (`localhost`, `127.0.0.1`), and connection quota (`256`).
- **Use synthetic or non-sensitive test data only.** Do **not** route live production traffic, real customer personal data, payment card data (PCI), protected health information (PHI), government IDs, financial credentials, or regulated/classified secrets through this self-signed, unsigned, 30-day demo build.

### 12.3 Prohibited Actions (Zero Tolerance)
Consistent with `customer/<platform>/LICENSE-INFO.txt`, you may not (and may not permit any person, script, tool, or automated/AI system to):
- Redistribute, copy, publish, upload, sell, lease, rent, lend, sublicense, or offer SaaS / managed-proxy / third-party hosting using the Software or `.sxlic` license without written SXIAUM authorization.
- Reverse engineer, decompile, disassemble, inspect memory/dumps, extract embedded artifacts, reconstruct source code, or submit the binary to automated or AI/LLM analysis or patching tools.
- Modify, patch, repack, strip, or attach debuggers/tracers to the running binary.
- Bypass, forge, replay, share, extend, or tamper with licenses, signatures, host/hostname bindings, expiry limits, revocation checks, system clocks, `.license_clock.json`, `SHA256SUMS.txt`, or `SHA256SUMS.txt.sxsig`.

### 12.4 Customer Legal, Privacy & Regulatory Responsibility
- **No Automatic Regulatory Certification:** Use of SXIAUM Edge Shield does **not** by itself certify or guarantee compliance with GDPR, CCPA/CPRA, India's DPDP Act, HIPAA, PCI DSS, SOC 2, ISO 27001, NIS2, or any industry-specific law or standard. `fips_validated` is `false` (not FIPS 140-3 CMVP validated).
- **Customer Obligations:** You are solely responsible for: (a) obtaining any legally required user notices or consents for traffic routed or logged on your infrastructure; (b) configuring log/audit retention, minimization, deletion, access controls, and encryption at rest; (c) maintaining accurate NTP sync, disabling core/WER crash dumps, enabling full-disk/pagefile encryption on keystore hosts, and protecting TLS keys and bearer tokens; and (d) complying with all applicable privacy, cybersecurity, telecommunications, lawful-interception, export-control, and sanctions laws.
- **Third-Party Responsibility:** You agree not to hold SXIAUM responsible for claims arising from your unlawful use, misuse of the pilot certificate in production, failure to follow security obligations, or handling of third-party personal data on your own hosts.

### 12.5 Tamper Detection, Suspension & Termination
- Any tampering, debugging, invalid/altered artifact, clock rollback, or unauthorized usage triggers fail-closed `SX-E101`–`SX-E108` alerts and halts/terminates processing.
- Upon expiry or any breach, your evaluation license terminates immediately; you must stop using the Software and securely delete temporary working files/copies as instructed by SXIAUM (retaining any required compliance records outside the Software).

### 12.6 Warranty Disclaimer, Limitation of Liability & Ownership
- **PROVIDED "AS IS":** Unless agreed otherwise in a signed written contract, the evaluation Software, pilot certificate, documentation, and `packet_tester.py` are provided **"AS IS" and "AS AVAILABLE"** without warranties of any kind (express, implied, or statutory), including merchantability, fitness for a particular purpose, non-infringement, uninterrupted/error-free operation, or suitability for production or life-critical environments.
- **Limitation of Liability:** To the maximum extent permitted by applicable law, **SXIAUM PRIVATE LIMITED** shall not be liable for any indirect, incidental, special, consequential, exemplary, or punitive damages, or for loss of profits, revenue, data, goodwill, or business interruption arising out of or related to this evaluation Software, even if advised of the possibility of such damages. Aggregate liability for a no-fee evaluation build is limited to the extent permitted by mandatory applicable law (or the amount actually paid for the evaluation license, if any, subject to your signed agreement).
- **Intellectual Property:** All rights, title, ownership, cryptographic verification keys, and watermarks remain the exclusive property of **SXIAUM PRIVATE LIMITED**. No ownership or patent license is transferred.
- **Indemnification & Governing Law:** Subject to any executed commercial contract, Customer is responsible for claims resulting from Customer's breach of these terms, unlawful traffic/data processing, or unauthorized deployment of this demo build. Unless a separate signed agreement states otherwise, these evaluation terms are governed by the laws of **India**, subject to the exclusive jurisdiction of the competent courts in **Karnataka, India**.
- **Severability:** If any provision is held unenforceable by a court of competent jurisdiction, the remaining provisions continue in full force.

### 12.7 Authorized Security Testing (Black-Box Pentest Scope & Safe Harbor)
To allow security researchers and DevOps teams to evaluate this demo safely without conflicting with Section 12.3:
- **In Scope (Authorized):** Good-faith **black-box** testing against your own isolated, local instance of `pqc-proxy` using **synthetic data only** — including TLS 1.3 / PQC (`0x11EC`) negotiation and downgrade checks, L4/L7 fuzzing and HTTP request-smuggling tests, `/ui` console & browser security testing, control-plane authentication/authorization/rate-limiting checks, CBOM/metrics endpoints, and configuration validation.
- **Out of Scope (Not Authorized):** Attacking third-party systems or live networks you do not own; denial-of-service against external infrastructure; redistributing, mirroring, or re-uploading the binaries or `.sxlic`; reverse engineering, decompiling, disassembling, patching, or attaching debuggers/tracers (anti-debug protections intentionally halt with `SX-E1xx`); submitting the binary to automated or AI/LLM analysis tools; or testing with real personal/regulated data.
- **Coordinated Disclosure & Reporting:** Email findings privately to **`praful@sxiaum.site`** with reproduction steps before any public disclosure. Redact unrelated secrets or personal data; do not exfiltrate or retain data beyond confirming the issue.
- **Good-Faith Safe Harbor:** **SXIAUM PRIVATE LIMITED** will not pursue legal action for accidental, good-faith boundary issues encountered while strictly following the in-scope rules above and promptly reporting findings privately to `praful@sxiaum.site`. All rights remain reserved outside that scope.

### 12.8 Contact, Security Reports & Renewals
- **Legal Entity:** **SXIAUM PRIVATE LIMITED** (Karnataka, India)
- **Security Reports, Renewals & Commercial Inquiries:** **`praful@sxiaum.site`**
- Contact `praful@sxiaum.site` for signed commercial agreements, node-locked production licenses, pure ML-DSA certificate guidance, renewals, or `SX-E1xx` security alerts.
