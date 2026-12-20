# ScopeScan Pro Red Team & AppSec Operator Guide

Pragmatic reference for senior pentesters, AppSec engineers, and red-team operators using **ScopeScan Engine v3.0** as a fast perimeter triage, wire-fingerprinting, and CI-scriptable reconnaissance workbench.

---

## 1. Architecture & Safety Guarantees

- **Single-Resolve IP Pinning (`scopescan/net.py`):** Every target is resolved once; all resolved A/AAAA addresses are checked against private, loopback, CGNAT (`100.64.0.0/10`), link-local/metadata (`169.254.0.0/16`), NAT64 (`64:ff9b::/96`), ULA, reserved, multicast, and `optout.txt` ranges. Sockets connect directly to the pinned IP with explicit `Host` header and TLS SNI (`server_hostname`).
- **Canonical Redirect Hygiene:** Follows up to 4 same-root `HTTPS` redirects only, re-validating and pinning each hop; HTTPS → HTTP downgrades and cross-root redirects are halted and surfaced in the report.
- **Zero Secret Leakage:** `sanitize_evidence()` strips control chars, redacts `Authorization`/`Proxy-Authorization`/`Cookie` headers and query secrets (`token=`, `key=`, `sig=`, `secret=`), and caps output to 512 chars. `weak_cookies` records cookie **names** only.
- **Decompression Bomb Guard:** Streaming `zlib.decompressobj` capped at `512 KiB` decoded output (`body_truncated: true` if exceeded).

---

## 2. Wire-Level Fingerprinting & Origin-Bypass Triage

### 2.1 TLS `ServerHello`, JA4S & Post-Quantum Key Shares
- Use the **Interactive Hex Dissector** in Tab 1 to inspect exact wire offsets (`0x002b supported_versions`, `0x0033 key_share`, `cipher_suite`, `Session ID`, `Server Random`).
- **JA4S (`t<ver><ext_cnt><alpn>_<cipher>_<sha256_12>`):** Lowercase FoxIO format with RFC 8701 GREASE extensions (`0x?a?a`) stripped prior to counting and hashing. Useful for clustering origin servers across disparate hostnames and validating whether an IP is truly Cloudflare vs a direct origin.
- **PQC Readiness:** Distinguishes `X25519MLKEM768` (`0x11ec`), `SecP256r1MLKEM768` (`0x11eb`), `SecP384r1MLKEM1024` (`0x11ed`), and legacy `X25519Kyber768Draft00` (`0x6399`).
- **Downgrade Sentinel (RFC 8446 §4.1.3):** Flags `DOWNGRD\x01` / `DOWNGRD\x00` in the trailing 8 bytes of `ServerHello.Random` when a server negotiates below TLS 1.3.

### 2.2 Dual-Stack Perimeter Drift (IPv4 vs IPv6 Origin Leaks)
Organizations often proxy `A` records through Cloudflare/Akamai/Fastly while accidentally leaving an unproxied `AAAA` record pointing straight to origin:

```bash
HOST="target.example"
dig +short A "$HOST"
dig +short AAAA "$HOST"
curl -sI --resolve "${HOST}:443:<v4_ip>" "https://${HOST}/" | grep -iE 'http/|server:|cf-ray|strict-transport|content-security'
curl -sI --resolve "${HOST}:443:<v6_ip>" "https://${HOST}/" | grep -iE 'http/|server:|cf-ray|strict-transport|content-security'
```
ScopeScan flags this automatically as `dual-stack-drift` (`origin_leak: true` when IPv4 is behind a detected CDN and IPv6 is not).

### 2.3 QUIC / HTTP/3 & DNS `HTTPS` RR (ECH)
```bash
dig +short HTTPS "$HOST"
# Test HTTP/3 reachability when curl is built with HTTP/3 support:
curl -sI --http3-only --max-time 4 "https://${HOST}/"
```
ScopeScan's `wire_quic.py` sends a raw 1200-byte RFC 9000 §14.1 Long Header datagram with GREASE version `0x1a2a3a4a` on UDP/443 and parses the server's `Version Negotiation` response directly via `memoryview` + `struct.unpack_from`.

---

## 3. Proxy Normalization & Edge Boundary Matrix (Authorized Targets Only)

| Check | Non-Destructive Probe | Expected Hardened Posture |
| --- | --- | --- |
| Nginx `alias` off-by-slash (`CWE-22`) | `curl -i --path-as-is https://target/static../.env` | `HTTP 403/404`, no `KEY=VALUE` body |
| Git metadata exposure (`CWE-538`) | `curl -i --path-as-is https://target/.git/HEAD` | `HTTP 403/404`, no `ref: refs/heads/` |
| Untrusted host forwarding | `curl -sI -H "X-Forwarded-Host: untrusted.invalid" https://target/` | Host ignored; no reflected `Location:` |
| Path-override header bypass | `curl -s -o /dev/null -w "%{http_code}\n" -H "X-Original-URL: /admin" https://target/robots.txt` | Same status as `/robots.txt` (ignored) |
| Upload script execution (`CWE-434`) | `curl -sI https://target/uploads/healthcheck.php` | `403/404` or `nosniff` static bytes |
| Safe HTTP verbs | `for m in GET HEAD OPTIONS TRACE; do curl -s -o /dev/null -w "$m=%{http_code}\n" -X $m https://target/admin/; done` | `TRACE` disabled (`405`/`403`), admin gated |
| Soft-404 calibrated fuzzing | `ffuf -u https://target/FUZZ -w wordlist.txt -mc 200,204,301,302,401,403 -ac -rate 20` | Minimal noise; zero exposed backups |

> **RoE Warning:** Never test `PUT`/`DELETE` against production endpoints without explicit written permission — only `GET`/`HEAD`/`OPTIONS`/`TRACE` are safe read-only checks.

---

## 4. Pragmatic CVE Triage (Avoiding Banner Embarrassment)

- Banners like `Apache/2.4.52 (Ubuntu)` or `nginx/1.18.0 (Ubuntu)` carry distro security backports. ScopeScan drops fit confidence and adds a **Backport Check** badge instead of claiming confirmed RCE.
- Always click into the **CVE Dossier** to grab distro-specific verification commands (`dpkg-query -W`, `rpm -q --changelog`, `nginx -V`, `openssl version -a`).
- Optional modules (`ngx_http_mp4_module`, `resolver`, `mod_cgi`) are marked **Conditional** — confirm the directive is actually loaded via `nginx -T` / `apachectl -M` before reporting.

---

## 5. Scriptable API v1 & Live SSE Integration

```bash
# Synchronous passive audit (Singleflight-coalesced, SQLite rate-limited)
curl -fsSL -X POST "https://low-level-labs.org/api/v1/audit" \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com","modules":["headers","tls","dns","hygiene","wire"]}' \
  | jq '{target, grade, security_score, ja4s: .details.wire.tls_wire.ja4s, quic: .details.wire.quic.ok, dual_stack: .details.wire.dual_stack.status}'

# Live Server-Sent Events (SSE) phase stream
curl -N "https://low-level-labs.org/api/v1/audit/stream?domain=example.com&modules=headers,tls,dns,wire"

# Export SARIF 2.1.0 for GitHub Code Scanning
SCAN_ID="<scan_id>"
curl -fsSL "https://low-level-labs.org/api/scans/${SCAN_ID}/sarif" -o scopescan.sarif
```

## 6. Verified-Owner Deep Audit (Level 2)

1. `POST /api/v1/verify/start` `{"domain":"owned.example"}` -> returns challenge token.
2. Publish `TXT _scopescan.owned.example` or `https://owned.example/.well-known/scopescan-verify.txt`.
3. `POST /api/v1/verify/complete` `{"domain":"owned.example"}` -> marks owner verified.
4. `POST /api/v1/deep-audit` `{"domain":"owned.example"}` -> executes 3-Canary SimHash Soft-404 calibrated probes (`/static../.env`, `/assets../.env`, `/.env`, `/.git/HEAD`, `/static/`, `/server-status`). Level 2 results are **never** exposed on public `/r/<token>` permalinks.
