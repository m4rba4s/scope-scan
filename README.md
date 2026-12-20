# ScopeScan Engine v3.0 — Purple Team Perimeter, QUIC/Wire Telemetry & Low-Level Labs

[![Verify](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Zero Core Dependencies](https://img.shields.io/badge/core-stdlib%20only-brightgreen)
![SSRF Protected](https://img.shields.io/badge/SSRF-pinned%20IP%20guard-brightgreen)
![CSP Locked](https://img.shields.io/badge/CSP-default--src%20'none'-brightgreen)

Live Production Portal: **[https://low-level-labs.org](https://low-level-labs.org)** • Engineered by **the 0utspoken**

A production-hardened **Purple Team Perimeter Grader, Raw TLS/HTTP2/TCP Wire Inspector, CISA KEV CVE Intelligence Portal, Verified-Owner Config Auditor, 10-Stack Hardening Studio, and Integrated ASLR/KASLR/eBPF XDP Browser Labs** — built purely on Python 3.11+ standard library + SQLite WAL.

## Architecture & Capabilities

1. **100% Real Parallel Passive Audit (`1. Live Audit`):**
   - **SSRF & DNS-Rebinding Hardened:** Single-resolution public-routable IP validation blocking RFC1918, loopback, CGNAT, NAT64, and `169.254.169.254`, pinning outbound HTTP & TLS sockets directly to the validated IP while preserving `Host` + TLS SNI and following canonical same-root HTTPS redirects only.
   - **Low-Level Wire Inspector (`scopescan/wire.py`, `scopescan/wire_quic.py`):** Hand-crafted binary dissectors on raw sockets (`RFC 8446` TLS `ServerHello` with interactive byte-span highlighting & downgrade sentinel check, canonical lowercase **JA4S**, Post-Quantum **X25519MLKEM768**, **QUIC/HTTP3 UDP Version Negotiation** + DNS `HTTPS` RR/ECH, **Dual-Stack IPv4/IPv6 drift**, `RFC 9113` HTTP/2 `SETTINGS` frames, and Linux kernel `TCP_INFO` RTT/PMTU/MSS/WScale/BDP telemetry).
   - **Transparent A+–F Grading (0–100) & Interactive What-If Patch ROI:** Aligned with **OWASP Secure Headers (OSHP)**, **Mozilla TLS (Intermediate)**, and **RFC 7208 / 7489 / 8461 / 8659 / 9116**, rendered with an animated SVG Radial Score Gauge and multi-run Regression Sparkline.
   - **Pragmatic CVE & CISA KEV Matching + Clickable Dossiers:** Fingerprints stack, distro backports (`Ubuntu`, `Debian`, `RHEL`, `Windows`), passive cookies, and HTML markers, scoring CVEs (`0–100%` Fit) and generating copyable Markdown runbooks + Sigma/Suricata/WAF rules.
   - **10-Stack Diff-First Hardening Patch Kit:** Auto-generates production configs for **Nginx / OpenResty**, **Caddy**, **Apache httpd**, **Cloudflare**, **FastAPI**, **Express.js**, **Go net/http**, **DNS Zone**, **Systemd / Docker**, and **GitHub SARIF CI** — marking already-verified headers as `[ALREADY APPLIED - VERIFIED]` — plus live SSE progress streaming (`/api/scan/stream`, `/api/v1/audit/stream`), `.md` Client Report, `/r/<scan_id>` permalinks, `/badge/<domain>.svg`, and **SARIF 2.1.0**.

2. **Verified-Owner Deep Config Audit (`2. Verified Deep Audit`):**
   - In public `--mode saas`, requires cryptographic proof via DNS TXT (`_scopescan.<domain>`) or HTTPS file (`/.well-known/scopescan-verify.txt`); in `--mode local`, also supports authorized `scope.txt` targets.
   - Runs **3-Canary SimHash Soft-404-calibrated** non-destructive probes (`--path-as-is`) for Nginx off-by-slash (`/static../.env`, `/assets../.env`), exposed dotfiles (`/.env`, `/.git/HEAD`), directory indexing, and `/server-status`.

3. **Purple & CVE Hub, Red Playbook, Junior Guide & Isolated Client Simulator:**
   - **3. Purple & CVE Hub:** CISA KEV JSON feed + curated web-stack rules cached in local SQLite WAL (auto-synced daily via systemd timer with graceful cached fallback if CISA is unreachable; manual `POST /api/cves/sync` locked to `--mode local`) + Sigma YAML / Suricata / Cloudflare WAF / ModSecurity / SOC Log Hunting generator + MITRE ATT&CK matrix.
   - **4. Red Ops & Playbook (`assets/red-ops.js`):** Target-correlated **Attack-Path Synthesizer** (also previewed directly inside Tab 1 `Live Audit`), 10-phase checkable PTES/WSTG/API/Cloud playbook with OPSEC noise ratings + Blue/SOC detection mirrors + CLI/Scanner toggles, and an **offline client-side Toolkit** (`JWT Inspector`, `CSP Bypass Analyzer`, `SSRF Filter Matrix`, `Finding Builder .md`).
   - **5. Junior Red Guide & 6. Simulator [DEMO]:** Step-by-step authorized walkthrough and an explicitly isolated client presentation sandbox.

4. **Integrated Low-Level Security Labs (`17` Total Missions):**
   - **[ASLR Bypass Simulator](https://github.com/m4rba4s/ASLR-bypass-simulation)** (`/labs/aslr/`) — 5 userland BigInt virtual address exploitation challenges (`%n$p`, partial overwrite, heap spray, GOT+ROP).
   - **[Kernel Hunter: KASLR Adventures](https://github.com/m4rba4s/KASLR-advantures)** (`/labs/kaslr/`) — 6 Linux kernel KASLR bypass & mitigation challenges (`kallsyms`, `dmesg`, Prefetch timing, Spectre v1, eBPF verifier).
   - **eBPF Verifier & XDP Lab** (`Tab 7` / `#ebpf`, `/assets/ebpf-engine.js`, `/assets/ebpf-lab.js`) — 6 in-browser BigInt abstract-interpretation missions covering `R0`–`R10` ABI discipline, `data`/`data_end` packet proofs, signed vs unsigned bounds, the **ALU32/ALU64 sub-register trap**, helper-call clobbering + `PTR_TO_MAP_VALUE_OR_NULL` null checks, and a verified L2/L3/L4 XDP DNS/NTP amplification filter tested against live byte-array packets.
   - Live same-origin progress sync (`Labs • X/17`) shown directly inside the ScopeScan portal.

## Hardening Highlights
- Strict SHA-256 hash-locked `script-src` & `style-src` CSP (**zero `'unsafe-inline'`, zero `style-src-attr`, zero `innerHTML`, zero inline `style=`**), decompression bomb guard (`zlib` 512 KiB cap), `sanitize_evidence()`, in-memory Singleflight coalescing, bounded thread-pool HTTP server (`503` shedding), `HSTS preload`, `X-Frame-Options: DENY`, `COOP/CORP`, RFC 9116 `/.well-known/security.txt`, `/abuse` opt-out policy, `.gov`/`.mil` & `optout.txt` blocklists.
- 128-bit unguessable `/r/<token>` capability URLs (`X-Robots-Tag: noindex, nofollow`, passive reports only — Level 2 active audits with structured request/response/baseline evidence are never published on `/r/`).
- Admin/local-only routes (`/api/reports`, `/api/cves/sync`, `/api/scope/add`) return `403 Forbidden` in public `--mode saas`.
- Isolated host runtime under unprivileged `scopescan` user (`/opt/scopescan` read-only + `/var/lib/scopescan` DB), `ProtectHome=yes`, strict systemd syscall/IP/cgroup sandbox (`systemd-analyze security` `1.2 OK`), SQLite cross-worker rate limits, and Nginx `limit_req` + HTTP method filtering (`405`).

## Role-Based Documentation & Field Guides

| Audience | Guide | Focus |
| --- | --- | --- |
| **Junior Red / Analysts** | [docs/JUNIOR_FIELD_GUIDE.md](docs/JUNIOR_FIELD_GUIDE.md) | RoE, realistic severity grading, Soft-404 traps, wire telemetry basics, clean reporting, lab path |
| **Senior Red / AppSec** | [docs/RED_TEAM_GUIDE.md](docs/RED_TEAM_GUIDE.md) | JA4S/PQC/QUIC/ECH fingerprinting, IPv4/IPv6 origin leaks, proxy normalization, Level 2 Verified Audit, API v1 / SSE |
| **Blue Team / SOC / DevSecOps** | [docs/BLUE_TEAM_GUIDE.md](docs/BLUE_TEAM_GUIDE.md) | Nginx `add_header` pitfalls, Cloudflare Tunnel + Fail2ban real-IP defense, Sigma/Suricata/WAF tuning, backports, SARIF CI gates |
| **Contributors / Architecture** | [AGENTS.md](AGENTS.md) | Engineering invariants (I1–I12), module boundaries, wire & scoring contracts |

## Quick Start (Local — Zero `pip install`)

```bash
# Public SaaS mode locally (default)
python3 server.py --port 8088

# Or strict local scope.txt allowlist mode
python3 server.py --mode local --port 8088
```

Open `http://127.0.0.1:8088/`.

## API v1 & Live SSE Quick Examples

```bash
# Synchronous passive audit
curl -fsSL -X POST "https://low-level-labs.org/api/v1/audit" \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com","modules":["headers","tls","dns","hygiene","wire"]}' | jq '{target,grade,security_score}'

# Live Server-Sent Events (SSE) phase stream
curl -N "https://low-level-labs.org/api/v1/audit/stream?domain=example.com"
```

## Production Deployment (Docker)

```bash
cp .env.example .env
# Set SCOPESCAN_DOMAIN and SCOPESCAN_PUBLIC_BASE_URL in .env
docker compose -f docker-compose.prod.yml up -d --build
```

## Verification & Stress Test

```bash
python3 -W default -m unittest discover -s . -p 'test_*.py' -v
python3 stress_test.py
```
