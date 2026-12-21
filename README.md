# ScopeScan Engine v3.3 — Low-Level Perimeter Telemetry, Multi-Feed Threat Intel & Interactive Labs

[![Verify](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Zero Core Dependencies](https://img.shields.io/badge/core-stdlib%20only-brightgreen)
![SSRF Protected](https://img.shields.io/badge/SSRF-pinned%20IP%20guard-brightgreen)
![CSP Locked](https://img.shields.io/badge/CSP-default--src%20'none'-brightgreen)

Live Production Portal: **[https://low-level-labs.org](https://low-level-labs.org)** • Engineered by **the 0utspoken**

A production-hardened **Web Perimeter Grader, Raw TLS/HTTP2/QUIC/TCP Wire Inspector, Multi-Feed Threat Intel Hub (CISA KEV + FIRST EPSS + NVD API 2.0), Adaptive Red Ops Console (`bash`/`zsh` & `fish`), Verified-Owner Config Auditor, 10-Stack Hardening Studio, and Standalone ASLR / KASLR / eBPF XDP Browser Labs** — built purely on Python 3.11+ standard library + SQLite WAL.

## Architecture & Capabilities

1. **100% Real Parallel Passive Audit (`1. Live Audit`):**
   - **SSRF & DNS-Rebinding Hardened:** Single-resolution public-routable IP validation blocking RFC1918, loopback, CGNAT, NAT64, and `169.254.169.254`, pinning outbound HTTP & TLS sockets directly to the validated IP while preserving `Host` + TLS SNI and following canonical same-root HTTPS redirects only.
   - **Low-Level Wire Inspector (`scopescan/wire.py`, `scopescan/wire_quic.py`):** Hand-crafted binary dissectors on raw sockets (`RFC 8446` TLS `ServerHello` up to 2048B with smart PQC `key_share` folding, interactive byte-span highlighting & downgrade sentinel check, canonical lowercase **JA4S**, Post-Quantum **X25519MLKEM768**, **QUIC/HTTP3 UDP Version Negotiation** + DNS `HTTPS` RR/SVCB + `ECHConfigList`, honest **Dual-Stack IPv4/IPv6** DNS vs reachability split, `RFC 9113` HTTP/2 `SETTINGS` frames, and Linux kernel `TCP_INFO` RTT/PMTU/MSS/WScale/BDP telemetry).
   - **Transparent A+–F Grading (0–100), Diff & Patch ROI:** Aligned with **OWASP Secure Headers (OSHP)**, **Mozilla TLS (Intermediate)**, and **RFC 7208 / 7489 / 8461 / 8659 / 9116**, with SVG Radial Gauge, grouped session history with `/diff/<id1>..<id2>`, and What-If Patch ROI simulation.
   - **10-Stack Diff-First Hardening Patch Kit:** Auto-generates production configs for **Nginx / OpenResty**, **Caddy**, **Apache httpd**, **Cloudflare**, **FastAPI**, **Express.js**, **Go net/http**, **DNS Zone**, **Systemd / Docker**, and **GitHub SARIF CI** — plus live SSE progress streaming (`/api/scan/stream`, `/api/v1/audit/stream`), `.md` Client Report, `/r/<scan_id>` permalinks, `/badge/<domain>.svg`, and **SARIF 2.1.0**.

2. **Verified-Owner Deep Config Audit (`2. Verified Deep Audit`):**
   - In public `--mode saas`, requires cryptographic proof via DNS TXT (`_scopescan.<domain>`) or HTTPS file (`/.well-known/scopescan-verify.txt`); in `--mode local`, also supports authorized `scope.txt` targets.
   - Runs **3-Canary SimHash Soft-404-calibrated** non-destructive probes (`--path-as-is`) for Nginx off-by-slash (`/static../.env`, `/assets../.env`), exposed dotfiles (`/.env`, `/.git/HEAD`), directory indexing, and `/server-status`.

3. **Multi-Feed Threat Intel & CWE-Aware Purple Hub (`3. Purple & CVE Hub`):**
   - **3-Feed Daily Auto-Sync (`scopescan/cve_db.py`, `scopescan/data/curated_cves.json`):** Merges official **CISA KEV**, streaming **FIRST EPSS** (`.csv.gz` with `api.first.org` fallback), and **NVD API 2.0 (`?hasKev`)** alongside 21 declarative, schema-validated web-edge CVE rules (NGINX, Apache httpd, Tomcat, PHP, OpenSSL, Next.js) in SQLite WAL.
   - **Feed & Dossier Security:** Host-allowlisted HTTPS redirects (`ALLOWED_FEED_HOSTS`), bounded gzip decompression (anti-zip-bomb), sanity thresholds before atomic commits, strict RFC hostname/character validation on `/api/cves/<CVE>/dossier` (blocking reflected shell/CRLF/Markdown injection), and **zero PoC execution** (sanitized external advisory links only).
   - **CWE-Aware Dossiers & Detection Engineering:** Click any CVE for a tailored dossier with CVSS v3.1 vector, EPSS probability/percentile, safe package/backport checks, and **CWE-specific** Sigma YAML, Suricata IDS, Cloudflare WAF, ModSecurity, and SOC log-hunting rules.

4. **Adaptive Red Ops Console (`4. Red Ops & Playbook`, `assets/red-ops.js`):**
   - **Multi-Layer Architecture Fingerprinter & Zero-FP Correlation:** Reconstructs edge/proxy/origin chains (`Cloudflare → Fastly/Varnish → GitHub Pages`, `Nginx/Apache/Caddy/Envoy/Vercel/Netlify`), targets `canonicalHost` (`final_host`), and synthesizes confidence-rated hypotheses with live CVSS v3.1 vectors and false-positive guards.
   - **Native `bash/zsh` & `fish` Shell Transpiler:** Toggle shell syntax across all commands and exports, validated against real `fish -n`.
   - **6-Tool Client-Side Operator Workbench:** `JWT Inspector`, `CSP Bypass Analyzer`, `SSRF Filter Matrix`, `Header & Cache Audit`, `CVSS v3.1 Calculator`, and `Finding Builder (.md)` + `Scope (.txt)` & `Engagement Pack (.md)` export.

5. **Standalone Interactive Low-Level Security Labs (`17` Missions, `Free Explore: ON`):**
   - **[ASLR Bypass Simulator](https://github.com/m4rba4s/ASLR-bypass-simulation)** (`/labs/aslr/`) — 5 userland BigInt virtual address exploitation challenges (`%n$p`, partial overwrite, heap spray, GOT+ROP).
   - **[Kernel Hunter: KASLR Adventures](https://github.com/m4rba4s/KASLR-advantures)** (`/labs/kaslr/`) — 6 Linux kernel KASLR bypass & mitigation challenges (`kallsyms`, `dmesg`, Prefetch timing, Spectre v1, eBPF verifier).
   - **eBPF Verifier & XDP Lab** (`/labs/ebpf/`, `assets/ebpf.html`, `assets/ebpf-engine.js`, `assets/ebpf-lab.js`) — 6 in-browser BigInt abstract-interpretation missions + Free Sandbox, CFG visualizer, per-instruction register deltas, `#code=` shareable links, `R0`–`R10` ABI & `tnum` tracking, ALU32/64 sub-register traps, and a Rust/XDP packet-filtering lab.

## Engineering Decisions (ADR) & Tradeoffs

- **Zero-Dependency Stdlib Wire Dissectors vs External Crypto/Network Libraries:** Implementing TLS `ServerHello`, HTTP/2 `SETTINGS`, QUIC UDP, and Linux `TCP_INFO` parsing purely on Python stdlib eliminates transitive dependency CVEs and enables single-resolve IP pinning with exact hex-offset spans. *Known limit:* IPv6 reachability depends on host egress (reported transparently as `DNS AAAA advertised / scanner host IPv4-only` when running over an IPv4 VPN).
- **Metadata-Only Multi-Feed Threat Intel vs Auto-PoC Execution:** Fetching or running community PoCs/YAML templates on a public perimeter scanner creates severe RCE and abuse risks. ScopeScan enriches KEV with EPSS + NVD metadata + CWE-aligned defensive detection artifacts and safe white-box verification commands instead.
- **Strict SHA-256 CSP & Pure DOM Construction:** Forbidding `'unsafe-inline'`, `innerHTML`, inline styles, and inline event handlers across all bundles eliminates XSS sinks even when displaying untrusted remote headers or upstream CVE descriptions.

## Reproducible Benchmarks & Quality Gate

Measured on Fedora Linux (x86_64, Python 3 stdlib bounded WSGI + SQLite WAL, `24` concurrent TCP workers):

| Gate / Benchmark | Command | Verified Result |
| --- | --- | --- |
| **Stdlib-Only AST Guard** | `python3 scripts/check_stdlib_only.py` | `OK` — 15 runtime files, 0 third-party deps |
| **Strict SHA-256 CSP Guard** | `python3 scripts/verify_csp.py` | `OK` — `index.html` & `assets/ebpf.html`, zero `'unsafe-inline'` |
| **Frontend DOM Safety Guard** | `python3 scripts/verify_frontend_safety.py` | `OK` — 0 `innerHTML`, 0 inline `style=`, 0 `eval()` across 5 files |
| **Unit, Integration & Shell Gate** | `python3 -W error::ResourceWarning -m unittest -v test_workbench.py` | **43/43 OK** (~8.9s) + real `fish -n` parser validation |
| **1,000-Req Concurrent TCP Stress** | `python3 stress_test.py` | **1000/1000 HTTP 200**, **917–960 RPS**, `p50 18.7ms`, `p95 60.7ms`, `p99 72.7ms`; rate-limit `30×200 / 30×429`; fuzz `60×400 / 30×404 / 15×405 / 15×403`; `sqlite_integrity: ok` |
| **Live 3-Feed Intel Sync** | `python3 server.py --sync-cves` | **1,872/1,872 CVEs** (100% EPSS + CVSS) in **5.89s**, **146.1 MiB** peak RSS (`< 256 MiB` cgroup limit) |
| **Systemd Sandbox Exposure** | `systemd-analyze security scopescan-cve-sync.service` | **`1.2 OK`** (`scopescan.service`: **`1.4 OK`**) |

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

# Sync CISA KEV + FIRST EPSS + NVD API 2.0 into SQLite catalog
python3 server.py --sync-cves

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
