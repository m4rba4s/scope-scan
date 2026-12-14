# ScopeScan Engine v2.0 — Real-Time Web Perimeter & Hardening SaaS

[![Verify](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Zero Core Dependencies](https://img.shields.io/badge/core-stdlib%20only-brightgreen)
![SSRF Protected](https://img.shields.io/badge/SSRF-pinned%20IP%20guard-brightgreen)
![CSP Locked](https://img.shields.io/badge/CSP-default--src%20'none'-brightgreen)

A production-ready, hostable **Web Perimeter Security Grader, Verified-Owner Config Auditor, and Multi-Stack Hardening SaaS** — built on Python 3.11+ standard library + SQLite WAL + Gunicorn/Caddy for effortless VPS + Cloudflare deployment.

## Architecture & Real Capabilities

1. **100% Real Parallel Passive Audit (`1. Live Audit`):**
   - **SSRF & DNS-Rebinding Immune:** Resolves the target once, validates every IP is strictly globally routable (blocking RFC1918, loopback, CGNAT, and `169.254.169.254` metadata), and pins outbound HTTP/TLS sockets directly to the validated IP while preserving `Host` + TLS SNI.
   - **Transparent A+–F Grading (0–100):** Itemized deductions aligned with **OWASP Secure Headers Project (2025/2026)**, **MDN HTTP Observatory**, **Mozilla Server Side TLS (Intermediate)**, and **RFC 7208 / 7489 / 8461 / 8659 / 9116**.
   - **Checks:** HSTS strength (`max-age`), CSP quality (`unsafe-inline`/`unsafe-eval`/wildcard), `COOP`/`CORP`, clickjacking, `nosniff`, `Set-Cookie` flags, passive CORS reflection with credentials, TLS protocol & AEAD/PFS cipher suite, cert expiry & SANs, `SPF`/`DMARC` enforcement, `CAA`, `MTA-STS`, `robots.txt`, and RFC 9116 `security.txt` expiry.
   - **6-Stack Auto-Generated Patch Kit:** Generates tailored production remediation for **Nginx / OpenResty**, **Caddy**, **Apache httpd**, **Cloudflare (Transform Rules / Workers)**, **FastAPI**, and **DNS Zones**.
   - **SaaS Features:** Persistent SQLite WAL store, shareable **permalinks (`/r/<scan_id>`)**, **Domain Score History** with before/after diff tracking, dynamic **SVG grade badges (`/badge/<domain>.svg`)**, and **SARIF 2.1.0** export for GitHub Code Scanning.

2. **Verified-Owner Deep Config Audit (`2. Verified Deep Audit`):**
   - Cryptographic proof of ownership via DNS TXT (`_scopescan.<domain>`) or HTTPS file (`/.well-known/scopescan-verify.txt`).
   - Unlocks **real, Soft-404-calibrated non-destructive probes** (`--path-as-is` raw URI delivery) for Nginx off-by-slash (`/static../.env`, `/assets../.env`), exposed dotfiles (`/.env`, `/.git/HEAD`), directory indexing, and `/server-status` — never echoing leaked secret values.

3. **Operator Playbook, Junior Field Guide & Isolated Demo Simulator:**
   - **3. Red Playbook:** Adaptive 6-phase PTES/OWASP WSTG verification snippets + persistent notes + Markdown export.
   - **4. Junior Red Guide:** Step-by-step zero-to-ready authorized assessment walkthrough (Steps 0–6) with progress checklist and glossary.
   - **5. Simulator [DEMO]:** Explicitly isolated offline client presentation sandbox (zero packets sent).

## Quick Start (Local — Zero `pip install`)

```bash
# Public SaaS mode locally (default)
python3 server.py --port 8088

# Or strict local scope.txt allowlist mode
python3 server.py --mode local --port 8088
```

Open `http://127.0.0.1:8088/`.

## Production Deployment (VPS + Cloudflare + Docker)

See the complete step-by-step runbook in [`deploy/DEPLOY_VPS_CLOUDFLARE.md`](deploy/DEPLOY_VPS_CLOUDFLARE.md):

```bash
cp .env.example .env
# Set SCOPESCAN_DOMAIN and SCOPESCAN_PUBLIC_BASE_URL in .env
docker compose -f docker-compose.prod.yml up -d --build
```

## Verification

```bash
python3 -m unittest discover -s . -p 'test_*.py' -v
```
