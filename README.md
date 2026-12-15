# ScopeScan Engine v2.3 — Enterprise Purple Team & CVE Intelligence Portal

[![Verify](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Zero Core Dependencies](https://img.shields.io/badge/core-stdlib%20only-brightgreen)
![SSRF Protected](https://img.shields.io/badge/SSRF-pinned%20IP%20guard-brightgreen)
![CSP Locked](https://img.shields.io/badge/CSP-default--src%20'none'-brightgreen)

A production-ready, hostable **Purple Team Perimeter Grader, Pragmatic CVE/CISA KEV Intelligence Portal with Clickable Runbook Dossiers, Verified-Owner Config Auditor, and 10-Stack Hardening Studio** — built on Python 3.11+ standard library + SQLite WAL + Gunicorn/Caddy for VPS + Cloudflare deployment.

## Architecture & Real Capabilities

1. **100% Real Parallel Passive Audit (`1. Live Audit`):**
   - **SSRF & DNS-Rebinding Immune:** Resolves targets once, validates every IP is strictly globally routable (blocking RFC1918, loopback, CGNAT, NAT64, and `169.254.169.254`), and pins outbound HTTP/TLS sockets directly to the validated IP while preserving `Host` + TLS SNI.
   - **Transparent A+–F Grading (0–100):** Aligned with **OWASP OSHP 2025/2026**, **MDN HTTP Observatory**, **Mozilla Server Side TLS (Intermediate)**, and **RFC 7208 / 7489 / 8461 / 8659 / 9116**.
   - **Pragmatic Adaptive CVE & CISA KEV Matching:** Fingerprints stack, OS/distro hints (`Ubuntu`, `Debian`, `RHEL`, `Windows`), passive session cookies, and lightweight HTML markers, then scores matching CVEs (`0–100%` Fit) while accounting for distro security backports, optional modules (`ngx_http_mp4_module`, `mod_proxy`, `mod_http2`), exact affected versions, OS constraints, and upstream CDN mitigation.
   - **Interactive Clickable CVE Dossiers (`GET /api/cves/<cve_id>/dossier`):** Click any CVE in Tab 1 or Tab 3 to inspect root-cause mechanics, step-by-step non-destructive verification commands, step-by-step remediation + rollback snippets, and tailored Sigma / Suricata / WAF / SOC log-hunting detections (with Markdown runbook export).
   - **10-Stack Tailored Hardening Patch Kit:** Auto-generates production patches for **Nginx / OpenResty**, **Caddy**, **Apache httpd**, **Cloudflare**, **FastAPI**, **Express.js**, **Go net/http**, **DNS Zone**, **Systemd / Docker**, and **GitHub CI SARIF Gate**.
   - **SaaS Features:** Shareable permalinks (`/r/<scan_id>`), Domain Score History, dynamic SVG badges (`/badge/<domain>.svg`), and **SARIF 2.1.0** export (including `version-match` CVEs).

2. **Verified-Owner Deep Config Audit (`2. Verified Deep Audit`):**
   - In public `--mode saas`, requires cryptographic proof of ownership via DNS TXT (`_scopescan.<domain>`) or HTTPS file (`/.well-known/scopescan-verify.txt`); in `--mode local`, also supports explicitly authorized `scope.txt` targets.
   - Unlocks **real, Soft-404-calibrated non-destructive probes** (`--path-as-is` raw URI delivery) for Nginx off-by-slash (`/static../.env`, `/assets../.env`), exposed dotfiles (`/.env`, `/.git/HEAD`), directory indexing, and `/server-status`.

3. **Enterprise Purple Team & Updatable CVE Hub (`3. Purple & CVE Hub`):**
   - **Updatable CVE & CISA KEV Catalog:** Seeded baseline + one-click or cron-driven live sync from the official CISA Known Exploited Vulnerabilities JSON feed (`python3 server.py --sync-cves` or `POST /api/cves/sync`).
   - **Detection Engineering Studio:** Generates target-specific **Sigma YAML**, **Suricata IDS**, **Cloudflare WAF**, **ModSecurity CRS**, **SOC Log Hunting**, **GitHub SARIF CI**, and an interactive **MITRE ATT&CK Coverage Matrix**.

4. **Red Playbook, Junior Red Guide & Isolated Demo Simulator:**
   - **4. Red Playbook:** Adaptive 6-phase PTES/OWASP WSTG verification snippets + persistent notes + Markdown export.
   - **5. Junior Red Guide:** Step-by-step zero-to-ready authorized assessment walkthrough (Steps 0–6) with progress checklist and glossary.
   - **6. Simulator [DEMO]:** Explicitly isolated offline client presentation sandbox (zero packets sent).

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
