# ScopeScan — Interactive Security Posture Workbench & Remediation Studio

[![Verify](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen)
![CSP Locked](https://img.shields.io/badge/CSP-default--src%20'none'-brightgreen)

A zero-dependency, scope-enforced interactive Security Posture Workbench for demonstrating edge/web/host risk chains (`Nginx / OpenResty → .env → Session → Upload → Host OS`), running modular passive domain checks, generating tailored multi-stack remediation code, and presenting patching & SLA proposals to clients.

## Features

- **Modular Passive Applicability Checker (`server.py`):**
  - **Nginx-Family Detection:** Recognizes `nginx`, `openresty`, and `tengine` edges.
  - **HTTP + Cookies + CORS (OWASP OSHP & MDN HTTP Observatory):** Checks baseline headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), Cross-Origin Isolation (`COOP`, `CORP`), policy strength (weak HSTS `max-age`, `'unsafe-inline'`/`'unsafe-eval'`/wildcard CSP), `Secure`/`HttpOnly`/`SameSite` cookies, and `CORS *`.
  - **TLS & Certificate Health (Mozilla Server Side TLS):** Passive TLS handshake on port 443 auditing protocol version, weak/non-AEAD/non-PFS ciphers, issuer, and certificate expiry.
  - **DNS & Email Policy (`dig`, RFC 7208 / RFC 7489):** Root-domain `SPF`, `DMARC`, and `CAA` checks including weak policy detection (`+all`/`?all` SPF, `p=none` DMARC).
  - **Web Hygiene:** `robots.txt` sensitive path disclosure and RFC 9116 `/.well-known/security.txt` verification.
- **Code & Remediation Studio (`</> Code & Docs`):** Auto-generates domain-tailored fixes, explanations, verification commands, and rollback steps across **Nginx / OpenResty**, **Python (FastAPI)**, **Node.js (Express)**, **PHP**, and **Linux / Bash** (openable in a modal or dedicated browser tab).
- **Adaptive Red Team Playbook (`Red Playbook`):** Target-aware PTES / OWASP WSTG / MITRE ATT&CK verification snippets, persistent per-domain field notes, and Markdown export (`.md`).
- **Junior Red Team Field Guide (`6. Junior Red Guide`):** Step-by-step zero-to-ready authorized assessment walkthrough (Steps 0–6) with live target interpretation, mentor tips, persistent progress checklist, and a security glossary.
- **Executive & Technical Views + PDF/JSON Export:** Switch between CTO/CEO business impact mode and DevOps technical diff mode, with clean `@media print` PDF export.
- **Reproducible Before/After Docker Lab (`lab/`):** Side-by-side loopback-only containers (`127.0.0.1:8081` vulnerable vs `127.0.0.1:8082` hardened).

## Security Guarantees

- **Loopback-only server:** `server.py` binds strictly to `127.0.0.1` / `::1`.
- **Scope allowlist & SSRF guard:** Enforces `scope.txt` and blocks non-public resolved IP addresses unless explicitly allowed.
- **Passive-only network checks:** Sends only `HEAD /`, `GET /robots.txt`, `GET /.well-known/security.txt`, TLS handshakes, and DNS queries.
- **Hardened UI:** Strict `Content-Security-Policy`, zero inline `onclick=` handlers, and `escapeHtml()` / `textContent` rendering.

## Quick Start

```bash
# 1. Start the standalone workbench (Python 3.11+, zero pip installs required)
python3 server.py --port 8088

# 2. Open in browser
xdg-open http://127.0.0.1:8088/

# 3. Optional: start the reproducible Before/After Nginx Docker lab
docker compose -f lab/docker-compose.yml up -d
```

## Verification

```bash
python3 -m unittest discover -s . -p 'test_*.py' -v
```
