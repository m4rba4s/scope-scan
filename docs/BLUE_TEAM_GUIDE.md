# ScopeScan Blue Team, SOC & DevSecOps Runbook

Defensive engineering handbook covering perimeter hardening, detection tuning, Nginx/Cloudflare pitfalls, backport-aware CVE triage, and automated CI/CD regression gates using **ScopeScan Engine v3.0**.

---

## 1. Defense-in-Depth Architecture (Reference Model)

```text
Internet -> Cloudflare Edge (TLS 1.3 + Always Use HTTPS + WAF + Bot Fight Mode + Rate Limit)
         -> cloudflared Tunnel (zero open inbound WAN ports on host/router)
         -> Hardened Nginx (127.0.0.1:80, server_tokens off, limit_req, 405 method filter, dotfile deny, IP denylist)
         -> ScopeScan Engine (127.0.0.1:8088, unprivileged user, systemd sandbox <= 1.2 OK, zero-dep stdlib, strict SHA-256 CSP)
         -> Fail2ban scopescan-edge jail (bans real CF-Connecting-IP into Nginx deny snippet + ip_blocklist.txt)
```

> **Visibility Note for IDS (Suricata):** Traffic entering via an encrypted `cloudflared` tunnel is opaque to Suricata inspecting your physical NIC (`eno1`). Place L7 payload detection at **Cloudflare WAF + Nginx structured logs + Fail2ban `scopescan-edge`**, while Suricata monitors non-tunnel traffic and outbound scan anomalies.

---

## 2. Top Real-World Configuration Pitfalls (Catch These First)

### 2.1 The Nginx `add_header` Inheritance Trap
If a nested `location { ... }` declares **even one** `add_header`, Nginx silently **drops all `add_header` directives from the parent `server { ... }` block** — accidentally stripping `HSTS`, `CSP`, and `X-Frame-Options` on `/uploads/` or `/assets/`.
- **Fix:** Keep all security headers in a single `/etc/nginx/snippets/scopescan-security-headers.conf` and `include` it inside every `location` that sets custom `Cache-Control` or `X-Content-Type-Options`.

### 2.2 Off-by-Slash `alias` Traversal (`CWE-22`)
```nginx
# VULNERABLE: missing trailing slash on location
location /static { alias /var/www/app/static/; }

# HARDENED: prefer `root` where layout matches, or align trailing slashes + deny dotfiles
location /static/ {
    alias /var/www/app/static/;
    autoindex off;
    try_files $uri =404;
}
location ~ /\.(?!well-known) { deny all; return 404; }
```

### 2.3 Safe Rollout of HSTS & CSP (Zero Self-Inflicted Outages)
- **HSTS:** Start with `max-age=300` in staging, confirm **every** subdomain serves valid HTTPS, then move to `max-age=31536000; includeSubDomains`. Only add `; preload` once you are ready for an irreversible long-term commitment.
- **CSP:** When retrofitting legacy apps, start with `Content-Security-Policy-Report-Only`, collect violations, then enforce strict hash-locked CSP (no `'unsafe-inline'`, no `style-src-attr 'unsafe-inline'`, no `'unsafe-eval'`, explicit `base-uri 'none'; form-action 'none'; frame-ancestors 'none'`).
- **Diff-First Patch Kit:** ScopeScan v3.0 checks `present_headers` and marks already-enforced controls `# [ALREADY APPLIED - VERIFIED]` so engineers never overwrite a strict CSP with `Report-Only`.

### 2.4 Real IP & Spoofing Hygiene Behind Cloudflare Tunnel
- Only set `set_real_ip_from 127.0.0.1;` (for `cloudflared`) or official Cloudflare CIDRs (for direct origin). Never trust `X-Forwarded-For` / `CF-Connecting-IP` from arbitrary peers.
- Use pipe-delimited Nginx logs (`$time_iso8601|$remote_addr|$http_cf_ipcountry|$request_method|$request_uri|$status|$body_bytes_sent|$request_time|$http_user_agent`) with default escaping to eliminate CRLF/log-injection into Fail2ban.

---

## 3. SOC Alert Triage & Reducing Alert Fatigue

| Pattern in Logs | Likely Cause | Action |
| --- | --- | --- |
| Single `404` on `/favicon.ico` or `/apple-touch-icon.png` | Normal browser | Ignore (excluded from `scopescan-edge` filter) |
| Low-rate `404` on `/wp-login.php`, `/.env`, `/.git/HEAD` | Opportunistic internet spray | Verify `404/403` returned; let Fail2ban auto-ban repeat bursts |
| Sustained `403/404/405/429` burst (`>= 15` in `5m`) from one `CF-Connecting-IP` | Automated scanner / brute-force | Ban in Nginx + `ip_blocklist.txt` (+ Cloudflare WAF block if persistent) |
| `../` or `..%2f` hitting `200 OK` | **Real traversal exposure!** | **Incident:** rotate secrets, inspect `nginx -T`, patch trailing slash, hunt prior `200` hits |
| `origin-leak` in `dual-stack-drift` | Unproxied `AAAA` record bypassing WAF | Proxy `AAAA` via CDN or firewall origin to CDN CIDRs only |

Useful triage commands:
```bash
# Verify compiled Nginx config has zero alias mismatches, autoindex on, or exposed tokens
nginx -T 2>/dev/null | grep -nE '(alias |autoindex on|server_tokens|add_header)'

# Audit systemd service sandboxing (lower score = tighter sandbox; target <= 1.2 OK)
systemd-analyze security scopescan.service 2>/dev/null | grep -E 'UNSAFE|EXPOSED|Overall'

# Check cron & .env file ownership/permissions
stat -c '%a %U:%G %n' /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* 2>/dev/null
find /var/www /srv /opt -maxdepth 4 -name '.env*' -exec stat -c '%a %U:%G %n' {} + 2>/dev/null
```

---

## 4. Detection Engineering Artifacts (Tab 3: Purple & CVE Hub)

Every scan auto-generates ready-to-deploy defensive rules mapped to **MITRE ATT&CK**:
- **Sigma YAML** (matches both `cs-uri-stem` and `cs-uri-query` traversal, dotfiles, and executable extensions under `/uploads/`, excluding `/.well-known/`).
- **Suricata IDS rules** (`sid:9000101–9000104`).
- **Cloudflare WAF custom expressions** (copy directly into Security -> WAF -> Custom rules).
- **ModSecurity CRS `SecRule` snippets**.
- **SOC log-hunting one-liners** & **Backport-aware CVE verification commands**.

> **Tuning tip:** Allowlist your authorized Purple Team / CI runner egress IP when deploying Sigma and Fail2ban rules so scheduled regression scans never page the on-call analyst.

---

## 5. Backport-Aware Vulnerability Management

Before scheduling emergency restarts on Linux LTS servers:
- **Ubuntu/Debian:** `apt-cache policy apache2 nginx` and `zgrep CVE-YYYY-NNNNN /usr/share/doc/<pkg>/changelog.Debian.gz`
- **RHEL/Alma/Rocky/Fedora:** `rpm -q --changelog nginx | grep -i CVE-YYYY-NNNNN`
- **HTTP/2 Rapid Reset (`CVE-2023-44487`):** Capping `http2_max_concurrent_streams 128;` shrinks burst concurrency, while patched server builds also rate-limit `RST_STREAM` frames.

---

## 6. Continuous CI/CD Regression Gate (SARIF 2.1.0)

```yaml
# .github/workflows/scopescan-gate.yml
name: ScopeScan Perimeter Gate
on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch:
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Run ScopeScan v3.0 & Enforce Grade >= B+ (80)
        run: |
          resp=$(curl -fsSL -X POST "https://low-level-labs.org/api/v1/audit" \
            -H "Content-Type: application/json" \
            -d '{"domain":"your-domain.example","force":true}')
          scan_id=$(echo "$resp" | jq -r .scan_id)
          score=$(echo "$resp" | jq -r .security_score)
          echo "Score: $score/100"
          curl -fsSL "https://low-level-labs.org/api/scans/${scan_id}/sarif" -o scopescan.sarif
          test "$score" -ge 80
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: scopescan.sarif
```

## 7. Quick Incident Containment Checklist

1. Ban attacker IP/CIDR at edge (Cloudflare WAF + Nginx `deny` + `ip_blocklist.txt`).
2. Toggle Cloudflare **Under Attack Mode** if facing distributed L7 flood.
3. Preserve logs (`/var/log/nginx/scopescan_access.log`, `eve.json`, journald) before rotating.
4. If any secret file returned `200 OK`, assume compromise: rotate DB passwords, `SECRET_KEY`, API tokens, and signing keys immediately.
5. Re-run ScopeScan (`Fresh Re-Scan`) after patching to capture verifiable regression proof in history & SARIF.
