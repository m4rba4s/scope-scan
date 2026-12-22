"""Enterprise Purple Team Detection Engineering & MITRE ATT&CK Coverage Generator.

Generates 100% defensive detection artifacts (Sigma YAML, Suricata IDS rules, Cloudflare WAF,
ModSecurity CRS snippets, SOC log-hunting commands, and MITRE ATT&CK mapping) tailored to the
target's real observed posture gaps and matched CVEs.
"""

from __future__ import annotations

import uuid
from typing import Any


def generate_purple_pack(
    *,
    target: str,
    server_header: str,
    checks: list[dict[str, Any]],
    cve_matches: list[dict[str, Any]],
    base_url: str = "",
) -> dict[str, Any]:
    """Build target-specific Purple Team detections and ATT&CK coverage matrix."""
    safe_target = target or "example.com"
    rule_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"scopescan-sigma-{safe_target}"))
    api_base = base_url.rstrip("/") or "https://low-level-labs.org"

    # 1. Sigma YAML rule for proxy/webserver logs
    sigma_lines = [
        f"title: Web Edge Traversal, Dotfile Access & Host Spoofing Probe ({safe_target})",
        f"id: {rule_uuid}",
        "status: stable",
        "description: Detects non-normalized path traversal (Nginx off-by-slash), dotfile enumeration, and untrusted proxy Host header attempts.",
        "author: ScopeScan Purple Team Engine",
        "references:",
        "  - https://owasp.org/www-project-web-security-testing-guide/",
        "  - https://attack.mitre.org/techniques/T1190/",
        "logsource:",
        "  category: webserver",
        "detection:",
        "  selection_traversal:",
        "    cs-uri-stem|contains:",
        "      - '../'",
        "      - '..%2f'",
        "      - '%2e%2e/'",
        "  selection_traversal_query:",
        "    cs-uri-query|contains:",
        "      - '../'",
        "      - '..%2f'",
        "      - '%2e%2e/'",
        "  selection_dotfiles:",
        "    cs-uri-stem|contains:",
        "      - '/.env'",
        "      - '/.git/'",
        "      - '/server-status'",
        "      - '/uploads/'",
        "  selection_upload_exec:",
        "    cs-uri-stem|endswith:",
        "      - '.php'",
        "      - '.phtml'",
        "      - '.phar'",
        "  filter_health:",
        "    cs-uri-stem|startswith: '/.well-known/'",
        "  condition: (selection_traversal or selection_traversal_query or selection_dotfiles or selection_upload_exec) and not filter_health",
        "falsepositives:",
        "  - Authorized Purple Team regression scans from allowlisted SOC IPs",
        "level: high",
        "tags:",
        "  - attack.initial_access",
        "  - attack.t1190",
        "  - attack.t1552.001",
    ]

    # 2. Suricata IDS rules
    suricata_lines = [
        f"# ScopeScan Suricata IDS Ruleset tailored for {safe_target} (Server: {server_header or 'web'})",
        f'alert http any any -> $HOME_NET any (msg:"SCOPESCAN Web Off-by-Slash Traversal Probe ({safe_target})"; flow:established,to_server; http.uri.raw; content:"../"; content:".env"; distance:0; classtype:web-application-attack; reference:url,cwe.mitre.org/data/definitions/22.html; sid:9000101; rev:1;)',
        f'alert http any any -> $HOME_NET any (msg:"SCOPESCAN Sensitive Dotfile / Git Exposure Probe ({safe_target})"; flow:established,to_server; http.uri; pcre:"/^\\/.(?:env|git\\/HEAD|svn\\/entries)/i"; classtype:attempted-recon; sid:9000102; rev:1;)',
        f'alert http any any -> $HOME_NET any (msg:"SCOPESCAN Untrusted X-Forwarded-Host Header Spoofing ({safe_target})"; flow:established,to_server; http.header; content:"X-Forwarded-Host|3a|"; nocase; pcre:"/^X-Forwarded-Host\\s*:\\s*(?!.*\\b{safe_target.replace(".", "\\\\.")}\\b)/mi"; classtype:bad-unknown; sid:9000103; rev:1;)',
        f'alert http any any -> $HOME_NET any (msg:"SCOPESCAN Script Execution Attempt Under /uploads/ ({safe_target})"; flow:established,to_server; http.uri; content:"/uploads/"; nocase; pcre:"/\\.(php|phtml|phar|py|sh)$/i"; classtype:web-application-attack; sid:9000104; rev:1;)',
    ]

    # 3. Cloudflare WAF Custom Rule & Rate Limit Expressions
    cf_waf_lines = [
        f"# Cloudflare WAF Custom Rule Expressions for {safe_target}",
        "# Paste into: Cloudflare Dashboard -> Security -> WAF -> Custom rules",
        "",
        "# Rule 1 [Block]: Edge Path Traversal & Dotfile Leaks (preserve /.well-known/)",
        '(http.request.uri.path contains "../" or http.request.uri.path contains "..%2f" or starts_with(http.request.uri.path, "/.env") or starts_with(http.request.uri.path, "/.git")) and not starts_with(http.request.uri.path, "/.well-known/")',
        "",
        "# Rule 2 [Block]: Executable Script Extensions Inside Static /uploads/ Paths",
        'starts_with(lower(http.request.uri.path), "/uploads/") and (ends_with(lower(http.request.uri.path), ".php") or ends_with(lower(http.request.uri.path), ".phtml") or ends_with(lower(http.request.uri.path), ".phar"))',
        "",
        "# Rule 3 [Managed Challenge / Rate Limit]: HTTP/2 Flood & Scanner Burst Protection",
        f'(http.host eq "{safe_target}" and cf.threat_score gt 15) # Suggested Action: Managed Challenge',
    ]

    # 4. ModSecurity (OWASP CRS compatible SecRule)
    modsec_lines = [
        f"# ModSecurity SecRule Guardrail Pack for {safe_target}",
        'SecRule REQUEST_URI_RAW "@rx (?:\\.\\./|\\.\\.%2f|%2e%2e/|/\\.(?:env|git|hg|svn)(?:$|/))" \\',
        '    "id:990101,phase:1,deny,status:404,log,msg:\'Blocked path traversal or dotfile exposure\',tag:\'OWASP_CRS\',tag:\'CWE-22\'"',
        "",
        'SecRule REQUEST_URI "@rx ^/uploads/.*\\.(?:php|phtml|phar|cgi|pl|py|sh)$" \\',
        '    "id:990102,phase:1,deny,status:403,log,msg:\'Blocked script execution inside upload directory\',tag:\'CWE-434\'"',
    ]

    # 5. Blue Team / SOC Log-Hunting One-Liners
    log_hunting_lines = [
        f"# SOC / Blue Team Log-Hunting & CI Verification Commands for {safe_target}",
        "",
        "# 1) Hunt Nginx / OpenResty access logs for traversal, dotfiles & upload script hits",
        "grep -E '(\\.\\./|\\.\\.%2f|/\\.env|/\\.git/|/uploads/.*\\.(php|phtml|py|sh))' /var/log/nginx/access.log 2>/dev/null | tail -n 30",
        "",
        "# 2) Top client IPs generating HTTP 403/404 bursts in the last log rotation",
        "awk '$9 ~ /^(403|404)$/ {print $1, $7, $9}' /var/log/nginx/access.log 2>/dev/null | sort | uniq -c | sort -nr | head -n 20",
        "",
        "# 3) Verify live Nginx compiled config has zero trailing-slash alias mismatches or autoindex on",
        "nginx -T 2>/dev/null | grep -nE '(alias |autoindex on|server_tokens)'",
        "",
        "# 4) Automate continuous Purple Team SARIF gating via ScopeScan API v1 (or live SSE stream at /api/v1/audit/stream)",
        f'curl -fsSL --retry 2 --retry-delay 5 --retry-all-errors -X POST "{api_base}/api/v1/audit" -H "Content-Type: application/json" -d \'{{"domain":"{safe_target}"}}\' | jq \'{{target,grade,security_score,cves: .cve_intel.counts}}\'',
    ]

    # 6. MITRE ATT&CK Coverage Matrix built dynamically from real issues + matched CVEs
    matrix: list[dict[str, str]] = []
    for chk in checks:
        if chk.get("status") not in {"fail", "warn"}:
            continue
        cid = str(chk.get("id") or "")
        title = str(chk.get("title") or cid)
        if cid.startswith("hdr-"):
            matrix.append({
                "tactic": "Defense Evasion / Execution",
                "technique": "T1592.002 / CWE-693",
                "signal": title,
                "validation": f"curl -sI https://{safe_target}/",
                "detection": "Monitor baseline header regression in ScopeScan CI / SARIF",
                "control": "Enforce OWASP OSHP headers (HSTS, strict CSP, COOP, CORP, XFO)",
            })
        elif cid.startswith(("tls-", "transport-")):
            matrix.append({
                "tactic": "Credential Access / Sniffing",
                "technique": "T1040 / T1557",
                "signal": title,
                "validation": f"openssl s_client -connect {safe_target}:443 -servername {safe_target}",
                "detection": "Alert on TLS < 1.2 negotiations & cert expiry < 30d",
                "control": "Mozilla Intermediate TLS 1.2/1.3 + AEAD/PFS + 301 HTTPS redirect",
            })
        elif cid.startswith(("cors-", "cookies-")):
            matrix.append({
                "tactic": "Credential Access",
                "technique": "T1539 / CWE-942",
                "signal": title,
                "validation": f"curl -sI -H 'Origin: https://audit.invalid' https://{safe_target}/",
                "detection": "Suricata SID 9000103 + origin header telemetry",
                "control": "Strict Origin allowlist + __Host- HttpOnly Secure SameSite=Lax cookies",
            })
        elif cid.startswith("dns-"):
            matrix.append({
                "tactic": "Initial Access (Phishing)",
                "technique": "T1566 / RFC 7489",
                "signal": title,
                "validation": f"dig +short TXT _dmarc.{safe_target}",
                "detection": "Ingest DMARC RUA aggregate reports into SOC",
                "control": "Enforce SPF -all, DMARC p=quarantine/reject, and CAA",
            })
        else:
            matrix.append({
                "tactic": "Reconnaissance / Discovery",
                "technique": "T1595.003 / RFC 9116",
                "signal": title,
                "validation": f"curl -s https://{safe_target}/.well-known/security.txt",
                "detection": "Sigma rule: dotfile & robots enumeration",
                "control": "Publish RFC 9116 security.txt and sanitize robots.txt",
            })

    for cve in cve_matches[:6]:
        matrix.append({
            "tactic": "Initial Access / Impact",
            "technique": f"{cve.get('mitre_technique') or 'T1190'} / {cve.get('cve_id')}",
            "signal": f"{cve.get('cve_id')} ({cve.get('match_type')}, CVSS {cve.get('cvss')})",
            "validation": "Verify exact package & OS distro security backport version internally",
            "detection": "WAF / IDS telemetry + KEV alert subscription",
            "control": str(cve.get("required_action") or cve.get("fixed_version") or "Apply vendor patch"),
        })

    if not matrix:
        matrix.append({
            "tactic": "Continuous Purple Assurance",
            "technique": "CA-7 / Continuous Monitoring",
            "signal": "All baseline passive checks passed",
            "validation": "Run Verified Deep Audit (Tab 2) & scheduled regression scans",
            "detection": "Sigma + Suricata + GitHub Actions SARIF gate active",
            "control": "Maintain patch SLA and monthly CISA KEV sync",
        })

    return {
        "sigma": "\n".join(sigma_lines) + "\n",
        "suricata": "\n".join(suricata_lines) + "\n",
        "cloudflare_waf": "\n".join(cf_waf_lines) + "\n",
        "modsecurity": "\n".join(modsec_lines) + "\n",
        "log_hunting": "\n".join(log_hunting_lines) + "\n",
        "attack_matrix": matrix,
    }
