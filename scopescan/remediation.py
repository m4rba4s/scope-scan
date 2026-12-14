"""Real multi-stack hardening patch generator (OWASP OSHP 2025/2026 + Mozilla Server Side TLS)."""

from __future__ import annotations

from typing import Any

MOZILLA_INTERMEDIATE_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
)

HEADER_VALUES: dict[str, tuple[str, str]] = {
    "strict-transport-security": (
        "Strict-Transport-Security",
        "max-age=63072000; includeSubDomains; preload",
    ),
    "content-security-policy": (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    ),
    "x-frame-options": ("X-Frame-Options", "DENY"),
    "x-content-type-options": ("X-Content-Type-Options", "nosniff"),
    "referrer-policy": ("Referrer-Policy", "strict-origin-when-cross-origin"),
    "permissions-policy": ("Permissions-Policy", "geolocation=(), microphone=(), camera=()"),
    "cross-origin-opener-policy": ("Cross-Origin-Opener-Policy", "same-origin"),
    "cross-origin-resource-policy": ("Cross-Origin-Resource-Policy", "same-origin"),
}


def generate_remediation_kit(
    *,
    target: str,
    root: str,
    server_header: str,
    missing_headers: list[str],
    missing_cross_origin: list[str],
    header_quality_issues: list[str] | None = None,
    is_nginx: bool,
    cdn_detected: str | None,
    dns_info: dict[str, Any],
) -> dict[str, str]:
    """Generate tailored production patches across 6 stacks strictly from real audit gaps."""
    requested = list(missing_headers)
    for issue in header_quality_issues or []:
        lower_issue = issue.lower()
        if "hsts" in lower_issue and "strict-transport-security" not in requested:
            requested.insert(0, "strict-transport-security")
        if "csp" in lower_issue and "content-security-policy" not in requested:
            requested.append("content-security-policy")
    for h in missing_cross_origin:
        if h not in requested:
            requested.append(h)
    if not requested:
        requested = list(HEADER_VALUES.keys())

    # 1. Nginx / OpenResty
    platform = "OpenResty / Nginx" if "openresty" in server_header.lower() else "Nginx"
    nginx_lines = [
        f"# Tailored {platform} Hardening Patch for {target}",
        "# OWASP Secure Headers Project (2025/2026) & Mozilla Server Side TLS (Intermediate)",
        "# Validate in staging: `nginx -t && systemctl reload nginx`",
        "",
        "server_tokens off;",
        "merge_slashes on;",
        "",
        "# Mozilla Intermediate TLS (TLS 1.2 + 1.3, AEAD + PFS only)",
        "ssl_protocols TLSv1.2 TLSv1.3;",
        f"ssl_ciphers {MOZILLA_INTERMEDIATE_CIPHERS};",
        "ssl_prefer_server_ciphers off;",
        "ssl_session_tickets off;",
    ]
    if is_nginx or not server_header:
        nginx_lines.extend([
            "",
            "# Prevent off-by-slash alias traversal (prefer `root` where layout matches)",
            "location /static/ {",
            "    alias /var/www/app/static/;",
            "    autoindex off;",
            "    try_files $uri =404;",
            "}",
            "",
            "# Block dotfiles (/.env, /.git) while preserving /.well-known (ACME / RFC 9116)",
            r"location ~ /\.(?!well-known) {",
            "    deny all;",
            "    return 404;",
            "}",
            "",
            "# Prevent dynamic script execution inside upload directories",
            "location ^~ /uploads/ {",
            '    add_header X-Content-Type-Options "nosniff" always;',
            r"    location ~* \.(php|phtml|phar|py|sh|pl|cgi)$ { deny all; return 403; }",
            "}",
        ])
    nginx_lines.append("")
    nginx_lines.append("# Missing OWASP defensive HTTP response headers")
    for key in requested:
        pair = HEADER_VALUES.get(key)
        if pair:
            nginx_lines.append(f'add_header {pair[0]} "{pair[1]}" always;')

    # 2. Caddy (VPS reverse proxy favorite)
    caddy_lines = [
        f"# Tailored Caddyfile Hardening Block for {target}",
        f"{target} {{",
        "    encode zstd gzip",
        "    header {",
        "        -Server",
        "        -X-Powered-By",
    ]
    for key in requested:
        pair = HEADER_VALUES.get(key)
        if pair:
            caddy_lines.append(f'        {pair[0]} "{pair[1]}"')
    caddy_lines.extend([
        "    }",
        "    @dotfiles path_regexp ^/\\.(?!well-known)",
        "    respond @dotfiles 404",
        "    reverse_proxy 127.0.0.1:8080",
        "}",
    ])

    # 3. Apache httpd
    apache_lines = [
        f"# Tailored Apache httpd Hardening Snippet for {target}",
        "ServerTokens Prod",
        "ServerSignature Off",
        "SSLProtocol -all +TLSv1.2 +TLSv1.3",
        f"SSLCipherSuite {MOZILLA_INTERMEDIATE_CIPHERS}",
        "SSLHonorCipherOrder off",
        "SSLSessionTickets off",
        "",
        "<IfModule mod_headers.c>",
        "    Header unset X-Powered-By",
    ]
    for key in requested:
        pair = HEADER_VALUES.get(key)
        if pair:
            apache_lines.append(f'    Header always set {pair[0]} "{pair[1]}"')
    apache_lines.extend([
        "</IfModule>",
        "",
        '<FilesMatch "^\\.(env|git|htaccess|htpasswd)">',
        "    Require all denied",
        "</FilesMatch>",
    ])

    # 4. Cloudflare (Transform Rules + Edge Settings + Worker)
    cf_note = (
        f"# Cloudflare Edge Hardening for {target} (CDN detected: {cdn_detected})"
        if cdn_detected
        else f"# Cloudflare Edge Hardening for {target} (recommended if onboarding behind Cloudflare)"
    )
    cf_lines = [
        cf_note,
        "# Dashboard -> SSL/TLS -> Overview: Full (strict)",
        "# Dashboard -> SSL/TLS -> Edge Certificates: Always Use HTTPS = ON, Minimum TLS Version = 1.2, TLS 1.3 = ON",
        "# Dashboard -> Rules -> Response Header Transform Rules -> Set static headers:",
        "",
        "// Or deploy as a lightweight Cloudflare Worker header wrapper:",
        "export default {",
        "  async fetch(request) {",
        "    const resp = await fetch(request);",
        "    const headers = new Headers(resp.headers);",
        "    headers.delete('X-Powered-By');",
    ]
    for key in requested:
        pair = HEADER_VALUES.get(key)
        if pair:
            cf_lines.append(f'    headers.set("{pair[0]}", "{pair[1]}");')
    cf_lines.extend([
        "    return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers });",
        "  }",
        "};",
    ])

    # 5. App Middleware (Python FastAPI)
    app_lines = [
        f"# Python (FastAPI) OWASP OSHP Security Middleware for {target}",
        "from fastapi import FastAPI, Request, Response",
        "",
        "app = FastAPI()",
        "",
        '@app.middleware("http")',
        "async def security_headers(request: Request, call_next):",
        "    response: Response = await call_next(request)",
    ]
    for key in requested:
        pair = HEADER_VALUES.get(key)
        if pair:
            app_lines.append(f'    response.headers["{pair[0]}"] = "{pair[1]}"')
    app_lines.extend([
        "    return response",
        "",
        "# Hardened session cookie helper (blocks subdomain cookie tossing)",
        "def set_session_cookie(response: Response, token: str) -> None:",
        '    response.set_cookie("__Host-session", token, max_age=3600, path="/", httponly=True, secure=True, samesite="lax")',
    ])

    # 6. DNS Zone Patch (SPF / DMARC / CAA / MTA-STS)
    dns_lines = [
        f"; Tailored DNS Security Records for {root}",
        "; Apply in Cloudflare DNS or your authoritative DNS zone",
        "",
    ]
    if not dns_info.get("spf") or any("+all" in str(s).lower() or "?all" in str(s).lower() for s in dns_info.get("spf") or []):
        dns_lines.append(
            '; SPF (RFC 7208) — replace include:_spf.yourmail.example with your actual mail sender or use "-all" if no mail is sent'
        )
        dns_lines.append(f'{root}.  300  IN  TXT  "v=spf1 -all"')
    else:
        dns_lines.append(f"; Existing SPF detected: {dns_info['spf'][0]}")

    if not dns_info.get("dmarc") or any("p=none" in str(d).lower() for d in dns_info.get("dmarc") or []):
        dns_lines.append("")
        dns_lines.append("; DMARC (RFC 7489) — move from p=none to p=quarantine, then p=reject once reports are clean")
        dns_lines.append(
            f'_dmarc.{root}.  300  IN  TXT  "v=DMARC1; p=quarantine; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc@{root}"'
        )
    else:
        dns_lines.append(f"; Existing DMARC detected: {dns_info['dmarc'][0]}")

    if not dns_info.get("caa"):
        dns_lines.append("")
        dns_lines.append("; CAA (RFC 8659) — restrict TLS certificate issuance to your chosen CA")
        dns_lines.append(f'{root}.  300  IN  CAA  0 issue "letsencrypt.org"')
        dns_lines.append(f'{root}.  300  IN  CAA  0 iodef "mailto:security@{root}"')
    else:
        dns_lines.append(f"; Existing CAA detected: {dns_info['caa'][0]}")

    if not dns_info.get("mta_sts"):
        dns_lines.append("")
        dns_lines.append("; Optional MTA-STS (RFC 8461) — enforce TLS for inbound SMTP")
        dns_lines.append(f'_mta-sts.{root}.  300  IN  TXT  "v=STSv1; id=20260101T000000"')

    return {
        "nginx": "\n".join(nginx_lines) + "\n",
        "caddy": "\n".join(caddy_lines) + "\n",
        "apache": "\n".join(apache_lines) + "\n",
        "cloudflare": "\n".join(cf_lines) + "\n",
        "app": "\n".join(app_lines) + "\n",
        "dns": "\n".join(dns_lines) + "\n",
    }
