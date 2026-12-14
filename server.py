#!/usr/bin/env python3
"""Standalone Security Posture Workbench & Passive Applicability Server.

Zero external dependencies (Python 3.11+ standard library only).
Safety guarantees:
- Binds strictly to loopback (127.0.0.1 / ::1).
- Enforces scope.txt allowlist before any outbound request.
- Blocks non-public resolved IP addresses (SSRF guard) unless explicitly allowed in scope.txt.
- Performs ONLY passive, read-only checks (HEAD /, GET /robots.txt, GET /.well-known/security.txt,
  TLS certificate handshake metadata, and DNS TXT/CAA/MX lookups).
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import re
import shutil
import socket
import ssl
import subprocess  # nosec B404
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

ROOT_DIR = Path(__file__).resolve().parent
REPORTS_DIR = ROOT_DIR / "reports"
UI_HTML_PATH = ROOT_DIR / "index.html"

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

CROSS_ORIGIN_HEADERS = (
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
)

MOZILLA_INTERMEDIATE_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
)

WEAK_TLS_CIPHER_TOKENS = ("CBC", "3DES", "DES", "RC4", "NULL", "EXPORT", "MD5", "ANON")
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_DMARC_POLICY_RE = re.compile(r"(?:^|;)\s*p\s*=\s*([a-z]+)", re.IGNORECASE)

NGINX_FAMILY_MARKERS = ("nginx", "openresty", "tengine")
CDN_WAF_HINTS = ("cloudflare", "akamai", "fastly", "cloudfront", "imperva", "sucuri", "ddos-guard")
ALL_MODULES = ("headers", "tls", "dns", "hygiene")
SENSITIVE_ROBOTS_TOKENS = ("/admin", "/backup", "/config", "/wp-admin", "/cgi-bin", "/private", "/api/", "/debug")


def _analyze_header_quality(headers: dict[str, str]) -> list[str]:
    """Audit quality of present security headers per OWASP OSHP & MDN HTTP Observatory."""
    issues: list[str] = []
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        match = _HSTS_MAX_AGE_RE.search(hsts)
        if not match or int(match.group(1)) < 31536000:
            issues.append("HSTS max-age < 1 year (OWASP recommends max-age=63072000; includeSubDomains; preload)")
        elif "includesubdomains" not in hsts.lower():
            issues.append("HSTS missing includeSubDomains")
    csp = headers.get("content-security-policy", "")
    if csp:
        csp_lower = csp.lower()
        weak_csp: list[str] = []
        if "'unsafe-inline'" in csp_lower:
            weak_csp.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp_lower:
            weak_csp.append("'unsafe-eval'")
        if re.search(r"(?:default-src|script-src)[^;]*\s\*(\s|;|$)", csp_lower):
            weak_csp.append("wildcard '*'")
        if weak_csp:
            issues.append(f"weak CSP directives ({', '.join(weak_csp)})")
    return issues


def _is_weak_tls_cipher(protocol: str, cipher: str) -> bool:
    """Detect non-AEAD, CBC, legacy, or non-PFS ciphers per Mozilla Server Side TLS."""
    upper = cipher.upper()
    if not upper or upper == "UNKNOWN":
        return False
    if any(tok in upper for tok in WEAK_TLS_CIPHER_TOKENS):
        return True
    return protocol != "TLSv1.3" and "ECDHE" not in upper


def _analyze_dns_policy_quality(dns_info: dict[str, Any]) -> list[str]:
    """Check SPF (RFC 7208) and DMARC (RFC 7489) enforcement strength."""
    issues: list[str] = []
    for spf in dns_info.get("spf") or []:
        lower = str(spf).lower()
        if "+all" in lower:
            issues.append("SPF uses '+all' (allows any sender to spoof domain)")
        elif "?all" in lower:
            issues.append("SPF uses neutral '?all' (recommend '~all' or '-all')")
    for dmarc in dns_info.get("dmarc") or []:
        match = _DMARC_POLICY_RE.search(str(dmarc))
        if match and match.group(1).lower() == "none":
            issues.append("DMARC policy is 'p=none' (monitoring only; recommend p=quarantine or p=reject)")
    return issues


class ScopeError(ValueError):
    pass


def normalize_domain(value: str) -> str:
    value = value.strip().rstrip(".").lower()
    if not value or len(value) > 253:
        raise ScopeError("Domain is empty or too long")
    if any(ch in value for ch in "/:@[]\\") or any(ch.isspace() for ch in value):
        raise ScopeError(f"Expected a domain or IP, got {value!r}")
    try:
        ascii_value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"Invalid internationalized domain: {value!r}") from exc
    if any(not _LABEL_RE.fullmatch(label) for label in ascii_value.split(".")):
        raise ScopeError(f"Invalid domain name: {value!r}")
    return ascii_value


def normalize_target(value: str) -> tuple[str, str]:
    value = value.strip()
    if not value:
        raise ScopeError("Target cannot be empty")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "domain", normalize_domain(value)
    return "ip", address.compressed


@dataclass(slots=True)
class Scope:
    domains: set[str] = field(default_factory=set)
    suffixes: set[str] = field(default_factory=set)
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> Scope:
        if not path.is_file():
            raise ScopeError(f"Scope file not found: {path}")
        scope = cls()
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            raise ScopeError(f"Cannot read scope file {path}: {exc}") from exc
        for line_number, raw_line in enumerate(lines, 1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                scope._add(line)
            except ValueError as exc:
                raise ScopeError(f"Invalid scope entry on line {line_number}: {line!r}") from exc
        if not scope.domains and not scope.suffixes and not scope.networks:
            raise ScopeError("Scope file contains no usable entries")
        return scope

    def _add(self, entry: str) -> None:
        if any(ch in entry for ch in "/:") and not entry.startswith((".", "*.")):
            self.networks.append(ipaddress.ip_network(entry, strict=False))
            return
        if entry.startswith("*."):
            entry = entry[1:]
        if entry.startswith("."):
            self.suffixes.add(normalize_domain(entry[1:]))
            return
        try:
            address = ipaddress.ip_address(entry)
        except ValueError:
            self.domains.add(normalize_domain(entry))
        else:
            self.networks.append(ipaddress.ip_network(f"{address}/{address.max_prefixlen}"))

    def allows(self, target: str) -> bool:
        kind, normalized = normalize_target(target)
        if kind == "ip":
            address = ipaddress.ip_address(normalized)
            return any(address.version == net.version and address in net for net in self.networks)
        if normalized in self.domains:
            return True
        return any(normalized != suffix and normalized.endswith(f".{suffix}") for suffix in self.suffixes)

    def require(self, target: str) -> tuple[str, str]:
        normalized_target = normalize_target(target)
        if not self.allows(normalized_target[1]):
            raise ScopeError(
                f"Target {normalized_target[1]!r} is outside the declared scope; "
                "add an exact domain, .suffix, IP, or CIDR to the scope file"
            )
        return normalized_target


def _root_domain(domain: str) -> str:
    labels = [part for part in domain.lower().strip(".").split(".") if part]
    return ".".join(labels[-2:]) if len(labels) >= 2 else domain.lower().strip(".")


def _resolve_and_check_public(host: str, scope: Scope) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ScopeError(f"DNS resolution failed for {host}: {exc}") from exc
    addresses = sorted({str(item[4][0]) for item in infos})
    if not addresses:
        raise ScopeError(f"No IP addresses resolved for {host}")
    for addr_text in addresses:
        addr = ipaddress.ip_address(addr_text)
        if not addr.is_global and not scope.allows(addr_text):
            raise ScopeError(
                f"Resolved non-public address {addr_text} for {host} is not explicitly allowed in scope.txt"
            )
    return addresses


def _passive_http_request(
    host: str,
    scheme: str,
    *,
    method: str = "HEAD",
    path: str = "/",
    timeout: float = 6.0,
    max_bytes: int = 8192,
) -> dict[str, Any]:
    port = 443 if scheme == "https" else 80
    conn: http.client.HTTPConnection
    if scheme == "https":
        # Default SSL context verifies TLS certificates and hostnames.
        conn = http.client.HTTPSConnection(  # nosemgrep
            host, port, timeout=timeout, context=ssl.create_default_context()
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, headers={"Host": host, "User-Agent": "ScopeScan-Workbench/1.0"})
        resp = conn.getresponse()
        body = resp.read(max_bytes) if method == "GET" else resp.read(1024)
        headers: dict[str, str] = {}
        cookies: list[str] = []
        for key, value in resp.getheaders():
            lower = key.lower()
            if lower == "set-cookie":
                cookies.append(value)
            elif lower not in headers:
                headers[lower] = value
        return {
            "scheme": scheme,
            "path": path,
            "reachable": True,
            "status": resp.status,
            "headers": headers,
            "cookies": cookies,
            "body": body.decode("utf-8", errors="replace"),
            "error": None,
        }
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return {
            "scheme": scheme,
            "path": path,
            "reachable": False,
            "status": 0,
            "headers": {},
            "cookies": [],
            "body": "",
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        conn.close()


def _passive_tls_probe(host: str, timeout: float = 6.0) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with (
            socket.create_connection((host, 443), timeout=timeout) as raw_sock,
            ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock,
        ):
            cert = tls_sock.getpeercert() or {}
            protocol = tls_sock.version() or "unknown"
            cipher_tuple = tls_sock.cipher()
            cipher = cipher_tuple[0] if cipher_tuple else "unknown"
            not_after_raw = str(cert.get("notAfter") or "")
            days_left: int | None = None
            if not_after_raw:
                try:
                    expires = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
                    days_left = int((expires - datetime.now(UTC)).total_seconds() // 86400)
                except ValueError:
                    days_left = None
            issuer_parts: list[str] = []
            raw_issuer = cert.get("issuer", ())
            if isinstance(raw_issuer, tuple):
                for rdn in raw_issuer:
                    if not isinstance(rdn, tuple):
                        continue
                    for pair in rdn:
                        if isinstance(pair, tuple) and len(pair) == 2 and pair[0] in {"organizationName", "commonName"}:
                            issuer_parts.append(f"{pair[0]}={pair[1]}")
            san_list: list[str] = []
            raw_san = cert.get("subjectAltName", ())
            if isinstance(raw_san, tuple):
                for entry in raw_san:
                    if isinstance(entry, tuple) and len(entry) == 2 and entry[0] == "DNS":
                        san_list.append(str(entry[1]))
            return {
                "reachable": True,
                "protocol": protocol,
                "cipher": cipher,
                "issuer": ", ".join(issuer_parts) or "(unknown)",
                "not_after": not_after_raw or "(unknown)",
                "days_left": days_left,
                "san_count": len(san_list),
                "error": None,
            }
    except (OSError, ssl.SSLError) as exc:
        return {
            "reachable": False,
            "protocol": "",
            "cipher": "",
            "issuer": "",
            "not_after": "",
            "days_left": None,
            "san_count": 0,
            "error": f"{type(exc).__name__}: {exc}",
        }


def _dig_records(name: str, record_type: str, timeout: float) -> list[str]:
    dig_bin = shutil.which("dig")
    if not dig_bin:
        return []
    try:
        proc = subprocess.run(  # nosec B603
            [dig_bin, "+short", "+time=3", "+tries=1", record_type, name],
            capture_output=True,
            text=True,
            timeout=max(2.0, min(timeout, 8.0)),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []
    return [line.strip().strip('"') for line in proc.stdout.splitlines() if line.strip()]


def _passive_dns_probe(domain: str, timeout: float = 6.0) -> dict[str, Any]:
    if not shutil.which("dig"):
        return {"available": False, "root": _root_domain(domain), "spf": [], "dmarc": [], "caa": [], "mx": []}
    root = _root_domain(domain)
    txt_records = _dig_records(root, "TXT", timeout)
    spf = [r for r in txt_records if r.lower().startswith("v=spf1")]
    dmarc_records = _dig_records(f"_dmarc.{root}", "TXT", timeout)
    dmarc = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]
    caa = _dig_records(root, "CAA", timeout)
    mx = _dig_records(root, "MX", timeout)
    return {"available": True, "root": root, "spf": spf, "dmarc": dmarc, "caa": caa, "mx": mx}


def _passive_hygiene_probe(host: str, scheme: str, timeout: float = 6.0) -> dict[str, Any]:
    robots = _passive_http_request(host, scheme, method="GET", path="/robots.txt", timeout=timeout, max_bytes=16384)
    sec_txt = _passive_http_request(
        host, scheme, method="GET", path="/.well-known/security.txt", timeout=timeout, max_bytes=8192
    )
    interesting_disallow: list[str] = []
    if robots["reachable"] and robots["status"] == 200:
        for line in robots["body"].splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean.lower().startswith("disallow:"):
                path_val = clean.split(":", 1)[1].strip()
                if any(tok in path_val.lower() for tok in SENSITIVE_ROBOTS_TOKENS):
                    interesting_disallow.append(path_val)
    has_security_txt = sec_txt["reachable"] and sec_txt["status"] == 200 and "contact:" in sec_txt["body"].lower()
    return {
        "robots_status": robots["status"],
        "interesting_disallow": sorted(set(interesting_disallow))[:10],
        "security_txt_present": has_security_txt,
        "security_txt_status": sec_txt["status"],
    }


def build_hardening_snippet(
    target: str,
    server_header: str,
    missing_headers: list[str],
    *,
    is_nginx: bool,
    missing_cross_origin: list[str] | None = None,
    include_tls: bool = True,
) -> str:
    """Generate a tailored Nginx/OpenResty hardening config snippet (OWASP OSHP + Mozilla TLSRef)."""
    platform = "OpenResty / Nginx" if "openresty" in server_header.lower() else "Nginx"
    lines = [
        f"# Tailored {platform} Hardening Patch for {target}",
        "# Aligned with OWASP Secure Headers Project (2025/2026) & Mozilla Server Side TLS (Intermediate)",
        "# Verify in staging with `nginx -t` before reloading production.",
        "",
        "server_tokens off;",
        "merge_slashes on;",
    ]
    if include_tls:
        lines.extend([
            "",
            "# Mozilla Server Side TLS (Intermediate Profile: TLS 1.2+1.3, AEAD + PFS only)",
            "ssl_protocols TLSv1.2 TLSv1.3;",
            f"ssl_ciphers {MOZILLA_INTERMEDIATE_CIPHERS};",
            "ssl_prefer_server_ciphers off;",
            "ssl_session_tickets off;",
        ])
    if is_nginx:
        lines.extend([
            "",
            "# Prevent off-by-slash alias traversal (prefer `root` when path matches, or match trailing slashes)",
            "location /static/ {",
            "    alias /var/www/app/static/;",
            "    autoindex off;",
            "    try_files $uri =404;",
            "}",
            "",
            "# Block dotfile exposure (/.env, /.git) while preserving /.well-known (ACME / RFC 9116)",
            r"location ~ /\.(?!well-known) {",
            "    deny all;",
            "    return 404;",
            "}",
            "",
            "# Prevent script execution in upload directories",
            "location ^~ /uploads/ {",
            '    add_header X-Content-Type-Options "nosniff" always;',
            r"    location ~* \.(php|phtml|phar|py|sh|pl|cgi)$ { deny all; return 403; }",
            "}",
        ])
    header_directives = {
        "strict-transport-security": (
            'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;'
        ),
        "content-security-policy": (
            "add_header Content-Security-Policy "
            "\"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\" "
            "always;"
        ),
        "x-frame-options": 'add_header X-Frame-Options "DENY" always;',
        "x-content-type-options": 'add_header X-Content-Type-Options "nosniff" always;',
        "referrer-policy": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        "permissions-policy": 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
        "cross-origin-opener-policy": 'add_header Cross-Origin-Opener-Policy "same-origin" always;',
        "cross-origin-resource-policy": 'add_header Cross-Origin-Resource-Policy "same-origin" always;',
    }
    requested_headers = list(missing_headers)
    for h in missing_cross_origin or []:
        if h not in requested_headers:
            requested_headers.append(h)
    if requested_headers:
        lines.append("")
        lines.append("# Defensive HTTP response headers (OWASP OSHP baseline)")
        for header in requested_headers:
            directive = header_directives.get(header)
            if directive:
                lines.append(directive)
    return "\n".join(lines) + "\n"


def evaluate_applicability(
    domain: str,
    scope_path: Path,
    *,
    modules: list[str] | None = None,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Run selected passive posture modules for an in-scope domain and score applicability."""
    cleaned = domain.strip()
    if "://" in cleaned:
        cleaned = urlparse(cleaned).hostname or ""
    kind, target = normalize_target(cleaned)
    if kind != "domain":
        raise ScopeError("Please enter a domain name (e.g. example.com)")

    scope = Scope.load(scope_path)
    scope.require(target)
    addresses = _resolve_and_check_public(target, scope)

    bounded_timeout = max(2.0, min(15.0, float(timeout)))
    selected = [m for m in (modules or list(ALL_MODULES)) if m in ALL_MODULES] or ["headers"]

    signals: list[dict[str, Any]] = []
    score = 0
    server_header = ""
    powered_by = ""
    is_nginx = False
    cdn_detected: str | None = None
    missing_headers: list[str] = []
    missing_cross_origin: list[str] = []
    header_quality_issues: list[str] = []
    https_ok = False
    http_redirects_https = False
    reachable = False
    module_details: dict[str, Any] = {}

    if "headers" in selected:
        https_probe = _passive_http_request(target, "https", timeout=bounded_timeout)
        http_probe = _passive_http_request(target, "http", timeout=bounded_timeout)
        primary = https_probe if https_probe["reachable"] else http_probe
        reachable = primary["reachable"]
        headers = primary["headers"]
        server_header = headers.get("server", "")
        powered_by = headers.get("x-powered-by", "")
        server_lower = server_header.lower()
        nginx_match = next((m for m in NGINX_FAMILY_MARKERS if m in server_lower), None)
        is_nginx = nginx_match is not None
        version_disclosed = "/" in server_header and any(ch.isdigit() for ch in server_header.split("/", 1)[1])
        cdn_detected = next(
            (hint for hint in CDN_WAF_HINTS if hint in server_lower or hint in str(headers).lower()),
            None,
        )
        missing_headers = [h for h in SECURITY_HEADERS if h not in headers]
        missing_cross_origin = [h for h in CROSS_ORIGIN_HEADERS if h not in headers]
        header_quality_issues = _analyze_header_quality(headers)
        https_ok = https_probe["reachable"]
        http_redirects_https = (
            http_probe["reachable"]
            and http_probe["status"] in {301, 302, 307, 308}
            and http_probe["headers"].get("location", "").lower().startswith("https://")
        )
        cors_wildcard = headers.get("access-control-allow-origin", "").strip() == "*"
        weak_cookies = [
            c.split(";", 1)[0].strip()
            for c in primary["cookies"]
            if "httponly" not in c.lower() or "secure" not in c.lower() or "samesite=" not in c.lower()
        ]
        module_details["headers"] = {
            "https_status": https_probe["status"],
            "http_status": http_probe["status"],
            "cors_wildcard": cors_wildcard,
            "weak_cookies": weak_cookies[:6],
            "missing_cross_origin": missing_cross_origin,
            "header_quality_issues": header_quality_issues,
            "response_headers": headers,
        }

        if not primary["reachable"]:
            signals.append({
                "module": "headers",
                "name": "HTTP(S) Reachability",
                "matched": False,
                "points": 0,
                "detail": f"No response on TCP 80/443 ({https_probe['error'] or http_probe['error']})",
            })
        else:
            if is_nginx:
                score += 35
                family_note = (
                    "OpenResty is built on Nginx core and shares location/alias config semantics."
                    if nginx_match == "openresty"
                    else "Nginx edge detected — alias, dotfile & header hardening directly applies."
                )
                signals.append({
                    "module": "headers",
                    "name": f"Nginx-Family Edge ({nginx_match})",
                    "matched": True,
                    "points": 35,
                    "detail": f"Server: '{server_header}'. {family_note}",
                })
            else:
                signals.append({
                    "module": "headers",
                    "name": "Web Server Fingerprint",
                    "matched": False,
                    "points": 0,
                    "detail": (
                        f"Server: '{server_header or 'hidden'}' "
                        "(non-Nginx banner; general web/OS patching still applies)."
                    ),
                })

            if version_disclosed or powered_by:
                score += 10
                signals.append({
                    "module": "headers",
                    "name": "Version / Stack Banner Disclosure",
                    "matched": True,
                    "points": 10,
                    "detail": f"Server='{server_header}', X-Powered-By='{powered_by or 'none'}'.",
                })
            if missing_headers:
                pts = min(20, len(missing_headers) * 4)
                score += pts
                signals.append({
                    "module": "headers",
                    "name": "Missing Defensive HTTP Headers",
                    "matched": True,
                    "points": pts,
                    "detail": f"Missing {len(missing_headers)}/{len(SECURITY_HEADERS)}: {', '.join(missing_headers)}.",
                })
            else:
                signals.append({
                    "module": "headers",
                    "name": "Defensive HTTP Headers",
                    "matched": False,
                    "points": 0,
                    "detail": "All 6 baseline security headers present.",
                })
            if header_quality_issues:
                score += 5
                signals.append({
                    "module": "headers",
                    "name": "Header Policy Strength (OWASP OSHP)",
                    "matched": True,
                    "points": 5,
                    "detail": "; ".join(header_quality_issues),
                })
            if missing_cross_origin:
                score += 4
                signals.append({
                    "module": "headers",
                    "name": "Cross-Origin Isolation (COOP / CORP)",
                    "matched": True,
                    "points": 4,
                    "detail": f"Missing modern isolation headers: {', '.join(missing_cross_origin)}.",
                })
            if not cdn_detected:
                score += 10
                signals.append({
                    "module": "headers",
                    "name": "Direct Origin Exposure (No CDN/WAF Banner)",
                    "matched": True,
                    "points": 10,
                    "detail": "No managed CDN/WAF banner detected in headers; origin config hygiene is critical.",
                })
            if weak_cookies or cors_wildcard:
                score += 5
                parts = []
                if weak_cookies:
                    parts.append(f"cookies missing Secure/HttpOnly/SameSite: {', '.join(weak_cookies[:4])}")
                if cors_wildcard:
                    parts.append("CORS wildcard '*'")
                signals.append({
                    "module": "headers",
                    "name": "Cookie / CORS Hygiene",
                    "matched": True,
                    "points": 5,
                    "detail": "; ".join(parts),
                })
            if not https_ok or not http_redirects_https:
                score += 5
                signals.append({
                    "module": "headers",
                    "name": "HTTPS Redirect Posture",
                    "matched": True,
                    "points": 5,
                    "detail": "HTTPS unavailable or HTTP does not redirect to HTTPS.",
                })

    if "tls" in selected:
        tls_info = _passive_tls_probe(target, timeout=bounded_timeout)
        module_details["tls"] = tls_info
        if tls_info["reachable"]:
            reachable = True
            https_ok = True
            legacy = tls_info["protocol"] in {"TLSv1", "TLSv1.1", "SSLv3"}
            weak_cipher = _is_weak_tls_cipher(tls_info["protocol"], tls_info["cipher"])
            expiring = tls_info["days_left"] is not None and tls_info["days_left"] < 30
            tls_info["weak_cipher"] = weak_cipher
            if legacy or weak_cipher or expiring:
                score += 10
                reasons: list[str] = []
                if legacy:
                    reasons.append(f"legacy protocol {tls_info['protocol']}")
                if weak_cipher:
                    reasons.append(f"weak/non-AEAD cipher {tls_info['cipher']}")
                if expiring:
                    reasons.append(f"certificate expires in {tls_info['days_left']}d")
                signals.append({
                    "module": "tls",
                    "name": "TLS Protocol / Cipher / Cert Hygiene",
                    "matched": True,
                    "points": 10,
                    "detail": (
                        f"{'; '.join(reasons)} "
                        f"({tls_info['protocol']}, {tls_info['cipher']}, expires {tls_info['not_after']})."
                    ),
                })
            else:
                signals.append({
                    "module": "tls",
                    "name": "TLS & Certificate Health",
                    "matched": False,
                    "points": 0,
                    "detail": (
                        f"{tls_info['protocol']} | {tls_info['cipher']} | "
                        f"{tls_info['days_left']}d remaining ({tls_info['issuer']})."
                    ),
                })
        else:
            signals.append({
                "module": "tls",
                "name": "TLS Handshake (443)",
                "matched": False,
                "points": 0,
                "detail": f"TLS 443 check failed: {tls_info['error']}",
            })

    if "dns" in selected:
        dns_info = _passive_dns_probe(target, timeout=bounded_timeout)
        module_details["dns"] = dns_info
        if dns_info["available"]:
            missing_dns = [
                label
                for label, items in (("SPF", dns_info["spf"]), ("DMARC", dns_info["dmarc"]), ("CAA", dns_info["caa"]))
                if not items
            ]
            dns_quality_issues = _analyze_dns_policy_quality(dns_info)
            dns_info["policy_issues"] = dns_quality_issues
            if missing_dns or dns_quality_issues:
                pts = min(10, len(missing_dns) * 4 + len(dns_quality_issues) * 3)
                score += pts
                detail_parts: list[str] = []
                if missing_dns:
                    detail_parts.append(f"Missing records: {', '.join(missing_dns)}")
                if dns_quality_issues:
                    detail_parts.extend(dns_quality_issues)
                signals.append({
                    "module": "dns",
                    "name": f"DNS / Email Hardening ({dns_info['root']})",
                    "matched": True,
                    "points": pts,
                    "detail": f"{'; '.join(detail_parts)} (MX count: {len(dns_info['mx'])}).",
                })
            else:
                signals.append({
                    "module": "dns",
                    "name": f"DNS / Email Hardening ({dns_info['root']})",
                    "matched": False,
                    "points": 0,
                    "detail": "SPF, DMARC (enforcing), and CAA records are all configured.",
                })

    if "hygiene" in selected and reachable:
        hygiene = _passive_hygiene_probe(target, "https" if https_ok else "http", timeout=bounded_timeout)
        module_details["hygiene"] = hygiene
        issues = []
        if hygiene["interesting_disallow"]:
            issues.append(f"robots.txt reveals sensitive paths: {', '.join(hygiene['interesting_disallow'][:5])}")
        if not hygiene["security_txt_present"]:
            issues.append("missing /.well-known/security.txt (RFC 9116)")
        if issues:
            pts = 5 if len(issues) == 1 else 10
            score += pts
            signals.append({
                "module": "hygiene",
                "name": "Web Disclosure & Hygiene",
                "matched": True,
                "points": pts,
                "detail": "; ".join(issues),
            })
        else:
            signals.append({
                "module": "hygiene",
                "name": "Web Disclosure & Hygiene",
                "matched": False,
                "points": 0,
                "detail": "security.txt present and no sensitive paths listed in robots.txt.",
            })

    score = min(100, score)
    verdict = (
        "unreachable"
        if (not reachable and "headers" in selected)
        else "high"
        if score >= 65
        else "medium"
        if score >= 35
        else "low"
    )
    snippet = build_hardening_snippet(
        target,
        server_header,
        missing_headers,
        is_nginx=is_nginx,
        missing_cross_origin=missing_cross_origin,
    )
    return {
        "target": target,
        "addresses": addresses,
        "reachable": reachable,
        "modules_run": selected,
        "applicability_score": score,
        "verdict": verdict,
        "server": server_header or "(hidden)",
        "powered_by": powered_by or "(none)",
        "is_nginx": is_nginx,
        "cdn_detected": cdn_detected,
        "https_ok": https_ok,
        "http_redirects_https": http_redirects_https,
        "missing_headers": missing_headers,
        "missing_cross_origin": missing_cross_origin,
        "header_quality_issues": header_quality_issues,
        "signals": signals,
        "details": module_details,
        "hardening_snippet": snippet,
        "note": (
            "Passive read-only posture check only (headers, TLS, DNS, robots/security.txt). "
            "Internal Nginx alias config, uploads, and OS/kernel posture require authorized config review."
        ),
    }


def add_domain_to_scope(domain: str, scope_path: Path) -> str:
    """Validate and append an operator-authorized domain to scope.txt."""
    cleaned = domain.strip()
    if "://" in cleaned:
        cleaned = urlparse(cleaned).hostname or ""
    kind, target = normalize_target(cleaned)
    if kind != "domain":
        raise ScopeError("Only domain names can be added via this endpoint")
    try:
        existing_scope = Scope.load(scope_path)
    except ScopeError:
        existing_scope = None
    if existing_scope is not None and existing_scope.allows(target):
        return target
    scope_path.parent.mkdir(parents=True, exist_ok=True)
    prefix = ""
    if scope_path.is_file():
        content = scope_path.read_text(encoding="utf-8")
        if content and not content.endswith("\n"):
            prefix = "\n"
    with scope_path.open("a", encoding="utf-8") as handle:
        handle.write(f"{prefix}{target}\n")
    return target


def list_reports(reports_root: Path | None = None, limit: int = 20) -> list[dict[str, Any]]:
    """Return metadata for recent local report.json files."""
    root = REPORTS_DIR if reports_root is None else reports_root
    if not root.is_dir():
        return []
    entries: list[dict[str, Any]] = []
    for report_file in sorted(root.glob("*/report.json"), reverse=True):
        if len(entries) >= limit:
            break
        try:
            doc = json.loads(report_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        meta = doc.get("metadata") if isinstance(doc, dict) else {}
        if not isinstance(meta, dict):
            continue
        entries.append({
            "run_id": report_file.parent.name,
            "target": str(meta.get("target") or "unknown"),
            "profile": str(meta.get("profile") or ""),
            "transport": str(meta.get("transport") or ""),
            "started_at": str(meta.get("started_at") or ""),
            "findings_count": len(doc.get("findings") or []) if isinstance(doc.get("findings"), list) else 0,
        })
    return entries


def load_report(run_id: str, reports_root: Path | None = None) -> dict[str, Any]:
    """Safely load a local report.json by run directory name."""
    if not run_id or "/" in run_id or "\\" in run_id or ".." in run_id:
        raise ScopeError("Invalid report run_id")
    root = (REPORTS_DIR if reports_root is None else reports_root).resolve()
    candidate = (root / run_id / "report.json").resolve()
    if root not in candidate.parents or not candidate.is_file():
        raise ScopeError("Report not found")
    if candidate.stat().st_size > 16 * 1024 * 1024:
        raise ScopeError("Report exceeds 16 MiB safety limit")
    doc = json.loads(candidate.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ScopeError("Invalid report structure")
    return doc


def make_handler(scope_path: Path, html_path: Path | None = None) -> type[BaseHTTPRequestHandler]:
    target_html = UI_HTML_PATH if html_path is None else html_path
    if not target_html.is_file():
        raise ScopeError(f"Workbench HTML asset not found: {target_html}")
    html_bytes = target_html.read_bytes()
    offline_csp = (
        b"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        b"img-src data:; base-uri 'none'; form-action 'none';"
    )
    local_api_csp = (
        b"default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        b"img-src data:; base-uri 'none'; form-action 'none';"
    )
    served_html = html_bytes.replace(offline_csp, local_api_csp)

    class PoCHandler(BaseHTTPRequestHandler):
        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path in {"/", "/index.html"}:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(served_html)))
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(served_html)
                return
            if parsed.path == "/api/health":
                self._send_json(
                    200,
                    {"status": "ok", "scope_file": str(scope_path), "mode": "passive-modular", "modules": ALL_MODULES},
                )
                return
            if parsed.path == "/api/scope":
                try:
                    scope = Scope.load(scope_path)
                    entries = sorted(scope.domains) + sorted(f".{s}" for s in scope.suffixes)
                except ScopeError:
                    entries = []
                self._send_json(200, {"scope_file": str(scope_path), "entries": entries})
                return
            if parsed.path == "/api/reports":
                self._send_json(200, {"reports": list_reports()})
                return
            if parsed.path.startswith("/api/reports/"):
                run_id = unquote(parsed.path[len("/api/reports/") :])
                try:
                    doc = load_report(run_id)
                except (ScopeError, OSError, json.JSONDecodeError) as exc:
                    self._send_json(404, {"error": str(exc)})
                    return
                self._send_json(200, doc)
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path not in {"/api/check", "/api/scope/add"}:
                self._send_json(404, {"error": "Not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"})
                return
            if length <= 0 or length > 8192:
                self._send_json(400, {"error": "Invalid request body size"})
                return
            raw = self.rfile.read(length)
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Invalid JSON"})
                return
            domain = str(body.get("domain") or "").strip()
            if not domain:
                self._send_json(400, {"error": "Domain is required"})
                return

            if parsed.path == "/api/scope/add":
                if body.get("confirmed") is not True:
                    self._send_json(400, {"error": "Explicit authorization confirmation is required"})
                    return
                try:
                    added = add_domain_to_scope(domain, scope_path)
                except (ScopeError, OSError) as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                self._send_json(200, {"status": "added", "target": added, "scope_file": str(scope_path)})
                return

            raw_modules = body.get("modules")
            selected_modules = [str(m) for m in raw_modules] if isinstance(raw_modules, list) else None
            try:
                timeout_val = float(body.get("timeout", 6.0))
            except (TypeError, ValueError):
                timeout_val = 6.0

            try:
                result = evaluate_applicability(domain, scope_path, modules=selected_modules, timeout=timeout_val)
            except ScopeError as exc:
                msg = str(exc)
                out_of_scope = "outside the declared scope" in msg or "Scope file not found" in msg
                normalized_candidate = ""
                if out_of_scope:
                    try:
                        raw_clean = urlparse(domain).hostname or "" if "://" in domain else domain
                        kind, normalized_candidate = normalize_target(raw_clean)
                        if kind != "domain":
                            out_of_scope = False
                            normalized_candidate = ""
                    except ScopeError:
                        out_of_scope = False
                self._send_json(
                    403,
                    {"error": msg, "out_of_scope": out_of_scope, "target": normalized_candidate},
                )
                return
            self._send_json(200, result)

        def log_message(self, format: str, *args: Any) -> None:
            sys.stderr.write(f"[scope-scan-workbench] {self.address_string()} - {format % args}\n")

    return PoCHandler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run local Security Posture Workbench UI & passive check API")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind address (127.0.0.1 or ::1)")
    parser.add_argument("--port", type=int, default=8088, help="Bind port (default: 8088)")
    parser.add_argument("--scope", type=Path, default=ROOT_DIR / "scope.txt", help="Authorized scope.txt path")
    args = parser.parse_args(argv)

    try:
        addr = ipaddress.ip_address(args.host)
    except ValueError:
        parser.error(f"Invalid bind host: {args.host!r}")
    if not addr.is_loopback:
        parser.error("For safety, --host must be a loopback address (127.0.0.1 or ::1)")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")

    scope_path = args.scope.resolve()
    if not scope_path.is_file():
        scope_path.write_text("# Authorized domains and networks\n127.0.0.1/32\nexample.com\n", encoding="utf-8")

    server = ThreadingHTTPServer((args.host, args.port), make_handler(scope_path))
    print(f"Security Posture Workbench running at http://{args.host}:{args.port}/", flush=True)
    print(f"Authorized scope allowlist: {scope_path}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
