"""Real-time parallel passive security posture engine with transparent A+..F grading and SARIF 2.1.0 export.

Standards aligned:
- OWASP Secure Headers Project (OSHP) & MDN HTTP Observatory
- Mozilla Server Side TLS (Intermediate Profile)
- RFC 7208 (SPF), RFC 7489 (DMARC), RFC 8461 (MTA-STS), RFC 8659 (CAA), RFC 9116 (security.txt)
"""

from __future__ import annotations

import re
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlparse

from . import __version__
from .cve_db import match_target_cves
from .net import (
    Scope,
    ScopeError,
    dig_records,
    normalize_domain,
    pinned_http_request,
    pinned_tls_probe,
    resolve_and_validate,
    root_domain,
)
from .purple import generate_purple_pack
from .remediation import generate_remediation_kit
from .storage import Storage
from .wire import probe_wire_telemetry

ALL_MODULES = ("headers", "tls", "dns", "hygiene", "wire")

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

NGINX_FAMILY_MARKERS = ("nginx", "openresty", "tengine")
CDN_WAF_HINTS = (
    "cloudflare",
    "akamai",
    "fastly",
    "cloudfront",
    "imperva",
    "sucuri",
    "ddos-guard",
    "vercel",
    "netlify",
)
SENSITIVE_ROBOTS_TOKENS = (
    "/admin",
    "/backup",
    "/config",
    "/wp-admin",
    "/cgi-bin",
    "/private",
    "/api/",
    "/debug",
    "/.git",
    "/.env",
)

WEAK_TLS_CIPHER_TOKENS = ("CBC", "3DES", "DES", "RC4", "NULL", "EXPORT", "MD5", "ANON")
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_DMARC_POLICY_RE = re.compile(r"(?:^|;)\s*p\s*=\s*([a-z]+)", re.IGNORECASE)
_SEC_EXPIRES_RE = re.compile(r"^expires:\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 85:
        return "A-"
    if score >= 80:
        return "B+"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def is_weak_tls_cipher(protocol: str, cipher: str) -> bool:
    """Detect non-AEAD, CBC, legacy, or non-PFS ciphers per Mozilla Server Side TLS."""
    upper = cipher.upper()
    if not upper or upper == "UNKNOWN":
        return False
    if any(tok in upper for tok in WEAK_TLS_CIPHER_TOKENS):
        return True
    return protocol != "TLSv1.3" and "ECDHE" not in upper


def detect_cdn_waf(headers: dict[str, str]) -> str | None:
    """Detect managed CDN/WAF strictly from authoritative edge/proxy headers.

    Never inspect policy/reporting headers such as Content-Security-Policy or Report-To,
    which often reference third-party CDNs (e.g. cdnjs.cloudflare.com) on direct origins.
    """
    server_lower = headers.get("server", "").lower()
    via_lower = headers.get("via", "").lower()
    x_cdn_lower = headers.get("x-cdn", "").lower()
    x_powered_lower = headers.get("x-powered-by", "").lower()
    edge_markers = (
        ("cloudflare", "cf-ray" in headers or "cf-cache-status" in headers or "cloudflare" in server_lower),
        (
            "cloudfront",
            "x-amz-cf-id" in headers
            or "x-amz-cf-pop" in headers
            or "cloudfront" in via_lower
            or "cloudfront" in server_lower,
        ),
        (
            "fastly",
            "x-fastly-request-id" in headers
            or "fastly-restarts" in headers
            or "fastly" in via_lower
            or "fastly" in server_lower,
        ),
        (
            "akamai",
            "akamai-grn" in headers
            or "x-akamai-transformed" in headers
            or "akamai" in server_lower
            or "akamaighost" in server_lower,
        ),
        (
            "imperva",
            "x-iinfo" in headers or "imperva" in x_cdn_lower or "incapsula" in x_cdn_lower,
        ),
        ("sucuri", "x-sucuri-id" in headers or "sucuri" in server_lower),
        ("vercel", "x-vercel-id" in headers or "vercel" in server_lower),
        ("netlify", "x-nf-request-id" in headers or "netlify" in server_lower),
        ("ddos-guard", "ddos-guard" in server_lower or "ddos-guard" in x_powered_lower),
    )
    for name, matched in edge_markers:
        if matched:
            return name
    return None


def analyze_header_quality(headers: dict[str, str]) -> list[str]:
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
        directives: dict[str, str] = {}
        for part in csp_lower.split(";"):
            tokens = part.strip().split(None, 1)
            if tokens:
                directives[tokens[0]] = tokens[1] if len(tokens) > 1 else ""
        script_policy = directives.get("script-src", directives.get("default-src", ""))
        weak_csp: list[str] = []
        if "'unsafe-inline'" in script_policy:
            weak_csp.append("script-src 'unsafe-inline'")
        if "'unsafe-eval'" in csp_lower:
            weak_csp.append("'unsafe-eval'")
        if re.search(r"(^|\s)\*(\s|$)", script_policy) or re.search(r"(^|\s)\*(\s|$)", directives.get("default-src", "")):
            weak_csp.append("wildcard '*'")
        if weak_csp:
            issues.append(f"weak CSP directives ({', '.join(weak_csp)})")
    return issues


def analyze_dns_policy_quality(dns_info: dict[str, Any]) -> list[str]:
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


def _passive_dns_probe(domain: str, timeout: float) -> dict[str, Any]:
    root = root_domain(domain)
    if not shutil.which("dig"):
        return {
            "available": False,
            "root": root,
            "spf": [],
            "dmarc": [],
            "caa": [],
            "mx": [],
            "mta_sts": [],
        }
    with ThreadPoolExecutor(max_workers=5) as pool:
        f_txt = pool.submit(dig_records, root, "TXT", timeout)
        f_dmarc = pool.submit(dig_records, f"_dmarc.{root}", "TXT", timeout)
        f_caa = pool.submit(dig_records, root, "CAA", timeout)
        f_mx = pool.submit(dig_records, root, "MX", timeout)
        f_sts = pool.submit(dig_records, f"_mta-sts.{root}", "TXT", timeout)
        txt_records = f_txt.result()
        dmarc_records = f_dmarc.result()
        caa = f_caa.result()
        mx = f_mx.result()
        mta_sts_raw = f_sts.result()
    spf = [r for r in txt_records if r.lower().startswith("v=spf1")]
    dmarc = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]
    mta_sts = [r for r in mta_sts_raw if "v=stsv1" in r.lower()]
    return {
        "available": True,
        "root": root,
        "spf": spf,
        "dmarc": dmarc,
        "caa": caa,
        "mx": mx,
        "mta_sts": mta_sts,
    }


def _passive_hygiene_probe(
    host: str,
    pinned_ip: str,
    scheme: str,
    timeout: float,
    *,
    home_path: str = "/",
) -> dict[str, Any]:
    with ThreadPoolExecutor(max_workers=3) as pool:
        f_robots = pool.submit(pinned_http_request, host, pinned_ip, scheme, method="GET", path="/robots.txt", timeout=timeout)
        f_sec = pool.submit(
            pinned_http_request,
            host,
            pinned_ip,
            scheme,
            method="GET",
            path="/.well-known/security.txt",
            timeout=timeout,
            max_bytes=8192,
        )
        f_home = pool.submit(
            pinned_http_request,
            host,
            pinned_ip,
            scheme,
            method="GET",
            path=home_path or "/",
            timeout=timeout,
            max_bytes=16384,
        )
        robots = f_robots.result()
        sec_txt = f_sec.result()
        home = f_home.result()
    interesting_disallow: list[str] = []
    if robots["reachable"] and robots["status"] == 200:
        for line in robots["body"].splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean.lower().startswith("disallow:"):
                path_val = clean.split(":", 1)[1].strip()
                if any(tok in path_val.lower() for tok in SENSITIVE_ROBOTS_TOKENS):
                    interesting_disallow.append(path_val)

    sec_body = sec_txt["body"] if sec_txt["reachable"] and sec_txt["status"] == 200 else ""
    has_security_txt = bool(sec_body and "contact:" in sec_body.lower())
    security_txt_expired = False
    if has_security_txt:
        exp_match = _SEC_EXPIRES_RE.search(sec_body)
        if exp_match:
            raw_exp = exp_match.group(1).strip()
            try:
                exp_dt = datetime.fromisoformat(raw_exp)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=UTC)
                security_txt_expired = exp_dt < datetime.now(UTC)
            except ValueError:
                security_txt_expired = False
    home_html = home["body"] if home["reachable"] and home["status"] in {200, 301, 302, 403} else ""
    return {
        "robots_status": robots["status"],
        "interesting_disallow": sorted(set(interesting_disallow))[:10],
        "security_txt_present": has_security_txt,
        "security_txt_expired": security_txt_expired,
        "security_txt_status": sec_txt["status"],
        "home_html": home_html[:16384],
    }


def _follow_canonical_redirects(
    initial_resp: dict[str, Any],
    initial_host: str,
    initial_ip: str,
    *,
    scope: Scope | None,
    timeout: float,
    max_hops: int = 4,
) -> dict[str, Any]:
    """Follow canonical same-root HTTPS redirects while re-validating & pinning IP on every hop."""
    cur_resp = initial_resp
    cur_host = initial_host
    cur_ip = initial_ip
    cur_path = "/"
    initial_root = root_domain(initial_host)
    initial_status = int(initial_resp.get("status") or 0)
    initial_hsts = str((initial_resp.get("headers") or {}).get("strict-transport-security") or "")
    visited: set[tuple[str, str]] = {(cur_host, cur_path)}
    chain: list[dict[str, Any]] = []
    stopped_reason = ""

    for _ in range(max_hops):
        status = int(cur_resp.get("status") or 0)
        if not cur_resp.get("reachable") or status not in {301, 302, 303, 307, 308}:
            break
        location = str((cur_resp.get("headers") or {}).get("location") or "").strip()
        if not location:
            break

        base_url = f"https://{cur_host}{cur_path}"
        abs_url = urljoin(base_url, location)
        parsed = urlparse(abs_url)
        scheme = parsed.scheme.lower()
        if scheme != "https":
            stopped_reason = f"Stopped redirect to non-HTTPS scheme ({scheme or 'unknown'})."
            break
        if parsed.port not in {None, 443}:
            stopped_reason = f"Stopped redirect to non-standard HTTPS port ({parsed.port})."
            break

        raw_next_host = (parsed.hostname or "").strip()
        if not raw_next_host:
            stopped_reason = "Stopped redirect with empty Location host."
            break
        try:
            next_host = normalize_domain(raw_next_host)
        except ScopeError as exc:
            stopped_reason = f"Stopped redirect to non-domain host: {exc}"
            break

        if root_domain(next_host) != initial_root:
            stopped_reason = f"Stopped cross-domain redirect to external root '{root_domain(next_host)}'."
            break

        if scope is not None:
            try:
                scope.require(next_host)
            except ScopeError as exc:
                stopped_reason = f"Stopped out-of-scope redirect to '{next_host}': {exc}"
                break

        next_path = parsed.path or "/"
        if not next_path.startswith("/"):
            next_path = f"/{next_path}"
        if parsed.query:
            next_path = f"{next_path}?{parsed.query}"

        if (next_host, next_path) in visited:
            stopped_reason = "Stopped redirect loop."
            break
        visited.add((next_host, next_path))

        try:
            if next_host == cur_host:
                next_ip = cur_ip
            else:
                next_addrs = resolve_and_validate(next_host, scope=scope)
                next_ip = next_addrs[0]
        except ScopeError as exc:
            stopped_reason = f"SSRF guard blocked redirect target '{next_host}': {exc}"
            break

        chain.append({
            "from": f"https://{cur_host}{cur_path}",
            "status": status,
            "to": f"https://{next_host}{next_path}",
            "pinned_ip": next_ip,
        })
        next_resp = pinned_http_request(
            next_host,
            next_ip,
            "https",
            method="HEAD",
            path=next_path,
            extra_headers={"Origin": "https://audit.scopescan.invalid"},
            timeout=timeout,
        )
        cur_resp = next_resp
        cur_host = next_host
        cur_ip = next_ip
        cur_path = next_path
        if not next_resp.get("reachable"):
            stopped_reason = f"Redirect target https://{next_host}{next_path} unreachable."
            break

    return {
        "final_resp": cur_resp,
        "final_host": cur_host,
        "final_ip": cur_ip,
        "final_path": cur_path,
        "initial_status": initial_status,
        "initial_hsts": initial_hsts,
        "redirect_chain": chain,
        "stopped_reason": stopped_reason,
    }


def _check(
    check_id: str,
    category: str,
    title: str,
    status: str,
    severity: str,
    delta: int,
    evidence: str,
    reference: str,
    remediation_topic: str = "headers",
) -> dict[str, Any]:
    return {
        "id": check_id,
        "category": category,
        "title": title,
        "status": status,  # pass | warn | fail | info
        "severity": severity,  # critical | high | medium | low | info
        "delta": delta,
        "evidence": evidence,
        "reference": reference,
        "remediation_topic": remediation_topic,
    }


def run_passive_audit(
    domain: str,
    *,
    scope: Scope | None = None,
    modules: list[str] | None = None,
    timeout: float = 6.0,
    storage: Storage | None = None,
) -> dict[str, Any]:
    """Execute a 100% real, SSRF-safe, parallel passive perimeter audit."""
    started = time.perf_counter()
    target = normalize_domain(domain)
    if scope is not None:
        scope.require(target)

    addresses = resolve_and_validate(target, scope=scope)
    pinned_ip = addresses[0]
    bounded_timeout = max(2.0, min(15.0, float(timeout)))
    selected = [m for m in (modules or list(ALL_MODULES)) if m in ALL_MODULES] or ["headers"]

    # Execute network probes concurrently against the validated pinned IP
    https_probe: dict[str, Any] = {"reachable": False, "status": 0, "headers": {}, "cookies": [], "error": None}
    http_probe: dict[str, Any] = {"reachable": False, "status": 0, "headers": {}, "cookies": [], "error": None}
    tls_info: dict[str, Any] = {"reachable": False, "error": None}
    dns_info: dict[str, Any] = {"available": False, "root": root_domain(target)}
    hygiene: dict[str, Any] = {}
    wire_info: dict[str, Any] = {"reachable": False}

    with ThreadPoolExecutor(max_workers=6) as pool:
        f_https = (
            pool.submit(
                pinned_http_request,
                target,
                pinned_ip,
                "https",
                method="HEAD",
                path="/",
                extra_headers={"Origin": "https://audit.scopescan.invalid"},
                timeout=bounded_timeout,
            )
            if "headers" in selected
            else None
        )
        f_http = (
            pool.submit(
                pinned_http_request,
                target,
                pinned_ip,
                "http",
                method="HEAD",
                path="/",
                timeout=bounded_timeout,
            )
            if "headers" in selected
            else None
        )
        f_tls = pool.submit(pinned_tls_probe, target, pinned_ip, bounded_timeout) if "tls" in selected else None
        f_dns = pool.submit(_passive_dns_probe, target, bounded_timeout) if "dns" in selected else None
        f_wire = (
            pool.submit(probe_wire_telemetry, target, pinned_ip, timeout=min(5.0, bounded_timeout))
            if "wire" in selected
            else None
        )

        if f_https is not None:
            https_probe = f_https.result()
        if f_http is not None:
            http_probe = f_http.result()
        if f_tls is not None:
            tls_info = f_tls.result()
        if f_dns is not None:
            dns_info = f_dns.result()
        if f_wire is not None:
            wire_info = f_wire.result()

    canonical_host = target
    canonical_ip = pinned_ip
    canonical_path = "/"
    canonical_https_probe = https_probe
    redirect_meta: dict[str, Any] = {
        "final_host": target,
        "final_ip": pinned_ip,
        "final_path": "/",
        "initial_status": int(https_probe.get("status") or 0),
        "initial_hsts": str((https_probe.get("headers") or {}).get("strict-transport-security") or ""),
        "redirect_chain": [],
        "stopped_reason": "",
    }
    if "headers" in selected and https_probe["reachable"] and int(https_probe.get("status") or 0) in {301, 302, 303, 307, 308}:
        redirect_meta = _follow_canonical_redirects(
            https_probe,
            target,
            pinned_ip,
            scope=scope,
            timeout=bounded_timeout,
        )
        canonical_https_probe = redirect_meta["final_resp"]
        canonical_host = str(redirect_meta["final_host"] or target)
        canonical_ip = str(redirect_meta["final_ip"] or pinned_ip)
        canonical_path = str(redirect_meta["final_path"] or "/")

    reachable = bool(canonical_https_probe["reachable"] or http_probe["reachable"] or tls_info.get("reachable"))
    https_ok = bool(canonical_https_probe["reachable"] or tls_info.get("reachable"))
    if "hygiene" in selected and reachable:
        hygiene = _passive_hygiene_probe(
            canonical_host,
            canonical_ip,
            "https" if https_ok else "http",
            bounded_timeout,
            home_path=canonical_path,
        )

    checks: list[dict[str, Any]] = []
    score = 100
    server_header = ""
    powered_by = ""
    is_nginx = False
    nginx_match: str | None = None
    cdn_detected: str | None = None
    missing_headers: list[str] = []
    missing_cross_origin: list[str] = []
    header_quality_issues: list[str] = []
    http_redirects_https = False
    module_details: dict[str, Any] = {}

    if "headers" in selected:
        primary = canonical_https_probe if canonical_https_probe["reachable"] else http_probe
        headers = primary["headers"]
        server_header = headers.get("server", "")
        powered_by = headers.get("x-powered-by", "") or headers.get("x-aspnet-version", "")
        server_lower = server_header.lower()
        nginx_match = next((m for m in NGINX_FAMILY_MARKERS if m in server_lower), None)
        is_nginx = nginx_match is not None
        version_disclosed = "/" in server_header and any(ch.isdigit() for ch in server_header.split("/", 1)[1])
        cdn_detected = detect_cdn_waf(headers)
        missing_headers = [h for h in SECURITY_HEADERS if h not in headers]
        missing_cross_origin = [h for h in CROSS_ORIGIN_HEADERS if h not in headers]
        header_quality_issues = analyze_header_quality(headers)
        http_redirects_https = (
            http_probe["reachable"]
            and http_probe["status"] in {301, 302, 307, 308}
            and http_probe["headers"].get("location", "").lower().startswith("https://")
        )
        acao = headers.get("access-control-allow-origin", "").strip()
        acac = headers.get("access-control-allow-credentials", "").strip().lower() == "true"
        cors_wildcard = acao == "*"
        cors_reflected = acao.lower() == "https://audit.scopescan.invalid"
        weak_cookies = [
            c.split(";", 1)[0].strip()
            for c in primary["cookies"]
            if "httponly" not in c.lower() or "secure" not in c.lower() or "samesite=" not in c.lower()
        ]
        redirect_chain = list(redirect_meta.get("redirect_chain") or [])
        module_details["headers"] = {
            "https_status": canonical_https_probe["status"],
            "initial_https_status": redirect_meta["initial_status"],
            "final_host": canonical_host,
            "final_url": f"https://{canonical_host}{canonical_path}" if canonical_https_probe["reachable"] else "",
            "redirect_chain": redirect_chain,
            "redirect_stopped_reason": str(redirect_meta.get("stopped_reason") or ""),
            "http_status": http_probe["status"],
            "http_redirects_https": http_redirects_https,
            "cors_wildcard": cors_wildcard,
            "cors_reflected": cors_reflected,
            "cors_credentials": acac,
            "weak_cookies": weak_cookies[:6],
            "missing_cross_origin": missing_cross_origin,
            "header_quality_issues": header_quality_issues,
            "response_headers": headers,
        }

        if not primary["reachable"]:
            score = 0
            checks.append(
                _check(
                    "http-unreachable",
                    "headers",
                    "HTTP(S) Endpoint Reachability",
                    "fail",
                    "high",
                    -100,
                    f"No HTTP/HTTPS response on {pinned_ip} ({https_probe['error'] or http_probe['error']})",
                    "Connectivity",
                )
            )
        else:
            # 1. HSTS
            if "strict-transport-security" not in headers:
                score -= 12
                checks.append(
                    _check(
                        "hdr-hsts-missing",
                        "headers",
                        "Strict-Transport-Security (HSTS)",
                        "fail",
                        "medium",
                        -12,
                        "Header missing; browsers can fall back to cleartext HTTP.",
                        "OWASP OSHP / RFC 6797",
                    )
                )
            else:
                hsts_val = headers["strict-transport-security"]
                m = _HSTS_MAX_AGE_RE.search(hsts_val)
                if not m or int(m.group(1)) < 31536000:
                    score -= 6
                    checks.append(
                        _check(
                            "hdr-hsts-weak",
                            "headers",
                            "Strict-Transport-Security (HSTS)",
                            "warn",
                            "low",
                            -6,
                            f"Weak HSTS max-age ({hsts_val}); OWASP recommends max-age=63072000; includeSubDomains.",
                            "OWASP OSHP / RFC 6797",
                        )
                    )
                else:
                    hsts_note = f"Enforced: {hsts_val}"
                    if redirect_chain and not redirect_meta.get("initial_hsts"):
                        hsts_note += f" (Note: initial {redirect_meta['initial_status']} redirect on {target} omitted HSTS before redirecting to {canonical_host})."
                    checks.append(
                        _check(
                            "hdr-hsts-ok",
                            "headers",
                            "Strict-Transport-Security (HSTS)",
                            "pass",
                            "info",
                            0,
                            hsts_note,
                            "OWASP OSHP / RFC 6797",
                        )
                    )

            # 2. CSP
            if "content-security-policy" not in headers:
                score -= 15
                checks.append(
                    _check(
                        "hdr-csp-missing",
                        "headers",
                        "Content-Security-Policy (CSP)",
                        "fail",
                        "medium",
                        -15,
                        "Missing CSP leaves the frontend without script-origin XSS mitigation.",
                        "OWASP OSHP / CWE-79",
                    )
                )
            else:
                csp_val = headers["content-security-policy"]
                csp_issues = [i for i in header_quality_issues if "CSP" in i]
                if csp_issues:
                    score -= 6
                    checks.append(
                        _check(
                            "hdr-csp-weak",
                            "headers",
                            "Content-Security-Policy (CSP)",
                            "warn",
                            "low",
                            -6,
                            f"Present but weakened: {csp_issues[0]}",
                            "MDN HTTP Observatory / CWE-79",
                        )
                    )
                else:
                    checks.append(
                        _check(
                            "hdr-csp-ok",
                            "headers",
                            "Content-Security-Policy (CSP)",
                            "pass",
                            "info",
                            0,
                            f"Strict CSP active ({csp_val if len(csp_val) <= 480 else f'{csp_val[:480]}… ({len(csp_val)}B total)'})",
                            "OWASP OSHP",
                        )
                    )

            # 3. Clickjacking (X-Frame-Options or CSP frame-ancestors)
            has_frame_ancestors = "frame-ancestors" in headers.get("content-security-policy", "").lower()
            if "x-frame-options" not in headers and not has_frame_ancestors:
                score -= 8
                checks.append(
                    _check(
                        "hdr-xfo-missing",
                        "headers",
                        "Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                        "fail",
                        "low",
                        -8,
                        "Neither X-Frame-Options nor CSP frame-ancestors is set.",
                        "OWASP OSHP / CWE-1021",
                    )
                )
            else:
                checks.append(
                    _check(
                        "hdr-xfo-ok",
                        "headers",
                        "Clickjacking Protection",
                        "pass",
                        "info",
                        0,
                        f"X-Frame-Options={headers.get('x-frame-options', '(via CSP frame-ancestors)')}",
                        "OWASP OSHP",
                    )
                )

            # 4. X-Content-Type-Options
            if headers.get("x-content-type-options", "").lower() != "nosniff":
                score -= 6
                checks.append(
                    _check(
                        "hdr-xcto-missing",
                        "headers",
                        "X-Content-Type-Options",
                        "fail",
                        "low",
                        -6,
                        "Missing 'nosniff'; browsers may MIME-sniff untrusted responses.",
                        "OWASP OSHP / CWE-16",
                    )
                )
            else:
                checks.append(
                    _check(
                        "hdr-xcto-ok",
                        "headers",
                        "X-Content-Type-Options",
                        "pass",
                        "info",
                        0,
                        "nosniff enforced.",
                        "OWASP OSHP",
                    )
                )

            # 5. Referrer-Policy & Permissions-Policy
            missing_privacy = [h for h in ("referrer-policy", "permissions-policy") if h not in headers]
            if missing_privacy:
                ded = 4 * len(missing_privacy)
                score -= ded
                checks.append(
                    _check(
                        "hdr-privacy-missing",
                        "headers",
                        "Referrer-Policy & Permissions-Policy",
                        "warn",
                        "low",
                        -ded,
                        f"Missing: {', '.join(missing_privacy)}.",
                        "OWASP OSHP",
                    )
                )
            else:
                checks.append(
                    _check(
                        "hdr-privacy-ok",
                        "headers",
                        "Referrer-Policy & Permissions-Policy",
                        "pass",
                        "info",
                        0,
                        f"Referrer-Policy={headers['referrer-policy']}",
                        "OWASP OSHP",
                    )
                )

            # 6. Cross-Origin Isolation (COOP / CORP)
            if missing_cross_origin:
                ded = 3 * len(missing_cross_origin)
                score -= ded
                checks.append(
                    _check(
                        "hdr-coop-corp-missing",
                        "headers",
                        "Cross-Origin Isolation (COOP / CORP)",
                        "warn",
                        "low",
                        -ded,
                        f"Missing modern isolation headers: {', '.join(missing_cross_origin)}.",
                        "OWASP Secure Headers (OSHP)",
                    )
                )
            else:
                checks.append(
                    _check(
                        "hdr-coop-corp-ok",
                        "headers",
                        "Cross-Origin Isolation (COOP / CORP)",
                        "pass",
                        "info",
                        0,
                        f"COOP={headers['cross-origin-opener-policy']}, CORP={headers['cross-origin-resource-policy']}",
                        "OWASP Secure Headers (OSHP)",
                    )
                )

            # 7. Banner disclosure
            if version_disclosed or powered_by:
                score -= 5
                checks.append(
                    _check(
                        "hdr-banner-leak",
                        "headers",
                        "Server / Stack Version Disclosure",
                        "warn",
                        "low",
                        -5,
                        f"Server='{server_header or 'none'}', X-Powered-By='{powered_by or 'none'}'.",
                        "MITRE T1592.002 / CWE-200",
                    )
                )
            else:
                checks.append(
                    _check(
                        "hdr-banner-ok",
                        "headers",
                        "Edge Fingerprint & Banner Hygiene",
                        "pass",
                        "info",
                        0,
                        f"Server='{server_header or 'hidden'}' (no explicit version disclosed)"
                        + (f" • CDN/WAF: {cdn_detected}" if cdn_detected else " • Direct Origin"),
                        "MITRE T1592.002",
                    )
                )

            # 8. HTTP -> HTTPS redirect
            if not https_ok:
                score -= 20
                checks.append(
                    _check(
                        "transport-no-https",
                        "tls",
                        "HTTPS Availability",
                        "fail",
                        "high",
                        -20,
                        f"HTTPS (443) failed: {https_probe['error'] or 'unreachable'}.",
                        "OWASP ASVS V9 / CWE-319",
                        "tls",
                    )
                )
            elif not http_redirects_https and http_probe["reachable"]:
                score -= 8
                checks.append(
                    _check(
                        "transport-no-redirect",
                        "tls",
                        "HTTP → HTTPS Redirect",
                        "warn",
                        "medium",
                        -8,
                        f"Port 80 returned HTTP {http_probe['status']} without redirecting to https://.",
                        "MDN HTTP Observatory",
                        "tls",
                    )
                )
            else:
                checks.append(
                    _check(
                        "transport-redirect-ok",
                        "tls",
                        "HTTP → HTTPS Enforcement",
                        "pass",
                        "info",
                        0,
                        "HTTPS active" + (" and HTTP redirects cleanly to HTTPS." if http_redirects_https else "."),
                        "MDN HTTP Observatory",
                        "tls",
                    )
                )

            # 9. Cookies & CORS
            if cors_reflected and acac:
                score -= 15
                checks.append(
                    _check(
                        "cors-reflected-creds",
                        "cookies_cors",
                        "CORS Origin Reflection with Credentials",
                        "fail",
                        "high",
                        -15,
                        "Server reflected untrusted Origin with Access-Control-Allow-Credentials: true.",
                        "CWE-942 / OWASP WSTG-CLNT-07",
                        "cors",
                    )
                )
            elif cors_wildcard or cors_reflected:
                score -= 5
                checks.append(
                    _check(
                        "cors-permissive",
                        "cookies_cors",
                        "Permissive CORS Policy",
                        "warn",
                        "low",
                        -5,
                        f"Access-Control-Allow-Origin returned '{acao}'. Verify if endpoint serves sensitive data.",
                        "CWE-942",
                        "cors",
                    )
                )
            if weak_cookies:
                score -= 8
                checks.append(
                    _check(
                        "cookies-weak-flags",
                        "cookies_cors",
                        "Cookie Security Flags (Secure / HttpOnly / SameSite)",
                        "warn",
                        "medium",
                        -8,
                        f"Cookie(s) missing Secure, HttpOnly, or SameSite: {', '.join(weak_cookies[:4])}.",
                        "MDN HTTP Observatory / CWE-614",
                        "cookies",
                    )
                )
            elif not cors_wildcard and not cors_reflected:
                checks.append(
                    _check(
                        "cookies-cors-ok",
                        "cookies_cors",
                        "Cookies & CORS Posture",
                        "pass",
                        "info",
                        0,
                        "No insecure Set-Cookie flags or permissive CORS detected on root probe.",
                        "MDN HTTP Observatory",
                        "cookies",
                    )
                )

    if "tls" in selected:
        module_details["tls"] = tls_info
        if tls_info["reachable"]:
            legacy = tls_info["protocol"] in {"TLSv1", "TLSv1.1", "SSLv3"}
            weak_cipher = is_weak_tls_cipher(tls_info["protocol"], tls_info["cipher"])
            days_left = tls_info.get("days_left")
            expiring_soon = days_left is not None and days_left < 30
            tls_info["weak_cipher"] = weak_cipher
            if legacy:
                score -= 20
                checks.append(
                    _check(
                        "tls-legacy-proto",
                        "tls",
                        "Legacy TLS Protocol",
                        "fail",
                        "high",
                        -20,
                        f"Negotiated deprecated protocol {tls_info['protocol']} ({tls_info['cipher']}).",
                        "Mozilla Server Side TLS / RFC 8996",
                        "tls",
                    )
                )
            if weak_cipher:
                score -= 12
                checks.append(
                    _check(
                        "tls-weak-cipher",
                        "tls",
                        "Weak / Non-AEAD TLS Cipher",
                        "fail",
                        "medium",
                        -12,
                        f"Negotiated {tls_info['cipher']} on {tls_info['protocol']}; enforce ECDHE + GCM/ChaCha20.",
                        "Mozilla Server Side TLS (Intermediate)",
                        "tls",
                    )
                )
            if expiring_soon:
                ded = 12 if days_left is not None and days_left < 7 else 6
                score -= ded
                checks.append(
                    _check(
                        "tls-cert-expiring",
                        "tls",
                        "TLS Certificate Expiry",
                        "warn",
                        "medium",
                        -ded,
                        f"Certificate expires in {days_left} day(s) ({tls_info['not_after']}).",
                        "PKI Hygiene",
                        "tls",
                    )
                )
            if not legacy and not weak_cipher and not expiring_soon:
                checks.append(
                    _check(
                        "tls-healthy",
                        "tls",
                        "TLS Protocol, Cipher & Certificate",
                        "pass",
                        "info",
                        0,
                        f"{tls_info['protocol']} | {tls_info['cipher']} ({tls_info['cipher_bits']}-bit) | "
                        f"{days_left}d left | {tls_info['san_count']} SAN(s) | Issuer: {tls_info['issuer']}",
                        "Mozilla Server Side TLS",
                        "tls",
                    )
                )
        else:
            checks.append(
                _check(
                    "tls-unreachable",
                    "tls",
                    "TLS Handshake (Port 443)",
                    "fail",
                    "high",
                    -15 if "headers" not in selected else 0,
                    f"TLS handshake failed on {pinned_ip}:443 ({tls_info['error']}).",
                    "TLS Transport",
                    "tls",
                )
            )
            if "headers" not in selected:
                score -= 15

    if "dns" in selected:
        module_details["dns"] = dns_info
        if dns_info["available"]:
            missing_dns = [
                label
                for label, items in (("SPF", dns_info["spf"]), ("DMARC", dns_info["dmarc"]), ("CAA", dns_info["caa"]))
                if not items
            ]
            dns_quality = analyze_dns_policy_quality(dns_info)
            dns_info["policy_issues"] = dns_quality
            if missing_dns:
                ded = min(12, len(missing_dns) * 4)
                score -= ded
                checks.append(
                    _check(
                        "dns-records-missing",
                        "dns",
                        f"DNS Email & CA Protection ({dns_info['root']})",
                        "fail",
                        "medium",
                        -ded,
                        f"Missing {', '.join(missing_dns)} record(s) (MX={len(dns_info['mx'])}, "
                        f"MTA-STS={'yes' if dns_info['mta_sts'] else 'no'}).",
                        "RFC 7208 / RFC 7489 / RFC 8659",
                        "dns",
                    )
                )
            if dns_quality:
                ded = min(8, len(dns_quality) * 4)
                score -= ded
                checks.append(
                    _check(
                        "dns-policy-weak",
                        "dns",
                        f"SPF / DMARC Policy Enforcement ({dns_info['root']})",
                        "warn",
                        "medium",
                        -ded,
                        "; ".join(dns_quality),
                        "RFC 7208 / RFC 7489",
                        "dns",
                    )
                )
            if not missing_dns and not dns_quality:
                checks.append(
                    _check(
                        "dns-healthy",
                        "dns",
                        f"DNS Email & CA Hardening ({dns_info['root']})",
                        "pass",
                        "info",
                        0,
                        f"SPF, enforcing DMARC, and CAA configured (MX={len(dns_info['mx'])}, "
                        f"MTA-STS={'present' if dns_info['mta_sts'] else 'none'}).",
                        "RFC 7208 / RFC 7489 / RFC 8659",
                        "dns",
                    )
                )

    if "hygiene" in selected and reachable:
        module_details["hygiene"] = hygiene
        if hygiene.get("interesting_disallow"):
            score -= 4
            checks.append(
                _check(
                    "hygiene-robots-disclosure",
                    "hygiene",
                    "Sensitive Paths in robots.txt",
                    "warn",
                    "low",
                    -4,
                    f"Disallowed sensitive prefixes listed: {', '.join(hygiene['interesting_disallow'][:6])}.",
                    "OWASP WSTG-INFO-03",
                    "hygiene",
                )
            )
        else:
            checks.append(
                _check(
                    "hygiene-robots-ok",
                    "hygiene",
                    "robots.txt Path Hygiene",
                    "pass",
                    "info",
                    0,
                    "No sensitive prefixes disclosed in robots.txt.",
                    "OWASP WSTG-INFO-03",
                    "hygiene",
                )
            )
        if not hygiene.get("security_txt_present"):
            score -= 3
            checks.append(
                _check(
                    "hygiene-security-txt-missing",
                    "hygiene",
                    "RFC 9116 security.txt",
                    "warn",
                    "info",
                    -3,
                    "Missing /.well-known/security.txt disclosure policy.",
                    "RFC 9116",
                    "hygiene",
                )
            )
        elif hygiene.get("security_txt_expired"):
            score -= 2
            checks.append(
                _check(
                    "hygiene-security-txt-expired",
                    "hygiene",
                    "RFC 9116 security.txt Expired",
                    "warn",
                    "info",
                    -2,
                    "/.well-known/security.txt is present but its Expires timestamp is in the past.",
                    "RFC 9116",
                    "hygiene",
                )
            )
        else:
            checks.append(
                _check(
                    "hygiene-security-txt-ok",
                    "hygiene",
                    "RFC 9116 security.txt",
                    "pass",
                    "info",
                    0,
                    "Valid /.well-known/security.txt present (RFC 9116).",
                    "RFC 9116",
                    "hygiene",
                )
            )

    if "wire" in selected:
        module_details["wire"] = wire_info
        tls_wire = wire_info.get("tls_wire") or {}
        h2_wire = wire_info.get("http2") or {}
        if tls_wire.get("ok"):
            if tls_wire.get("pqc_supported"):
                checks.append(
                    _check(
                        "wire-pqc-kex",
                        "tls",
                        f"Post-Quantum TLS Key Exchange ({tls_wire.get('key_share_group')})",
                        "pass",
                        "info",
                        0,
                        f"Negotiated hybrid Post-Quantum key share {tls_wire.get('key_share_group')} (JA4S={tls_wire.get('ja4s')}).",
                        "NIST FIPS 203 (ML-KEM) / RFC 8446",
                        "tls",
                    )
                )
            else:
                checks.append(
                    _check(
                        "wire-classical-kex",
                        "tls",
                        f"TLS Wire Key Exchange ({tls_wire.get('key_share_group')})",
                        "info",
                        "info",
                        0,
                        f"Classical key exchange ({tls_wire.get('key_share_group')}, JA4S={tls_wire.get('ja4s')}); consider enabling X25519MLKEM768 hybrid PQC.",
                        "NIST FIPS 203 (ML-KEM) / RFC 8446",
                        "tls",
                    )
                )
        if h2_wire.get("ok"):
            max_streams = h2_wire.get("max_concurrent_streams")
            rr_posture = str(h2_wire.get("rapid_reset_posture") or "")
            if rr_posture == "elevated":
                score -= 4
                checks.append(
                    _check(
                        "wire-h2-rapid-reset",
                        "http2",
                        "HTTP/2 MAX_CONCURRENT_STREAMS Elevated (Burst Surface)",
                        "warn",
                        "low",
                        -4,
                        (
                            f"Binary SETTINGS frame advertises MAX_CONCURRENT_STREAMS={max_streams}, "
                            "which widens per-connection burst concurrency. Patched servers primarily mitigate "
                            "CVE-2023-44487 via RST_STREAM rate limiting; verify patch level, RST_STREAM limits, "
                            "and consider capping <= 256."
                        ),
                        "RFC 9113 / CVE-2023-44487",
                        "tls",
                    )
                )
            elif rr_posture == "hardened":
                checks.append(
                    _check(
                        "wire-h2-rapid-reset",
                        "http2",
                        "HTTP/2 Binary SETTINGS Frame (Bounded Stream Concurrency)",
                        "pass",
                        "info",
                        0,
                        (
                            f"HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS={max_streams} (bounded <= 256; "
                            "also maintain server RST_STREAM rate limiting for full CVE-2023-44487 defense)."
                        ),
                        "RFC 9113 / CVE-2023-44487",
                        "tls",
                    )
                )

    security_score = max(0, min(100, score))
    grade = "F" if (not reachable and "headers" in selected) else score_to_grade(security_score)
    risk_score = 100 - security_score
    verdict = (
        "unreachable"
        if (not reachable and "headers" in selected)
        else "high"
        if risk_score >= 45
        else "medium"
        if risk_score >= 20
        else "low"
    )

    remediation = generate_remediation_kit(
        target=target,
        root=root_domain(target),
        server_header=server_header,
        missing_headers=missing_headers,
        missing_cross_origin=missing_cross_origin,
        header_quality_issues=header_quality_issues,
        is_nginx=is_nginx,
        cdn_detected=cdn_detected,
        dns_info=dns_info,
    )

    headers_map = (module_details.get("headers") or {}).get("response_headers") or {}
    primary_cookies = (
        canonical_https_probe["cookies"]
        if ("headers" in selected and canonical_https_probe["reachable"])
        else http_probe.get("cookies", [])
    )
    home_html = str(hygiene.pop("home_html", "") or "")
    h2_wire_info = (wire_info.get("http2") or {}) if isinstance(wire_info, dict) else {}
    h2_max_streams_val = h2_wire_info.get("max_concurrent_streams") if h2_wire_info.get("ok") else None
    cve_intel = match_target_cves(
        storage,
        server_header=server_header,
        powered_by=powered_by,
        headers=headers_map,
        tls_info=tls_info,
        cookies=primary_cookies,
        html_body=home_html,
        cdn_detected=cdn_detected,
        h2_max_streams=h2_max_streams_val if isinstance(h2_max_streams_val, int) else None,
    )
    purple_pack = generate_purple_pack(
        target=target,
        server_header=server_header,
        checks=checks,
        cve_matches=cve_intel["matches"],
    )

    duration_ms = int((time.perf_counter() - started) * 1000)
    passed_count = sum(1 for c in checks if c["status"] == "pass")
    failed_count = sum(1 for c in checks if c["status"] in {"fail", "warn"})

    return {
        "engine_version": __version__,
        "target": target,
        "root_domain": root_domain(target),
        "addresses": addresses,
        "pinned_ip": pinned_ip,
        "reachable": reachable,
        "modules_run": selected,
        "duration_ms": duration_ms,
        "security_score": security_score,
        "grade": grade,
        "applicability_score": risk_score,
        "verdict": verdict,
        "server": server_header or "(hidden)",
        "powered_by": powered_by or "(none)",
        "is_nginx": is_nginx,
        "nginx_family": nginx_match,
        "cdn_detected": cdn_detected,
        "https_ok": https_ok,
        "http_redirects_https": http_redirects_https,
        "missing_headers": missing_headers,
        "missing_cross_origin": missing_cross_origin,
        "header_quality_issues": header_quality_issues,
        "summary": {
            "passed": passed_count,
            "issues": failed_count,
            "total": len(checks),
        },
        "checks": checks,
        "details": module_details,
        "cve_intel": cve_intel,
        "purple_pack": purple_pack,
        "remediation": remediation,
        "hardening_snippet": remediation["nginx"],
        "scanned_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "note": (
            "100% real passive perimeter audit (SSRF-safe pinned IP). "
            "For internal Nginx alias/dotfile checks, verify domain ownership in the Verified Audit panel."
        ),
    }


def export_sarif(scan: dict[str, Any]) -> dict[str, Any]:
    """Convert a real ScopeScan audit result into SARIF 2.1.0 for GitHub Code Scanning / CI."""
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    target = str(scan.get("target") or "unknown")

    for chk in scan.get("checks") or []:
        if chk.get("status") not in {"fail", "warn"}:
            continue
        rule_id = str(chk.get("id") or "scopescan-check")
        sev = str(chk.get("severity") or "low")
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": str(chk.get("title") or rule_id),
                "shortDescription": {"text": str(chk.get("title") or rule_id)},
                "help": {"text": f"Reference: {chk.get('reference', 'OWASP')}"},
                "defaultConfiguration": {"level": level_map.get(sev, "note")},
            })
        results.append({
            "ruleId": rule_id,
            "level": level_map.get(sev, "note"),
            "message": {"text": f"{chk.get('title')}: {chk.get('evidence')}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f"https://{target}/"},
                    }
                }
            ],
            "properties": {
                "category": chk.get("category"),
                "severity": sev,
                "scoreDelta": chk.get("delta"),
                "reference": chk.get("reference"),
            },
        })

    # Include high-confidence CVE version matches in SARIF for GitHub Code Scanning
    cve_matches = (scan.get("cve_intel") or {}).get("matches") or []
    for cve in cve_matches:
        if cve.get("match_type") != "version-match":
            continue
        cve_id = str(cve.get("cve_id") or "")
        if not cve_id:
            continue
        sev = str(cve.get("severity") or "high").lower()
        if cve_id not in seen_rules:
            seen_rules.add(cve_id)
            rules.append({
                "id": cve_id,
                "name": str(cve.get("title") or cve_id),
                "shortDescription": {"text": str(cve.get("title") or cve_id)},
                "help": {
                    "text": (
                        f"Fixed: {cve.get('fixed_version') or 'See NVD'} | "
                        f"Advisory: https://nvd.nist.gov/vuln/detail/{cve_id}"
                    )
                },
                "defaultConfiguration": {"level": level_map.get(sev, "warning")},
            })
        results.append({
            "ruleId": cve_id,
            "level": level_map.get(sev, "warning"),
            "message": {"text": f"{cve_id}: {cve.get('title')} — {cve.get('match_note')}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f"https://{target}/"},
                    }
                }
            ],
            "properties": {
                "category": "cve-advisory",
                "severity": sev,
                "cvss": cve.get("cvss"),
                "is_kev": bool(cve.get("is_kev")),
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ScopeScan Engine",
                        "version": __version__,
                        "informationUri": "https://github.com/m4rba4s/scope-scan",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
