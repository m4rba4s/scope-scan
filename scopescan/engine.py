"""Real-time parallel passive security posture engine with transparent A+..F grading and SARIF 2.1.0 export.

Standards aligned:
- OWASP Secure Headers Project (OSHP) & MDN HTTP Observatory
- Mozilla Server Side TLS (Intermediate Profile)
- RFC 7208 (SPF), RFC 7489 (DMARC), RFC 8461 (MTA-STS), RFC 8659 (CAA), RFC 9116 (security.txt)
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import time
from collections.abc import Callable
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
    has_ipv6_egress,
    is_public_routable_ip,
    normalize_domain,
    pinned_http_request,
    pinned_tls_probe,
    resolve_and_validate,
    root_domain,
    sanitize_evidence,
)
from .purple import generate_purple_pack
from .remediation import extract_csp_frame_ancestors, generate_remediation_kit
from .storage import Storage
from .wire import probe_wire_telemetry
from .wire_quic import parse_https_rr_records, probe_quic_udp

ALL_MODULES = ("headers", "tls", "dns", "hygiene", "wire")

# Two-tier global bounded pools keep total threads strictly inside TasksMax=64
# even under saturated concurrency. Tier 1 tasks may submit to Tier 2, never vice versa.
_SCAN_PROBE_POOL = ThreadPoolExecutor(max_workers=12, thread_name_prefix="scopescan-probe")
_SUB_PROBE_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="scopescan-sub")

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
    "/debug",
    "/.git",
    "/.env",
)


def _is_info_robots_path(path_val: str) -> bool:
    low = path_val.lower()
    return low == "/api" or low.startswith("/api/") or low.startswith("/api*") or "/api/" in low


def _analyze_cookies(
    raw_cookies: list[str],
) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    """Split cookie transport/CSRF flags (Secure/SameSite) from JS-readability (HttpOnly)."""
    transport_weak: list[dict[str, Any]] = []
    httponly_missing: list[str] = []
    cookie_flags: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in raw_cookies:
        name = raw.split("=", 1)[0].split(";", 1)[0].strip()
        if not name or name in seen:
            continue
        seen.add(name)
        parts = [p.strip().lower() for p in raw.split(";")[1:]]
        has_secure = "secure" in parts
        has_samesite = any(p.startswith("samesite=") and p.split("=", 1)[1].strip() in {"lax", "strict", "none"} for p in parts)
        has_httponly = "httponly" in parts
        missing: list[str] = []
        if not has_secure:
            missing.append("Secure")
        if not has_samesite:
            missing.append("SameSite")
        if missing:
            transport_weak.append({"name": name, "missing": missing})
        if not has_httponly:
            httponly_missing.append(name)
        cookie_flags.append({
            "name": name,
            "secure": has_secure,
            "samesite": has_samesite,
            "httponly": has_httponly,
        })
    return transport_weak, httponly_missing, cookie_flags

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


def _filter_ip_records(records: list[str], version: int) -> list[str]:
    valid: list[str] = []
    for raw in records:
        text = str(raw or "").strip()
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            continue
        if addr.version == version and addr.compressed not in valid:
            valid.append(addr.compressed)
    return valid


def _evaluate_caa_match(tls_info: dict[str, Any], caa_records: list[str]) -> dict[str, Any]:
    """Cross-check negotiated TLS certificate issuer against DNS CAA issue/issuewild values."""
    issuers: list[str] = []
    for raw in caa_records:
        m = re.search(r'(?:issue|issuewild)\s+"?([^"\s;]+)', str(raw or ""), re.IGNORECASE)
        if m:
            val = m.group(1).strip().lower().rstrip(".")
            if val and val not in issuers:
                issuers.append(val)
    if not issuers:
        return {"status": "no-caa", "caa_issuers": [], "matched_ca": ""}
    issuer_blob = " ".join([
        str(tls_info.get("issuer") or ""),
        str(tls_info.get("issuer_org") or ""),
        str(tls_info.get("issuer_cn") or ""),
    ]).lower()
    ca_aliases = {
        "letsencrypt.org": ("let's encrypt", "letsencrypt", "isrg"),
        "pki.goog": ("google trust", "pki.goog", "gts "),
        "digicert.com": ("digicert",),
        "sectigo.com": ("sectigo", "comodo"),
        "globalsign.com": ("globalsign",),
        "ssl.com": ("ssl.com", "ssl corporation"),
        "cloudflare.com": ("cloudflare",),
        "amazon.com": ("amazon",),
        "zerossl.com": ("zerossl",),
    }
    for caa_ca in issuers:
        if caa_ca == ";":
            continue
        if caa_ca in issuer_blob or caa_ca.split(".")[0] in issuer_blob:
            return {"status": "matched", "caa_issuers": issuers[:6], "matched_ca": caa_ca}
        for alias in ca_aliases.get(caa_ca, ()):
            if alias in issuer_blob:
                return {"status": "matched", "caa_issuers": issuers[:6], "matched_ca": caa_ca}
    return {"status": "unverified", "caa_issuers": issuers[:6], "matched_ca": ""}


def _passive_dns_probe(domain: str, timeout: float) -> dict[str, Any]:
    root = root_domain(domain)
    if not shutil.which("dig"):
        return {
            "available": False,
            "root": root,
            "a": [],
            "aaaa": [],
            "spf": [],
            "dmarc": [],
            "caa": [],
            "mx": [],
            "mta_sts": [],
            "https_rr": [],
        }
    f_a = _SUB_PROBE_POOL.submit(dig_records, domain, "A", timeout)
    f_aaaa = _SUB_PROBE_POOL.submit(dig_records, domain, "AAAA", timeout)
    f_txt = _SUB_PROBE_POOL.submit(dig_records, root, "TXT", timeout)
    f_dmarc = _SUB_PROBE_POOL.submit(dig_records, f"_dmarc.{root}", "TXT", timeout)
    f_caa = _SUB_PROBE_POOL.submit(dig_records, root, "CAA", timeout)
    f_mx = _SUB_PROBE_POOL.submit(dig_records, root, "MX", timeout)
    f_sts = _SUB_PROBE_POOL.submit(dig_records, f"_mta-sts.{root}", "TXT", timeout)
    f_https_rr = _SUB_PROBE_POOL.submit(dig_records, domain, "HTTPS", timeout)
    a_records = _filter_ip_records(f_a.result(), 4)
    aaaa_records = _filter_ip_records(f_aaaa.result(), 6)
    txt_records = f_txt.result()
    dmarc_records = f_dmarc.result()
    caa = f_caa.result()
    mx = f_mx.result()
    mta_sts_raw = f_sts.result()
    https_rr = f_https_rr.result()
    spf = [r for r in txt_records if r.lower().startswith("v=spf1")]
    dmarc = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]
    mta_sts = [r for r in mta_sts_raw if "v=stsv1" in r.lower()]
    return {
        "available": True,
        "root": root,
        "a": a_records[:8],
        "aaaa": aaaa_records[:8],
        "spf": spf,
        "dmarc": dmarc,
        "caa": caa,
        "mx": mx,
        "mta_sts": mta_sts,
        "https_rr": https_rr,
    }


def _passive_hygiene_probe(
    host: str,
    pinned_ip: str,
    scheme: str,
    timeout: float,
    *,
    home_path: str = "/",
) -> dict[str, Any]:
    f_robots = _SUB_PROBE_POOL.submit(pinned_http_request, host, pinned_ip, scheme, method="GET", path="/robots.txt", timeout=timeout)
    f_sec = _SUB_PROBE_POOL.submit(
        pinned_http_request,
        host,
        pinned_ip,
        scheme,
        method="GET",
        path="/.well-known/security.txt",
        timeout=timeout,
        max_bytes=8192,
    )
    f_home = _SUB_PROBE_POOL.submit(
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
    info_disallow: list[str] = []
    if robots["reachable"] and robots["status"] == 200:
        for line in robots["body"].splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean.lower().startswith("disallow:"):
                path_val = clean.split(":", 1)[1].strip()
                if any(tok in path_val.lower() for tok in SENSITIVE_ROBOTS_TOKENS):
                    interesting_disallow.append(path_val)
                elif _is_info_robots_path(path_val):
                    info_disallow.append(path_val)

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
        "info_disallow": sorted(set(info_disallow))[:10],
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


def _probe_dual_stack_parity(
    target: str,
    addresses: list[str],
    primary_headers: dict[str, str],
    primary_tls: dict[str, Any],
    primary_cdn: str | None,
    timeout: float,
    *,
    dns_a: list[str] | None = None,
    dns_aaaa: list[str] | None = None,
    scope: Scope | None = None,
    ipv6_egress_available: bool | None = None,
) -> dict[str, Any]:
    """Compare IPv4 and IPv6 edge posture, clearly separating DNS advertisement from L3/L4 reachability."""
    ipv4_list = list(dict.fromkeys([a for a in addresses if "." in a] + [a for a in (dns_a or []) if "." in a]))
    ipv6_list = list(dict.fromkeys([a for a in addresses if ":" in a] + [a for a in (dns_aaaa or []) if ":" in a]))
    if not ipv4_list or not ipv6_list:
        return {
            "checked": False,
            "status": "single-stack",
            "dns_dual_stack": False,
            "dns_ipv4": ipv4_list[:2],
            "dns_ipv6": ipv6_list[:2],
            "ipv4": ipv4_list[:1],
            "ipv6": ipv6_list[:1],
        }
    v4_ip = ipv4_list[0]
    v6_ip = ipv6_list[0]
    if not is_public_routable_ip(v6_ip) and not (scope is not None and scope.allows(v6_ip)):
        return {
            "checked": False,
            "status": "blocked-non-public-v6",
            "dns_dual_stack": True,
            "dns_ipv4": ipv4_list[:2],
            "dns_ipv6": ipv6_list[:2],
            "ipv4": v4_ip,
            "ipv6": v6_ip,
        }
    bounded = min(3.0, max(1.5, timeout))
    f_v6_http = _SUB_PROBE_POOL.submit(
        pinned_http_request,
        target,
        v6_ip,
        "https",
        method="HEAD",
        path="/",
        timeout=bounded,
    )
    f_v6_tls = _SUB_PROBE_POOL.submit(pinned_tls_probe, target, v6_ip, bounded)
    v6_http = f_v6_http.result()
    v6_tls = f_v6_tls.result()

    if not v6_http.get("reachable") and not v6_tls.get("reachable"):
        egress_ok = has_ipv6_egress() if ipv6_egress_available is None else bool(ipv6_egress_available)
        if egress_ok:
            return {
                "checked": True,
                "status": "ipv6-unreachable",
                "reason": "target-ipv6-unreachable",
                "dns_dual_stack": True,
                "dns_ipv4": ipv4_list[:2],
                "dns_ipv6": ipv6_list[:2],
                "ipv4": v4_ip,
                "ipv6": v6_ip,
                "v6_http_error": v6_http.get("error"),
                "v6_tls_error": v6_tls.get("error"),
            }
        return {
            "checked": False,
            "status": "ipv6-egress-unavailable",
            "reason": "scanner-host-ipv4-only",
            "dns_dual_stack": True,
            "dns_ipv4": ipv4_list[:2],
            "dns_ipv6": ipv6_list[:2],
            "ipv4": v4_ip,
            "ipv6": v6_ip,
        }

    v6_headers = v6_http.get("headers") or {}
    v6_cdn = detect_cdn_waf(v6_headers)
    drifts: list[str] = []
    origin_leak = bool(primary_cdn and not v6_cdn)
    if origin_leak:
        drifts.append(f"origin-leak (IPv4 via {primary_cdn}, IPv6 direct/no CDN)")
    elif primary_cdn != v6_cdn:
        drifts.append(f"cdn-mismatch (IPv4={primary_cdn or 'direct'}, IPv6={v6_cdn or 'direct'})")

    hsts_match = ("strict-transport-security" in primary_headers) == ("strict-transport-security" in v6_headers)
    csp_match = ("content-security-policy" in primary_headers) == ("content-security-policy" in v6_headers)
    if not hsts_match:
        drifts.append("hsts-mismatch")
    if not csp_match:
        drifts.append("csp-mismatch")

    v4_proto = str(primary_tls.get("protocol") or "")
    v6_proto = str(v6_tls.get("protocol") or "")
    if v4_proto and v6_proto and v4_proto != v6_proto:
        drifts.append(f"tls-version-mismatch (IPv4={v4_proto}, IPv6={v6_proto})")

    v4_fp = str(primary_tls.get("cert_sha256") or "")
    v6_fp = str(v6_tls.get("cert_sha256") or "")
    if v4_fp and v6_fp:
        cert_match = v4_fp == v6_fp
    else:
        cert_match = (
            str(primary_tls.get("issuer") or "") == str(v6_tls.get("issuer") or "")
            and str(primary_tls.get("not_after") or "") == str(v6_tls.get("not_after") or "")
        )
    if primary_tls.get("reachable") and v6_tls.get("reachable") and not cert_match:
        drifts.append("cert-mismatch")

    return {
        "checked": True,
        "status": "drift" if drifts else "parity",
        "dns_dual_stack": True,
        "dns_ipv4": ipv4_list[:2],
        "dns_ipv6": ipv6_list[:2],
        "ipv4": v4_ip,
        "ipv6": v6_ip,
        "v4_cdn": primary_cdn,
        "v6_cdn": v6_cdn,
        "hsts_match": hsts_match,
        "csp_match": csp_match,
        "cert_match": cert_match,
        "v4_cert_sha256": v4_fp,
        "v6_cert_sha256": v6_fp,
        "drifts": drifts,
        "origin_leak": origin_leak,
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
        "evidence": sanitize_evidence(evidence, max_len=512),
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
    on_progress: Callable[[str, str, str], None] | None = None,
) -> dict[str, Any]:
    """Execute a 100% real, SSRF-safe, parallel passive perimeter audit."""
    def _emit(phase: str, status: str, detail: str = "") -> None:
        if on_progress is not None:
            try:
                on_progress(phase, status, detail)
            except Exception:  # noqa: BLE001 — progress hook must never break audit
                pass

    started = time.perf_counter()
    target = normalize_domain(domain)
    if scope is not None:
        scope.require(target)

    _emit("dns", "running", f"Resolving and pinning IP for {target}")
    t_dns0 = time.perf_counter()
    addresses = resolve_and_validate(target, scope=scope)
    dns_ms = round((time.perf_counter() - t_dns0) * 1000.0, 2)
    pinned_ip = addresses[0]
    bounded_timeout = max(2.0, min(15.0, float(timeout)))
    selected = [m for m in (modules or list(ALL_MODULES)) if m in ALL_MODULES] or ["headers"]
    _emit("dns", "done", f"Pinned {pinned_ip} ({len(addresses)} address(es))")

    # Execute network probes concurrently against the validated pinned IP
    https_probe: dict[str, Any] = {"reachable": False, "status": 0, "headers": {}, "cookies": [], "error": None}
    http_probe: dict[str, Any] = {"reachable": False, "status": 0, "headers": {}, "cookies": [], "error": None}
    tls_info: dict[str, Any] = {"reachable": False, "error": None}
    dns_info: dict[str, Any] = {"available": False, "root": root_domain(target), "a": [], "aaaa": [], "https_rr": []}
    hygiene: dict[str, Any] = {}
    wire_info: dict[str, Any] = {"reachable": False}
    quic_info: dict[str, Any] = {"ok": False, "udp_reachable": False, "reason": "not-run"}
    http_ttfb_ms: float | None = None

    _emit("http", "running", "Probing HTTPS/HTTP, TLS, DNS, Wire, and QUIC/UDP")
    t_http0 = time.perf_counter()
    f_https = (
        _SCAN_PROBE_POOL.submit(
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
        _SCAN_PROBE_POOL.submit(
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
    f_tls = _SCAN_PROBE_POOL.submit(pinned_tls_probe, target, pinned_ip, bounded_timeout) if "tls" in selected else None
    f_dns = _SCAN_PROBE_POOL.submit(_passive_dns_probe, target, bounded_timeout) if "dns" in selected else None
    f_wire = (
        _SCAN_PROBE_POOL.submit(probe_wire_telemetry, target, pinned_ip, timeout=min(5.0, bounded_timeout))
        if "wire" in selected
        else None
    )
    f_quic = (
        _SCAN_PROBE_POOL.submit(probe_quic_udp, target, pinned_ip, timeout=min(2.5, bounded_timeout))
        if "wire" in selected
        else None
    )

    if f_https is not None:
        https_probe = f_https.result()
        http_ttfb_ms = round((time.perf_counter() - t_http0) * 1000.0, 2)
        _emit("http", "done", f"HTTPS {https_probe.get('status') or 'unreachable'}")
    if f_http is not None:
        http_probe = f_http.result()
    if f_tls is not None:
        tls_info = f_tls.result()
        _emit("tls", "done", str(tls_info.get("protocol") or "unreachable"))
    if f_dns is not None:
        dns_info = f_dns.result()
    if f_wire is not None:
        wire_info = f_wire.result()
        _emit("wire", "done", f"JA4S={((wire_info.get('tls_wire') or {}).get('ja4s') or 'n/a')}")
    if f_quic is not None:
        quic_info = f_quic.result()
        _emit("quic", "done", f"QUIC={'ok' if quic_info.get('ok') else quic_info.get('reason', 'unavailable')}")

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

    transport_weak_cookies: list[dict[str, Any]] = []
    httponly_missing_cookies: list[str] = []
    cors_issues_list: list[str] = []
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
        frame_ancestors_val = extract_csp_frame_ancestors(headers.get("content-security-policy", ""))
        missing_headers = [
            h
            for h in SECURITY_HEADERS
            if h not in headers and not (h == "x-frame-options" and frame_ancestors_val)
        ]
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
        if cors_reflected and acac:
            cors_issues_list.append("Reflected untrusted Origin with Access-Control-Allow-Credentials: true")
        elif cors_wildcard or cors_reflected:
            cors_issues_list.append(f"Permissive Access-Control-Allow-Origin: {acao}")
        transport_weak_cookies, httponly_missing_cookies, cookie_flags = _analyze_cookies(primary["cookies"])
        weak_cookies = [
            f"{c['name']} (missing {', '.join(c['missing'])})" for c in transport_weak_cookies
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
            "httponly_missing_cookies": httponly_missing_cookies[:6],
            "cookie_flags": cookie_flags[:8],
            "frame_ancestors": frame_ancestors_val or "",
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

            # 3. Clickjacking (X-Frame-Options or valid CSP frame-ancestors)
            has_frame_ancestors = bool(frame_ancestors_val)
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
                xfo_val = headers.get("x-frame-options")
                xfo_ev = (
                    f"X-Frame-Options={xfo_val}"
                    if xfo_val
                    else f"CSP frame-ancestors {frame_ancestors_val} (supersedes legacy X-Frame-Options)"
                )
                checks.append(
                    _check(
                        "hdr-xfo-ok",
                        "headers",
                        "Clickjacking Protection",
                        "pass",
                        "info",
                        0,
                        xfo_ev,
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
            if transport_weak_cookies:
                score -= 6
                checks.append(
                    _check(
                        "cookies-weak-flags",
                        "cookies_cors",
                        "Cookie Transport & CSRF Flags (Secure / SameSite)",
                        "warn",
                        "medium",
                        -6,
                        f"Cookie(s) missing Secure/SameSite: {', '.join(weak_cookies[:4])}.",
                        "MDN HTTP Observatory / CWE-614",
                        "cookies",
                    )
                )
            if httponly_missing_cookies:
                checks.append(
                    _check(
                        "cookies-httponly-review",
                        "cookies_cors",
                        "Cookie HttpOnly Flag Review (JS-Readable Cookies)",
                        "info",
                        "info",
                        0,
                        (
                            f"Cookie(s) without HttpOnly: {', '.join(httponly_missing_cookies[:4])}. "
                            "Device/UI/telemetry cookies are often intentionally readable from JS; "
                            "verify none carry auth or session tokens."
                        ),
                        "MDN HTTP Observatory / CWE-1004",
                        "cookies",
                    )
                )
            if not transport_weak_cookies and not cors_wildcard and not cors_reflected:
                checks.append(
                    _check(
                        "cookies-cors-ok",
                        "cookies_cors",
                        "Cookies & CORS Posture",
                        "pass",
                        "info",
                        0,
                        "No missing Secure/SameSite cookie flags or permissive CORS detected on root probe.",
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
        elif hygiene.get("info_disallow"):
            checks.append(
                _check(
                    "hygiene-robots-info",
                    "hygiene",
                    "robots.txt Crawl-Control Paths (Informational)",
                    "info",
                    "info",
                    0,
                    f"Common crawl-control prefix(es) listed (no penalty): {', '.join(hygiene['info_disallow'][:6])}.",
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

    if tls_info.get("reachable"):
        tls_info["caa_check"] = _evaluate_caa_match(tls_info, list(dns_info.get("caa") or []))

    if "wire" in selected:
        alt_svc_hdr = str(((module_details.get("headers") or {}).get("response_headers") or {}).get("alt-svc") or "")
        https_rr_meta = parse_https_rr_records(list(dns_info.get("https_rr") or []))
        quic_info["alt_svc_h3"] = "h3=" in alt_svc_hdr.lower() or "h3-29=" in alt_svc_hdr.lower()
        quic_info["https_rr"] = https_rr_meta
        wire_info["quic"] = quic_info
        timings = dict(wire_info.get("timings") or {})
        timings["dns_ms"] = dns_ms
        if http_ttfb_ms is not None:
            timings["http_ttfb_ms"] = http_ttfb_ms
        if quic_info.get("ok") and quic_info.get("udp_rtt_ms") is not None:
            timings["quic_rtt_ms"] = quic_info.get("udp_rtt_ms")
        wire_info["timings"] = timings

    dns_a_list = list(dns_info.get("a") or [])
    dns_aaaa_list = list(dns_info.get("aaaa") or [])
    has_v4 = any("." in a for a in addresses) or bool(dns_a_list)
    has_v6 = any(":" in a for a in addresses) or bool(dns_aaaa_list)
    dual_stack_info: dict[str, Any] = {
        "checked": False,
        "status": "single-stack",
        "dns_dual_stack": False,
        "dns_ipv4": (dns_a_list or [a for a in addresses if "." in a])[:2],
        "dns_ipv6": (dns_aaaa_list or [a for a in addresses if ":" in a])[:2],
    }
    if "headers" in selected and has_v4 and has_v6:
        _emit("dual-stack", "running", "Checking IPv4 vs IPv6 perimeter parity")
        dual_stack_info = _probe_dual_stack_parity(
            canonical_host,
            addresses,
            (module_details.get("headers") or {}).get("response_headers") or {},
            tls_info,
            cdn_detected,
            bounded_timeout,
            dns_a=dns_a_list,
            dns_aaaa=dns_aaaa_list,
            scope=scope,
        )
        _emit("dual-stack", "done", str(dual_stack_info.get("status") or "checked"))
    wire_info["dual_stack"] = dual_stack_info

    if "wire" in selected:
        module_details["wire"] = wire_info
        tls_wire = wire_info.get("tls_wire") or {}
        h2_wire = wire_info.get("http2") or {}
        if tls_wire.get("ok"):
            if tls_wire.get("downgrade_protection_canary") and tls_wire.get("negotiated_version") != "TLSv1.3":
                score -= 4
                checks.append(
                    _check(
                        "wire-downgrade-sentinel",
                        "tls",
                        f"TLS 1.3 Downgrade Sentinel ({tls_wire.get('downgrade_sentinel') or 'canary'})",
                        "warn",
                        "low",
                        -4,
                        (
                            f"ServerHello.Random ends with RFC 8446 §4.1.3 sentinel ({tls_wire.get('downgrade_sentinel')}) "
                            f"while negotiating {tls_wire.get('negotiated_version')}. Verify TLS 1.3 enablement."
                        ),
                        "RFC 8446 §4.1.3",
                        "tls",
                    )
                )
            if tls_wire.get("pqc_supported"):
                checks.append(
                    _check(
                        "wire-pqc-kex",
                        "tls",
                        f"Hybrid PQ TLS Key Exchange ({tls_wire.get('key_share_group')})",
                        "pass",
                        "info",
                        0,
                        f"Negotiated hybrid PQ key exchange {tls_wire.get('key_share_group')} (JA4S={tls_wire.get('ja4s')}); certificate signatures/authentication remain classical.",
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
        if quic_info.get("ok"):
            vers = ", ".join(quic_info.get("versions") or [])
            ech_txt = "ECH advertised" if (quic_info.get("https_rr") or {}).get("ech_present") else "no ECH"
            checks.append(
                _check(
                    "wire-quic-h3",
                    "quic",
                    "QUIC / HTTP/3 UDP Version Negotiation",
                    "pass",
                    "info",
                    0,
                    f"UDP/443 active: {vers} | RTT {quic_info.get('udp_rtt_ms', 'n/a')}ms | {ech_txt}.",
                    "RFC 9000 / RFC 9369 / RFC 9460",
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
    elif dual_stack_info.get("checked"):
        module_details["wire"] = {"reachable": False, "dual_stack": dual_stack_info}

    if dual_stack_info.get("status") == "drift":
        score -= 6
        checks.append(
            _check(
                "dual-stack-drift",
                "wire",
                "Dual-Stack Perimeter Drift (IPv4 vs IPv6)",
                "warn",
                "high" if dual_stack_info.get("origin_leak") else "medium",
                -6,
                f"Detected IPv4/IPv6 discrepancy: {'; '.join(dual_stack_info.get('drifts') or [])}.",
                "RFC 8305 / Origin Shielding",
                "tls",
            )
        )
    elif dual_stack_info.get("status") == "ipv6-unreachable":
        score -= 4
        checks.append(
            _check(
                "dual-stack-ipv6-unreachable",
                "wire",
                "Dual-Stack IPv6 Endpoint Unreachable (Lame AAAA)",
                "warn",
                "medium",
                -4,
                (
                    f"DNS advertises AAAA ({dual_stack_info.get('ipv6')}) alongside IPv4 ({dual_stack_info.get('ipv4')}), "
                    "but IPv6 TCP/TLS 443 failed from an IPv6-capable scanner."
                ),
                "RFC 8305 / Dual-Stack Operations",
                "tls",
            )
        )
    elif dual_stack_info.get("status") == "parity":
        checks.append(
            _check(
                "dual-stack-parity-ok",
                "wire",
                "Dual-Stack Perimeter Parity (IPv4 vs IPv6)",
                "pass",
                "info",
                0,
                f"IPv4 ({dual_stack_info.get('ipv4')}) and IPv6 ({dual_stack_info.get('ipv6')}) match on edge CDN, TLS, HSTS, CSP, and cert.",
                "RFC 8305 / Origin Shielding",
                "tls",
            )
        )

    _emit("scoring", "running", "Computing deterministic grade, CVE triage, and patch kit")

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

    h2_wire_info = (wire_info.get("http2") or {}) if isinstance(wire_info, dict) else {}
    h2_max_streams_val = h2_wire_info.get("max_concurrent_streams") if h2_wire_info.get("ok") else None
    headers_map = (module_details.get("headers") or {}).get("response_headers") or {}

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
        present_headers=headers_map,
        http_redirects_https=http_redirects_https,
        h2_max_streams=h2_max_streams_val if isinstance(h2_max_streams_val, int) else None,
        weak_cookie_details=transport_weak_cookies,
        httponly_cookie_names=httponly_missing_cookies,
        cors_issues=cors_issues_list,
        security_txt_missing=bool("hygiene" in selected and reachable and not hygiene.get("security_txt_present")),
        security_txt_expired=bool("hygiene" in selected and reachable and hygiene.get("security_txt_expired")),
        robots_sensitive=list(hygiene.get("interesting_disallow") or []),
    )

    primary_cookies = (
        canonical_https_probe["cookies"]
        if ("headers" in selected and canonical_https_probe["reachable"])
        else http_probe.get("cookies", [])
    )
    home_html = str(hygiene.pop("home_html", "") or "")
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


def compute_scan_diff(scan_a: dict[str, Any], scan_b: dict[str, Any]) -> dict[str, Any]:
    """Compute a deterministic security posture diff between two stored audits (A -> B)."""
    hdrs_a = dict(((scan_a.get("details") or {}).get("headers") or {}).get("response_headers") or {})
    hdrs_b = dict(((scan_b.get("details") or {}).get("headers") or {}).get("response_headers") or {})
    keys_a = {str(k).lower(): str(v) for k, v in hdrs_a.items()}
    keys_b = {str(k).lower(): str(v) for k, v in hdrs_b.items()}

    headers_added = [{"header": k, "after": keys_b[k]} for k in sorted(keys_b.keys() - keys_a.keys())]
    headers_removed = [{"header": k, "before": keys_a[k]} for k in sorted(keys_a.keys() - keys_b.keys())]
    headers_changed = [
        {"header": k, "before": keys_a[k], "after": keys_b[k]}
        for k in sorted(keys_a.keys() & keys_b.keys())
        if keys_a[k] != keys_b[k]
    ]

    wire_a = (scan_a.get("details") or {}).get("wire") or {}
    wire_b = (scan_b.get("details") or {}).get("wire") or {}
    wire_fields = (
        ("ja4s", (wire_a.get("tls_wire") or {}).get("ja4s"), (wire_b.get("tls_wire") or {}).get("ja4s")),
        ("ja3s", (wire_a.get("tls_wire") or {}).get("ja3s"), (wire_b.get("tls_wire") or {}).get("ja3s")),
        ("key_share_group", (wire_a.get("tls_wire") or {}).get("key_share_group"), (wire_b.get("tls_wire") or {}).get("key_share_group")),
        ("pqc_supported", (wire_a.get("tls_wire") or {}).get("pqc_supported"), (wire_b.get("tls_wire") or {}).get("pqc_supported")),
        ("http2.max_concurrent_streams", (wire_a.get("http2") or {}).get("max_concurrent_streams"), (wire_b.get("http2") or {}).get("max_concurrent_streams")),
        ("tcp_info.snd_mss", (wire_a.get("tcp_info") or {}).get("snd_mss"), (wire_b.get("tcp_info") or {}).get("snd_mss")),
        ("tcp_info.pmtu", (wire_a.get("tcp_info") or {}).get("pmtu"), (wire_b.get("tcp_info") or {}).get("pmtu")),
        ("quic.ok", (wire_a.get("quic") or {}).get("ok"), (wire_b.get("quic") or {}).get("ok")),
        ("dual_stack.status", (wire_a.get("dual_stack") or {}).get("status"), (wire_b.get("dual_stack") or {}).get("status")),
    )
    wire_changes = [
        {"field": name, "before": before, "after": after}
        for name, before, after in wire_fields
        if before != after and (before is not None or after is not None)
    ]

    tls_a = (scan_a.get("details") or {}).get("tls") or {}
    tls_b = (scan_b.get("details") or {}).get("tls") or {}
    tls_fields = (
        ("protocol", tls_a.get("protocol"), tls_b.get("protocol")),
        ("cipher", tls_a.get("cipher"), tls_b.get("cipher")),
        ("issuer", tls_a.get("issuer"), tls_b.get("issuer")),
        ("days_left", tls_a.get("days_left"), tls_b.get("days_left")),
        ("sct_present", tls_a.get("sct_present"), tls_b.get("sct_present")),
    )
    tls_changes = [
        {"field": name, "before": before, "after": after}
        for name, before, after in tls_fields
        if before != after and (before is not None or after is not None)
    ]

    def _status_map(scan: dict[str, Any]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for chk in scan.get("checks") or []:
            cid = str(chk.get("id") or "")
            if cid:
                out[cid] = chk
        return out

    ca = _status_map(scan_a)
    cb = _status_map(scan_b)
    issues_a = {cid for cid, c in ca.items() if c.get("status") in {"fail", "warn"}}
    issues_b = {cid for cid, c in cb.items() if c.get("status") in {"fail", "warn"}}

    checks_fixed = [
        {"id": cid, "title": str(ca[cid].get("title") or cid), "severity": str(ca[cid].get("severity") or "info")}
        for cid in sorted(issues_a - issues_b)
    ]
    checks_regressed = [
        {"id": cid, "title": str(cb[cid].get("title") or cid), "severity": str(cb[cid].get("severity") or "info")}
        for cid in sorted(issues_b - issues_a)
    ]
    checks_unchanged_issues = [
        {"id": cid, "title": str(cb[cid].get("title") or cid), "severity": str(cb[cid].get("severity") or "info")}
        for cid in sorted(issues_a & issues_b)
    ]

    cves_a = {str(m.get("cve_id") or "") for m in ((scan_a.get("cve_intel") or {}).get("matches") or []) if m.get("cve_id")}
    cves_b = {str(m.get("cve_id") or "") for m in ((scan_b.get("cve_intel") or {}).get("matches") or []) if m.get("cve_id")}

    score_a = int(scan_a.get("security_score") or 0)
    score_b = int(scan_b.get("security_score") or 0)
    target_a = str(scan_a.get("target") or "")
    target_b = str(scan_b.get("target") or "")

    same_target = target_a.lower() == target_b.lower()
    return {
        "scan_a_id": str(scan_a.get("scan_id") or ""),
        "scan_b_id": str(scan_b.get("scan_id") or ""),
        "target_a": target_a,
        "target_b": target_b,
        "same_target": same_target,
        "cross_target_warning": (
            "" if same_target else f"Comparing two different domains ({target_a} vs {target_b})."
        ),
        "scanned_at_a": str(scan_a.get("scanned_at") or ""),
        "scanned_at_b": str(scan_b.get("scanned_at") or ""),
        "score_a": score_a,
        "score_b": score_b,
        "score_delta": score_b - score_a,
        "grade_a": str(scan_a.get("grade") or "?"),
        "grade_b": str(scan_b.get("grade") or "?"),
        "headers_added": headers_added,
        "headers_removed": headers_removed,
        "headers_changed": headers_changed,
        "wire_changes": wire_changes,
        "tls_changes": tls_changes,
        "checks_fixed": checks_fixed,
        "checks_regressed": checks_regressed,
        "checks_unchanged_issues": checks_unchanged_issues,
        "cve_added": sorted(cves_b - cves_a),
        "cve_removed": sorted(cves_a - cves_b),
        "summary": {
            "fixed_count": len(checks_fixed),
            "regressed_count": len(checks_regressed),
            "headers_added_count": len(headers_added),
            "headers_removed_count": len(headers_removed),
            "wire_changes_count": len(wire_changes),
        },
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
