"""Updatable CVE & CISA KEV Intelligence Engine (curated baseline + live CISA KEV sync).

All matching is strictly passive and advisory-oriented:
- Disclosed software versions are compared numerically against upstream fixed releases
  (`version-match`), noting Linux distribution security backports.
- Product families without exposed versions emit `stack-potential` advisories so Purple
  Teams know which CVEs to verify internally without making false-positive claims.
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
from typing import Any
from urllib.parse import urljoin, urlparse

from .storage import Storage

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_MAX_KEV_BYTES = 12 * 1024 * 1024
_VERSION_RE = re.compile(r"([a-zA-Z0-9_-]+)/(\d+(?:\.\d+){1,3})")
_NUM_PARTS_RE = re.compile(r"(\d+(?:\.\d+){1,3})")

CURATED_CVES: tuple[dict[str, Any], ...] = (
    {
        "cve_id": "CVE-2023-44487",
        "vendor": "F5 / NGINX",
        "product": "NGINX / HTTP/2 Stack",
        "product_key": "nginx",
        "title": "HTTP/2 Rapid Reset Stream Cancellation DoS",
        "severity": "high",
        "cvss": 7.5,
        "cwe": "CWE-400",
        "mitre_technique": "T1499.002",
        "fixed_version": "NGINX >= 1.25.3 (1.24.1 stable) / OpenResty >= 1.21.4.3",
        "affected_lt": "1.25.3",
        "is_kev": True,
        "ransomware_use": "Unknown",
        "due_date": "2023-10-31",
        "description": "HTTP/2 protocol stream cancellation amplification allows remote denial of service bypassing MAX_CONCURRENT_STREAMS.",
        "required_action": "Upgrade NGINX/OpenResty, tune keepalive_requests/http2_max_concurrent_streams, or front with L7 CDN protection.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2021-23017",
        "vendor": "F5 / NGINX",
        "product": "NGINX Resolver",
        "product_key": "nginx",
        "title": "NGINX DNS Resolver Off-by-One Memory Corruption",
        "severity": "high",
        "cvss": 7.7,
        "cwe": "CWE-193",
        "mitre_technique": "T1190",
        "fixed_version": "NGINX >= 1.21.0 (1.20.1 stable) / OpenResty >= 1.19.3.2",
        "affected_lt": "1.21.0",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "One-byte memory overwrite in ngx_resolver_copy() when processing forged UDP DNS responses if `resolver` directive is enabled.",
        "required_action": "Upgrade NGINX/OpenResty or disable dynamic `resolver` where static upstreams suffice; restrict DNS egress to trusted resolvers.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2022-41741",
        "vendor": "F5 / NGINX",
        "product": "NGINX ngx_http_mp4_module",
        "product_key": "nginx",
        "title": "NGINX ngx_http_mp4_module Out-of-Bounds Write",
        "severity": "high",
        "cvss": 7.8,
        "cwe": "CWE-787",
        "mitre_technique": "T1190",
        "fixed_version": "NGINX >= 1.23.2 (1.22.1 stable)",
        "affected_lt": "1.23.2",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Corrupted MP4 atom offsets trigger worker memory corruption when ngx_http_mp4_module processes uploaded media.",
        "required_action": "Upgrade NGINX or disable mp4 module (`mp4;`) if unused.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2024-7347",
        "vendor": "F5 / NGINX",
        "product": "NGINX ngx_http_mp4_module",
        "product_key": "nginx",
        "title": "NGINX ngx_http_mp4_module Buffer Over-Read DoS",
        "severity": "medium",
        "cvss": 4.7,
        "cwe": "CWE-125",
        "mitre_technique": "T1499",
        "fixed_version": "NGINX >= 1.27.1 (1.26.2 stable)",
        "affected_lt": "1.27.1",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Crafted MP4 files cause buffer over-read and worker termination when ngx_http_mp4_module is active.",
        "required_action": "Upgrade to NGINX 1.27.1+ / 1.26.2+ or apply vendor distro security updates.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2021-41773",
        "vendor": "Apache",
        "product": "HTTP Server",
        "product_key": "apache",
        "title": "Apache HTTP Server 2.4.49 Path Traversal & CGI RCE",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-22",
        "mitre_technique": "T1190",
        "fixed_version": "Apache HTTP Server >= 2.4.51",
        "affected_lt": "2.4.51",
        "is_kev": True,
        "ransomware_use": "Known",
        "due_date": "2021-11-17",
        "description": "Flawed path normalization in Apache HTTP Server 2.4.49 maps URLs outside Require-protected document roots and enables CGI RCE.",
        "required_action": "Upgrade immediately to Apache HTTP Server 2.4.51 or later and enforce `Require all denied` on root directories.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2021-42013",
        "vendor": "Apache",
        "product": "HTTP Server",
        "product_key": "apache",
        "title": "Apache HTTP Server 2.4.49/2.4.50 Path Traversal Bypass",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-22",
        "mitre_technique": "T1190",
        "fixed_version": "Apache HTTP Server >= 2.4.51",
        "affected_lt": "2.4.51",
        "is_kev": True,
        "ransomware_use": "Known",
        "due_date": "2021-11-17",
        "description": "Incomplete fix for CVE-2021-41773 allowing encoded path traversal and arbitrary file read / CGI execution on 2.4.49 and 2.4.50.",
        "required_action": "Upgrade to Apache HTTP Server >= 2.4.51 (or latest 2.4 LTS) and verify mod_cgi exposure.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2023-25690",
        "vendor": "Apache",
        "product": "HTTP Server mod_proxy",
        "product_key": "apache",
        "title": "Apache HTTP Server mod_proxy HTTP Request Smuggling",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-444",
        "mitre_technique": "T1190",
        "fixed_version": "Apache HTTP Server >= 2.4.56",
        "affected_lt": "2.4.56",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Certain mod_proxy configurations with RewriteRule or ProxyPassMatch allow request splitting, WAF/ACL bypass, and cache poisoning.",
        "required_action": "Upgrade to Apache >= 2.4.56 and audit RewriteRule / ProxyPassMatch substitutions.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2023-45802",
        "vendor": "Apache",
        "product": "HTTP Server mod_http2",
        "product_key": "apache",
        "title": "Apache mod_http2 Deferred Stream Memory Exhaustion",
        "severity": "medium",
        "cvss": 5.9,
        "cwe": "CWE-400",
        "mitre_technique": "T1499",
        "fixed_version": "Apache HTTP Server >= 2.4.58",
        "affected_lt": "2.4.58",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "HTTP/2 RST stream cleanup deferral under load exhausts memory until connection termination.",
        "required_action": "Upgrade Apache HTTP Server to >= 2.4.58.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2024-27316",
        "vendor": "Apache",
        "product": "HTTP Server mod_http2",
        "product_key": "apache",
        "title": "Apache mod_http2 CONTINUATION Frame Memory Exhaustion",
        "severity": "high",
        "cvss": 7.5,
        "cwe": "CWE-400",
        "mitre_technique": "T1499",
        "fixed_version": "Apache HTTP Server >= 2.4.59",
        "affected_lt": "2.4.59",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Excessive HTTP/2 header continuation frames consume server memory before stream rejection.",
        "required_action": "Upgrade Apache HTTP Server to >= 2.4.59.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2024-38476",
        "vendor": "Apache",
        "product": "HTTP Server",
        "product_key": "apache",
        "title": "Apache Backend Content-Type Confusion / SSRF / Disclosure",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-829",
        "mitre_technique": "T1190",
        "fixed_version": "Apache HTTP Server >= 2.4.60",
        "affected_lt": "2.4.60",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Malicious backend response headers or legacy AddType/Rewrite rules may expose local files or invoke unintended handlers.",
        "required_action": "Upgrade to Apache >= 2.4.60 and replace legacy RewriteRule proxy flags cleanly.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2024-39573",
        "vendor": "Apache",
        "product": "HTTP Server mod_rewrite",
        "product_key": "apache",
        "title": "Apache mod_rewrite Potential SSRF Confusion",
        "severity": "high",
        "cvss": 7.5,
        "cwe": "CWE-918",
        "mitre_technique": "T1190",
        "fixed_version": "Apache HTTP Server >= 2.4.60",
        "affected_lt": "2.4.60",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Unsafe RewriteRule substitutions permit unintended mod_proxy dispatch resulting in SSRF.",
        "required_action": "Upgrade to Apache HTTP Server >= 2.4.60.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2024-4577",
        "vendor": "PHP Group",
        "product": "PHP CGI",
        "product_key": "php",
        "title": "PHP CGI Argument Injection via Best-Fit Character Encoding",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-78",
        "mitre_technique": "T1190",
        "fixed_version": "PHP >= 8.3.8 / 8.2.20 / 8.1.29",
        "affected_lt": "8.3.8",
        "is_kev": True,
        "ransomware_use": "Known",
        "due_date": "2024-07-03",
        "description": "Windows Best-Fit character encoding bypasses CVE-2012-1823 CGI argument-injection protections when PHP runs as CGI.",
        "required_action": "Upgrade PHP to patched 8.3.8 / 8.2.20 / 8.1.29+, disable PHP-CGI on Windows, and hide X-Powered-By.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2022-0778",
        "vendor": "OpenSSL",
        "product": "OpenSSL TLS",
        "product_key": "openssl",
        "title": "OpenSSL Infinite Loop in BN_mod_sqrt() Certificate Parsing",
        "severity": "high",
        "cvss": 7.5,
        "cwe": "CWE-835",
        "mitre_technique": "T1499",
        "fixed_version": "OpenSSL >= 3.0.2 / 1.1.1n",
        "affected_lt": "3.0.2",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Malformed elliptic curve parameters in X.509 certificates trigger an infinite CPU loop during TLS handshake verification.",
        "required_action": "Upgrade OpenSSL to >= 3.0.2 / 1.1.1n+ and recompile or update TLS-terminating web proxies.",
        "source": "curated",
    },
)


def normalize_product_key(vendor: str, product: str) -> str:
    """Normalize diverse vendor/product strings into canonical stack keys."""
    blob = f"{vendor} {product}".lower()
    if "openresty" in blob:
        return "openresty"
    if "nginx" in blob:
        return "nginx"
    if "apache" in blob and ("http server" in blob or "httpd" in blob or "mod_proxy" in blob or "mod_http2" in blob):
        return "apache"
    if "tomcat" in blob:
        return "tomcat"
    if "iis" in blob or "internet information services" in blob:
        return "iis"
    if "php" in blob:
        return "php"
    if "openssl" in blob:
        return "openssl"
    if "envoy" in blob:
        return "envoy"
    if "haproxy" in blob:
        return "haproxy"
    if "caddy" in blob:
        return "caddy"
    if "wordpress" in blob:
        return "wordpress"
    if "node" in blob or "express" in blob:
        return "nodejs"
    if "cloudflare" in blob:
        return "cloudflare"
    slug = re.sub(r"[^a-z0-9]+", "-", product.lower()).strip("-")
    return slug[:32] or "other"


def parse_semver(raw: str) -> tuple[int, ...] | None:
    match = _NUM_PARTS_RE.search(raw or "")
    if not match:
        return None
    parts = [int(p) for p in match.group(1).split(".")]
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts[:4])


def is_version_below(detected: str, upper_bound: str) -> bool:
    det = parse_semver(detected)
    bnd = parse_semver(upper_bound)
    if det is None or bnd is None:
        return False
    return det < bnd


def ensure_seeded(storage: Storage) -> int:
    """Seed the curated baseline CVE catalog if missing or incomplete."""
    count = storage.upsert_cves(list(CURATED_CVES), preserve_curated_bounds=True)
    storage.save_cve_sync_meta(
        "curated-baseline",
        catalog_version="2026.12",
        date_released="2026-12-15",
        record_count=len(CURATED_CVES),
    )
    return count


def _fetch_https_json(url: str, *, timeout: float = 15.0) -> dict[str, Any]:
    """Fetch HTTPS JSON with strict TLS verification, redirect limit, and 12 MiB cap."""
    current = url
    ctx = ssl.create_default_context()
    for _ in range(4):
        parsed = urlparse(current)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError(f"Only HTTPS feed URLs are permitted (got {current!r})")
        host = parsed.hostname or ""
        port = parsed.port or 443
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        # Uses ssl.create_default_context() with full certificate & hostname verification.
        conn = http.client.HTTPSConnection(  # nosemgrep
            host, port=port, timeout=timeout, context=ctx
        )
        try:
            conn.request(
                "GET",
                path,
                headers={"Host": host, "User-Agent": "ScopeScan-Engine/2.2", "Accept": "application/json"},
            )
            resp = conn.getresponse()
            if resp.status in {301, 302, 303, 307, 308}:
                loc = resp.getheader("Location")
                if not loc:
                    raise ValueError(f"Feed returned HTTP {resp.status} without Location")
                current = urljoin(current, loc)
                continue
            if resp.status != 200:
                raise ValueError(f"Upstream feed returned HTTP {resp.status}")
            raw = resp.read(_MAX_KEV_BYTES + 1)
            if len(raw) > _MAX_KEV_BYTES:
                raise ValueError("Upstream feed exceeded 12 MiB safety cap")
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise TypeError("Upstream feed JSON root must be an object")
            return data
        finally:
            conn.close()
    raise ValueError("Too many HTTPS redirects while fetching feed")


def parse_cisa_kev_payload(data: dict[str, Any]) -> tuple[str, str, list[dict[str, Any]]]:
    """Normalize an official CISA KEV JSON payload into cve_catalog records."""
    catalog_ver = str(data.get("catalogVersion") or "unknown").strip()
    date_rel = str(data.get("dateReleased") or "").strip()
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise TypeError("Missing 'vulnerabilities' array in CISA KEV payload")

    records: list[dict[str, Any]] = []
    for item in vulns:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        vendor = str(item.get("vendorProject") or "").strip()
        product = str(item.get("product") or "").strip()
        cwes = item.get("cwes")
        cwe_str = str(cwes[0]) if isinstance(cwes, list) and cwes else ""
        ransom = str(item.get("knownRansomwareCampaignUse") or "Unknown").strip()
        records.append({
            "cve_id": cve_id,
            "vendor": vendor,
            "product": product,
            "product_key": normalize_product_key(vendor, product),
            "title": str(item.get("vulnerabilityName") or cve_id).strip(),
            "severity": "critical" if ransom.lower() == "known" else "high",
            "cvss": 0.0,
            "cwe": cwe_str,
            "mitre_technique": "T1190",
            "fixed_version": "",
            "affected_lt": "",
            "is_kev": True,
            "ransomware_use": ransom,
            "due_date": str(item.get("dueDate") or "").strip(),
            "description": str(item.get("shortDescription") or "").strip(),
            "required_action": str(item.get("requiredAction") or "").strip(),
            "source": "cisa-kev",
        })
    return catalog_ver, date_rel, records


def sync_cisa_kev(storage: Storage, *, url: str = CISA_KEV_URL, timeout: float = 15.0) -> dict[str, Any]:
    """Download, parse, and atomically merge CISA KEV catalog into SQLite."""
    ensure_seeded(storage)
    try:
        payload = _fetch_https_json(url, timeout=timeout)
        catalog_ver, date_rel, records = parse_cisa_kev_payload(payload)
        synced = storage.upsert_cves(records, preserve_curated_bounds=True)
        storage.save_cve_sync_meta(
            "cisa-kev",
            catalog_version=catalog_ver,
            date_released=date_rel,
            record_count=synced,
            last_error="",
        )
        meta = storage.get_cve_sync_meta()
        return {
            "status": "ok",
            "catalog_version": catalog_ver,
            "date_released": date_rel,
            "synced_count": synced,
            **meta,
        }
    except Exception as exc:
        storage.save_cve_sync_meta(
            "cisa-kev",
            catalog_version="",
            date_released="",
            record_count=0,
            last_error=f"{type(exc).__name__}: {exc}",
        )
        raise


def extract_stack_fingerprints(
    server_header: str,
    powered_by: str,
    headers: dict[str, str],
    tls_info: dict[str, Any],
) -> list[dict[str, str | None]]:
    """Extract normalized product fingerprints and optional disclosed versions from passive headers."""
    fingerprints: list[dict[str, str | None]] = []
    seen_pairs: set[tuple[str, str | None]] = set()

    def _add(key: str, version: str | None, evidence: str) -> None:
        pair = (key, version)
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            fingerprints.append({"product_key": key, "version": version, "evidence": evidence})

    for hdr_name, raw_val in (("Server", server_header), ("X-Powered-By", powered_by)):
        if not raw_val:
            continue
        matched_tokens = _VERSION_RE.findall(raw_val)
        if matched_tokens:
            for token_name, ver in matched_tokens:
                key = normalize_product_key("", token_name)
                if key != "other":
                    _add(key, ver, f"{hdr_name}: {raw_val}")
                    if key == "openresty":
                        _add("nginx", None, f"{hdr_name}: {raw_val} (OpenResty builds on Nginx core)")
        else:
            key = normalize_product_key("", raw_val)
            if key != "other":
                _add(key, None, f"{hdr_name}: {raw_val} (version hidden)")
                if key == "openresty":
                    _add("nginx", None, f"{hdr_name}: {raw_val} (OpenResty builds on Nginx core)")

    lower_hdrs = {k.lower(): v for k, v in headers.items()}
    if "x-aspnet-version" in lower_hdrs:
        _add("iis", lower_hdrs["x-aspnet-version"], f"X-AspNet-Version: {lower_hdrs['x-aspnet-version']}")
    if tls_info.get("reachable") and (tls_info.get("protocol") in {"TLSv1", "TLSv1.1", "SSLv3"} or tls_info.get("weak_cipher")):
        _add("openssl", None, f"Weak/legacy TLS handshake ({tls_info.get('protocol')} / {tls_info.get('cipher')})")

    return fingerprints


def match_target_cves(
    storage: Storage | None,
    *,
    server_header: str,
    powered_by: str,
    headers: dict[str, str],
    tls_info: dict[str, Any],
) -> dict[str, Any]:
    """Adaptively correlate passive stack fingerprints against the upgradable CVE/KEV catalog."""
    fingerprints = extract_stack_fingerprints(server_header, powered_by, headers, tls_info)
    if not fingerprints:
        return {
            "fingerprints": [],
            "matches": [],
            "counts": {"total": 0, "kev": 0, "version_match": 0, "advisory": 0},
        }

    keys = [str(fp["product_key"]) for fp in fingerprints if fp.get("product_key")]
    if storage is not None:
        candidates = storage.get_cves_by_product_keys(keys, limit=40)
    else:
        key_set = set(keys)
        candidates = [dict(row) for row in CURATED_CVES if row.get("product_key") in key_set]

    fp_by_key: dict[str, dict[str, str | None]] = {}
    for fp in fingerprints:
        k = str(fp["product_key"])
        # Prefer entry with an explicit version if multiple exist for same product key
        if k not in fp_by_key or (fp.get("version") and not fp_by_key[k].get("version")):
            fp_by_key[k] = fp

    matches: list[dict[str, Any]] = []
    for cve in candidates:
        pk = str(cve.get("product_key") or "")
        matched_fp = fp_by_key.get(pk)
        if matched_fp is None:
            continue
        detected_ver = matched_fp.get("version")
        affected_lt = str(cve.get("affected_lt") or "").strip()

        if detected_ver and affected_lt:
            if not is_version_below(detected_ver, affected_lt):
                continue
            match_type = "version-match"
            confidence = "high"
            note = (
                f"Disclosed version {detected_ver} is below upstream fix (< {affected_lt}); "
                "verify Linux distro security backports."
            )
        else:
            match_type = "stack-potential"
            confidence = "advisory"
            note = (
                f"Product stack '{pk}' detected ({matched_fp.get('evidence')}); "
                "exact patch level hidden/unverified — confirm version internally."
            )

        matches.append({
            **cve,
            "match_type": match_type,
            "confidence": confidence,
            "detected_version": detected_ver or "",
            "evidence": str(matched_fp.get("evidence") or ""),
            "match_note": note,
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve['cve_id']}",
        })

    # Prioritize version-match first, then KEV, then CVSS descending
    matches.sort(
        key=lambda m: (
            1 if m["match_type"] == "version-match" else 0,
            1 if m.get("is_kev") else 0,
            float(m.get("cvss") or 0.0),
            str(m.get("cve_id") or ""),
        ),
        reverse=True,
    )
    matches = matches[:25]

    return {
        "fingerprints": fingerprints,
        "matches": matches,
        "counts": {
            "total": len(matches),
            "kev": sum(1 for m in matches if m.get("is_kev")),
            "version_match": sum(1 for m in matches if m["match_type"] == "version-match"),
            "advisory": sum(1 for m in matches if m["match_type"] == "stack-potential"),
        },
    }
