"""Updatable Multi-Feed CVE, CISA KEV, FIRST EPSS & NVD Intelligence Engine.

All matching and enrichment is strictly passive, defensive, and metadata-only:
- Curated high-precision web-edge rules live in declarative JSON (`scopescan/data/curated_cves.json`)
  and are schema-validated on load.
- External feeds (CISA KEV, FIRST EPSS, NVD API 2.0) are fetched strictly over HTTPS with
  explicit host allowlists on every redirect hop, bounded gzip decompression (anti-zip-bomb),
  and sanity checks before atomic SQLite commits.
- Zero exploit/PoC code is ever downloaded or executed; only verified advisory/reference URLs,
  non-destructive package/config verification commands, and CWE-tailored Sigma/Suricata/WAF
  detection rules are produced.
"""

from __future__ import annotations

import gzip
import http.client
import io
import json
import os
import re
import ssl
import time
import uuid
import zlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from .storage import Storage

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_CSV_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
NVD_KEV_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

ALLOWED_FEED_HOSTS: frozenset[str] = frozenset(
    {
        "www.cisa.gov",
        "cisa.gov",
        "epss.empiricalsecurity.com",
        "epss.cyentia.com",
        "api.first.org",
        "services.nvd.nist.gov",
    }
)

_MAX_KEV_BYTES = 16 * 1024 * 1024
_MAX_NVD_BYTES = 24 * 1024 * 1024
_MAX_EPSS_COMPRESSED_BYTES = 12 * 1024 * 1024
_MAX_EPSS_DECOMPRESSED_BYTES = 64 * 1024 * 1024
_CURATED_JSON_PATH = Path(__file__).resolve().parent / "data" / "curated_cves.json"

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_META_SAFE_RE = re.compile(r"[^A-Za-z0-9._:/() +-]+")
_VERSION_RE = re.compile(r"([a-zA-Z0-9_.-]+)/(\d+(?:\.\d+){1,3})")
_NUM_PARTS_RE = re.compile(r"(\d+(?:\.\d+){1,3})")
_WP_META_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*(\d+(?:\.\d+){1,3})?["\']',
    re.IGNORECASE,
)
_DRUPAL_META_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Drupal\s*(\d+)?',
    re.IGNORECASE,
)

DISTRO_BACKPORT_OS = frozenset({"ubuntu", "debian", "rhel", "centos", "alpine"})


def validate_dossier_host(raw: str) -> str:
    """Strictly validate a target hostname for dossier commands (blocks shell/CRLF injection)."""
    cleaned = (raw or "").strip().lower().rstrip(".")
    if not cleaned:
        return "example.com"
    if len(cleaned) > 253 or any(ch.isspace() for ch in cleaned):
        raise ValueError("Invalid domain parameter for CVE dossier")
    labels = cleaned.split(".")
    if len(labels) < 2 or not all(_HOST_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise ValueError("Invalid domain parameter for CVE dossier")
    return cleaned


def _safe_target_for_dossier(raw: str) -> str:
    try:
        return validate_dossier_host(raw)
    except ValueError:
        return "example.com"


def sanitize_meta_text(raw: str, *, max_len: int = 80) -> str:
    """Strip control/shell/Markdown characters from untrusted metadata query strings."""
    cleaned = (raw or "").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = _META_SAFE_RE.sub("", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


def sanitize_reference_url(raw: str) -> str:
    """Permit only safe HTTP(S) external advisory/reference URLs (blocks javascript:/data:)."""
    cleaned = (raw or "").strip()
    if not cleaned or len(cleaned) > 320:
        return ""
    if any(ch in cleaned for ch in ("\r", "\n", "\t", " ", '"', "'", "<", ">", "`")):
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        return ""
    return cleaned


def parse_semver(raw: str) -> tuple[int, ...] | None:
    match = _NUM_PARTS_RE.search(raw or "")
    if not match:
        return None
    parts = [int(p) for p in match.group(1).split(".")]
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts[:4])


def load_curated_catalog(
    path: Path = _CURATED_JSON_PATH,
) -> tuple[str, str, tuple[dict[str, Any], ...], dict[str, dict[str, Any]]]:
    """Load and strictly validate declarative curated CVEs and condition rules from JSON."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise ValueError(f"Unsupported curated CVE catalog schema in {path}")
    entries = raw.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"Curated CVE catalog {path} must define a non-empty 'entries' list")

    catalog_version = str(raw.get("catalog_version") or "2026.12").strip()
    date_released = str(raw.get("date_released") or "").strip()
    cves: list[dict[str, Any]] = []
    conditions: dict[str, dict[str, Any]] = {}
    seen_ids: set[str] = set()

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"Curated entry #{idx} must be an object")
        cve = entry.get("cve")
        cond = entry.get("condition")
        if not isinstance(cve, dict) or not isinstance(cond, dict):
            raise ValueError(f"Curated entry #{idx} must contain 'cve' and 'condition' objects")
        cve_id = str(cve.get("cve_id") or "").strip().upper()
        if not _CVE_ID_RE.fullmatch(cve_id):
            raise ValueError(f"Invalid curated CVE ID at entry #{idx}: {cve_id!r}")
        if cve_id in seen_ids:
            raise ValueError(f"Duplicate curated CVE ID: {cve_id}")
        seen_ids.add(cve_id)

        cvss_val = float(cve.get("cvss") or 0.0)
        if not 0.0 <= cvss_val <= 10.0:
            raise ValueError(f"Out-of-range CVSS score for {cve_id}: {cvss_val}")
        product_key = str(cve.get("product_key") or "").strip().lower()
        if not product_key:
            raise ValueError(f"Missing product_key for {cve_id}")

        norm_cve = dict(cve)
        norm_cve["cve_id"] = cve_id
        norm_cve["product_key"] = product_key
        norm_cve["cvss"] = cvss_val
        norm_cve["source"] = str(cve.get("source") or "curated")
        cves.append(norm_cve)

        norm_cond = dict(cond)
        if isinstance(norm_cond.get("exact_versions"), list):
            norm_cond["exact_versions"] = tuple(str(v) for v in norm_cond["exact_versions"])
        raw_ranges = norm_cond.get("affected_ranges")
        if raw_ranges is not None:
            if not isinstance(raw_ranges, list) or not raw_ranges:
                raise ValueError(f"Invalid affected_ranges for {cve_id}: expected non-empty list")
            parsed_ranges: list[tuple[str, str]] = []
            for r_idx, rng in enumerate(raw_ranges):
                if not isinstance(rng, dict):
                    raise ValueError(f"Invalid affected_ranges[{r_idx}] for {cve_id}")
                min_s = str(rng.get("min") or "").strip()
                lt_s = str(rng.get("lt") or "").strip()
                min_v = parse_semver(min_s)
                lt_v = parse_semver(lt_s)
                if min_v is None or lt_v is None or min_v >= lt_v:
                    raise ValueError(f"Invalid semver bounds in affected_ranges[{r_idx}] for {cve_id}: {rng!r}")
                parsed_ranges.append((min_s, lt_s))
            norm_cond["affected_ranges"] = tuple(parsed_ranges)
        conditions[cve_id] = norm_cond

    return catalog_version, date_released, tuple(cves), conditions


CURATED_CATALOG_VERSION, CURATED_DATE_RELEASED, CURATED_CVES, CVE_CONDITIONS = load_curated_catalog()


def normalize_product_key(vendor: str, product: str) -> str:
    """Normalize diverse vendor/product strings into canonical stack keys with low false positives."""
    blob = f"{vendor} {product}".lower()
    prod_low = product.lower()
    if "openresty" in blob:
        return "openresty"
    if "nginx" in blob:
        return "nginx"
    if "tomcat" in blob:
        return "tomcat"
    if "struts" in blob:
        return "struts"
    if "apache" in blob and any(
        tok in blob for tok in ("http server", "httpd", "mod_proxy", "mod_http2", "mod_rewrite")
    ):
        return "apache"
    if blob.strip() in {"apache", "apache2"}:
        return "apache"
    if "iis" in blob or "internet information services" in blob:
        return "iis"
    # Keep PHP third-party apps/libraries separate from core PHP runtime matches
    if "phpmyadmin" in blob:
        return "phpmyadmin"
    if "thinkphp" in blob:
        return "thinkphp"
    if "phpunit" in blob:
        return "phpunit"
    if "phpmailer" in blob:
        return "phpmailer"
    if re.search(r"\bphp\b", blob) or "php-cgi" in blob or "php-fpm" in blob:
        return "php"
    if "openssl" in blob:
        return "openssl"
    if "envoy" in blob:
        return "envoy"
    if "haproxy" in blob:
        return "haproxy"
    if "caddy" in blob:
        return "caddy"
    if "next.js" in blob or "nextjs" in blob:
        return "nextjs"
    if "cpanel" in blob or "whm" in blob:
        return "cpanel"
    if "wordpress" in blob:
        if "plugin" in prod_low or "theme" in prod_low or "wp2" in blob:
            return "wordpress-plugin"
        return "wordpress"
    if "drupal" in blob:
        if "module" in prod_low:
            return "drupal-module"
        return "drupal"
    if "node.js" in blob or "nodejs" in blob or "express" in blob:
        return "nodejs"
    if "cloudflare" in blob:
        return "cloudflare"
    slug = re.sub(r"[^a-z0-9]+", "-", prod_low).strip("-")
    return slug[:32] or "other"


def detect_os_hint(server_header: str, powered_by: str, headers: dict[str, str]) -> str:
    """Infer target OS/distribution hint passively from HTTP headers."""
    blob = f"{server_header} {powered_by} {headers.get('x-aspnet-version', '')}".lower()
    if "ubuntu" in blob:
        return "ubuntu"
    if "debian" in blob:
        return "debian"
    if "centos" in blob:
        return "centos"
    if "red hat" in blob or "rhel" in blob or "el8" in blob or "el9" in blob:
        return "rhel"
    if "alpine" in blob:
        return "alpine"
    if "freebsd" in blob:
        return "freebsd"
    if "win32" in blob or "win64" in blob or "microsoft-iis" in blob or "x-aspnet" in str(headers).lower():
        return "windows"
    return ""


def is_version_below(detected: str, upper_bound: str) -> bool:
    det = parse_semver(detected)
    bnd = parse_semver(upper_bound)
    if det is None or bnd is None:
        return False
    return det < bnd


def match_affected_ranges(detected: str, ranges: Sequence[tuple[str, str]]) -> str | None:
    """Return the matched branch's upper-bound fix version if `detected` falls inside any `[min, lt)` range."""
    det = parse_semver(detected)
    if det is None:
        return None
    for min_s, lt_s in ranges:
        min_v = parse_semver(min_s)
        lt_v = parse_semver(lt_s)
        if min_v is not None and lt_v is not None and min_v <= det < lt_v:
            return lt_s
    return None


def ensure_seeded(storage: Storage) -> int:
    """Seed the curated baseline CVE catalog from declarative JSON if missing or updated."""
    count = storage.upsert_cves(list(CURATED_CVES), preserve_curated_bounds=True)
    storage.save_cve_sync_meta(
        "curated-baseline",
        catalog_version=CURATED_CATALOG_VERSION,
        date_released=CURATED_DATE_RELEASED,
        record_count=len(CURATED_CVES),
    )
    return count


def _open_allowed_https(
    url: str,
    *,
    timeout: float = 15.0,
    extra_headers: dict[str, str] | None = None,
    allowed_hosts: frozenset[str] = ALLOWED_FEED_HOSTS,
) -> tuple[http.client.HTTPSConnection, http.client.HTTPResponse]:
    """Open an HTTPS response strictly constrained to ALLOWED_FEED_HOSTS across all redirects."""
    current = url
    ctx = ssl.create_default_context()
    for _ in range(5):
        parsed = urlparse(current)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or not host:
            raise ValueError(f"Only HTTPS feed URLs are permitted (got {current!r})")
        if host not in allowed_hosts:
            raise ValueError(f"Feed host {host!r} is not in ALLOWED_FEED_HOSTS")
        port = parsed.port or 443
        if port != 443:
            raise ValueError(f"Only HTTPS port 443 is permitted for upstream feeds (got {port})")
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        req_headers = {
            "Host": host,
            "User-Agent": "ScopeScan-Engine/3.3",
            "Accept": "application/json, text/csv, application/octet-stream, */*;q=0.5",
            "Accept-Encoding": "gzip",
        }
        if extra_headers:
            req_headers.update(extra_headers)

        # Uses ssl.create_default_context() with full certificate & hostname verification.
        conn = http.client.HTTPSConnection(  # nosemgrep
            host, port=port, timeout=timeout, context=ctx
        )
        try:
            conn.request("GET", path, headers=req_headers)
            resp = conn.getresponse()
            if resp.status in {301, 302, 303, 307, 308}:
                loc = resp.getheader("Location")
                resp.read(4096)
                conn.close()
                if not loc:
                    raise ValueError(f"Feed returned HTTP {resp.status} without Location")
                current = urljoin(current, loc)
                continue
            if resp.status != 200:
                status = resp.status
                resp.read(2048)
                conn.close()
                raise ValueError(f"Upstream feed returned HTTP {status}")
            return conn, resp
        except Exception:
            conn.close()
            raise
    raise ValueError("Too many HTTPS redirects while fetching feed")


def _read_bounded_http_body(
    resp: http.client.HTTPResponse,
    *,
    max_raw_bytes: int,
    max_decoded_bytes: int,
) -> bytes:
    """Read an HTTP response with strict compressed and decompressed byte caps (anti-zip-bomb)."""
    encoding = (resp.getheader("Content-Encoding") or "").strip().lower()
    raw_total = 0
    if encoding == "gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = bytearray()
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            raw_total += len(chunk)
            if raw_total > max_raw_bytes:
                raise ValueError(f"Upstream compressed feed exceeded {max_raw_bytes} byte safety cap")
            piece = decompressor.decompress(chunk, max_decoded_bytes - len(out) + 1)
            out.extend(piece)
            if len(out) > max_decoded_bytes or decompressor.unconsumed_tail:
                raise ValueError(f"Upstream decompressed feed exceeded {max_decoded_bytes} byte safety cap")
        tail = decompressor.flush(max_decoded_bytes - len(out) + 1)
        out.extend(tail)
        if len(out) > max_decoded_bytes:
            raise ValueError(f"Upstream decompressed feed exceeded {max_decoded_bytes} byte safety cap")
        return bytes(out)

    out_raw = bytearray()
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        raw_total += len(chunk)
        if raw_total > max_decoded_bytes:
            raise ValueError(f"Upstream feed exceeded {max_decoded_bytes} byte safety cap")
        out_raw.extend(chunk)
    return bytes(out_raw)


def _fetch_https_json(
    url: str,
    *,
    timeout: float = 15.0,
    max_bytes: int = _MAX_KEV_BYTES,
    extra_headers: dict[str, str] | None = None,
    allowed_hosts: frozenset[str] = ALLOWED_FEED_HOSTS,
) -> dict[str, Any]:
    """Fetch HTTPS JSON with strict host allowlist, TLS verification, and decompression caps."""
    conn, resp = _open_allowed_https(
        url,
        timeout=timeout,
        extra_headers=extra_headers,
        allowed_hosts=allowed_hosts,
    )
    try:
        raw = _read_bounded_http_body(resp, max_raw_bytes=max_bytes, max_decoded_bytes=max_bytes)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise TypeError("Upstream feed JSON root must be an object")
        return data
    finally:
        conn.close()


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
        if not _CVE_ID_RE.fullmatch(cve_id):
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


def sync_cisa_kev(
    storage: Storage,
    *,
    url: str = CISA_KEV_URL,
    timeout: float = 15.0,
    min_records: int = 1,
) -> dict[str, Any]:
    """Download, sanity-check, parse, and atomically merge CISA KEV catalog into SQLite."""
    ensure_seeded(storage)
    try:
        payload = _fetch_https_json(url, timeout=timeout, max_bytes=_MAX_KEV_BYTES)
        catalog_ver, date_rel, records = parse_cisa_kev_payload(payload)
        if len(records) < max(1, min_records):
            raise ValueError(
                f"CISA KEV sanity check failed: expected >= {max(1, min_records)} valid CVEs, got {len(records)}"
            )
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


def parse_epss_csv_lines(
    lines: Any,
    target_cves: set[str],
    *,
    max_decompressed_bytes: int = _MAX_EPSS_DECOMPRESSED_BYTES,
) -> tuple[str, str, dict[str, tuple[float, float]]]:
    """Stream-parse FIRST EPSS CSV lines and keep only catalog-matching CVE scores."""
    model_version = "epss"
    score_date = ""
    matched: dict[str, tuple[float, float]] = {}
    seen_header = False
    total_bytes = 0

    for raw_line in lines:
        line = raw_line.decode("utf-8", errors="replace") if isinstance(raw_line, bytes) else str(raw_line)
        total_bytes += len(line)
        if total_bytes > max_decompressed_bytes:
            raise ValueError("EPSS CSV stream exceeded decompressed byte safety cap")
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            m_ver = re.search(r"model_version:([^,\s]+)", stripped)
            m_dt = re.search(r"score_date:([^,\s]+)", stripped)
            if m_ver:
                model_version = m_ver.group(1)
            if m_dt:
                score_date = m_dt.group(1)
            continue
        if not seen_header:
            low = stripped.lower()
            if low.startswith("cve,epss,percentile"):
                seen_header = True
                continue
            raise ValueError(f"Unexpected EPSS CSV header: {stripped[:60]!r}")
        parts = stripped.split(",")
        if len(parts) < 3:
            continue
        cve_id = parts[0].strip().upper()
        if cve_id not in target_cves:
            continue
        try:
            epss_val = float(parts[1])
            pct_val = float(parts[2])
        except ValueError:
            continue
        if 0.0 <= epss_val <= 1.0 and 0.0 <= pct_val <= 1.0:
            matched[cve_id] = (round(epss_val, 5), round(pct_val, 5))
    if not seen_header:
        raise ValueError("EPSS CSV stream missing column header")
    return model_version, score_date, matched


def _fetch_epss_csv_matches(
    url: str,
    target_cves: set[str],
    *,
    timeout: float = 20.0,
) -> tuple[str, str, dict[str, tuple[float, float]]]:
    """Stream-download FIRST EPSS daily .csv.gz with strict host allowlist and bounded RAM."""
    conn, resp = _open_allowed_https(
        url,
        timeout=timeout,
        extra_headers={"Accept-Encoding": "identity"},
    )
    try:
        compressed = _read_bounded_http_body(
            resp,
            max_raw_bytes=_MAX_EPSS_COMPRESSED_BYTES,
            max_decoded_bytes=_MAX_EPSS_COMPRESSED_BYTES,
        )
    finally:
        conn.close()
    with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as gz:
        return parse_epss_csv_lines(gz, target_cves)


def _fetch_epss_api_matches(
    api_url: str,
    target_cves: set[str],
    *,
    timeout: float = 15.0,
) -> tuple[str, str, dict[str, tuple[float, float]]]:
    """Fallback batched FIRST EPSS JSON API query for catalog CVEs."""
    ordered = sorted(target_cves)
    matched: dict[str, tuple[float, float]] = {}
    score_date = ""
    for i in range(0, len(ordered), 100):
        batch = ordered[i : i + 100]
        query_url = f"{api_url}?cve={','.join(batch)}"
        payload = _fetch_https_json(query_url, timeout=timeout, max_bytes=4 * 1024 * 1024)
        rows = payload.get("data")
        if not isinstance(rows, list):
            continue
        for item in rows:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("cve") or "").strip().upper()
            if cid not in target_cves:
                continue
            try:
                epss_val = float(item.get("epss") or 0.0)
                pct_val = float(item.get("percentile") or 0.0)
            except (TypeError, ValueError):
                continue
            if 0.0 <= epss_val <= 1.0 and 0.0 <= pct_val <= 1.0:
                matched[cid] = (round(epss_val, 5), round(pct_val, 5))
                if not score_date and item.get("date"):
                    score_date = str(item.get("date"))
    return "first-api-v1", score_date, matched


def sync_epss_scores(
    storage: Storage,
    *,
    csv_url: str = EPSS_CSV_URL,
    api_url: str = EPSS_API_URL,
    timeout: float = 20.0,
    min_matches: int = 1,
) -> dict[str, Any]:
    """Enrich all SQLite CVE entries with FIRST EPSS exploitation probabilities."""
    target_cves = storage.get_all_cve_ids()
    if not target_cves:
        return {"status": "skipped", "matched_count": 0}
    try:
        try:
            model_ver, score_date, scores = _fetch_epss_csv_matches(csv_url, target_cves, timeout=timeout)
        except Exception:
            model_ver, score_date, scores = _fetch_epss_api_matches(api_url, target_cves, timeout=timeout)

        if len(scores) < max(1, min_matches):
            raise ValueError(f"EPSS sanity check failed: expected >= {max(1, min_matches)} matches, got {len(scores)}")
        updated = storage.update_epss_scores(scores)
        storage.save_cve_sync_meta(
            "first-epss",
            catalog_version=model_ver,
            date_released=score_date,
            record_count=updated,
            last_error="",
        )
        return {
            "status": "ok",
            "model_version": model_ver,
            "score_date": score_date,
            "matched_count": updated,
        }
    except Exception as exc:
        storage.save_cve_sync_meta(
            "first-epss",
            catalog_version="",
            date_released="",
            record_count=0,
            last_error=f"{type(exc).__name__}: {exc}",
        )
        raise


def _cvss_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else "high"


def parse_nvd_cve_item(item: dict[str, Any]) -> dict[str, Any] | None:
    """Extract CVSS, vector, CWE, fixed version bounds, and safe advisory references from an NVD 2.0 item."""
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        return None
    cve_id = str(cve.get("id") or "").strip().upper()
    if not _CVE_ID_RE.fullmatch(cve_id):
        return None

    # 1. Best available CVSS score & vector (v3.1 Primary -> v3.1 Secondary -> v4.0 -> v3.0 -> v2)
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    best_score = 0.0
    best_vector = ""
    for m_key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(m_key)
        if not isinstance(entries, list) or not entries:
            continue
        sorted_entries = sorted(
            (e for e in entries if isinstance(e, dict)),
            key=lambda e: 0 if str(e.get("type") or "").lower() == "primary" else 1,
        )
        for ent in sorted_entries:
            cd = ent.get("cvssData")
            if not isinstance(cd, dict):
                continue
            try:
                sc = float(cd.get("baseScore") or 0.0)
            except (TypeError, ValueError):
                continue
            if 0.0 < sc <= 10.0:
                best_score = round(sc, 1)
                best_vector = str(cd.get("vectorString") or "").strip()[:96]
                break
        if best_score > 0.0:
            break

    # 2. Primary CWE
    cwe_val = ""
    weaknesses = cve.get("weaknesses") if isinstance(cve.get("weaknesses"), list) else []
    for w in weaknesses:
        if not isinstance(w, dict):
            continue
        for desc in w.get("description") or []:
            if not isinstance(desc, dict):
                continue
            val = str(desc.get("value") or "").strip().upper()
            if val.startswith("CWE-") and val not in {"CWE-NOINFO", "CWE-OTHER"}:
                cwe_val = val
                break
        if cwe_val:
            break

    # 3. Optional versionEndExcluding from NVD CPE configurations
    affected_lt = ""
    fixed_version = ""
    configs = cve.get("configurations") if isinstance(cve.get("configurations"), list) else []
    for cfg in configs:
        if not isinstance(cfg, dict):
            continue
        for node in cfg.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for cm in node.get("cpeMatch") or []:
                if not isinstance(cm, dict) or not cm.get("vulnerable"):
                    continue
                ver_excl = str(cm.get("versionEndExcluding") or "").strip()
                if ver_excl and _NUM_PARTS_RE.search(ver_excl):
                    affected_lt = ver_excl[:32]
                    fixed_version = f">= {ver_excl[:32]}"
                    break
            if affected_lt:
                break
        if affected_lt:
            break

    # 4. Sanitized external advisory/patch/reference links (metadata only, never fetched/executed)
    tag_priority = {
        "Vendor Advisory": 0,
        "Patch": 1,
        "Mitigation": 2,
        "Release Notes": 3,
        "Exploit": 4,
        "Third Party Advisory": 5,
    }
    raw_refs = cve.get("references") if isinstance(cve.get("references"), list) else []
    scored_refs: list[tuple[int, dict[str, Any]]] = []
    seen_urls: set[str] = set()
    for ref in raw_refs:
        if not isinstance(ref, dict):
            continue
        safe_u = sanitize_reference_url(str(ref.get("url") or ""))
        if not safe_u or safe_u in seen_urls:
            continue
        seen_urls.add(safe_u)
        raw_tags = ref.get("tags") if isinstance(ref.get("tags"), list) else []
        clean_tags = [sanitize_meta_text(str(t), max_len=32) for t in raw_tags if str(t).strip()][:3]
        best_prio = min((tag_priority.get(t, 6) for t in clean_tags), default=7)
        scored_refs.append((best_prio, {"url": safe_u, "tags": clean_tags}))
    scored_refs.sort(key=lambda pair: pair[0])
    refs = [pair[1] for pair in scored_refs[:6]]

    return {
        "cve_id": cve_id,
        "cvss": best_score,
        "cvss_vector": best_vector,
        "severity": _cvss_severity(best_score) if best_score > 0 else "",
        "cwe": cwe_val,
        "affected_lt": affected_lt,
        "fixed_version": fixed_version,
        "references": refs,
    }


def sync_nvd_kev_enrichment(
    storage: Storage,
    *,
    base_url: str = NVD_KEV_API_URL,
    timeout: float = 25.0,
    results_per_page: int = 1000,
    max_pages: int = 6,
    api_key: str = "",
    page_delay_sec: float = 1.5,
) -> dict[str, Any]:
    """Enrich KEV entries with real NVD API 2.0 CVSS scores, vectors, CWEs, and safe reference URLs."""
    key = (api_key or os.environ.get("SCOPESCAN_NVD_API_KEY") or "").strip()
    headers = {"apiKey": key} if key else None
    per_page = max(100, min(results_per_page, 2000))
    start_index = 0
    total_results = 0
    total_updated = 0
    nvd_timestamp = ""

    try:
        for page in range(max_pages):
            if page > 0 and page_delay_sec > 0:
                time.sleep(page_delay_sec)
            page_url = f"{base_url}?hasKev&resultsPerPage={per_page}&startIndex={start_index}"
            payload = _fetch_https_json(
                page_url,
                timeout=timeout,
                max_bytes=_MAX_NVD_BYTES,
                extra_headers=headers,
            )
            if str(payload.get("format") or "") not in {"NVD_CVE", ""}:
                raise ValueError(f"Unexpected NVD payload format: {payload.get('format')!r}")
            vulns = payload.get("vulnerabilities")
            if not isinstance(vulns, list):
                raise TypeError("Missing 'vulnerabilities' array in NVD response")
            total_results = int(payload.get("totalResults") or len(vulns))
            nvd_timestamp = str(payload.get("timestamp") or nvd_timestamp).strip()

            parsed_batch: list[dict[str, Any]] = []
            for item in vulns:
                rec = parse_nvd_cve_item(item)
                if rec is not None:
                    parsed_batch.append(rec)
            total_updated += storage.enrich_nvd_metadata(parsed_batch)

            start_index += len(vulns)
            if not vulns or start_index >= total_results:
                break

        storage.save_cve_sync_meta(
            "nvd-kev",
            catalog_version="NVD-API-2.0",
            date_released=nvd_timestamp,
            record_count=total_updated,
            last_error="",
        )
        return {
            "status": "ok",
            "total_results": total_results,
            "enriched_count": total_updated,
            "timestamp": nvd_timestamp,
        }
    except Exception as exc:
        storage.save_cve_sync_meta(
            "nvd-kev",
            catalog_version="NVD-API-2.0",
            date_released="",
            record_count=total_updated,
            last_error=f"{type(exc).__name__}: {exc}",
        )
        raise


def sync_all_intel(
    storage: Storage,
    *,
    timeout: float = 20.0,
    min_kev_records: int = 100,
    enrich_epss: bool = True,
    enrich_nvd: bool = True,
) -> dict[str, Any]:
    """Run fault-isolated multi-feed intelligence sync (CISA KEV + FIRST EPSS + NVD API 2.0)."""
    kev_res = sync_cisa_kev(storage, timeout=timeout, min_records=min_kev_records)
    epss_res: dict[str, Any] = {"status": "skipped"}
    nvd_res: dict[str, Any] = {"status": "skipped"}

    if enrich_epss:
        try:
            epss_res = sync_epss_scores(storage, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 — partial feed failure must not break KEV catalog
            epss_res = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}

    if enrich_nvd:
        try:
            nvd_res = sync_nvd_kev_enrichment(storage, timeout=max(timeout, 25.0))
        except Exception as exc:  # noqa: BLE001 — partial feed failure must not break KEV catalog
            nvd_res = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}

    meta = storage.get_cve_sync_meta()
    return {
        "status": "ok",
        "catalog_version": kev_res.get("catalog_version", ""),
        "date_released": kev_res.get("date_released", ""),
        "synced_count": kev_res.get("synced_count", 0),
        "epss": epss_res,
        "nvd": nvd_res,
        **meta,
    }


def extract_stack_fingerprints(
    server_header: str,
    powered_by: str,
    headers: dict[str, str],
    tls_info: dict[str, Any],
    *,
    cookies: list[str] | None = None,
    html_body: str = "",
) -> list[dict[str, str | None]]:
    """Extract normalized product fingerprints from banners, headers, cookies, TLS, and HTML."""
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
    if "next.js" in str(powered_by).lower() or "x-nextjs-cache" in lower_hdrs:
        _add("nextjs", None, "HTTP headers indicate Next.js runtime")
    if "x-drupal-cache" in lower_hdrs or "drupal" in lower_hdrs.get("x-generator", "").lower():
        _add("drupal", None, "HTTP headers indicate Drupal CMS")

    cookie_blob = " ; ".join(cookies or []).lower()
    if "phpsessid=" in cookie_blob or "laravel_session=" in cookie_blob:
        _add("php", None, "Set-Cookie reveals PHP/Laravel session handler")
    if "jsessionid=" in cookie_blob:
        _add("tomcat", None, "Set-Cookie reveals Java Servlet / Tomcat session")
    if "asp.net_sessionid=" in cookie_blob:
        _add("iis", None, "Set-Cookie reveals ASP.NET / IIS session")

    if html_body:
        wp_meta = _WP_META_RE.search(html_body)
        if wp_meta:
            _add("wordpress", wp_meta.group(1) or None, "HTML <meta name='generator'> WordPress")
        elif "/wp-content/" in html_body or "/wp-includes/" in html_body:
            _add("wordpress", None, "Homepage references /wp-content/ assets")
        if "/_next/static/" in html_body:
            _add("nextjs", None, "Homepage references /_next/static/ bundles")
        dr_meta = _DRUPAL_META_RE.search(html_body)
        if dr_meta:
            _add("drupal", dr_meta.group(1) or None, "HTML <meta name='generator'> Drupal")

    if tls_info.get("reachable") and (
        tls_info.get("protocol") in {"TLSv1", "TLSv1.1", "SSLv3"} or tls_info.get("weak_cipher")
    ):
        _add("openssl", None, f"Weak/legacy TLS handshake ({tls_info.get('protocol')} / {tls_info.get('cipher')})")

    return fingerprints


def _semver_eq_or_prefix(detected: str, target_ver: str) -> bool:
    det = parse_semver(detected)
    tgt = parse_semver(target_ver)
    return det is not None and tgt is not None and det == tgt


def match_target_cves(
    storage: Storage | None,
    *,
    server_header: str,
    powered_by: str,
    headers: dict[str, str],
    tls_info: dict[str, Any],
    cookies: list[str] | None = None,
    html_body: str = "",
    cdn_detected: str | None = None,
    h2_max_streams: int | None = None,
) -> dict[str, Any]:
    """Pragmatically correlate passive stack & OS hints against the updatable CVE/KEV/EPSS catalog."""
    os_hint = detect_os_hint(server_header, powered_by, headers)
    fingerprints = extract_stack_fingerprints(
        server_header,
        powered_by,
        headers,
        tls_info,
        cookies=cookies,
        html_body=html_body,
    )
    if not fingerprints:
        return {
            "os_hint": os_hint,
            "fingerprints": [],
            "matches": [],
            "patch_status": "unknown",
            "counts": {"total": 0, "kev": 0, "version_match": 0, "advisory": 0},
        }

    keys = [str(fp["product_key"]) for fp in fingerprints if fp.get("product_key")]
    if storage is not None:
        candidates = storage.get_cves_by_product_keys(keys, limit=50)
    else:
        key_set = set(keys)
        candidates = [dict(row) for row in CURATED_CVES if row.get("product_key") in key_set]

    fp_by_key: dict[str, dict[str, str | None]] = {}
    for fp in fingerprints:
        k = str(fp["product_key"])
        if k not in fp_by_key or (fp.get("version") and not fp_by_key[k].get("version")):
            fp_by_key[k] = fp

    matches: list[dict[str, Any]] = []
    for cve in candidates:
        cve_id = str(cve.get("cve_id") or "")
        pk = str(cve.get("product_key") or "")
        matched_fp = fp_by_key.get(pk)
        if matched_fp is None:
            continue

        cond = CVE_CONDITIONS.get(cve_id, {})
        req_os = cond.get("os")
        if req_os == "windows" and os_hint in DISTRO_BACKPORT_OS:
            continue

        detected_ver = matched_fp.get("version")
        affected_lt = str(cve.get("affected_lt") or "").strip()
        affected_ranges = cond.get("affected_ranges") or ()
        exact_versions = cond.get("exact_versions") or ()

        if detected_ver and exact_versions and not any(_semver_eq_or_prefix(detected_ver, v) for v in exact_versions):
            continue

        matched_branch_lt: str | None = None
        if detected_ver and affected_ranges:
            matched_branch_lt = match_affected_ranges(detected_ver, affected_ranges)
            if matched_branch_lt is None:
                continue
        elif detected_ver and affected_lt:
            if not is_version_below(detected_ver, affected_lt):
                continue
            matched_branch_lt = affected_lt

        if detected_ver and matched_branch_lt is not None:
            match_type = "version-match"
            confidence = "high"
            relevance = 55 if cond.get("optional_module") else (72 if os_hint in DISTRO_BACKPORT_OS else 92)
            note_parts = [f"Disclosed version {detected_ver} falls below upstream fixed boundary (< {matched_branch_lt})."]
            if os_hint in DISTRO_BACKPORT_OS:
                note_parts.append(
                    f"{os_hint.title()} typically backports security fixes into older package versions; "
                    "verify package revision internally."
                )
        else:
            match_type = "stack-potential"
            confidence = "advisory"
            relevance = 38 if cond.get("optional_module") else (52 if os_hint in DISTRO_BACKPORT_OS else 62)
            if cve.get("is_kev"):
                relevance = min(85, relevance + 12)
            note_parts = [
                f"Stack '{pk}' detected via {matched_fp.get('evidence')}; exact version/module state unverified externally."
            ]

        mitigated_by_cdn = bool(cond.get("cdn_mitigated") and cdn_detected)
        if mitigated_by_cdn and cdn_detected:
            relevance = max(15, relevance - 25)
            note_parts.append(f"Likely mitigated at edge by {cdn_detected}; verify origin IP cannot be bypassed.")

        prereq = str(cond.get("prereq") or "")
        if prereq:
            note_parts.append(prereq)
        if cve_id == "CVE-2023-44487" and h2_max_streams is not None:
            note_parts.append(
                f"Observed HTTP/2 SETTINGS MAX_CONCURRENT_STREAMS={h2_max_streams}; "
                "server patch level and L7 RST_STREAM rate throttling remain unverified externally."
            )

        matches.append({
            **cve,
            "match_type": match_type,
            "confidence": confidence,
            "relevance_score": relevance,
            "optional_module": bool(cond.get("optional_module")),
            "distro_backport_risk": os_hint in DISTRO_BACKPORT_OS,
            "cdn_mitigated": mitigated_by_cdn,
            "prerequisite": prereq,
            "detected_version": detected_ver or "",
            "os_hint": os_hint,
            "evidence": str(matched_fp.get("evidence") or ""),
            "match_note": " ".join(note_parts),
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        })

    matches.sort(
        key=lambda m: (
            int(m.get("relevance_score") or 0),
            1 if m.get("is_kev") else 0,
            float(m.get("epss_score") or 0.0),
            float(m.get("cvss") or 0.0),
            str(m.get("cve_id") or ""),
        ),
        reverse=True,
    )
    matches = matches[:20]

    has_disclosed_version = any(bool(fp.get("version")) for fp in fingerprints)
    if matches:
        patch_status = "matched"
    elif has_disclosed_version:
        patch_status = "no-catalog-match"
    else:
        patch_status = "unknown"

    return {
        "os_hint": os_hint,
        "fingerprints": fingerprints,
        "matches": matches,
        "patch_status": patch_status,
        "counts": {
            "total": len(matches),
            "kev": sum(1 for m in matches if m.get("is_kev")),
            "version_match": sum(1 for m in matches if m["match_type"] == "version-match"),
            "advisory": sum(1 for m in matches if m["match_type"] == "stack-potential"),
        },
    }


def _pkg_audit_cmd(product_key: str, os_hint: str) -> str:
    if os_hint in {"ubuntu", "debian"}:
        pkg = {
            "apache": "apache2",
            "nginx": "nginx",
            "openresty": "openresty",
            "php": "php*",
            "openssl": "openssl",
            "tomcat": "tomcat*",
        }.get(product_key, product_key)
        return (
            f"# Verify whether {os_hint.title()} backported the security fix:\n"
            f"dpkg -l '{pkg}' && apt-cache policy {pkg.rstrip('*')}\n"
            f"zgrep -i 'CVE-' /usr/share/doc/{pkg.rstrip('*')}/changelog.Debian.gz 2>/dev/null | head -n 20"
        )
    if os_hint in {"rhel", "centos"}:
        pkg = {"apache": "httpd", "nginx": "nginx", "php": "php", "openssl": "openssl", "tomcat": "tomcat"}.get(
            product_key, product_key
        )
        return f"rpm -q --changelog {pkg} | grep -iE 'CVE-|security' | head -n 20"
    if product_key == "apache":
        return "apache2 -v || httpd -v\napachectl -M 2>/dev/null | grep -E 'proxy|rewrite|http2|cgi'"
    if product_key in {"nginx", "openresty"}:
        return "nginx -V 2>&1\nnginx -T 2>/dev/null | grep -nE 'server_tokens|location|alias|resolver|http2|mp4'"
    if product_key == "tomcat":
        return "catalina.sh version 2>/dev/null || find /opt /usr/share -name 'catalina.jar' -maxdepth 4 2>/dev/null\ngrep -rn 'readonly' /etc/tomcat* /opt/tomcat*/conf/web.xml 2>/dev/null"
    if product_key == "php":
        return "php -v && php -m"
    if product_key == "openssl":
        return "openssl version -a"
    return f"# Verify installed version & vendor security patch level for {product_key}"


def _upgrade_cmd(product_key: str, os_hint: str, fixed_version: str) -> str:
    if os_hint in {"ubuntu", "debian"}:
        svc = "apache2" if product_key == "apache" else "nginx" if product_key in {"nginx", "openresty"} else product_key
        return (
            f"sudo apt-get update && sudo apt-get install --only-upgrade -y {svc}\n"
            f"# Target upstream fix baseline: {fixed_version or 'latest vendor security release'}"
        )
    if os_hint in {"rhel", "centos"}:
        svc = "httpd" if product_key == "apache" else product_key
        return f"sudo dnf upgrade --security -y {svc}"
    return (
        f"# Upgrade {product_key} to: {fixed_version or 'latest vendor LTS release'}\n"
        "# Validate syntax in staging before production reload."
    )


def _select_detection_profile(
    cve_id: str,
    cwe: str,
    product_key: str,
    cond: dict[str, Any],
) -> dict[str, Any]:
    """Select CWE-aware defensive detection patterns (zero generic copy-paste mismatches)."""
    cwe_up = (cwe or "").strip().upper()
    if cve_id == "CVE-2025-29927" or cwe_up in {"CWE-285", "CWE-287", "CWE-288", "CWE-306", "CWE-863"}:
        return {
            "name": "Authentication & Authorization Bypass Telemetry",
            "sigma_statuses": [200, 302, 401, 403],
            "sigma_uri_tokens": ["/admin", "/internal", "/api/admin", "/auth"],
            "suricata_pcre": r"/(?:x-middleware-subrequest|x-original-url|x-rewrite-url|x-forwarded-for)/i",
            "suricata_buf": "http.header",
            "waf_expr": (
                'any(http.request.headers["x-middleware-subrequest"][*] ne "") '
                'or any(http.request.headers["x-original-url"][*] ne "") '
                'or any(http.request.headers["x-rewrite-url"][*] ne "")'
            ),
            "default_log_pattern": "(x-middleware-subrequest|x-original-url|401|403|unauthorized|bypass)",
        }
    if cwe_up in {"CWE-22", "CWE-23", "CWE-36", "CWE-44", "CWE-98"}:
        return {
            "name": "Path Traversal & File Inclusion Telemetry",
            "sigma_statuses": [200, 400, 403, 404],
            "sigma_uri_tokens": ["../", "..%2f", "%2e%2e", "%%32", "/.env"],
            "suricata_pcre": r"/(?:\.\.%2f|\.\.\/|%2e%2e|%%32%65|\/\.env|\/cgi-bin\/)/i",
            "suricata_buf": "http.uri.raw",
            "waf_expr": (
                'http.request.uri.path contains "../" or http.request.uri.path contains "..%2f" '
                'or http.request.uri.path contains "%2e%2e" or http.request.uri.path contains "%%32"'
            ),
            "default_log_pattern": r"(\.\./|\.\.%2f|%2e%2e|%%32|/cgi-bin/)",
        }
    if cwe_up in {"CWE-502"} or cve_id == "CVE-2025-24813":
        return {
            "name": "Unsafe Deserialization & Partial-PUT Telemetry",
            "sigma_statuses": [200, 201, 204, 409, 500],
            "sigma_uri_tokens": [".session", "JSESSIONID", "/invoker/", "/wls-wsat"],
            "suricata_pcre": r"/(?:rO0AB|aced0005|\.session|Content-Range\s*:\s*bytes)/i",
            "suricata_buf": "http.request_body",
            "waf_expr": (
                '(http.request.method eq "PUT" and any(http.request.headers["content-range"][*] ne "")) '
                'or http.request.uri.path contains ".session"'
            ),
            "default_log_pattern": r"(PUT .*Content-Range|\.session|JSESSIONID=\.|ObjectInputStream|500)",
        }
    if cwe_up in {"CWE-918"}:
        return {
            "name": "Server-Side Request Forgery (SSRF) Telemetry",
            "sigma_statuses": [200, 400, 500, 502, 504],
            "sigma_uri_tokens": ["169.254.169.254", "127.0.0.1", "unix:", "file://", "gopher://"],
            "suricata_pcre": r"/(?:169\.254\.169\.254|unix:|gopher:\/\/|file:\/\/|metadata\.google\.internal)/i",
            "suricata_buf": "http.uri.raw",
            "waf_expr": (
                'http.request.uri contains "169.254.169.254" or http.request.uri contains "unix:" '
                'or http.request.uri contains "gopher://" or http.request.uri contains "metadata.google.internal"'
            ),
            "default_log_pattern": r"(169\.254\.169\.254|unix:|mod_proxy|502|504)",
        }
    if cwe_up in {"CWE-89"}:
        return {
            "name": "SQL Injection Telemetry",
            "sigma_statuses": [200, 400, 403, 500],
            "sigma_uri_tokens": ["UNION SELECT", "INFORMATION_SCHEMA", "SLEEP(", "WAITFOR"],
            "suricata_pcre": r"/(?:union(?:\+|%20|\s)+select|information_schema|sleep\(|waitfor(?:\+|%20|\s)+delay)/i",
            "suricata_buf": "http.uri.raw",
            "waf_expr": (
                'lower(http.request.uri.query) contains "union select" '
                'or lower(http.request.uri.query) contains "information_schema"'
            ),
            "default_log_pattern": r"(union.*select|information_schema|sql syntax|500)",
        }
    if cwe_up in {"CWE-77", "CWE-78", "CWE-88", "CWE-94"}:
        return {
            "name": "Command / Code / Argument Injection Telemetry",
            "sigma_statuses": [200, 400, 403, 500, 502],
            "sigma_uri_tokens": ["allow_url_include", "auto_prepend_file", "%ad", "$(", ";id"],
            "suricata_pcre": r"/(?:%ad-|allow_url_include|auto_prepend_file|\$\(|;(?:\s|%20)*(?:id|whoami|sh|bash))/i",
            "suricata_buf": "http.uri.raw",
            "waf_expr": (
                'lower(http.request.uri) contains "allow_url_include" '
                'or lower(http.request.uri) contains "auto_prepend_file" '
                'or lower(http.request.uri) contains "%ad"'
            ),
            "default_log_pattern": r"(allow_url_include|auto_prepend_file|%ad|php-cgi|500)",
        }
    if cwe_up in {"CWE-444"}:
        return {
            "name": "HTTP Request Smuggling / Desync Telemetry",
            "sigma_statuses": [400, 408, 413, 500, 502],
            "sigma_uri_tokens": ["HTTP/1.1", "%0d%0a", "Transfer-Encoding"],
            "suricata_pcre": r"/(?:%0d%0a|Transfer-Encoding\s*:.*chunked)/i",
            "suricata_buf": "http.uri.raw",
            "waf_expr": (
                'http.request.uri contains "%0d%0a" '
                'or (any(http.request.headers["transfer-encoding"][*] ne "") '
                'and any(http.request.headers["content-length"][*] ne ""))'
            ),
            "default_log_pattern": r"(AH02429|%0d%0a|Transfer-Encoding|400|502)",
        }
    if cwe_up in {"CWE-400", "CWE-770", "CWE-835"}:
        return {
            "name": "Protocol / Resource Exhaustion DoS Telemetry",
            "sigma_statuses": [408, 413, 429, 499, 503],
            "sigma_uri_tokens": ["/", "/api/"],
            "suricata_pcre": r"/(?:RST_STREAM|CONTINUATION|499|413)/i",
            "suricata_buf": "http.header",
            "waf_expr": (
                f'(http.request.version eq "HTTP/2" and cf.threat_score gt 15) '
                f'# Pair with Cloudflare Rate Limiting rule (e.g. >100 req / 10s per IP)'
            ),
            "default_log_pattern": r"(RST_STREAM|CONTINUATION|413|429|499|503|Out of memory)",
        }
    if cwe_up in {"CWE-116", "CWE-79"}:
        return {
            "name": "Improper Output Escaping & Rewrite Substitution Telemetry",
            "sigma_statuses": [200, 400, 403, 500],
            "sigma_uri_tokens": ["%3f", "%3F", "<script", "RewriteRule"],
            "suricata_pcre": r"/(?:%3f|%253f|<script|javascript:)/i",
            "suricata_buf": "http.uri.raw",
            "waf_expr": 'lower(http.request.uri.path) contains "%3f" or lower(http.request.uri) contains "<script"',
            "default_log_pattern": r"(%3f|%3F|RewriteRule|AH104|403)",
        }
    if cwe_up in {"CWE-119", "CWE-120", "CWE-125", "CWE-193", "CWE-367", "CWE-416", "CWE-787"}:
        return {
            "name": "Memory Safety & Worker Crash Telemetry",
            "sigma_statuses": [400, 416, 500, 502, 504],
            "sigma_uri_tokens": [".mp4", "%0a", ".jsp", "/"],
            "suricata_pcre": r"/(?:%0a|%00|\.mp4|\.[jJ][sS][pP])/i",
            "suricata_buf": "http.uri.raw",
            "waf_expr": (
                f'http.request.uri contains "%00" or http.request.uri contains "%0a" '
                f'# Also monitor origin 502/worker-exit spikes for {product_key}'
            ),
            "default_log_pattern": r"(SIGSEGV|worker process .* exited|502|504|segfault|killed)",
        }

    return {
        "name": f"Product Perimeter Anomaly Telemetry ({product_key})",
        "sigma_statuses": [400, 401, 403, 500, 502],
        "sigma_uri_tokens": ["/admin", "/api", "/cgi-bin"],
        "suricata_pcre": r"/(?:\.\.\/|%00|%0d%0a|\$\{|%2e%2e)/i",
        "suricata_buf": "http.uri.raw",
        "waf_expr": (
            'cf.threat_score gt 15 or http.request.uri contains "%00" '
            'or http.request.uri contains "../"'
        ),
        "default_log_pattern": str(cond.get("log_pattern") or "(400|401|403|500|502|error|segfault)"),
    }


def build_cve_dossier(
    cve: dict[str, Any],
    *,
    target: str = "example.com",
    server_header: str = "",
    os_hint: str = "",
    cdn_detected: str = "",
    detected_version: str = "",
) -> dict[str, Any]:
    """Build a complete, sanitized, CWE-aware defensive Purple Team dossier for any catalog CVE."""
    cve_id = str(cve.get("cve_id") or "CVE-UNKNOWN").upper()
    pk = sanitize_meta_text(str(cve.get("product_key") or "web"), max_len=40).lower() or "web"
    title = str(cve.get("title") or cve_id)
    desc = str(cve.get("description") or "")
    fixed_ver = str(cve.get("fixed_version") or "Apply latest vendor security update")
    req_action = str(cve.get("required_action") or "Upgrade affected software to the vendor-patched release.")
    cwe = sanitize_meta_text(str(cve.get("cwe") or ""), max_len=24).upper()
    cond = CVE_CONDITIONS.get(cve_id, {})

    clean_target = _safe_target_for_dossier(target)
    clean_server = sanitize_meta_text(server_header, max_len=80)
    clean_os = sanitize_meta_text(os_hint, max_len=24).lower() or detect_os_hint(clean_server, "", {})
    clean_cdn = sanitize_meta_text(cdn_detected, max_len=48)
    clean_ver = sanitize_meta_text(detected_version, max_len=32)

    epss_score = float(cve.get("epss_score") or 0.0)
    epss_pct = float(cve.get("epss_percentile") or 0.0)
    cvss_val = float(cve.get("cvss") or 0.0)
    cvss_vec = str(cve.get("cvss_vector") or "")

    raw_refs = cve.get("references") if isinstance(cve.get("references"), list) else []
    safe_refs: list[dict[str, Any]] = []
    for ref in raw_refs:
        if not isinstance(ref, dict):
            continue
        u = sanitize_reference_url(str(ref.get("url") or ""))
        if not u:
            continue
        tags = [sanitize_meta_text(str(t), max_len=32) for t in (ref.get("tags") or []) if str(t).strip()][:3]
        safe_refs.append({"url": u, "tags": tags})

    prereq = str(cond.get("prereq") or f"Applies if `{cve.get('product') or pk}` is running an unpatched build.")
    mechanics = str(
        cond.get("mechanics")
        or desc
        or "Consult the official NVD and vendor security advisories for architectural root-cause details."
    )
    internal_verify = str(cond.get("verify_internal") or _pkg_audit_cmd(pk, clean_os))
    profile = _select_detection_profile(cve_id, cwe, pk, cond)
    log_pat = str(cond.get("log_pattern") or profile["default_log_pattern"])

    app_lines = [
        f"Target `{clean_target}` reported Server `{clean_server or '(hidden)'}`"
        + (f" on `{clean_os}`." if clean_os else "."),
        prereq,
    ]
    if epss_score > 0:
        app_lines.append(
            f"FIRST EPSS 30-day exploitation probability: {epss_score * 100:.1f}% "
            f"(percentile {epss_pct * 100:.1f}%)."
        )
    if clean_ver and cve.get("affected_lt"):
        app_lines.append(
            f"Disclosed version `{clean_ver}` is numerically below upstream `{cve.get('affected_lt')}` — "
            "confirm internally whether distro security patches were backported."
        )
    if cond.get("cdn_mitigated") and clean_cdn:
        app_lines.append(
            f"Managed CDN/WAF `{clean_cdn}` is present in front of origin, lowering direct exploitation exposure."
        )

    verification_steps = [
        {
            "step": 1,
            "title": "Passive External Banner & Transport Verification",
            "explanation": "Confirm exposed server banner, HTTP protocol negotiation, and edge headers non-destructively.",
            "command": (
                f"curl -sIL --max-redirs 5 https://{clean_target}/ | grep -iE 'server:|x-powered-by:|strict-transport|via:|cf-ray'\n"
                f"openssl s_client -connect {clean_target}:443 -servername {clean_target} -alpn h2 </dev/null 2>/dev/null | grep -E 'Protocol|Cipher|ALPN'"
            ),
        },
        {
            "step": 2,
            "title": "Internal Package Version & Backport Check (White-Box)",
            "explanation": "Distributions like Ubuntu/Debian/RHEL backport CVE fixes without changing the major/minor banner. Always check the package changelog.",
            "command": _pkg_audit_cmd(pk, clean_os),
        },
        {
            "step": 3,
            "title": "Module & Configuration Prerequisite Audit",
            "explanation": "Verify whether the vulnerable directive or module is actually compiled and enabled on this host.",
            "command": internal_verify,
        },
    ]

    config_hardening = (
        "# Disable version banner leakage & apply defense-in-depth\n"
        "ServerTokens Prod\nServerSignature Off"
        if pk == "apache"
        else "# Disable version leakage & enforce OWASP HTTP/2 + header limits\n"
        "server_tokens off;\nmerge_slashes on;\nkeepalive_requests 1000;\nhttp2_max_concurrent_streams 128;"
        if pk in {"nginx", "openresty"}
        else "# Enforce DefaultServlet readonly=true and disable unused PUT/TRACE methods in conf/web.xml\n"
        "<init-param><param-name>readonly</param-name><param-value>true</param-value></init-param>"
        if pk == "tomcat"
        else f"# Apply vendor configuration hardening for {pk}\n# Required action: {req_action}"
    )

    remediation_steps = [
        {
            "step": 1,
            "title": f"Upgrade {cve.get('product') or pk} to Patched Release",
            "explanation": req_action,
            "code": _upgrade_cmd(pk, clean_os, fixed_ver),
        },
        {
            "step": 2,
            "title": "Apply Compensating Edge & Configuration Hardening",
            "explanation": "Even after patching, hide version disclosure and constrain risky protocol/module surfaces.",
            "code": config_hardening,
        },
        {
            "step": 3,
            "title": "Validate Syntax, Reload & Re-Scan Regression",
            "explanation": "Never reload production configs blind — validate config syntax first, then verify via ScopeScan.",
            "code": (
                (
                    "sudo apachectl configtest && sudo systemctl reload apache2"
                    if pk == "apache"
                    else "sudo nginx -t && sudo systemctl reload nginx"
                    if pk in {"nginx", "openresty"}
                    else f"# Validate {pk} configuration syntax and perform graceful service reload"
                )
                + f"\n# Then click 'Fresh Re-Scan' in ScopeScan Live Audit for {clean_target}"
            ),
        },
    ]

    sigma_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"scopescan-cve-{cve_id}-{clean_target}"))
    sigma_statuses = "\n".join(f"      - {st}" for st in profile["sigma_statuses"])
    sigma_tokens = "\n".join(f"      - '{tok}'" for tok in profile["sigma_uri_tokens"])
    suricata_sid = 9001000 + (abs(hash(cve_id)) % 89000)

    detections = {
        "sigma": (
            f"title: {profile['name']} — {cve_id} ({title}) on {clean_target}\n"
            f"id: {sigma_uuid}\n"
            "status: stable\n"
            f"description: CWE-aligned ({cwe or 'general'}) webserver/proxy telemetry rule for {cve_id}.\n"
            "logsource:\n"
            "  category: webserver\n"
            "detection:\n"
            "  selection_status:\n"
            "    sc-status:\n"
            f"{sigma_statuses}\n"
            "  selection_uri:\n"
            "    cs-uri-stem|contains:\n"
            f"{sigma_tokens}\n"
            "  condition: selection_status and selection_uri\n"
            f"level: {'critical' if cvss_val >= 9.0 else 'high'}\n"
            "tags:\n"
            f"  - attack.{str(cve.get('mitre_technique') or 't1190').lower()}\n"
            f"  - cve.{cve_id.lower()}\n"
        ),
        "suricata": (
            f"# Suricata IDS Telemetry Rule ({profile['name']}) for {cve_id} ({clean_target})\n"
            f'alert http any any -> $HOME_NET any (msg:"SCOPESCAN {cve_id} {cwe or pk} Probe ({clean_target})"; '
            f"flow:established,to_server; {profile['suricata_buf']}; pcre:\"{profile['suricata_pcre']}\"; "
            f"classtype:web-application-attack; reference:url,nvd.nist.gov/vuln/detail/{cve_id}; sid:{suricata_sid}; rev:1;)\n"
        ),
        "waf": (
            f"# Cloudflare WAF / Edge Guardrail ({profile['name']}) for {cve_id} ({clean_target})\n"
            "# Cloudflare Custom Rule Expression:\n"
            f"{profile['waf_expr']}\n"
        ),
        "log_hunting": (
            f"# SOC Log-Hunting Commands ({profile['name']}) for {cve_id} on {clean_target}\n"
            f"grep -iE '{log_pat}' /var/log/nginx/*.log /var/log/apache2/*.log /var/log/httpd/*.log /var/log/tomcat*/*.log 2>/dev/null | tail -n 30\n"
            "journalctl -u nginx -u apache2 -u httpd -u tomcat --since '24 hours ago' --no-pager 2>/dev/null | grep -iE 'error|segfault|killed|exception' | tail -n 20\n"
        ),
    }

    md_lines = [
        f"# {cve_id} — {title}",
        f"- **Target:** `{clean_target}` (`{clean_server or 'unknown'}`)",
        f"- **Severity:** {str(cve.get('severity') or 'high').upper()} (CVSS {cvss_val or 'N/A'})"
        + (f" | **EPSS:** {epss_score * 100:.1f}% (P{epss_pct * 100:.0f})" if epss_score > 0 else "")
        + f" | **CISA KEV:** {'Yes' if cve.get('is_kev') else 'No'}",
        f"- **CWE / Detection Profile:** {cwe or 'N/A'} — {profile['name']}",
        f"- **Fixed Release:** {fixed_ver}",
        f"- **NVD:** https://nvd.nist.gov/vuln/detail/{cve_id}",
        "",
        "## Applicability Analysis",
        *[f"- {line}" for line in app_lines],
        "",
        "## Technical Root-Cause Mechanics",
        mechanics,
        "",
        "## Safe Verification Steps",
        *[
            f"### Step {s['step']}: {s['title']}\n{s['explanation']}\n```bash\n{s['command']}\n```"
            for s in verification_steps
        ],
        "",
        "## Remediation & Hardening Steps",
        *[
            f"### Step {s['step']}: {s['title']}\n{s['explanation']}\n```bash\n{s['code']}\n```"
            for s in remediation_steps
        ],
    ]
    if safe_refs:
        md_lines.extend(
            [
                "",
                "## Verified External Advisories & References (Metadata Links Only)",
                *[
                    f"- [{', '.join(r['tags']) or 'Reference'}]({r['url']})"
                    for r in safe_refs
                ],
            ]
        )

    return {
        "summary": {
            "cve_id": cve_id,
            "title": title,
            "vendor": str(cve.get("vendor") or ""),
            "product": str(cve.get("product") or pk),
            "product_key": pk,
            "severity": str(cve.get("severity") or "high"),
            "cvss": cvss_val,
            "cvss_vector": cvss_vec,
            "epss_score": epss_score,
            "epss_percentile": epss_pct,
            "cwe": cwe,
            "mitre_technique": str(cve.get("mitre_technique") or "T1190"),
            "is_kev": bool(cve.get("is_kev")),
            "ransomware_use": str(cve.get("ransomware_use") or "Unknown"),
            "due_date": str(cve.get("due_date") or ""),
            "fixed_version": fixed_ver,
            "required_action": req_action,
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "target": clean_target,
            "server_header": clean_server,
            "os_hint": clean_os,
            "detected_version": clean_ver,
            "detection_profile": profile["name"],
        },
        "applicability": {
            "summary_lines": app_lines,
            "prerequisite": prereq,
            "distro_backport_check": clean_os in DISTRO_BACKPORT_OS,
            "cdn_mitigated": bool(cond.get("cdn_mitigated") and clean_cdn),
        },
        "mechanics": mechanics,
        "references": safe_refs,
        "verification_steps": verification_steps,
        "remediation_steps": remediation_steps,
        "detections": detections,
        "markdown_report": "\n".join(md_lines) + "\n",
    }
