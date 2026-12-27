"""Production WSGI application for ScopeScan Engine (Gunicorn + stdlib compatible).

Works behind Cloudflare + Caddy/Nginx in Docker (`gunicorn server:application`)
and locally with zero external dependencies (`python3 server.py`).
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import queue
import re
import secrets
import sys
import threading
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote

from . import __version__
from .badge import render_grade_badge
from .config import AppConfig
from .cve_db import (
    build_cve_dossier,
    ensure_seeded,
    match_target_cves,
    sanitize_meta_text,
    sync_cisa_kev,
    sync_epss_scores,
    sync_nvd_kev_enrichment,
    validate_dossier_host,
)
from .engine import ALL_MODULES, compute_scan_diff, export_sarif, run_passive_audit
from .net import (
    Scope,
    ScopeError,
    add_domain_to_scope,
    check_ip_blocklist,
    check_optout_blocklist,
    detect_ipv6_egress,
    normalize_domain,
)
from .ownership import run_verified_config_audit, verify_domain_ownership
from .purple import generate_purple_pack
from .singleflight import Singleflight
from .storage import Storage

_SCAN_ID_RE = re.compile(r"^[a-zA-Z0-9-]{4,32}$")
_DIFF_PATH_RE = re.compile(r"^/diff/([a-zA-Z0-9-]{4,32})\.\.([a-zA-Z0-9-]{4,32})$")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,19}$")
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_INLINE_SCRIPT_RE = re.compile(rb"<script>([\s\S]*?)</script>")
_INLINE_STYLE_RE = re.compile(rb"<style>([\s\S]*?)</style>")
_FALLBACK_HTTP_CSP = (
    "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; img-src data: 'self'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)
_MAX_CONCURRENT_OUTBOUND_SCANS = 6


class _CapacitySaturatedError(Exception):
    """Raised when the bounded outbound scan semaphore cannot be acquired in time."""


def _public_verification_status(status: dict[str, Any]) -> dict[str, Any]:
    """Strip secret challenge tokens from unauthenticated GET/read responses."""
    return {k: v for k, v in status.items() if k != "token"}

StartResponse = Callable[[str, list[tuple[str, str]]], Any]


def list_local_reports(reports_root: Path, limit: int = 20) -> list[dict[str, Any]]:
    """Return metadata for recent local ScopeScan CLI report.json files."""
    if not reports_root.is_dir():
        return []
    entries: list[dict[str, Any]] = []
    for report_file in sorted(reports_root.glob("*/report.json"), reverse=True):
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


def load_local_report(run_id: str, reports_root: Path) -> dict[str, Any]:
    """Safely load a local ScopeScan CLI report.json by run directory name."""
    if not run_id or "/" in run_id or "\\" in run_id or ".." in run_id:
        raise ScopeError("Invalid report run_id")
    root = reports_root.resolve()
    candidate = (root / run_id / "report.json").resolve()
    if root not in candidate.parents or not candidate.is_file():
        raise ScopeError("Report not found")
    if candidate.stat().st_size > 16 * 1024 * 1024:
        raise ScopeError("Report exceeds 16 MiB safety limit")
    doc = json.loads(candidate.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ScopeError("Invalid report structure")
    return doc


class ScopeScanWSGIApp:
    """Thread-safe WSGI application powering ScopeScan SaaS & Local Workbench."""

    def __init__(self, config: AppConfig, storage: Storage | None = None) -> None:
        self.config = config
        self.storage = storage or Storage(config.db_path)
        ensure_seeded(self.storage)
        self._html_bytes, self._http_csp = self._load_html(config.ui_html_path)
        assets_dir = config.ui_html_path.parent / "assets"
        self._favicon_bytes = (assets_dir / "favicon.svg").read_bytes() if (assets_dir / "favicon.svg").is_file() else b""
        self._og_png_bytes = (assets_dir / "og-card.png").read_bytes() if (assets_dir / "og-card.png").is_file() else b""
        self._ebpf_engine_bytes = (assets_dir / "ebpf-engine.js").read_bytes() if (assets_dir / "ebpf-engine.js").is_file() else b""
        self._ebpf_lab_bytes = (assets_dir / "ebpf-lab.js").read_bytes() if (assets_dir / "ebpf-lab.js").is_file() else b""
        self._fwlab_data_bytes = (assets_dir / "fwlab-data.js").read_bytes() if (assets_dir / "fwlab-data.js").is_file() else b""
        self._fwlab_lab_bytes = (assets_dir / "fwlab-lab.js").read_bytes() if (assets_dir / "fwlab-lab.js").is_file() else b""
        self._red_ops_bytes = (assets_dir / "red-ops.js").read_bytes() if (assets_dir / "red-ops.js").is_file() else b""
        ebpf_html_path = assets_dir / "ebpf.html"
        if ebpf_html_path.is_file():
            self._ebpf_html_bytes, self._ebpf_http_csp = self._load_html(ebpf_html_path)
        else:
            self._ebpf_html_bytes, self._ebpf_http_csp = b"", self._http_csp
        fwlab_html_path = assets_dir / "fwlab.html"
        if fwlab_html_path.is_file():
            self._fwlab_html_bytes, self._fwlab_http_csp = self._load_html(fwlab_html_path)
        else:
            self._fwlab_html_bytes, self._fwlab_http_csp = b"", self._http_csp
        writeup_tls_path = assets_dir / "writeup-tls.html"
        if writeup_tls_path.is_file():
            self._writeup_tls_bytes, self._writeup_tls_http_csp = self._load_static_html(writeup_tls_path)
        else:
            self._writeup_tls_bytes, self._writeup_tls_http_csp = b"", self._http_csp
        research_path = assets_dir / "research.html"
        if research_path.is_file():
            self._research_bytes, self._research_http_csp = self._load_static_html(research_path)
        else:
            self._research_bytes, self._research_http_csp = b"", self._http_csp
        self._outbound_sem = threading.BoundedSemaphore(_MAX_CONCURRENT_OUTBOUND_SCANS)
        self._singleflight = Singleflight()
        self._started_monotonic = time.monotonic()

    @staticmethod
    def _summarize_user_agent(ua: str) -> str:
        """Compact, safe browser/client + OS summary from a raw User-Agent string."""
        if not ua:
            return "unknown"
        os_tag = ""
        if "Android" in ua:
            os_tag = "Android"
        elif "iPhone" in ua or "iPad" in ua:
            os_tag = "iOS"
        elif "Windows" in ua:
            os_tag = "Windows"
        elif "Mac OS X" in ua or "Macintosh" in ua:
            os_tag = "macOS"
        elif "Linux" in ua:
            os_tag = "Linux"
        browser = ""
        for label, pat in (
            ("Firefox", r"Firefox/(\d+)"),
            ("Edg", r"Edg/(\d+)"),
            ("Chrome", r"Chrome/(\d+)"),
            ("Safari", r"Version/(\d+).*Safari"),
            ("curl", r"curl/([\d.]+)"),
            ("Wget", r"Wget/([\d.]+)"),
            ("python-requests", r"python-requests/([\d.]+)"),
        ):
            m = re.search(pat, ua)
            if m:
                browser = f"{'Edge' if label == 'Edg' else label}/{m.group(1)}"
                break
        if browser and os_tag and label not in {"curl", "Wget", "python-requests"}:
            return f"{browser} · {os_tag}"
        if browser:
            return browser
        return ua[:28] + ("…" if len(ua) > 28 else "")

    @staticmethod
    def _load_static_html(html_path: Path) -> tuple[bytes, str]:
        """Load a zero-JavaScript HTML asset with hash-locked style-src and script-src 'none'."""
        if not html_path.is_file():
            raise ScopeError(f"Static HTML asset not found: {html_path}")
        raw = html_path.read_bytes()
        style_match = _INLINE_STYLE_RE.search(raw)
        if not style_match:
            raise ScopeError(f"Static HTML missing inline <style> block for strict CSP: {html_path}")
        style_b64 = base64.b64encode(hashlib.sha256(style_match.group(1)).digest()).decode("ascii")
        meta_csp_str = (
            f"default-src 'none'; "
            f"style-src 'sha256-{style_b64}'; "
            f"script-src 'none'; img-src data: 'self'; "
            "base-uri 'none'; form-action 'none';"
        )
        http_csp_str = f"{meta_csp_str} frame-ancestors 'none'"
        offline_csp = (
            b"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
            b"img-src data:; base-uri 'none'; form-action 'none';"
        )
        return raw.replace(offline_csp, meta_csp_str.encode("utf-8")), http_csp_str

    @staticmethod
    def _load_html(html_path: Path) -> tuple[bytes, str]:
        if not html_path.is_file():
            raise ScopeError(f"UI HTML asset not found: {html_path}")
        raw = html_path.read_bytes()
        script_match = _INLINE_SCRIPT_RE.search(raw)
        style_match = _INLINE_STYLE_RE.search(raw)
        if not (script_match and style_match):
            raise ScopeError(f"UI HTML missing inline <script> or <style> block for strict CSP: {html_path}")
        script_b64 = base64.b64encode(hashlib.sha256(script_match.group(1)).digest()).decode("ascii")
        style_b64 = base64.b64encode(hashlib.sha256(style_match.group(1)).digest()).decode("ascii")
        meta_csp_str = (
            f"default-src 'none'; connect-src 'self'; "
            f"style-src 'sha256-{style_b64}'; "
            f"script-src 'sha256-{script_b64}' 'self'; img-src data: 'self'; "
            "base-uri 'none'; form-action 'none';"
        )
        http_csp_str = f"{meta_csp_str} frame-ancestors 'none'"
        offline_csp = (
            b"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
            b"img-src data:; base-uri 'none'; form-action 'none';"
        )
        return raw.replace(offline_csp, meta_csp_str.encode("utf-8")), http_csp_str

    def _client_ip(self, environ: dict[str, Any]) -> str:
        peer = str(environ.get("REMOTE_ADDR") or "127.0.0.1").strip()
        peer_is_local = False
        try:
            peer_is_local = ipaddress.ip_address(peer).is_loopback
        except ValueError:
            peer_is_local = False
        if self.config.trust_cf_proxy and peer_is_local:
            for hdr in ("HTTP_CF_CONNECTING_IP", "HTTP_X_FORWARDED_FOR"):
                raw = str(environ.get(hdr) or "").split(",", 1)[0].strip()
                if raw:
                    try:
                        return ipaddress.ip_address(raw).compressed
                    except ValueError:
                        continue
        return peer or "127.0.0.1"

    def _security_headers(
        self,
        *,
        cache_control: str = "no-store",
        is_html: bool = False,
        corp: str = "same-origin",
        csp_override: str | None = None,
    ) -> list[tuple[str, str]]:
        headers = [
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "geolocation=(), microphone=(), camera=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Cross-Origin-Resource-Policy", corp),
            ("Cache-Control", cache_control),
        ]
        if is_html:
            headers.append(("Content-Security-Policy", csp_override or self._http_csp))
        return headers

    def _respond(
        self,
        start_response: StartResponse,
        status: str,
        content_type: str,
        body: bytes,
        *,
        extra_headers: list[tuple[str, str]] | None = None,
        cache_control: str = "no-store",
        corp: str = "same-origin",
        csp_override: str | None = None,
        head_only: bool = False,
        req_id: str = "",
    ) -> list[bytes]:
        is_html = content_type.startswith("text/html")
        headers = [
            ("Content-Type", content_type),
            ("Content-Length", str(len(body))),
            *self._security_headers(
                cache_control=cache_control,
                is_html=is_html,
                corp=corp,
                csp_override=csp_override,
            ),
        ]
        if req_id:
            headers.append(("X-Request-Id", req_id))
        if extra_headers:
            headers.extend(extra_headers)
        start_response(status, headers)
        return [b""] if head_only else [body]

    def _json(
        self,
        start_response: StartResponse,
        status: str,
        payload: dict[str, Any],
        *,
        extra_headers: list[tuple[str, str]] | None = None,
        head_only: bool = False,
        req_id: str = "",
    ) -> list[bytes]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        return self._respond(
            start_response,
            status,
            "application/json; charset=utf-8",
            body,
            extra_headers=extra_headers,
            head_only=head_only,
            req_id=req_id,
        )

    @staticmethod
    def _read_json_body(environ: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        try:
            length = int(environ.get("CONTENT_LENGTH") or "0")
        except ValueError:
            return None, "Invalid Content-Length"
        if length <= 0 or length > 16384:
            return None, "Request body must be between 1 and 16384 bytes"
        raw = environ["wsgi.input"].read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, "Invalid JSON payload"
        if not isinstance(parsed, dict):
            return None, "JSON body must be an object"
        return parsed, ""

    def _active_scope(self) -> Scope | None:
        if self.config.mode != "local":
            return None
        return Scope.load(self.config.scope_path)

    def _attach_urls(self, scan: dict[str, Any]) -> dict[str, Any]:
        # Hydrate legacy pre-v2.2 scans on read so loaded permalinks always show CVE & Purple intel.
        if "cve_intel" not in scan or "purple_pack" not in scan:
            raw_details = scan.get("details")
            details: dict[str, Any] = raw_details if isinstance(raw_details, dict) else {}
            raw_hdr = details.get("headers")
            hdr_details: dict[str, Any] = raw_hdr if isinstance(raw_hdr, dict) else {}
            raw_tls = details.get("tls")
            tls_details: dict[str, Any] = raw_tls if isinstance(raw_tls, dict) else {}
            raw_resp_hdrs = hdr_details.get("response_headers")
            resp_hdrs: dict[str, str] = (
                {str(k): str(v) for k, v in raw_resp_hdrs.items()}
                if isinstance(raw_resp_hdrs, dict)
                else {}
            )
            server_hdr = str(resp_hdrs.get("server") or ("" if scan.get("server") == "(hidden)" else scan.get("server") or ""))
            powered_by = str(resp_hdrs.get("x-powered-by") or ("" if scan.get("powered_by") == "(none)" else scan.get("powered_by") or ""))
            if "cve_intel" not in scan:
                scan["cve_intel"] = match_target_cves(
                    self.storage,
                    server_header=server_hdr,
                    powered_by=powered_by,
                    headers=resp_hdrs,
                    tls_info=tls_details,
                    cdn_detected=scan.get("cdn_detected"),
                )
            if "purple_pack" not in scan:
                scan["purple_pack"] = generate_purple_pack(
                    target=str(scan.get("target") or "example.com"),
                    server_header=server_hdr,
                    checks=list(scan.get("checks") or []),
                    cve_matches=list((scan.get("cve_intel") or {}).get("matches") or []),
                )
        scan_id = str(scan.get("scan_id") or "")
        target = str(scan.get("target") or "")
        base = self.config.public_base_url
        if scan_id:
            scan["permalink"] = f"{base}/r/{scan_id}"
            scan["sarif_url"] = f"{base}/api/scans/{scan_id}/sarif"
        if target:
            verif = _public_verification_status(self.storage.get_verification_status(target))
            scan["verification"] = verif
            if self.config.mode == "local" or verif.get("verified") or target == "low-level-labs.org":
                scan["badge_url"] = f"{base}/badge/{target}.svg"
            elif scan_id:
                scan["badge_url"] = f"{base}/badge/r/{scan_id}.svg"
            else:
                scan["badge_url"] = f"{base}/badge/{target}.svg"
        return scan

    def __call__(self, environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        req_id = secrets.token_hex(6)
        method = str(environ.get("REQUEST_METHOD") or "GET").upper()
        path = str(environ.get("PATH_INFO") or "/")
        query = parse_qs(str(environ.get("QUERY_STRING") or ""))

        is_https = (
            str(environ.get("HTTP_X_FORWARDED_PROTO") or "").split(",", 1)[0].strip().lower() == "https"
            or str(environ.get("wsgi.url_scheme") or "").lower() == "https"
            or self.config.public_base_url.lower().startswith("https://")
        )

        def _wrapped_start_response(status: str, headers: list[tuple[str, str]]) -> Any:
            if is_https and not any(k.lower() == "strict-transport-security" for k, _ in headers):
                headers = [*headers, ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")]
            return start_response(status, headers)

        try:
            client_ip = self._client_ip(environ)
            peer_raw = str(environ.get("REMOTE_ADDR") or "").strip()
            is_health_loopback = path == "/api/health" and peer_raw in {"127.0.0.1", "::1"} and client_ip in {"127.0.0.1", "::1"}
            if not is_health_loopback and check_ip_blocklist(
                client_ip, blocklist_path=self.config.db_path.parent / "ip_blocklist.txt"
            ):
                return self._json(
                    _wrapped_start_response,
                    "403 Forbidden",
                    {"error": "Access denied"},
                    req_id=req_id,
                )
            if method in {"GET", "HEAD"}:
                if path == "/api/edge":
                    peer_is_local = False
                    try:
                        peer_is_local = ipaddress.ip_address(peer_raw).is_loopback
                    except ValueError:
                        peer_is_local = False
                    country = "LOCAL" if peer_is_local else "N/A"
                    edge_colo = "DIRECT"
                    if self.config.trust_cf_proxy and peer_is_local:
                        raw_cc = str(environ.get("HTTP_CF_IPCOUNTRY") or "").strip().upper()
                        if re.fullmatch(r"[A-Z]{2}", raw_cc):
                            country = raw_cc
                        elif raw_cc:
                            country = "N/A"
                        raw_ray = str(environ.get("HTTP_CF_RAY") or "").strip()
                        if "-" in raw_ray:
                            cand_colo = raw_ray.rsplit("-", 1)[-1].strip().upper()
                            if re.fullmatch(r"[A-Z]{3}", cand_colo):
                                edge_colo = cand_colo
                    raw_ua = re.sub(r"[\x00-\x1f\x7f]+", " ", str(environ.get("HTTP_USER_AGENT") or "")).strip()[:240]
                    ua_short = self._summarize_user_agent(raw_ua)
                    skip_prefixes = ("HTTP_CF_", "HTTP_X_FORWARDED_", "HTTP_X_REAL_IP", "HTTP_CDN_LOOP", "HTTP_CONNECTION", "HTTP_HOST")
                    client_hdr_names = sorted(
                        k for k in environ if k.startswith("HTTP_") and not any(k.startswith(p) for p in skip_prefixes)
                    )
                    fp_parts = [
                        ",".join(client_hdr_names),
                        raw_ua,
                        str(environ.get("HTTP_ACCEPT") or "")[:120],
                        str(environ.get("HTTP_ACCEPT_LANGUAGE") or "")[:80],
                        str(environ.get("HTTP_ACCEPT_ENCODING") or "")[:80],
                        str(environ.get("HTTP_SEC_CH_UA") or "")[:120],
                        str(environ.get("HTTP_SEC_FETCH_SITE") or "")[:32],
                    ]
                    client_fp = hashlib.sha256("|".join(fp_parts).encode("utf-8")).hexdigest()[:12]
                    uptime_sec = max(0, int(time.monotonic() - self._started_monotonic))
                    active_scans = max(
                        0,
                        _MAX_CONCURRENT_OUTBOUND_SCANS
                        - getattr(self._outbound_sem, "_value", _MAX_CONCURRENT_OUTBOUND_SCANS),
                    )
                    return self._json(
                        _wrapped_start_response,
                        "200 OK",
                        {
                            "status": "online",
                            "client_ip": client_ip,
                            "country": country,
                            "edge_colo": edge_colo,
                            "user_agent": raw_ua,
                            "ua_short": ua_short,
                            "client_fp": client_fp,
                            "uptime_sec": uptime_sec,
                            "active_scans": active_scans,
                            "max_scans": _MAX_CONCURRENT_OUTBOUND_SCANS,
                        },
                        head_only=(method == "HEAD"),
                        req_id=req_id,
                    )
                if path in {"/api/scan/stream", "/api/v1/audit/stream"} and method == "GET":
                    return self._handle_scan_stream(
                        query,
                        self._client_ip(environ),
                        _wrapped_start_response,
                        req_id=req_id,
                    )
                return self._handle_get(
                    path,
                    query,
                    _wrapped_start_response,
                    head_only=(method == "HEAD"),
                    req_id=req_id,
                )
            if method == "POST":
                return self._handle_post(path, environ, _wrapped_start_response, req_id=req_id)
            return self._json(
                _wrapped_start_response,
                "405 Method Not Allowed",
                {"error": "Method not allowed"},
                extra_headers=[("Allow", "GET, HEAD, POST")],
                req_id=req_id,
            )
        except Exception as exc:  # noqa: BLE001 — top-level WSGI fail-safe boundary prevents stack-trace leaks
            sys.stderr.write(f"[scopescan] unhandled error req_id={req_id} path={path}: {type(exc).__name__}: {exc}\n")
            return self._json(
                _wrapped_start_response,
                "500 Internal Server Error",
                {"error": "Internal server error", "request_id": req_id},
                req_id=req_id,
            )

    def _handle_get(
        self,
        path: str,
        query: dict[str, list[str]],
        start_response: StartResponse,
        *,
        head_only: bool = False,
        req_id: str = "",
    ) -> list[bytes]:
        # Frontend SPA, Permalink & Diff routes (/, /r/<scan_id>, /diff/<id1>..<id2>)
        if (
            path in {"/", "/index.html"}
            or (path.startswith("/r/") and _SCAN_ID_RE.fullmatch(path[3:]))
            or _DIFF_PATH_RE.fullmatch(path)
        ):
            extra = [("X-Robots-Tag", "noindex, nofollow")] if (path.startswith("/r/") or path.startswith("/diff/")) else None
            return self._respond(
                start_response,
                "200 OK",
                "text/html; charset=utf-8",
                self._html_bytes,
                extra_headers=extra,
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/labs/ebpf":
            return self._respond(
                start_response,
                "301 Moved Permanently",
                "text/plain; charset=utf-8",
                b"Redirecting to /labs/ebpf/",
                extra_headers=[("Location", "/labs/ebpf/")],
                head_only=head_only,
                req_id=req_id,
            )

        if path in {"/labs/ebpf/", "/labs/ebpf/index.html"} and self._ebpf_html_bytes:
            return self._respond(
                start_response,
                "200 OK",
                "text/html; charset=utf-8",
                self._ebpf_html_bytes,
                csp_override=self._ebpf_http_csp,
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/labs/fwlab":
            return self._respond(
                start_response,
                "301 Moved Permanently",
                "text/plain; charset=utf-8",
                b"Redirecting to /labs/fwlab/",
                extra_headers=[("Location", "/labs/fwlab/")],
                head_only=head_only,
                req_id=req_id,
            )

        if path in {"/labs/fwlab/", "/labs/fwlab/index.html"} and self._fwlab_html_bytes:
            return self._respond(
                start_response,
                "200 OK",
                "text/html; charset=utf-8",
                self._fwlab_html_bytes,
                csp_override=self._fwlab_http_csp,
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/writeups/tls-serverhello" and self._writeup_tls_bytes:
            return self._respond(
                start_response,
                "301 Moved Permanently",
                "text/plain; charset=utf-8",
                b"Redirecting to /writeups/tls-serverhello/",
                extra_headers=[("Location", "/writeups/tls-serverhello/")],
                head_only=head_only,
                req_id=req_id,
            )

        if path in {"/writeups/tls-serverhello/", "/writeups/tls-serverhello/index.html"} and self._writeup_tls_bytes:
            return self._respond(
                start_response,
                "200 OK",
                "text/html; charset=utf-8",
                self._writeup_tls_bytes,
                csp_override=self._writeup_tls_http_csp,
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/research" and self._research_bytes:
            return self._respond(
                start_response,
                "301 Moved Permanently",
                "text/plain; charset=utf-8",
                b"Redirecting to /research/",
                extra_headers=[("Location", "/research/")],
                head_only=head_only,
                req_id=req_id,
            )

        if path in {"/research/", "/research/index.html"} and self._research_bytes:
            return self._respond(
                start_response,
                "200 OK",
                "text/html; charset=utf-8",
                self._research_bytes,
                csp_override=self._research_http_csp,
                head_only=head_only,
                req_id=req_id,
            )

        if path in {"/favicon.svg", "/favicon.ico"} and self._favicon_bytes:
            return self._respond(
                start_response,
                "200 OK",
                "image/svg+xml; charset=utf-8",
                self._favicon_bytes,
                cache_control="public, max-age=86400",
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/og-card.png" and self._og_png_bytes:
            return self._respond(
                start_response,
                "200 OK",
                "image/png",
                self._og_png_bytes,
                cache_control="public, max-age=86400",
                corp="cross-origin",
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/assets/ebpf-engine.js" and self._ebpf_engine_bytes:
            return self._respond(
                start_response,
                "200 OK",
                "application/javascript; charset=utf-8",
                self._ebpf_engine_bytes,
                cache_control="public, max-age=3600",
                corp="same-origin",
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/assets/ebpf-lab.js" and self._ebpf_lab_bytes:
            return self._respond(
                start_response,
                "200 OK",
                "application/javascript; charset=utf-8",
                self._ebpf_lab_bytes,
                cache_control="public, max-age=3600",
                corp="same-origin",
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/assets/fwlab-data.js" and self._fwlab_data_bytes:
            return self._respond(
                start_response,
                "200 OK",
                "application/javascript; charset=utf-8",
                self._fwlab_data_bytes,
                cache_control="public, max-age=3600",
                corp="same-origin",
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/assets/fwlab-lab.js" and self._fwlab_lab_bytes:
            return self._respond(
                start_response,
                "200 OK",
                "application/javascript; charset=utf-8",
                self._fwlab_lab_bytes,
                cache_control="public, max-age=3600",
                corp="same-origin",
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/assets/red-ops.js" and self._red_ops_bytes:
            return self._respond(
                start_response,
                "200 OK",
                "application/javascript; charset=utf-8",
                self._red_ops_bytes,
                cache_control="public, max-age=3600",
                corp="same-origin",
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/robots.txt":
            base = (self.config.public_base_url or "https://low-level-labs.org").rstrip("/")
            robots_txt = (
                "User-agent: *\n"
                "Allow: /\n"
                "Allow: /labs/aslr/\n"
                "Allow: /labs/kaslr/\n"
                "Allow: /labs/ebpf/\n"
                "Allow: /labs/fwlab/\n"
                "Allow: /labs/uarch/\n"
                "Allow: /writeups/\n"
                "Allow: /research/\n"
                "Disallow: /r/\n"
                "Disallow: /diff/\n"
                f"\nSitemap: {base}/sitemap.xml\n"
            ).encode()
            return self._respond(
                start_response,
                "200 OK",
                "text/plain; charset=utf-8",
                robots_txt,
                cache_control="public, max-age=3600",
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/sitemap.xml":
            base = (self.config.public_base_url or "https://low-level-labs.org").rstrip("/")
            public_paths = (
                "/",
                "/research/",
                "/writeups/tls-serverhello/",
                "/labs/aslr/",
                "/labs/kaslr/",
                "/labs/ebpf/",
                "/labs/fwlab/",
                "/labs/uarch/",
                "/abuse",
            )
            url_entries = "".join(f"  <url><loc>{base}{p}</loc></url>\n" for p in public_paths)
            sitemap_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                f"{url_entries}"
                "</urlset>\n"
            ).encode("utf-8")
            return self._respond(
                start_response,
                "200 OK",
                "application/xml; charset=utf-8",
                sitemap_xml,
                cache_control="public, max-age=3600",
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/abuse":
            base = self.config.public_base_url or "https://low-level-labs.org"
            host_part = base.split("://", 1)[-1].split("/", 1)[0] or "low-level-labs.org"
            abuse_txt = (
                "ScopeScan Engine — Scanner Policy & Opt-Out\n"
                "===========================================\n\n"
                "User-Agent: ScopeScan-Audit/3.0 (+https://low-level-labs.org/abuse)\n"
                "Nature of traffic: Strictly read-only, passive perimeter posture checks\n"
                "(HTTP HEAD/GET /, TLS handshake, HTTP/2 SETTINGS, QUIC/HTTP3 UDP probe, DNS TXT/CAA/MX/HTTPS, robots.txt, security.txt).\n"
                "No brute-force, no fuzzing, no exploitation, no credential testing.\n\n"
                "Rate & Abuse Guardrails:\n"
                "- Per-client sliding-window rate limits\n"
                "- Per-target cooldown and hourly live-scan caps\n"
                "- Automatic exclusion of .gov/.mil/reserved namespaces and opt-out domains\n"
                "- Active config probes strictly gated by cryptographic domain ownership proof\n\n"
                "Opt-Out / Abuse Contact: mailto:funcybot@gmail.com\n"
                "Include the domain(s) or CIDR to exclude and we will permanently add them to optout.txt.\n"
            ).encode()
            return self._respond(
                start_response,
                "200 OK",
                "text/plain; charset=utf-8",
                abuse_txt,
                cache_control="public, max-age=3600",
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/.well-known/security.txt":
            base = self.config.public_base_url or "https://low-level-labs.org"
            host_part = base.split("://", 1)[-1].split("/", 1)[0] or "low-level-labs.org"
            expires = (datetime.now(UTC) + timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
            sec_txt = (
                "Contact: mailto:funcybot@gmail.com\n"
                f"Canonical: {base}/.well-known/security.txt\n"
                "Preferred-Languages: en\n"
                f"Expires: {expires}\n"
                f"Policy: {base}/abuse\n"
            ).encode()
            return self._respond(
                start_response,
                "200 OK",
                "text/plain; charset=utf-8",
                sec_txt,
                cache_control="public, max-age=3600",
                head_only=head_only,
                req_id=req_id,
            )

        if path in {"/api/health", "/healthz"}:
            return self._json(
                start_response,
                "200 OK",
                {
                    "status": "ok",
                    "version": __version__,
                    "mode": self.config.mode,
                    "modules": list(ALL_MODULES),
                    "rate_limit_per_min": self.config.rate_limit_per_min,
                    "cache_ttl_sec": self.config.cache_ttl_sec,
                    "uptime_sec": max(0, int(time.monotonic() - self._started_monotonic)),
                    "capabilities": {
                        "ipv4_egress": "operational",
                        "ipv6_egress": detect_ipv6_egress()["status"],
                        "sarif_version": "2.1.0",
                    },
                    "stats": self.storage.get_stats(),
                },
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/api/diff":
            id_a = str((query.get("a") or [""])[0]).strip()
            id_b = str((query.get("b") or [""])[0]).strip()
            if not _SCAN_ID_RE.fullmatch(id_a) or not _SCAN_ID_RE.fullmatch(id_b):
                return self._json(
                    start_response,
                    "400 Bad Request",
                    {"error": "Parameters 'a' and 'b' must be valid scan IDs."},
                    head_only=head_only,
                    req_id=req_id,
                )
            scan_a = self.storage.get_scan(id_a)
            scan_b = self.storage.get_scan(id_b)
            if scan_a is None or scan_b is None:
                return self._json(
                    start_response,
                    "404 Not Found",
                    {"error": "One or both scan IDs were not found."},
                    head_only=head_only,
                    req_id=req_id,
                )
            return self._json(
                start_response,
                "200 OK",
                compute_scan_diff(scan_a, scan_b),
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/api/scans":
            raw_limit = (query.get("limit") or ["20"])[0]
            try:
                limit = int(raw_limit)
            except ValueError:
                limit = 20
            if self.config.mode != "local":
                # OPSEC: never expose a global cross-tenant feed of scanned targets in public SaaS mode.
                return self._json(
                    start_response,
                    "200 OK",
                    {"scans": [], "feed_mode": "private"},
                    head_only=head_only,
                    req_id=req_id,
                )
            return self._json(
                start_response,
                "200 OK",
                {"scans": self.storage.list_recent_scans(limit=limit), "feed_mode": "local"},
                head_only=head_only,
                req_id=req_id,
            )

        if path.startswith("/api/scans/"):
            rest = path[len("/api/scans/") :]
            if rest.endswith("/sarif"):
                scan_id = rest[: -len("/sarif")]
                scan = self.storage.get_scan(scan_id)
                if scan is None:
                    return self._json(start_response, "404 Not Found", {"error": "Scan not found"}, head_only=head_only, req_id=req_id)
                sarif_doc = export_sarif(scan)
                safe_name = _SAFE_FILENAME_RE.sub("_", f"scopescan-{scan['target']}-{scan_id}.sarif.json")
                return self._json(
                    start_response,
                    "200 OK",
                    sarif_doc,
                    extra_headers=[
                        ("Content-Disposition", f'attachment; filename="{safe_name}"'),
                        ("X-Robots-Tag", "noindex, nofollow"),
                    ],
                    head_only=head_only,
                    req_id=req_id,
                )
            scan = self.storage.get_scan(rest)
            if scan is None:
                return self._json(start_response, "404 Not Found", {"error": "Scan not found"}, head_only=head_only, req_id=req_id)
            return self._json(
                start_response,
                "200 OK",
                self._attach_urls(scan),
                extra_headers=[("X-Robots-Tag", "noindex, nofollow")],
                head_only=head_only,
                req_id=req_id,
            )

        if path.startswith("/api/history/"):
            raw_domain = unquote(path[len("/api/history/") :])
            try:
                domain = normalize_domain(raw_domain)
            except ScopeError as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)}, head_only=head_only, req_id=req_id)
            if self.config.mode != "local":
                # OPSEC: prevent cross-tenant oracle probing of previously audited domains in SaaS mode.
                return self._json(
                    start_response,
                    "200 OK",
                    {"domain": domain, "history": [], "history_mode": "private"},
                    head_only=head_only,
                    req_id=req_id,
                )
            history = self.storage.get_domain_history(domain)
            return self._json(
                start_response,
                "200 OK",
                {"domain": domain, "history": history, "history_mode": "local"},
                head_only=head_only,
                req_id=req_id,
            )

        if path.startswith("/api/verify/status/"):
            raw_domain = unquote(path[len("/api/verify/status/") :])
            try:
                domain = normalize_domain(raw_domain)
            except ScopeError as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)}, head_only=head_only, req_id=req_id)
            return self._json(
                start_response,
                "200 OK",
                _public_verification_status(self.storage.get_verification_status(domain)),
                head_only=head_only,
                req_id=req_id,
            )

        if path.startswith("/badge/r/") and path.endswith(".svg"):
            scan_id = path[len("/badge/r/") : -len(".svg")]
            scan = self.storage.get_scan(scan_id) if _SCAN_ID_RE.fullmatch(scan_id) else None
            if scan is not None:
                svg = render_grade_badge(str(scan.get("grade") or "?"), int(scan.get("security_score", 0)))
            else:
                svg = render_grade_badge("?")
            return self._respond(
                start_response,
                "200 OK",
                "image/svg+xml; charset=utf-8",
                svg.encode("utf-8"),
                cache_control="private, max-age=300",
                extra_headers=[("X-Robots-Tag", "noindex, nofollow")],
                head_only=head_only,
                req_id=req_id,
            )

        if path.startswith("/badge/") and path.endswith(".svg"):
            raw_domain = unquote(path[len("/badge/") : -len(".svg")])
            try:
                domain = normalize_domain(raw_domain)
            except ScopeError:
                svg = render_grade_badge("?")
            else:
                allow_domain_badge = (
                    self.config.mode == "local"
                    or domain == "low-level-labs.org"
                    or bool(self.storage.get_verification_status(domain).get("verified"))
                )
                latest = self.storage.get_latest_for_domain(domain) if allow_domain_badge else None
                if latest:
                    svg = render_grade_badge(str(latest.get("grade") or "?"), int(latest.get("security_score", 0)))
                else:
                    svg = render_grade_badge("?")
            return self._respond(
                start_response,
                "200 OK",
                "image/svg+xml; charset=utf-8",
                svg.encode("utf-8"),
                cache_control="public, max-age=300",
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/api/scope":
            if self.config.mode != "local":
                return self._json(start_response, "200 OK", {"mode": "saas", "entries": []}, head_only=head_only, req_id=req_id)
            try:
                scope = Scope.load(self.config.scope_path)
                entries = sorted(scope.domains) + sorted(f".{s}" for s in scope.suffixes)
            except ScopeError:
                entries = []
            return self._json(
                start_response,
                "200 OK",
                {"mode": "local", "scope_file": str(self.config.scope_path), "entries": entries},
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/api/cves":
            q_val = (query.get("q") or [""])[0]
            prod_val = (query.get("product") or [""])[0]
            sev_val = (query.get("severity") or [""])[0]
            sort_val = (query.get("sort") or ["risk"])[0]
            kev_raw = (query.get("kev") or [""])[0].strip().lower()
            kev_only = kev_raw in {"1", "true", "yes"}
            raw_limit = (query.get("limit") or ["40"])[0]
            try:
                limit = int(raw_limit)
            except ValueError:
                limit = 40
            cves = self.storage.query_cves(
                q=q_val,
                product_key=prod_val,
                kev_only=kev_only,
                severity=sev_val,
                sort=sort_val,
                limit=limit,
            )
            return self._json(
                start_response,
                "200 OK",
                {"cves": cves, "meta": self.storage.get_cve_sync_meta()},
                head_only=head_only,
                req_id=req_id,
            )

        if path == "/api/cves/meta":
            return self._json(
                start_response,
                "200 OK",
                self.storage.get_cve_sync_meta(),
                head_only=head_only,
                req_id=req_id,
            )

        if path.startswith("/api/cves/") and path.endswith("/dossier"):
            cve_id = unquote(path[len("/api/cves/") : -len("/dossier")]).strip().upper()
            if not _CVE_ID_RE.fullmatch(cve_id):
                return self._json(start_response, "400 Bad Request", {"error": "Invalid CVE identifier"}, head_only=head_only, req_id=req_id)
            raw_domain = str((query.get("domain") or [""])[0])
            try:
                safe_domain = validate_dossier_host(raw_domain)
            except ValueError as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)}, head_only=head_only, req_id=req_id)
            cve_row = self.storage.get_cve(cve_id)
            if cve_row is None:
                return self._json(start_response, "404 Not Found", {"error": f"CVE {cve_id} not found in catalog"}, head_only=head_only, req_id=req_id)
            dossier = build_cve_dossier(
                cve_row,
                target=safe_domain,
                server_header=sanitize_meta_text(str((query.get("server") or [""])[0]), max_len=80),
                os_hint=sanitize_meta_text(str((query.get("os") or [""])[0]), max_len=24),
                cdn_detected=sanitize_meta_text(str((query.get("cdn") or [""])[0]), max_len=48),
                detected_version=sanitize_meta_text(str((query.get("version") or [""])[0]), max_len=32),
            )
            return self._json(start_response, "200 OK", dossier, head_only=head_only, req_id=req_id)

        if path == "/api/reports":
            if self.config.mode != "local":
                return self._json(
                    start_response,
                    "403 Forbidden",
                    {"error": "Local CLI report browser is disabled in public SaaS mode"},
                    head_only=head_only,
                    req_id=req_id,
                )
            return self._json(
                start_response,
                "200 OK",
                {"reports": list_local_reports(self.config.reports_dir)},
                head_only=head_only,
                req_id=req_id,
            )

        if path.startswith("/api/reports/"):
            if self.config.mode != "local":
                return self._json(
                    start_response,
                    "403 Forbidden",
                    {"error": "Local CLI report browser is disabled in public SaaS mode"},
                    head_only=head_only,
                    req_id=req_id,
                )
            run_id = unquote(path[len("/api/reports/") :])
            try:
                doc = load_local_report(run_id, self.config.reports_dir)
            except (ScopeError, OSError, json.JSONDecodeError) as exc:
                return self._json(start_response, "404 Not Found", {"error": str(exc)}, head_only=head_only, req_id=req_id)
            return self._json(start_response, "200 OK", doc, head_only=head_only, req_id=req_id)

        return self._json(start_response, "404 Not Found", {"error": "Not found"}, head_only=head_only, req_id=req_id)

    def _handle_post(
        self,
        path: str,
        environ: dict[str, Any],
        start_response: StartResponse,
        *,
        req_id: str = "",
    ) -> list[bytes]:
        body, err = self._read_json_body(environ)
        if body is None:
            return self._json(start_response, "400 Bad Request", {"error": err}, req_id=req_id)

        client_ip = self._client_ip(environ)

        if path in {"/api/cves/sync", "/api/v1/cves/sync"}:
            if self.config.mode != "local":
                return self._json(
                    start_response,
                    "403 Forbidden",
                    {
                        "error": (
                            "Manual CISA KEV sync is disabled in public SaaS mode; "
                            "the catalog auto-syncs daily via systemd timer with SQLite cache fallback"
                        )
                    },
                    req_id=req_id,
                )
            ok, rl_msg = self.storage.check_rate_limit(
                client_ip,
                "cve-sync:cisa-kev",
                limit_per_min=5,
                target_cooldown_sec=60,
            )
            if not ok:
                return self._json(start_response, "429 Too Many Requests", {"error": rl_msg}, req_id=req_id)
            try:
                sync_res = sync_cisa_kev(self.storage, timeout=15.0)
                if body.get("enrich") is True:
                    try:
                        sync_res["epss"] = sync_epss_scores(self.storage, timeout=20.0)
                    except Exception as exc:  # noqa: BLE001 — partial enrichment failure is non-fatal
                        sync_res["epss"] = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
                    try:
                        sync_res["nvd"] = sync_nvd_kev_enrichment(self.storage, timeout=25.0)
                    except Exception as exc:  # noqa: BLE001 — partial enrichment failure is non-fatal
                        sync_res["nvd"] = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
                    sync_res.update(self.storage.get_cve_sync_meta())
            except Exception as exc:  # noqa: BLE001 — upstream network/schema error returned cleanly as 502
                return self._json(
                    start_response,
                    "502 Bad Gateway",
                    {"error": f"CISA KEV sync failed: {type(exc).__name__}: {exc}"},
                    req_id=req_id,
                )
            return self._json(start_response, "200 OK", sync_res, req_id=req_id)

        if path in {"/api/scan", "/api/check", "/api/v1/audit"}:
            return self._handle_scan(body, client_ip, start_response, req_id=req_id)

        if path == "/api/scope/add":
            if self.config.mode != "local":
                return self._json(
                    start_response,
                    "403 Forbidden",
                    {"error": "scope.txt editing is disabled in public SaaS mode"},
                    req_id=req_id,
                )
            if body.get("confirmed") is not True:
                return self._json(start_response, "400 Bad Request", {"error": "Explicit authorization required"}, req_id=req_id)
            raw_domain = str(body.get("domain") or "").strip()
            try:
                added = add_domain_to_scope(raw_domain, self.config.scope_path)
            except (ScopeError, OSError) as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)}, req_id=req_id)
            return self._json(
                start_response,
                "200 OK",
                {"status": "added", "target": added, "scope_file": str(self.config.scope_path)},
                req_id=req_id,
            )

        if path in {"/api/verify/init", "/api/v1/verify/start"}:
            raw_domain = str(body.get("domain") or "").strip()
            try:
                target = normalize_domain(raw_domain)
            except ScopeError as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)}, req_id=req_id)
            ok, rl_msg = self.storage.check_rate_limit(
                client_ip,
                f"verify-init:{target}",
                limit_per_min=self.config.rate_limit_per_min,
                target_cooldown_sec=0,
                bypass_target_cooldown=True,
            )
            if not ok:
                return self._json(start_response, "429 Too Many Requests", {"error": rl_msg}, req_id=req_id)
            issued = self.storage.issue_verification_token(target)
            issued["dns_host"] = f"_scopescan.{target}"
            issued["well_known_url"] = f"https://{target}/.well-known/scopescan-verify.txt"
            return self._json(start_response, "200 OK", issued, req_id=req_id)

        if path in {"/api/verify/check", "/api/v1/verify/complete"}:
            raw_domain = str(body.get("domain") or "").strip()
            try:
                target = normalize_domain(raw_domain)
            except ScopeError as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)}, req_id=req_id)
            ok, rl_msg = self.storage.check_rate_limit(
                client_ip,
                f"verify:{target}",
                limit_per_min=self.config.rate_limit_per_min,
                target_cooldown_sec=5,
            )
            if not ok:
                return self._json(start_response, "429 Too Many Requests", {"error": rl_msg}, req_id=req_id)
            try:
                scope = self._active_scope()
            except ScopeError:
                scope = None
            res = verify_domain_ownership(
                target,
                self.storage,
                scope=scope,
                ttl_days=self.config.verification_ttl_days,
                timeout=self.config.default_timeout_sec,
            )
            return self._json(start_response, "200 OK" if res.get("verified") else "400 Bad Request", res, req_id=req_id)

        if path in {"/api/audit/verified", "/api/v1/deep-audit"}:
            raw_domain = str(body.get("domain") or "").strip()
            try:
                target = normalize_domain(raw_domain)
            except ScopeError as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)}, req_id=req_id)
            local_allowed = False
            if self.config.mode == "local":
                try:
                    Scope.load(self.config.scope_path).require(target)
                    local_allowed = True
                except ScopeError:
                    local_allowed = False
            ver_status = self.storage.get_verification_status(target)
            if not ver_status.get("verified") and not local_allowed:
                return self._json(
                    start_response,
                    "403 Forbidden",
                    {"error": f"Domain ownership verification required before running active config checks on {target}."},
                    req_id=req_id,
                )
            ok, rl_msg = self.storage.check_rate_limit(
                client_ip,
                f"audit:{target}",
                limit_per_min=max(5, self.config.rate_limit_per_min // 2),
                target_cooldown_sec=max(10, self.config.target_cooldown_sec),
                bypass_target_cooldown=local_allowed,
            )
            if not ok:
                return self._json(start_response, "429 Too Many Requests", {"error": rl_msg}, req_id=req_id)
            if not self._outbound_sem.acquire(timeout=2.0):
                return self._json(
                    start_response,
                    "503 Service Unavailable",
                    {"error": "Scanner capacity saturated; please retry in a few seconds."},
                    extra_headers=[("Retry-After", "3")],
                    req_id=req_id,
                )
            try:
                scope = self._active_scope()
                audit = run_verified_config_audit(
                    target,
                    self.storage,
                    scope=scope,
                    require_verification=not local_allowed,
                    timeout=self.config.default_timeout_sec,
                )
            except ScopeError as exc:
                return self._json(start_response, "403 Forbidden", {"error": str(exc)}, req_id=req_id)
            finally:
                self._outbound_sem.release()
            return self._json(start_response, "200 OK", audit, req_id=req_id)

        return self._json(start_response, "404 Not Found", {"error": "Not found"}, req_id=req_id)

    def _handle_scan(
        self,
        body: dict[str, Any],
        client_ip: str,
        start_response: StartResponse,
        *,
        req_id: str = "",
    ) -> list[bytes]:
        raw_domain = str(body.get("domain") or "").strip()
        if not raw_domain:
            return self._json(start_response, "400 Bad Request", {"error": "Domain is required"}, req_id=req_id)
        try:
            target = normalize_domain(raw_domain)
        except ScopeError as exc:
            return self._json(start_response, "400 Bad Request", {"error": str(exc)}, req_id=req_id)

        raw_modules = body.get("modules")
        selected = (
            [str(m) for m in raw_modules if str(m) in ALL_MODULES]
            if isinstance(raw_modules, list)
            else list(ALL_MODULES)
        ) or ["headers"]
        force_refresh = bool(body.get("force", False))
        try:
            timeout_val = float(body.get("timeout", self.config.default_timeout_sec))
        except (TypeError, ValueError):
            timeout_val = self.config.default_timeout_sec

        # Enforce opt-out & restricted TLD blocklist in public SaaS mode
        if self.config.mode != "local":
            optout_path = self.config.db_path.parent / "optout.txt"
            blocked, reason = check_optout_blocklist(target, optout_path=optout_path)
            if blocked:
                return self._json(
                    start_response,
                    "403 Forbidden",
                    {"error": reason, "opted_out": True},
                    req_id=req_id,
                )

        # Enforce local scope before cache/network when running in local scope mode
        scope: Scope | None = None
        if self.config.mode == "local":
            try:
                scope = Scope.load(self.config.scope_path)
                scope.require(target)
            except ScopeError as exc:
                msg = str(exc)
                out_of_scope = "outside the declared scope" in msg or "Scope file not found" in msg
                return self._json(
                    start_response,
                    "403 Forbidden",
                    {"error": msg, "out_of_scope": out_of_scope, "target": target if out_of_scope else ""},
                    req_id=req_id,
                )

        # Serve cached scan instantly if fresh and refresh not requested
        if not force_refresh and self.config.cache_ttl_sec > 0:
            cached = self.storage.get_cached_scan(target, selected, self.config.cache_ttl_sec)
            if cached is not None:
                return self._json(start_response, "200 OK", self._attach_urls(cached), req_id=req_id)

        # Rate limit live outbound scans (per-IP, per-target cooldown, and global hourly cap)
        ok, rl_msg = self.storage.check_rate_limit(
            client_ip,
            target,
            limit_per_min=self.config.rate_limit_per_min,
            target_cooldown_sec=self.config.target_cooldown_sec,
            bypass_target_cooldown=(self.config.mode == "local"),
            max_target_per_hour=(6 if self.config.mode != "local" and self.config.target_cooldown_sec > 0 else 0),
        )
        if not ok:
            return self._json(start_response, "429 Too Many Requests", {"error": rl_msg}, req_id=req_id)

        try:
            def _do_scan() -> dict[str, Any]:
                if not self._outbound_sem.acquire(timeout=2.0):
                    raise _CapacitySaturatedError()
                try:
                    res = run_passive_audit(
                        target,
                        scope=scope,
                        modules=selected,
                        timeout=timeout_val,
                        storage=self.storage,
                    )
                    return self.storage.save_scan(res)
                finally:
                    self._outbound_sem.release()

            sf_key = (target, tuple(sorted(selected)), self.config.mode, force_refresh)
            saved, _coalesced = self._singleflight.do(sf_key, _do_scan, wait_timeout=max(10.0, timeout_val + 8.0))
        except _CapacitySaturatedError:
            return self._json(
                start_response,
                "503 Service Unavailable",
                {"error": "Scanner capacity saturated; please retry in a few seconds."},
                extra_headers=[("Retry-After", "3")],
                req_id=req_id,
            )
        except ScopeError as exc:
            return self._json(
                start_response,
                "403 Forbidden",
                {"error": str(exc), "out_of_scope": False, "target": ""},
                req_id=req_id,
            )
        except TimeoutError as exc:
            return self._json(
                start_response,
                "504 Gateway Timeout",
                {"error": str(exc)},
                req_id=req_id,
            )

        return self._json(start_response, "200 OK", self._attach_urls(saved), req_id=req_id)

    @staticmethod
    def _sse_event(event: str, payload: dict[str, Any]) -> bytes:
        data = json.dumps(payload, ensure_ascii=False)
        return f"event: {event}\ndata: {data}\n\n".encode("utf-8")

    def _handle_scan_stream(
        self,
        query: dict[str, list[str]],
        client_ip: str,
        start_response: StartResponse,
        *,
        req_id: str = "",
    ) -> Iterable[bytes]:
        raw_domain = str((query.get("domain") or [""])[0]).strip()
        if not raw_domain:
            return self._json(start_response, "400 Bad Request", {"error": "Domain is required"}, req_id=req_id)
        try:
            target = normalize_domain(raw_domain)
        except ScopeError as exc:
            return self._json(start_response, "400 Bad Request", {"error": str(exc)}, req_id=req_id)

        raw_mods = str((query.get("modules") or [""])[0]).strip()
        selected = (
            [m.strip() for m in raw_mods.split(",") if m.strip() in ALL_MODULES]
            if raw_mods
            else list(ALL_MODULES)
        ) or ["headers"]
        force_refresh = str((query.get("force") or [""])[0]).strip().lower() in {"1", "true", "yes"}

        if self.config.mode != "local":
            optout_path = self.config.db_path.parent / "optout.txt"
            blocked, reason = check_optout_blocklist(target, optout_path=optout_path)
            if blocked:
                return self._json(start_response, "403 Forbidden", {"error": reason, "opted_out": True}, req_id=req_id)

        scope: Scope | None = None
        if self.config.mode == "local":
            try:
                scope = Scope.load(self.config.scope_path)
                scope.require(target)
            except ScopeError as exc:
                return self._json(start_response, "403 Forbidden", {"error": str(exc)}, req_id=req_id)

        if not force_refresh and self.config.cache_ttl_sec > 0:
            cached = self.storage.get_cached_scan(target, selected, self.config.cache_ttl_sec)
            if cached is not None:
                attached = self._attach_urls(cached)
                start_response(
                    "200 OK",
                    [
                        ("Content-Type", "text/event-stream; charset=utf-8"),
                        ("Cache-Control", "no-cache"),
                        ("X-Accel-Buffering", "no"),
                        ("X-Request-Id", req_id),
                        *self._security_headers(cache_control="no-cache"),
                    ],
                )
                return [
                    self._sse_event("phase", {"phase": "cache", "status": "done", "detail": "Served cached snapshot"}),
                    self._sse_event("result", attached),
                ]

        ok, rl_msg = self.storage.check_rate_limit(
            client_ip,
            target,
            limit_per_min=self.config.rate_limit_per_min,
            target_cooldown_sec=self.config.target_cooldown_sec,
            bypass_target_cooldown=(self.config.mode == "local"),
            max_target_per_hour=(6 if self.config.mode != "local" and self.config.target_cooldown_sec > 0 else 0),
        )
        if not ok:
            return self._json(start_response, "429 Too Many Requests", {"error": rl_msg}, req_id=req_id)

        sf_key = (target, tuple(sorted(selected)), self.config.mode, force_refresh)
        sem_held = [False]
        if not self._singleflight.has_inflight(sf_key):
            if not self._outbound_sem.acquire(timeout=2.0):
                return self._json(
                    start_response,
                    "503 Service Unavailable",
                    {"error": "Scanner capacity saturated; please retry in a few seconds."},
                    extra_headers=[("Retry-After", "3")],
                    req_id=req_id,
                )
            sem_held[0] = True

        events: queue.Queue[tuple[str, dict[str, Any]] | None] = queue.Queue()

        def _release_sem_once() -> None:
            if sem_held[0]:
                sem_held[0] = False
                self._outbound_sem.release()

        def _worker() -> None:
            try:
                def _on_phase(phase: str, status: str, detail: str) -> None:
                    events.put(("phase", {"phase": phase, "status": status, "detail": detail}))

                def _on_follower() -> None:
                    _release_sem_once()
                    events.put(("phase", {"phase": "coalesce", "status": "running", "detail": "Joining in-flight audit for this target"}))

                def _leader_scan() -> dict[str, Any]:
                    if not sem_held[0]:
                        if not self._outbound_sem.acquire(timeout=2.0):
                            raise _CapacitySaturatedError()
                        sem_held[0] = True
                    result = run_passive_audit(
                        target,
                        scope=scope,
                        modules=selected,
                        timeout=self.config.default_timeout_sec,
                        storage=self.storage,
                        on_progress=_on_phase,
                    )
                    return self.storage.save_scan(result)

                saved, _coalesced = self._singleflight.do(
                    sf_key,
                    _leader_scan,
                    wait_timeout=max(10.0, self.config.default_timeout_sec + 8.0),
                    on_follower=_on_follower,
                )
                events.put(("result", self._attach_urls(saved)))
            except _CapacitySaturatedError:
                events.put(("error", {"error": "Scanner capacity saturated; please retry in a few seconds."}))
            except ScopeError as exc:
                events.put(("error", {"error": str(exc)}))
            except Exception as exc:  # noqa: BLE001 — SSE stream emits clean error event
                events.put(("error", {"error": f"{type(exc).__name__}: {exc}"}))
            finally:
                _release_sem_once()
                events.put(None)

        start_response(
            "200 OK",
            [
                ("Content-Type", "text/event-stream; charset=utf-8"),
                ("Cache-Control", "no-cache"),
                ("X-Accel-Buffering", "no"),
                ("X-Request-Id", req_id),
                *self._security_headers(cache_control="no-cache"),
            ],
        )

        def _gen() -> Iterable[bytes]:
            thread = threading.Thread(target=_worker, daemon=True)
            try:
                thread.start()
            except Exception:
                _release_sem_once()
                raise
            try:
                while True:
                    try:
                        item = events.get(timeout=20.0)
                    except queue.Empty:
                        yield self._sse_event("error", {"error": "Audit stream timed out"})
                        break
                    if item is None:
                        break
                    ev_name, payload = item
                    yield self._sse_event(ev_name, payload)
            finally:
                # Worker owns _outbound_sem until outbound sockets actually terminate.
                thread.join(timeout=1.0)

        return _gen()


def create_app(config: AppConfig | None = None) -> ScopeScanWSGIApp:
    """WSGI application factory."""
    cfg = config or AppConfig.from_env()
    return ScopeScanWSGIApp(cfg)
