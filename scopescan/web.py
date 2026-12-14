"""Production WSGI application for ScopeScan Engine (Gunicorn + stdlib compatible).

Works behind Cloudflare + Caddy/Nginx in Docker (`gunicorn server:application`)
and locally with zero external dependencies (`python3 server.py`).
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote

from . import __version__
from .badge import render_grade_badge
from .config import AppConfig
from .engine import ALL_MODULES, export_sarif, run_passive_audit
from .net import Scope, ScopeError, add_domain_to_scope, normalize_domain
from .ownership import run_verified_config_audit, verify_domain_ownership
from .storage import Storage

_SCAN_ID_RE = re.compile(r"^[a-zA-Z0-9-]{4,32}$")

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
        self._html_bytes = self._load_html(config.ui_html_path)

    @staticmethod
    def _load_html(html_path: Path) -> bytes:
        if not html_path.is_file():
            raise ScopeError(f"UI HTML asset not found: {html_path}")
        raw = html_path.read_bytes()
        offline_csp = (
            b"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
            b"img-src data:; base-uri 'none'; form-action 'none';"
        )
        api_csp = (
            b"default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
            b"img-src data: 'self'; base-uri 'none'; form-action 'none';"
        )
        return raw.replace(offline_csp, api_csp)

    def _client_ip(self, environ: dict[str, Any]) -> str:
        if self.config.trust_cf_proxy:
            for hdr in ("HTTP_CF_CONNECTING_IP", "HTTP_X_FORWARDED_FOR"):
                raw = str(environ.get(hdr) or "").split(",", 1)[0].strip()
                if raw:
                    try:
                        return ipaddress.ip_address(raw).compressed
                    except ValueError:
                        continue
        return str(environ.get("REMOTE_ADDR") or "127.0.0.1")

    @staticmethod
    def _security_headers(*, cache_control: str = "no-store") -> list[tuple[str, str]]:
        return [
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "geolocation=(), microphone=(), camera=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
            ("Cache-Control", cache_control),
        ]

    def _respond(
        self,
        start_response: StartResponse,
        status: str,
        content_type: str,
        body: bytes,
        *,
        extra_headers: list[tuple[str, str]] | None = None,
        cache_control: str = "no-store",
    ) -> list[bytes]:
        headers = [
            ("Content-Type", content_type),
            ("Content-Length", str(len(body))),
            *self._security_headers(cache_control=cache_control),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        start_response(status, headers)
        return [body]

    def _json(
        self,
        start_response: StartResponse,
        status: str,
        payload: dict[str, Any],
        *,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> list[bytes]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        return self._respond(
            start_response,
            status,
            "application/json; charset=utf-8",
            body,
            extra_headers=extra_headers,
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
        scan_id = str(scan.get("scan_id") or "")
        target = str(scan.get("target") or "")
        base = self.config.public_base_url
        if scan_id:
            scan["permalink"] = f"{base}/r/{scan_id}"
            scan["sarif_url"] = f"{base}/api/scans/{scan_id}/sarif"
        if target:
            scan["badge_url"] = f"{base}/badge/{target}.svg"
            scan["verification"] = self.storage.get_verification_status(target)
        return scan

    def __call__(self, environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        method = str(environ.get("REQUEST_METHOD") or "GET").upper()
        path = str(environ.get("PATH_INFO") or "/")
        query = parse_qs(str(environ.get("QUERY_STRING") or ""))

        if method == "GET":
            return self._handle_get(path, query, start_response)
        if method == "POST":
            return self._handle_post(path, environ, start_response)
        return self._json(start_response, "405 Method Not Allowed", {"error": "Method not allowed"})

    def _handle_get(
        self,
        path: str,
        query: dict[str, list[str]],
        start_response: StartResponse,
    ) -> list[bytes]:
        # Frontend SPA & Permalink routes (/ and /r/<scan_id>)
        if path in {"/", "/index.html"} or (path.startswith("/r/") and _SCAN_ID_RE.fullmatch(path[3:])):
            return self._respond(start_response, "200 OK", "text/html; charset=utf-8", self._html_bytes)

        if path == "/api/health":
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
                    "stats": self.storage.get_stats(),
                },
            )

        if path == "/api/scans":
            raw_limit = (query.get("limit") or ["20"])[0]
            try:
                limit = int(raw_limit)
            except ValueError:
                limit = 20
            return self._json(start_response, "200 OK", {"scans": self.storage.list_recent_scans(limit=limit)})

        if path.startswith("/api/scans/"):
            rest = path[len("/api/scans/") :]
            if rest.endswith("/sarif"):
                scan_id = rest[: -len("/sarif")]
                scan = self.storage.get_scan(scan_id)
                if scan is None:
                    return self._json(start_response, "404 Not Found", {"error": "Scan not found"})
                sarif_doc = export_sarif(scan)
                return self._json(
                    start_response,
                    "200 OK",
                    sarif_doc,
                    extra_headers=[
                        (
                            "Content-Disposition",
                            f'attachment; filename="scopescan-{scan["target"]}-{scan_id}.sarif.json"',
                        )
                    ],
                )
            scan = self.storage.get_scan(rest)
            if scan is None:
                return self._json(start_response, "404 Not Found", {"error": "Scan not found"})
            return self._json(start_response, "200 OK", self._attach_urls(scan))

        if path.startswith("/api/history/"):
            raw_domain = unquote(path[len("/api/history/") :])
            try:
                domain = normalize_domain(raw_domain)
            except ScopeError as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)})
            history = self.storage.get_domain_history(domain)
            return self._json(start_response, "200 OK", {"domain": domain, "history": history})

        if path.startswith("/api/verify/status/"):
            raw_domain = unquote(path[len("/api/verify/status/") :])
            try:
                domain = normalize_domain(raw_domain)
            except ScopeError as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)})
            return self._json(start_response, "200 OK", self.storage.get_verification_status(domain))

        if path.startswith("/badge/") and path.endswith(".svg"):
            raw_domain = unquote(path[len("/badge/") : -len(".svg")])
            try:
                domain = normalize_domain(raw_domain)
            except ScopeError:
                svg = render_grade_badge("?")
            else:
                latest = self.storage.get_latest_for_domain(domain)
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
            )

        if path == "/api/scope":
            if self.config.mode != "local":
                return self._json(start_response, "200 OK", {"mode": "saas", "entries": []})
            try:
                scope = Scope.load(self.config.scope_path)
                entries = sorted(scope.domains) + sorted(f".{s}" for s in scope.suffixes)
            except ScopeError:
                entries = []
            return self._json(
                start_response,
                "200 OK",
                {"mode": "local", "scope_file": str(self.config.scope_path), "entries": entries},
            )

        if path == "/api/reports":
            return self._json(
                start_response,
                "200 OK",
                {"reports": list_local_reports(self.config.reports_dir)},
            )

        if path.startswith("/api/reports/"):
            run_id = unquote(path[len("/api/reports/") :])
            try:
                doc = load_local_report(run_id, self.config.reports_dir)
            except (ScopeError, OSError, json.JSONDecodeError) as exc:
                return self._json(start_response, "404 Not Found", {"error": str(exc)})
            return self._json(start_response, "200 OK", doc)

        return self._json(start_response, "404 Not Found", {"error": "Not found"})

    def _handle_post(
        self,
        path: str,
        environ: dict[str, Any],
        start_response: StartResponse,
    ) -> list[bytes]:
        body, err = self._read_json_body(environ)
        if body is None:
            return self._json(start_response, "400 Bad Request", {"error": err})

        client_ip = self._client_ip(environ)

        if path in {"/api/scan", "/api/check"}:
            return self._handle_scan(body, client_ip, start_response)

        if path == "/api/scope/add":
            if self.config.mode != "local":
                return self._json(
                    start_response,
                    "403 Forbidden",
                    {"error": "scope.txt editing is disabled in public SaaS mode"},
                )
            if body.get("confirmed") is not True:
                return self._json(start_response, "400 Bad Request", {"error": "Explicit authorization required"})
            raw_domain = str(body.get("domain") or "").strip()
            try:
                added = add_domain_to_scope(raw_domain, self.config.scope_path)
            except (ScopeError, OSError) as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)})
            return self._json(
                start_response,
                "200 OK",
                {"status": "added", "target": added, "scope_file": str(self.config.scope_path)},
            )

        if path == "/api/verify/init":
            raw_domain = str(body.get("domain") or "").strip()
            try:
                target = normalize_domain(raw_domain)
            except ScopeError as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)})
            issued = self.storage.issue_verification_token(target)
            issued["dns_host"] = f"_scopescan.{target}"
            issued["well_known_url"] = f"https://{target}/.well-known/scopescan-verify.txt"
            return self._json(start_response, "200 OK", issued)

        if path == "/api/verify/check":
            raw_domain = str(body.get("domain") or "").strip()
            try:
                target = normalize_domain(raw_domain)
            except ScopeError as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)})
            ok, rl_msg = self.storage.check_rate_limit(
                client_ip,
                f"verify:{target}",
                limit_per_min=self.config.rate_limit_per_min,
                target_cooldown_sec=5,
            )
            if not ok:
                return self._json(start_response, "429 Too Many Requests", {"error": rl_msg})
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
            return self._json(start_response, "200 OK" if res.get("verified") else "400 Bad Request", res)

        if path == "/api/audit/verified":
            raw_domain = str(body.get("domain") or "").strip()
            try:
                target = normalize_domain(raw_domain)
            except ScopeError as exc:
                return self._json(start_response, "400 Bad Request", {"error": str(exc)})
            ver_status = self.storage.get_verification_status(target)
            if not ver_status.get("verified"):
                return self._json(
                    start_response,
                    "403 Forbidden",
                    {"error": f"Domain ownership verification required before running active config checks on {target}."},
                )
            ok, rl_msg = self.storage.check_rate_limit(
                client_ip,
                f"audit:{target}",
                limit_per_min=max(5, self.config.rate_limit_per_min // 2),
                target_cooldown_sec=max(10, self.config.target_cooldown_sec),
            )
            if not ok:
                return self._json(start_response, "429 Too Many Requests", {"error": rl_msg})
            try:
                scope = self._active_scope()
                audit = run_verified_config_audit(
                    target,
                    self.storage,
                    scope=scope,
                    require_verification=True,
                    timeout=self.config.default_timeout_sec,
                )
            except ScopeError as exc:
                return self._json(start_response, "403 Forbidden", {"error": str(exc)})
            return self._json(start_response, "200 OK", audit)

        return self._json(start_response, "404 Not Found", {"error": "Not found"})

    def _handle_scan(
        self,
        body: dict[str, Any],
        client_ip: str,
        start_response: StartResponse,
    ) -> list[bytes]:
        raw_domain = str(body.get("domain") or "").strip()
        if not raw_domain:
            return self._json(start_response, "400 Bad Request", {"error": "Domain is required"})
        try:
            target = normalize_domain(raw_domain)
        except ScopeError as exc:
            return self._json(start_response, "400 Bad Request", {"error": str(exc)})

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
                )

        # Serve cached scan instantly if fresh and refresh not requested
        if not force_refresh and self.config.cache_ttl_sec > 0:
            cached = self.storage.get_cached_scan(target, selected, self.config.cache_ttl_sec)
            if cached is not None:
                return self._json(start_response, "200 OK", self._attach_urls(cached))

        # Rate limit live outbound scans
        ok, rl_msg = self.storage.check_rate_limit(
            client_ip,
            target,
            limit_per_min=self.config.rate_limit_per_min,
            target_cooldown_sec=self.config.target_cooldown_sec,
            bypass_target_cooldown=(self.config.mode == "local"),
        )
        if not ok:
            return self._json(start_response, "429 Too Many Requests", {"error": rl_msg})

        try:
            result = run_passive_audit(target, scope=scope, modules=selected, timeout=timeout_val)
        except ScopeError as exc:
            return self._json(start_response, "403 Forbidden", {"error": str(exc), "out_of_scope": False, "target": ""})

        saved = self.storage.save_scan(result)
        return self._json(start_response, "200 OK", self._attach_urls(saved))


def create_app(config: AppConfig | None = None) -> ScopeScanWSGIApp:
    """WSGI application factory."""
    cfg = config or AppConfig.from_env()
    return ScopeScanWSGIApp(cfg)
