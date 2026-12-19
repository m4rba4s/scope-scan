"""Verified-Owner domain proof (DNS TXT / .well-known) and real non-destructive config audit.

Security & ethics guarantee:
- Active configuration checks (raw-path off-by-slash, dotfile exposure, directory indexing)
  ONLY execute after cryptographic token proof of domain ownership via DNS TXT
  (`_scopescan.<domain>`) or HTTPS file (`/.well-known/scopescan-verify.txt`), OR in local
  scope mode when explicitly allowlisted in scope.txt.
- Never echoes or stores leaked file bodies — reports ONLY HTTP status, byte length,
  and safe structural signature match (e.g. 'git HEAD header' or 'env key=value pattern').
"""

from __future__ import annotations

import re
from typing import Any

from .net import (
    Scope,
    ScopeError,
    dig_records,
    normalize_domain,
    pinned_http_request,
    resolve_and_validate,
)
from .storage import Storage

_ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,40}\s*=", re.MULTILINE)
_GIT_HEAD_RE = re.compile(r"^ref:\s+refs/heads/", re.MULTILINE)
_AUTOINDEX_RE = re.compile(r"<title>\s*index of\s+/", re.IGNORECASE)


def verify_domain_ownership(
    domain: str,
    storage: Storage,
    *,
    scope: Scope | None = None,
    ttl_days: int = 30,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Verify domain ownership via DNS TXT `_scopescan.<domain>` or `/.well-known/scopescan-verify.txt`."""
    target = normalize_domain(domain)
    status = storage.get_verification_status(target)
    token = status.get("token") or ""
    if not token:
        issued = storage.issue_verification_token(target)
        token = str(issued["token"])

    # Method 1: DNS TXT on _scopescan.<domain> or <domain>
    dns_candidates = dig_records(f"_scopescan.{target}", "TXT", timeout) + dig_records(target, "TXT", timeout)
    if any(token in rec for rec in dns_candidates):
        return storage.mark_domain_verified(target, method="dns-txt", ttl_days=ttl_days)

    # Method 2: HTTPS /.well-known/scopescan-verify.txt (SSRF-safe pinned IP)
    try:
        addresses = resolve_and_validate(target, scope=scope)
    except ScopeError as exc:
        return {
            "domain": target,
            "verified": False,
            "token": token,
            "error": f"Token not found in DNS TXT and HTTP check blocked: {exc}",
        }
    pinned_ip = addresses[0]
    for scheme in ("https", "http"):
        resp = pinned_http_request(
            target,
            pinned_ip,
            scheme,
            method="GET",
            path="/.well-known/scopescan-verify.txt",
            timeout=timeout,
            max_bytes=2048,
        )
        if resp["reachable"] and resp["status"] == 200 and token in resp["body"]:
            return storage.mark_domain_verified(target, method=f"well-known-{scheme}", ttl_days=ttl_days)

    return {
        "domain": target,
        "verified": False,
        "token": token,
        "error": (
            f"Verification token not detected yet. Publish TXT record on _scopescan.{target} "
            f"or serve {token} at https://{target}/.well-known/scopescan-verify.txt"
        ),
    }


def _classify_response(
    probe_name: str,
    resp: dict[str, Any],
    baseline_404_status: int,
    baseline_404_len: int,
) -> tuple[str, str]:
    """Return (status: pass|warn|fail, detail) while filtering Soft-404s and never leaking secrets."""
    if not resp["reachable"]:
        return "pass", f"Endpoint not reachable ({resp['error']})"
    code = int(resp["status"])
    body = str(resp["body"] or "")
    body_len = len(body)
    content_type = str(resp["headers"].get("content-type", "")).lower()

    if code in {401, 403, 404, 405, 410, 444}:
        return "pass", f"Properly blocked / denied (HTTP {code})."
    if code in {301, 302, 307, 308}:
        return "pass", f"Redirected (HTTP {code} -> {resp['headers'].get('location', '(none)')[:80]})."

    # Soft-404 detection against baseline nonexistent path
    if (
        code == baseline_404_status
        and baseline_404_len > 0
        and abs(body_len - baseline_404_len) <= max(64, int(baseline_404_len * 0.1))
    ):
        return "pass", f"Matched Soft-404 baseline (HTTP {code}, {body_len}B); no real exposure."

    if probe_name == "git-head":
        if code == 200 and _GIT_HEAD_RE.search(body):
            return "fail", f"EXPOSED: /.git/HEAD returned valid Git ref header (HTTP 200, {body_len}B)."
        return "pass", f"HTTP {code} without Git HEAD signature (likely catch-all route)."

    if probe_name in {"alias-static-env", "alias-assets-env", "root-env"}:
        if code == 200 and "text/html" not in content_type and _ENV_LINE_RE.search(body):
            return (
                "fail",
                (
                    f"EXPOSED: Returned HTTP 200 ({body_len}B, {content_type or 'plain'}) "
                    "matching KEY=VALUE .env syntax. Body redacted for safety."
                ),
            )
        return "pass", f"HTTP {code} ({content_type or 'unknown'}) without .env key-value signature."

    if probe_name == "autoindex":
        if code == 200 and _AUTOINDEX_RE.search(body):
            return "warn", f"Directory listing enabled (HTTP 200 'Index of /' detected, {body_len}B)."
        return "pass", f"No directory indexing detected (HTTP {code})."

    if probe_name == "server-status":
        if code == 200 and any(tok in body.lower() for tok in ("active connections", "apache server status")):
            return "warn", f"Server telemetry page publicly exposed (HTTP 200, {body_len}B)."
        return "pass", f"Not exposed (HTTP {code})."

    return "pass", f"HTTP {code} ({body_len}B)."


def run_verified_config_audit(
    domain: str,
    storage: Storage,
    *,
    scope: Scope | None = None,
    require_verification: bool = True,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Run REAL non-destructive configuration boundary checks for a verified domain owner."""
    target = normalize_domain(domain)
    verification = storage.get_verification_status(target)
    if require_verification and not verification.get("verified"):
        raise ScopeError(
            f"Domain ownership verification required before running active config checks on {target}."
        )
    if scope is not None:
        scope.require(target)

    addresses = resolve_and_validate(target, scope=scope)
    pinned_ip = addresses[0]
    bounded_timeout = max(2.0, min(12.0, float(timeout)))

    # Pick working scheme
    https_probe = pinned_http_request(target, pinned_ip, "https", method="HEAD", path="/", timeout=bounded_timeout)
    scheme = "https" if https_probe["reachable"] else "http"

    # Soft-404 calibration baseline
    baseline = pinned_http_request(
        target,
        pinned_ip,
        scheme,
        method="GET",
        path="/scopescan-soft404-calibration-9f8e7d6c",
        timeout=bounded_timeout,
        max_bytes=8192,
    )
    baseline_status = int(baseline["status"]) if baseline["reachable"] else 404
    baseline_len = len(baseline["body"]) if baseline["reachable"] else 0

    probe_specs = [
        ("alias-static-env", "Nginx Off-by-Slash (/static../.env)", "/static../.env", "CWE-22 / T1190"),
        ("alias-assets-env", "Nginx Off-by-Slash (/assets../.env)", "/assets../.env", "CWE-22 / T1190"),
        ("root-env", "Dotfile Exposure (/.env)", "/.env", "CWE-538 / T1552.001"),
        ("git-head", "Git Repository Exposure (/.git/HEAD)", "/.git/HEAD", "CWE-538 / WSTG-CONF-05"),
        ("autoindex", "Static Directory Listing (/static/)", "/static/", "CWE-548"),
        ("server-status", "Server Status Page (/server-status)", "/server-status", "CWE-200"),
    ]

    results: list[dict[str, Any]] = []
    for probe_id, title, path, ref in probe_specs:
        resp = pinned_http_request(
            target,
            pinned_ip,
            scheme,
            method="GET",
            path=path,
            timeout=bounded_timeout,
            max_bytes=8192,
        )
        verdict, detail = _classify_response(probe_id, resp, baseline_status, baseline_len)
        resp_headers = resp.get("headers") or {}
        resp_body = resp.get("body") or ""
        results.append({
            "id": probe_id,
            "title": title,
            "path": path,
            "reference": ref,
            "http_status": resp["status"],
            "status": verdict,
            "detail": detail,
            "evidence": {
                "request": f"GET {path} HTTP/1.1 (Host: {target}, pinned IP: {pinned_ip})",
                "http_status": resp["status"],
                "content_type": str(resp_headers.get("content-type") or "n/a")[:80],
                "response_bytes": len(resp_body),
                "baseline": f"HTTP {baseline_status} ({baseline_len}B)",
                "rationale": detail,
            },
        })

    passed = sum(1 for r in results if r["status"] == "pass")
    failed = sum(1 for r in results if r["status"] in {"fail", "warn"})
    audit_payload = {
        "domain": target,
        "pinned_ip": pinned_ip,
        "scheme": scheme,
        "verified_method": verification.get("method") or ("local-scope" if not require_verification else ""),
        "soft404_baseline": {"status": baseline_status, "bytes": baseline_len},
        "passed": passed,
        "issues": failed,
        "total": len(results),
        "checks": results,
    }
    return storage.save_verified_audit(target, audit_payload)
