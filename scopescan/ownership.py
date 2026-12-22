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

import hashlib
import re
import secrets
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
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_UNIX_TS_RE = re.compile(r"\b1[6-9]\d{8}\b")
_HEX_REQID_RE = re.compile(r"\b[0-9a-f]{16,64}\b", re.IGNORECASE)
_WS_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"[a-z0-9_/-]{2,32}")


def normalize_for_simhash(body: str, probe_path: str = "") -> str:
    """Strip reflected probe path, timestamps, and request IDs before fingerprinting."""
    text = str(body or "")
    if probe_path:
        text = text.replace(probe_path, " ")
        stripped = probe_path.lstrip("/")
        if stripped:
            text = text.replace(stripped, " ")
    text = _ISO_TS_RE.sub(" ", text)
    text = _UNIX_TS_RE.sub(" ", text)
    text = _HEX_REQID_RE.sub(" ", text)
    return _WS_RE.sub(" ", text.lower()).strip()


def simhash64(text: str) -> int:
    """Deterministic 64-bit SimHash using blake2b (zero external dependencies)."""
    tokens = _TOKEN_RE.findall(text.lower())
    if not tokens:
        return 0
    weights = [0] * 64
    shingles = list(tokens)
    for i in range(max(0, len(tokens) - 2)):
        shingles.append(f"{tokens[i]} {tokens[i + 1]} {tokens[i + 2]}")
    for tok in shingles[:2048]:
        digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest, "big")
        for bit in range(64):
            if (val >> bit) & 1:
                weights[bit] += 1
            else:
                weights[bit] -= 1
    out = 0
    for bit, score in enumerate(weights):
        if score > 0:
            out |= 1 << bit
    return out


def hamming_distance(a: int, b: int) -> int:
    """Return Hamming bit distance between two 64-bit SimHash values."""
    return (int(a) ^ int(b)).bit_count()


def _build_canary_profile(path: str, resp: dict[str, Any]) -> dict[str, Any]:
    code = int(resp["status"]) if resp.get("reachable") else 404
    body = str(resp.get("body") or "") if resp.get("reachable") else ""
    ctype = str((resp.get("headers") or {}).get("content-type", "")).lower()
    norm = normalize_for_simhash(body, path)
    return {
        "path": path,
        "status": code,
        "content_type": ctype,
        "body_len": len(body),
        "sha256": hashlib.sha256(norm.encode("utf-8")).hexdigest() if norm else "",
        "simhash": simhash64(norm),
    }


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
    resp = pinned_http_request(
        target,
        pinned_ip,
        "https",
        method="GET",
        path="/.well-known/scopescan-verify.txt",
        timeout=timeout,
        max_bytes=2048,
    )
    if resp["reachable"] and resp["status"] == 200:
        ctype = str((resp.get("headers") or {}).get("content-type") or "").split(";", 1)[0].strip().lower()
        body = str(resp.get("body") or "")
        if ctype in {"", "text/plain"} and any(line.strip() == token for line in body.splitlines()):
            return storage.mark_domain_verified(target, method="well-known-https", ttl_days=ttl_days)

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
    *,
    canary_profiles: list[dict[str, Any]] | None = None,
    probe_path: str = "",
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

    # 3-Canary SimHash Soft-404 calibration (zero FP on dynamic SPA catch-alls)
    if canary_profiles:
        norm = normalize_for_simhash(body, probe_path)
        body_sha = hashlib.sha256(norm.encode("utf-8")).hexdigest() if norm else ""
        body_sh = simhash64(norm)
        for idx, can in enumerate(canary_profiles, 1):
            if code != int(can.get("status") or 0):
                continue
            can_len = int(can.get("body_len") or 0)
            can_sha = str(can.get("sha256") or "")
            can_sh = int(can.get("simhash") or 0)
            exact_sha = bool(body_sha and can_sha and body_sha == can_sha)
            near_sim = bool(norm and can_sh and hamming_distance(body_sh, can_sh) <= 8)
            near_html_len = (
                "text/html" in content_type
                and can_len > 0
                and abs(body_len - can_len) <= max(64, int(can_len * 0.1))
            )
            if exact_sha or near_sim or near_html_len:
                reason = "sha256" if exact_sha else ("simhash" if near_sim else "html-len")
                return "pass", f"Matched Soft-404 canary #{idx} ({reason}, HTTP {code}, {body_len}B); no real exposure."
    elif (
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

    # 3-Canary SimHash Soft-404 calibration baseline
    r1, r2, r3, r4 = (secrets.token_hex(8) for _ in range(4))
    canary_paths = [
        f"/scopescan-canary-{r1}",
        f"/scopescan-canary-{r2}.env",
        f"/scopescan-canary-{r3}/{r4}",
    ]
    canary_profiles: list[dict[str, Any]] = []
    for c_path in canary_paths:
        c_resp = pinned_http_request(
            target,
            pinned_ip,
            scheme,
            method="GET",
            path=c_path,
            timeout=bounded_timeout,
            max_bytes=8192,
        )
        canary_profiles.append(_build_canary_profile(c_path, c_resp))
    baseline_status = int(canary_profiles[0]["status"])
    baseline_len = int(canary_profiles[0]["body_len"])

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
        verdict, detail = _classify_response(
            probe_id,
            resp,
            baseline_status,
            baseline_len,
            canary_profiles=canary_profiles,
            probe_path=path,
        )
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
        "soft404_baseline": {
            "status": baseline_status,
            "bytes": baseline_len,
            "canaries": [{"path": c["path"], "status": c["status"], "bytes": c["body_len"]} for c in canary_profiles],
        },
        "passed": passed,
        "issues": failed,
        "total": len(results),
        "checks": results,
    }
    return storage.save_verified_audit(target, audit_payload)
