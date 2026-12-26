#!/usr/bin/env python3
"""Verify SHA-256 hash-locked CSP integrity and absence of inline JS handlers (Invariant I6)."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scopescan.web import ScopeScanWSGIApp  # noqa: E402

_INLINE_HANDLER_RE = re.compile(r"\bon(?:click|error|load|mouseover|change|submit|input)\s*=", re.IGNORECASE)
_SCRIPT_RE = re.compile(r"<script>([\s\S]*?)</script>")
_DANGEROUS_JS_RE = re.compile(r"\b(?:eval|Function)\s*\(")


def _check_html(html_path: Path) -> tuple[list[str], int, str]:
    rendered_bytes, http_csp = ScopeScanWSGIApp._load_html(html_path)
    html = rendered_bytes.decode("utf-8")
    errors: list[str] = []
    name = html_path.name

    if "script-src 'sha256-" not in http_csp:
        errors.append(f"{name}: HTTP CSP missing SHA-256 hash in script-src")
    if "style-src 'sha256-" not in http_csp:
        errors.append(f"{name}: HTTP CSP missing SHA-256 hash in style-src")
    if "'unsafe-inline'" in http_csp or "'unsafe-eval'" in http_csp:
        errors.append(f"{name}: HTTP CSP contains forbidden unsafe directive: {http_csp}")
    if "style-src-attr" in http_csp:
        errors.append(f"{name}: HTTP CSP must not permit style-src-attr overrides: {http_csp}")
    if "frame-ancestors 'none'" not in http_csp:
        errors.append(f"{name}: HTTP CSP missing frame-ancestors 'none'")
    if "base-uri 'none'" not in http_csp:
        errors.append(f"{name}: HTTP CSP missing base-uri 'none'")

    inline_hits = _INLINE_HANDLER_RE.findall(html)
    if inline_hits:
        errors.append(f"{name}: Found forbidden inline event handlers: {sorted(set(inline_hits))}")

    for match in _SCRIPT_RE.finditer(html):
        script = match.group(1)
        if _DANGEROUS_JS_RE.search(script):
            errors.append(f"{name}: Found forbidden eval() or Function() call in inline script")
    return errors, len(rendered_bytes), http_csp


def main() -> int:
    errors: list[str] = []
    for html_path in (ROOT / "index.html", ROOT / "assets" / "ebpf.html", ROOT / "assets" / "fwlab.html"):
        if not html_path.is_file():
            errors.append(f"Missing expected HTML asset: {html_path}")
            continue
        file_errs, size, csp = _check_html(html_path)
        errors.extend(file_errs)
        if not file_errs:
            print(f"OK: {html_path.name} CSP hash-locked & verified ({size} bytes).")
            print(f"  {csp}")

    for static_path in (ROOT / "assets" / "writeup-tls.html", ROOT / "assets" / "research.html"):
        if not static_path.is_file():
            errors.append(f"Missing expected static HTML asset: {static_path}")
            continue
        rendered_bytes, http_csp = ScopeScanWSGIApp._load_static_html(static_path)
        html = rendered_bytes.decode("utf-8")
        name = static_path.name
        if "script-src 'none'" not in http_csp:
            errors.append(f"{name}: static HTML CSP must enforce script-src 'none': {http_csp}")
        if "style-src 'sha256-" not in http_csp:
            errors.append(f"{name}: static HTML CSP missing SHA-256 hash in style-src")
        if "'unsafe-inline'" in http_csp or "'unsafe-eval'" in http_csp or "style-src-attr" in http_csp:
            errors.append(f"{name}: static HTML CSP contains unsafe directive: {http_csp}")
        if re.search(r"<script\b", html, re.IGNORECASE):
            errors.append(f"{name}: zero-JS writeup must not contain <script> tags")
        if _INLINE_HANDLER_RE.findall(html):
            errors.append(f"{name}: found forbidden inline event handlers")
        else:
            print(f"OK: {name} zero-JS CSP hash-locked & verified ({len(rendered_bytes)} bytes).")
            print(f"  {http_csp}")

    for js_name in ("ebpf-engine.js", "ebpf-lab.js", "fwlab-data.js", "fwlab-lab.js", "red-ops.js"):
        js_path = ROOT / "assets" / js_name
        if js_path.is_file():
            js_src = js_path.read_text(encoding="utf-8")
            if _DANGEROUS_JS_RE.search(js_src):
                errors.append(f"Found forbidden eval() or Function() call in {js_name}")

    if errors:
        for err in errors:
            sys.stderr.write(f"[csp-check] FAIL: {err}\n")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
