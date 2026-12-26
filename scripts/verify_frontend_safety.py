#!/usr/bin/env python3
"""Verify frontend XSS & strict-CSP invariants on index.html (Invariants I3 & I6)."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("innerHTML", re.compile(r"\binnerHTML\b")),
    ("outerHTML", re.compile(r"\bouterHTML\b")),
    ("insertAdjacentHTML", re.compile(r"\binsertAdjacentHTML\b")),
    ("document.write", re.compile(r"\bdocument\.write\s*\(")),
    ("inline style attribute", re.compile(r"""\bstyle\s*=\s*["']""", re.IGNORECASE)),
    (".style. DOM mutation", re.compile(r"\.style\.")),
    ("inline event handler", re.compile(r"\bon(?:click|error|load|mouseover|change|submit|input)\s*=", re.IGNORECASE)),
    ("eval/Function", re.compile(r"\b(?:eval|Function)\s*\(")),
)


def _scan_file(path: Path) -> list[str]:
    content = path.read_text(encoding="utf-8")
    errors: list[str] = []
    for label, pattern in FORBIDDEN_PATTERNS:
        hits = list(pattern.finditer(content))
        # Ignore comment lines mentioning forbidden identifiers
        real_hits = []
        for match in hits:
            line_start = content.rfind("\n", 0, match.start()) + 1
            line_end = content.find("\n", match.start())
            if line_end == -1:
                line_end = len(content)
            line = content[line_start:line_end].strip()
            if line.startswith("//") or line.startswith("<!--") or line.startswith("<li><strong>Verified Quality Gate:"):
                continue
            real_hits.append((content.count("\n", 0, match.start()) + 1, line[:100]))
        if real_hits:
            for lineno, snippet in real_hits[:5]:
                errors.append(f"{path.name}: {label} at L{lineno}: {snippet}")
    return errors


def main() -> int:
    targets = [
        ROOT / "index.html",
        ROOT / "assets" / "ebpf.html",
        ROOT / "assets" / "fwlab.html",
        ROOT / "assets" / "writeup-tls.html",
        ROOT / "assets" / "research.html",
        ROOT / "assets" / "ebpf-engine.js",
        ROOT / "assets" / "ebpf-lab.js",
        ROOT / "assets" / "fwlab-data.js",
        ROOT / "assets" / "fwlab-lab.js",
        ROOT / "assets" / "red-ops.js",
    ]
    errors: list[str] = []
    for target in targets:
        if not target.is_file():
            errors.append(f"Missing expected frontend file: {target}")
            continue
        errors.extend(_scan_file(target))

    if errors:
        for err in errors:
            sys.stderr.write(f"[frontend-safety] FAIL: {err}\n")
        return 1

    names = ", ".join(p.name for p in targets)
    print(f"OK: {names} passed zero-innerHTML / zero-inline-style / zero-eval checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
