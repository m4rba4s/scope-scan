#!/usr/bin/env python3
"""Verify ScopeScan runtime uses Python standard library imports only (Invariant I1)."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STDLIB = frozenset(sys.stdlib_module_names)
ALLOWED_LOCAL = frozenset({"scopescan"})


def main() -> int:
    targets = [ROOT / "server.py", *sorted((ROOT / "scopescan").rglob("*.py"))]
    violations: list[str] = []
    for path in targets:
        if not path.is_file():
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rel = path.relative_to(ROOT)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top not in STDLIB and top not in ALLOWED_LOCAL:
                        violations.append(f"{rel}:{node.lineno}: forbidden import '{alias.name}'")
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    continue
                if node.module:
                    top = node.module.split(".", 1)[0]
                    if top not in STDLIB and top not in ALLOWED_LOCAL:
                        violations.append(f"{rel}:{node.lineno}: forbidden from-import '{node.module}'")
    if violations:
        for line in violations:
            sys.stderr.write(f"[stdlib-check] {line}\n")
        return 1
    print(f"OK: {len(targets)} runtime Python file(s) use stdlib only.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
