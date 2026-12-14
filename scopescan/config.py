"""Runtime configuration for ScopeScan Engine (SaaS and local scope modes)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def _env_int(name: str, default: int, *, minimum: int = 1, maximum: int = 86400) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(minimum, min(maximum, val))


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


@dataclass(frozen=True, slots=True)
class AppConfig:
    mode: str = "saas"  # "saas" (public passive + verified active) or "local" (scope.txt enforced)
    db_path: Path = ROOT_DIR / "data" / "scopescan.db"
    scope_path: Path = ROOT_DIR / "scope.txt"
    reports_dir: Path = ROOT_DIR / "reports"
    ui_html_path: Path = ROOT_DIR / "index.html"
    rate_limit_per_min: int = 20
    target_cooldown_sec: int = 15
    cache_ttl_sec: int = 300
    default_timeout_sec: float = 6.0
    trust_cf_proxy: bool = False
    verification_ttl_days: int = 30
    public_base_url: str = ""

    @classmethod
    def from_env(cls, **overrides: object) -> AppConfig:
        mode = str(overrides.get("mode") or os.environ.get("SCOPESCAN_MODE") or "saas").strip().lower()
        if mode not in {"saas", "local"}:
            mode = "saas"
        db_raw = overrides.get("db_path") or os.environ.get("SCOPESCAN_DB_PATH")
        scope_raw = overrides.get("scope_path") or os.environ.get("SCOPESCAN_SCOPE_PATH")
        reports_raw = overrides.get("reports_dir") or os.environ.get("SCOPESCAN_REPORTS_DIR")
        ui_raw = overrides.get("ui_html_path") or os.environ.get("SCOPESCAN_UI_HTML")
        return cls(
            mode=mode,
            db_path=Path(str(db_raw)).resolve() if db_raw else (ROOT_DIR / "data" / "scopescan.db"),
            scope_path=Path(str(scope_raw)).resolve() if scope_raw else (ROOT_DIR / "scope.txt"),
            reports_dir=Path(str(reports_raw)).resolve() if reports_raw else (ROOT_DIR / "reports"),
            ui_html_path=Path(str(ui_raw)).resolve() if ui_raw else (ROOT_DIR / "index.html"),
            rate_limit_per_min=_env_int("SCOPESCAN_RATE_LIMIT_PER_MIN", 20, minimum=1, maximum=600),
            target_cooldown_sec=_env_int("SCOPESCAN_TARGET_COOLDOWN_SEC", 15, minimum=0, maximum=3600),
            cache_ttl_sec=_env_int("SCOPESCAN_CACHE_TTL_SEC", 300, minimum=0, maximum=86400),
            default_timeout_sec=float(_env_int("SCOPESCAN_TIMEOUT_SEC", 6, minimum=2, maximum=15)),
            trust_cf_proxy=_env_bool("SCOPESCAN_TRUST_CF_PROXY", False),
            verification_ttl_days=_env_int("SCOPESCAN_VERIFY_TTL_DAYS", 30, minimum=1, maximum=365),
            public_base_url=str(os.environ.get("SCOPESCAN_PUBLIC_BASE_URL", "")).strip().rstrip("/"),
        )
