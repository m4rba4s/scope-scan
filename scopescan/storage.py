"""SQLite WAL persistence layer for scans, permalinks, history, verified ownership, and rate limits."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any


class Storage:
    """Thread-safe SQLite WAL repository for ScopeScan SaaS."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._rate_buckets: dict[str, list[float]] = {}
        self._target_last_scan: dict[str, float] = {}
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    created_ts REAL NOT NULL,
                    score INTEGER NOT NULL,
                    grade TEXT NOT NULL,
                    server_banner TEXT NOT NULL,
                    reachable INTEGER NOT NULL,
                    modules TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_scans_target_ts ON scans(target, created_ts DESC);
                CREATE INDEX IF NOT EXISTS idx_scans_created_ts ON scans(created_ts DESC);

                CREATE TABLE IF NOT EXISTS domain_verifications (
                    domain TEXT PRIMARY KEY,
                    token TEXT NOT NULL,
                    method TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    verified_at TEXT,
                    expires_at TEXT
                );

                CREATE TABLE IF NOT EXISTS verified_audits (
                    id TEXT PRIMARY KEY,
                    domain TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    passed INTEGER NOT NULL,
                    total INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_verified_audits_domain ON verified_audits(domain, created_at DESC);
                """
            )

    def check_rate_limit(
        self,
        client_ip: str,
        target: str,
        *,
        limit_per_min: int,
        target_cooldown_sec: int,
        bypass_target_cooldown: bool = False,
    ) -> tuple[bool, str]:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            bucket = [ts for ts in self._rate_buckets.get(client_ip, []) if ts >= cutoff]
            if len(bucket) >= limit_per_min:
                self._rate_buckets[client_ip] = bucket
                return False, f"Rate limit exceeded ({limit_per_min} scans/minute per client). Please retry shortly."
            if not bypass_target_cooldown and target_cooldown_sec > 0 and target in self._target_last_scan:
                last_t = self._target_last_scan[target]
                wait_left = int(target_cooldown_sec - (now - last_t))
                if wait_left > 0:
                    return False, f"Target cooldown active for {target}; retry in {wait_left}s."
            bucket.append(now)
            self._rate_buckets[client_ip] = bucket
            self._target_last_scan[target] = now
            # Bound memory for long-running servers
            if len(self._rate_buckets) > 4096:
                self._rate_buckets = {
                    k: [t for t in v if t >= cutoff] for k, v in self._rate_buckets.items() if any(t >= cutoff for t in v)
                }
            return True, ""

    def get_cached_scan(self, target: str, modules: list[str], ttl_sec: int) -> dict[str, Any] | None:
        if ttl_sec <= 0:
            return None
        min_ts = time.time() - ttl_sec
        mod_key = ",".join(sorted(modules))
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT payload_json FROM scans
                WHERE target = ? AND modules = ? AND created_ts >= ?
                ORDER BY created_ts DESC LIMIT 1
                """,
                (target, mod_key, min_ts),
            ).fetchone()
        if row is None:
            return None
        doc = json.loads(str(row["payload_json"]))
        if isinstance(doc, dict):
            doc["cached"] = True
            return doc
        return None

    def save_scan(self, result: dict[str, Any]) -> dict[str, Any]:
        scan_id = str(result.get("scan_id") or secrets.token_hex(6))
        now_dt = datetime.now(UTC)
        created_at = str(result.get("scanned_at") or now_dt.isoformat().replace("+00:00", "Z"))
        result["scan_id"] = scan_id
        result["scanned_at"] = created_at
        result["cached"] = False
        mod_key = ",".join(sorted(result.get("modules_run") or []))
        payload = json.dumps(result, ensure_ascii=False)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                (id, target, created_at, created_ts, score, grade, server_banner, reachable, modules, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    str(result.get("target") or ""),
                    created_at,
                    now_dt.timestamp(),
                    int(result.get("security_score", 0)),
                    str(result.get("grade") or "F"),
                    str(result.get("server") or "(hidden)"),
                    1 if result.get("reachable") else 0,
                    mod_key,
                    payload,
                ),
            )
        return result

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        if not scan_id or len(scan_id) > 32 or not scan_id.replace("-", "").isalnum():
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT payload_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        doc = json.loads(str(row["payload_json"]))
        return doc if isinstance(doc, dict) else None

    def get_latest_for_domain(self, domain: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM scans WHERE target = ? ORDER BY created_ts DESC LIMIT 1",
                (domain,),
            ).fetchone()
        if row is None:
            return None
        doc = json.loads(str(row["payload_json"]))
        return doc if isinstance(doc, dict) else None

    def list_recent_scans(self, limit: int = 20) -> list[dict[str, Any]]:
        bounded = max(1, min(limit, 50))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, target, created_at, score, grade, server_banner, reachable
                FROM scans ORDER BY created_ts DESC LIMIT ?
                """,
                (bounded,),
            ).fetchall()
        return [
            {
                "scan_id": str(r["id"]),
                "target": str(r["target"]),
                "scanned_at": str(r["created_at"]),
                "security_score": int(r["score"]),
                "grade": str(r["grade"]),
                "server": str(r["server_banner"]),
                "reachable": bool(r["reachable"]),
            }
            for r in rows
        ]

    def get_domain_history(self, domain: str, limit: int = 15) -> list[dict[str, Any]]:
        bounded = max(1, min(limit, 50))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, target, created_at, score, grade, server_banner, reachable
                FROM scans WHERE target = ? ORDER BY created_ts DESC LIMIT ?
                """,
                (domain, bounded),
            ).fetchall()
        return [
            {
                "scan_id": str(r["id"]),
                "target": str(r["target"]),
                "scanned_at": str(r["created_at"]),
                "security_score": int(r["score"]),
                "grade": str(r["grade"]),
                "server": str(r["server_banner"]),
                "reachable": bool(r["reachable"]),
            }
            for r in rows
        ]

    def get_stats(self) -> dict[str, int]:
        with self._lock, self._connect() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0])
            unique_domains = int(conn.execute("SELECT COUNT(DISTINCT target) FROM scans").fetchone()[0])
            verified = int(
                conn.execute(
                    "SELECT COUNT(*) FROM domain_verifications WHERE verified_at IS NOT NULL"
                ).fetchone()[0]
            )
        return {"total_scans": total, "unique_domains": unique_domains, "verified_domains": verified}

    def issue_verification_token(self, domain: str) -> dict[str, Any]:
        now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT token, method, verified_at, expires_at FROM domain_verifications WHERE domain = ?",
                (domain,),
            ).fetchone()
            if existing is not None:
                token = str(existing["token"])
                verified = self._is_valid_expiry(existing["verified_at"], existing["expires_at"])
                return {
                    "domain": domain,
                    "token": token,
                    "verified": verified,
                    "method": str(existing["method"] or ""),
                    "expires_at": existing["expires_at"],
                }
            token = f"scopescan-verify={secrets.token_hex(16)}"
            conn.execute(
                """
                INSERT INTO domain_verifications (domain, token, method, created_at, verified_at, expires_at)
                VALUES (?, ?, '', ?, NULL, NULL)
                """,
                (domain, token, now_iso),
            )
            return {"domain": domain, "token": token, "verified": False, "method": "", "expires_at": None}

    def mark_domain_verified(self, domain: str, method: str, ttl_days: int = 30) -> dict[str, Any]:
        now_dt = datetime.now(UTC)
        verified_at = now_dt.isoformat().replace("+00:00", "Z")
        expires_at = (now_dt + timedelta(days=ttl_days)).isoformat().replace("+00:00", "Z")
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE domain_verifications
                SET method = ?, verified_at = ?, expires_at = ?
                WHERE domain = ?
                """,
                (method, verified_at, expires_at, domain),
            )
            row = conn.execute(
                "SELECT token FROM domain_verifications WHERE domain = ?",
                (domain,),
            ).fetchone()
        token = str(row["token"]) if row else ""
        return {
            "domain": domain,
            "token": token,
            "verified": True,
            "method": method,
            "verified_at": verified_at,
            "expires_at": expires_at,
        }

    def get_verification_status(self, domain: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT token, method, verified_at, expires_at FROM domain_verifications WHERE domain = ?",
                (domain,),
            ).fetchone()
        if row is None:
            return {"domain": domain, "verified": False, "method": "", "expires_at": None}
        verified = self._is_valid_expiry(row["verified_at"], row["expires_at"])
        return {
            "domain": domain,
            "verified": verified,
            "token": str(row["token"]),
            "method": str(row["method"] or ""),
            "verified_at": row["verified_at"],
            "expires_at": row["expires_at"],
        }

    def save_verified_audit(self, domain: str, audit: dict[str, Any]) -> dict[str, Any]:
        audit_id = secrets.token_hex(6)
        created_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        audit["audit_id"] = audit_id
        audit["audited_at"] = created_at
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO verified_audits (id, domain, created_at, passed, total, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    domain,
                    created_at,
                    int(audit.get("passed", 0)),
                    int(audit.get("total", 0)),
                    json.dumps(audit, ensure_ascii=False),
                ),
            )
        return audit

    @staticmethod
    def _is_valid_expiry(verified_at: Any, expires_at: Any) -> bool:
        if not verified_at or not expires_at:
            return False
        try:
            exp = datetime.fromisoformat(str(expires_at))
        except ValueError:
            return False
        return exp > datetime.now(UTC)
