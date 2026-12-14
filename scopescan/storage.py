"""High-concurrency SQLite WAL persistence layer for scans, permalinks, history, ownership, and cross-worker rate limits.

Performance & multi-worker guarantees:
- Thread-local persistent SQLite connections (eliminates connect/PRAGMA churn under high load).
- WAL mode + busy_timeout=5000ms enables lock-free concurrent reads across Gunicorn workers & threads.
- Atomic SQLite-backed rate-limiting (`rate_events` + `target_cooldowns`) enforces identical limits
  across ALL Gunicorn worker processes without requiring Redis.
"""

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
    """Thread-safe, multi-process-safe SQLite WAL repository for ScopeScan SaaS."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.Lock()
        self._local = threading.local()
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        conn = sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA foreign_keys=ON;")
        self._local.conn = conn
        return conn

    def _init_db(self) -> None:
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("PRAGMA journal_mode=WAL;")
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
                    created_ts REAL NOT NULL DEFAULT 0,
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

                CREATE TABLE IF NOT EXISTS rate_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_ip TEXT NOT NULL,
                    created_ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_rate_events_ip_ts ON rate_events(client_ip, created_ts);

                CREATE TABLE IF NOT EXISTS target_cooldowns (
                    target_key TEXT PRIMARY KEY,
                    last_ts REAL NOT NULL
                );
                """
            )
            # Safe schema migration for existing DBs created before created_ts column
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(domain_verifications)").fetchall()}
            if "created_ts" not in cols:
                conn.execute("ALTER TABLE domain_verifications ADD COLUMN created_ts REAL NOT NULL DEFAULT 0")

    def check_rate_limit(
        self,
        client_ip: str,
        target: str,
        *,
        limit_per_min: int,
        target_cooldown_sec: int,
        bypass_target_cooldown: bool = False,
    ) -> tuple[bool, str]:
        """Atomically enforce per-IP sliding-window and per-target cooldown across all workers."""
        now = time.time()
        cutoff = now - 60.0
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM rate_events WHERE created_ts < ?", (cutoff,))
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM rate_events WHERE client_ip = ? AND created_ts >= ?",
                    (client_ip, cutoff),
                ).fetchone()
                count = int(row["cnt"]) if row else 0
                if count >= limit_per_min:
                    conn.execute("COMMIT")
                    return (
                        False,
                        f"Rate limit exceeded ({limit_per_min} requests/minute per client). Please retry shortly.",
                    )

                if not bypass_target_cooldown and target_cooldown_sec > 0:
                    cd_row = conn.execute(
                        "SELECT last_ts FROM target_cooldowns WHERE target_key = ?",
                        (target,),
                    ).fetchone()
                    if cd_row is not None:
                        wait_left = int(target_cooldown_sec - (now - float(cd_row["last_ts"])))
                        if wait_left > 0:
                            conn.execute("COMMIT")
                            return False, f"Target cooldown active for {target}; retry in {wait_left}s."

                conn.execute(
                    "INSERT INTO rate_events (client_ip, created_ts) VALUES (?, ?)",
                    (client_ip, now),
                )
                if not bypass_target_cooldown and target_cooldown_sec > 0:
                    conn.execute(
                        "INSERT OR REPLACE INTO target_cooldowns (target_key, last_ts) VALUES (?, ?)",
                        (target, now),
                    )
                    # Prune stale cooldown entries older than 1 hour
                    conn.execute("DELETE FROM target_cooldowns WHERE last_ts < ?", (now - 3600.0,))
                conn.execute("COMMIT")
                return True, ""
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def get_cached_scan(self, target: str, modules: list[str], ttl_sec: int) -> dict[str, Any] | None:
        if ttl_sec <= 0:
            return None
        min_ts = time.time() - ttl_sec
        mod_key = ",".join(sorted(modules))
        row = self._get_conn().execute(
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
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return result

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        if not scan_id or len(scan_id) > 32 or not scan_id.replace("-", "").isalnum():
            return None
        row = self._get_conn().execute("SELECT payload_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        doc = json.loads(str(row["payload_json"]))
        return doc if isinstance(doc, dict) else None

    def get_latest_for_domain(self, domain: str) -> dict[str, Any] | None:
        row = self._get_conn().execute(
            "SELECT payload_json FROM scans WHERE target = ? ORDER BY created_ts DESC LIMIT 1",
            (domain,),
        ).fetchone()
        if row is None:
            return None
        doc = json.loads(str(row["payload_json"]))
        return doc if isinstance(doc, dict) else None

    def list_recent_scans(self, limit: int = 20) -> list[dict[str, Any]]:
        bounded = max(1, min(limit, 50))
        rows = self._get_conn().execute(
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
        rows = self._get_conn().execute(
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
        conn = self._get_conn()
        total = int(conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0])
        unique_domains = int(conn.execute("SELECT COUNT(DISTINCT target) FROM scans").fetchone()[0])
        verified = int(
            conn.execute("SELECT COUNT(*) FROM domain_verifications WHERE verified_at IS NOT NULL").fetchone()[0]
        )
        return {"total_scans": total, "unique_domains": unique_domains, "verified_domains": verified}

    def issue_verification_token(self, domain: str) -> dict[str, Any]:
        now_dt = datetime.now(UTC)
        now_iso = now_dt.isoformat().replace("+00:00", "Z")
        now_ts = now_dt.timestamp()
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                # Prune stale unverified tokens older than 24 hours to prevent table bloat
                conn.execute(
                    "DELETE FROM domain_verifications WHERE verified_at IS NULL AND created_ts > 0 AND created_ts < ?",
                    (now_ts - 86400.0,),
                )
                existing = conn.execute(
                    "SELECT token, method, verified_at, expires_at FROM domain_verifications WHERE domain = ?",
                    (domain,),
                ).fetchone()
                if existing is not None:
                    conn.execute("COMMIT")
                    verified = self._is_valid_expiry(existing["verified_at"], existing["expires_at"])
                    return {
                        "domain": domain,
                        "token": str(existing["token"]),
                        "verified": verified,
                        "method": str(existing["method"] or ""),
                        "expires_at": existing["expires_at"],
                    }
                token = f"scopescan-verify={secrets.token_hex(16)}"
                conn.execute(
                    """
                    INSERT INTO domain_verifications (domain, token, method, created_at, created_ts, verified_at, expires_at)
                    VALUES (?, ?, '', ?, ?, NULL, NULL)
                    """,
                    (domain, token, now_iso, now_ts),
                )
                conn.execute("COMMIT")
                return {"domain": domain, "token": token, "verified": False, "method": "", "expires_at": None}
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def mark_domain_verified(self, domain: str, method: str, ttl_days: int = 30) -> dict[str, Any]:
        now_dt = datetime.now(UTC)
        verified_at = now_dt.isoformat().replace("+00:00", "Z")
        expires_at = (now_dt + timedelta(days=ttl_days)).isoformat().replace("+00:00", "Z")
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return {
            "domain": domain,
            "token": str(row["token"]) if row else "",
            "verified": True,
            "method": method,
            "verified_at": verified_at,
            "expires_at": expires_at,
        }

    def get_verification_status(self, domain: str) -> dict[str, Any]:
        row = self._get_conn().execute(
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
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return audit

    def check_integrity(self) -> str:
        """Run SQLite PRAGMA quick_check for health / stress verification."""
        row = self._get_conn().execute("PRAGMA quick_check;").fetchone()
        return str(row[0]) if row else "unknown"

    @staticmethod
    def _is_valid_expiry(verified_at: Any, expires_at: Any) -> bool:
        if not verified_at or not expires_at:
            return False
        try:
            exp = datetime.fromisoformat(str(expires_at))
        except ValueError:
            return False
        return exp > datetime.now(UTC)
