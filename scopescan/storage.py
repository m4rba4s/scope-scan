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
        self._conns: list[sqlite3.Connection] = []
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        conn = sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA foreign_keys=ON;")
        self._local.conn = conn
        self._conns.append(conn)
        return conn

    def close(self) -> None:
        """Close all tracked SQLite connections cleanly."""
        with self._write_lock:
            self._local.conn = None
            while self._conns:
                conn = self._conns.pop()
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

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

                CREATE TABLE IF NOT EXISTS cve_catalog (
                    cve_id TEXT PRIMARY KEY,
                    vendor TEXT NOT NULL DEFAULT '',
                    product TEXT NOT NULL DEFAULT '',
                    product_key TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'high',
                    cvss REAL NOT NULL DEFAULT 0.0,
                    cvss_vector TEXT NOT NULL DEFAULT '',
                    epss_score REAL NOT NULL DEFAULT 0.0,
                    epss_percentile REAL NOT NULL DEFAULT 0.0,
                    cwe TEXT NOT NULL DEFAULT '',
                    mitre_technique TEXT NOT NULL DEFAULT 'T1190',
                    fixed_version TEXT NOT NULL DEFAULT '',
                    affected_lt TEXT NOT NULL DEFAULT '',
                    is_kev INTEGER NOT NULL DEFAULT 0,
                    ransomware_use TEXT NOT NULL DEFAULT 'Unknown',
                    due_date TEXT NOT NULL DEFAULT '',
                    description TEXT NOT NULL DEFAULT '',
                    required_action TEXT NOT NULL DEFAULT '',
                    references_json TEXT NOT NULL DEFAULT '[]',
                    source TEXT NOT NULL DEFAULT 'curated',
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cve_product_key ON cve_catalog(product_key);
                CREATE INDEX IF NOT EXISTS idx_cve_kev_cvss ON cve_catalog(is_kev DESC, cvss DESC);

                CREATE TABLE IF NOT EXISTS cve_sync_meta (
                    feed_name TEXT PRIMARY KEY,
                    catalog_version TEXT NOT NULL DEFAULT '',
                    date_released TEXT NOT NULL DEFAULT '',
                    record_count INTEGER NOT NULL DEFAULT 0,
                    synced_at TEXT NOT NULL DEFAULT '',
                    last_error TEXT NOT NULL DEFAULT ''
                );
                """
            )
            # Safe schema migrations for existing SQLite databases
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(domain_verifications)").fetchall()}
            if "created_ts" not in cols:
                conn.execute("ALTER TABLE domain_verifications ADD COLUMN created_ts REAL NOT NULL DEFAULT 0")
            cve_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(cve_catalog)").fetchall()}
            if "cvss_vector" not in cve_cols:
                conn.execute("ALTER TABLE cve_catalog ADD COLUMN cvss_vector TEXT NOT NULL DEFAULT ''")
            if "epss_score" not in cve_cols:
                conn.execute("ALTER TABLE cve_catalog ADD COLUMN epss_score REAL NOT NULL DEFAULT 0.0")
            if "epss_percentile" not in cve_cols:
                conn.execute("ALTER TABLE cve_catalog ADD COLUMN epss_percentile REAL NOT NULL DEFAULT 0.0")
            if "references_json" not in cve_cols:
                conn.execute("ALTER TABLE cve_catalog ADD COLUMN references_json TEXT NOT NULL DEFAULT '[]'")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_cve_kev_epss_cvss ON cve_catalog(is_kev DESC, epss_score DESC, cvss DESC)"
            )

    def check_rate_limit(
        self,
        client_ip: str,
        target: str,
        *,
        limit_per_min: int,
        target_cooldown_sec: int,
        bypass_target_cooldown: bool = False,
        max_target_per_hour: int = 0,
    ) -> tuple[bool, str]:
        """Atomically enforce per-IP sliding-window, per-target cooldown, and hourly target cap."""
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

                if not bypass_target_cooldown and max_target_per_hour > 0:
                    hr_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM scans WHERE target = ? AND created_ts >= ?",
                        (target, now - 3600.0),
                    ).fetchone()
                    if hr_row is not None and int(hr_row["cnt"]) >= max_target_per_hour:
                        conn.execute("COMMIT")
                        return (
                            False,
                            f"Hourly live-scan cap reached for {target} ({max_target_per_hour}/hour). Cached results remain available.",
                        )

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
        scan_id = str(result.get("scan_id") or secrets.token_hex(16))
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

    def get_stats(self) -> dict[str, Any]:
        conn = self._get_conn()
        total = int(conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0])
        unique_domains = int(conn.execute("SELECT COUNT(DISTINCT target) FROM scans").fetchone()[0])
        verified = int(
            conn.execute("SELECT COUNT(*) FROM domain_verifications WHERE verified_at IS NOT NULL").fetchone()[0]
        )
        cve_count = int(conn.execute("SELECT COUNT(*) FROM cve_catalog").fetchone()[0])
        kev_count = int(conn.execute("SELECT COUNT(*) FROM cve_catalog WHERE is_kev = 1").fetchone()[0])
        curated_count = int(
            conn.execute("SELECT COUNT(*) FROM cve_catalog WHERE source LIKE 'curated%'").fetchone()[0]
        )
        epss_count = int(conn.execute("SELECT COUNT(*) FROM cve_catalog WHERE epss_score > 0").fetchone()[0])
        cvss_count = int(conn.execute("SELECT COUNT(*) FROM cve_catalog WHERE cvss > 0").fetchone()[0])
        durs: list[int] = []
        for row in conn.execute(
            "SELECT payload_json FROM scans ORDER BY created_ts DESC LIMIT 200"
        ).fetchall():
            try:
                doc = json.loads(str(row["payload_json"]))
            except (TypeError, ValueError):
                continue
            val = doc.get("duration_ms") if isinstance(doc, dict) else None
            if isinstance(val, (int, float)) and val > 0:
                durs.append(int(val))
        durs.sort()
        if durs:
            scan_p50_ms = durs[len(durs) // 2]
            scan_p95_ms = durs[min(len(durs) - 1, int(len(durs) * 0.95))]
        else:
            scan_p50_ms = 0
            scan_p95_ms = 0
        sync_row = conn.execute(
            "SELECT MAX(synced_at) AS ts FROM cve_sync_meta WHERE feed_name != 'curated-baseline' AND synced_at != ''"
        ).fetchone()
        cve_last_sync_at = str(sync_row["ts"] or "") if sync_row else ""
        if not cve_last_sync_at:
            fallback_row = conn.execute(
                "SELECT MAX(synced_at) AS ts FROM cve_sync_meta WHERE synced_at != ''"
            ).fetchone()
            cve_last_sync_at = str(fallback_row["ts"] or "") if fallback_row else ""
        return {
            "total_scans": total,
            "unique_domains": unique_domains,
            "verified_domains": verified,
            "cve_count": cve_count,
            "kev_count": kev_count,
            "curated_count": curated_count,
            "epss_enriched_count": epss_count,
            "cvss_enriched_count": cvss_count,
            "scan_p50_ms": scan_p50_ms,
            "scan_p95_ms": scan_p95_ms,
            "cve_last_sync_at": cve_last_sync_at,
        }

    def upsert_cves(self, records: list[dict[str, Any]], *, preserve_curated_bounds: bool = True) -> int:
        """Atomically insert or update CVE/KEV records inside a single transaction."""
        if not records:
            return 0
        now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                for rec in records:
                    cve_id = str(rec.get("cve_id") or "").strip().upper()
                    if not cve_id:
                        continue
                    vendor = str(rec.get("vendor") or "").strip()
                    product = str(rec.get("product") or "").strip()
                    product_key = str(rec.get("product_key") or "").strip().lower()
                    title = str(rec.get("title") or cve_id).strip()
                    severity = str(rec.get("severity") or "high").strip().lower()
                    cvss = float(rec.get("cvss") or 0.0)
                    cvss_vector = str(rec.get("cvss_vector") or "").strip()
                    epss_score = float(rec.get("epss_score") or 0.0)
                    epss_percentile = float(rec.get("epss_percentile") or 0.0)
                    cwe = str(rec.get("cwe") or "").strip()
                    mitre = str(rec.get("mitre_technique") or "T1190").strip()
                    fixed_version = str(rec.get("fixed_version") or "").strip()
                    affected_lt = str(rec.get("affected_lt") or "").strip()
                    is_kev = 1 if rec.get("is_kev") else 0
                    ransomware = str(rec.get("ransomware_use") or "Unknown").strip()
                    due_date = str(rec.get("due_date") or "").strip()
                    description = str(rec.get("description") or "").strip()
                    required_action = str(rec.get("required_action") or "").strip()
                    raw_refs = rec.get("references")
                    refs_json = (
                        json.dumps(raw_refs, ensure_ascii=False)
                        if isinstance(raw_refs, list)
                        else str(rec.get("references_json") or "[]")
                    )
                    source = str(rec.get("source") or "curated").strip()
                    updated_at = str(rec.get("updated_at") or now_iso).strip()

                    if preserve_curated_bounds:
                        conn.execute(
                            """
                            INSERT INTO cve_catalog (
                                cve_id, vendor, product, product_key, title, severity, cvss, cvss_vector,
                                epss_score, epss_percentile, cwe, mitre_technique, fixed_version, affected_lt,
                                is_kev, ransomware_use, due_date, description, required_action,
                                references_json, source, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(cve_id) DO UPDATE SET
                                vendor = CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE cve_catalog.vendor END,
                                product = CASE WHEN excluded.product != '' THEN excluded.product ELSE cve_catalog.product END,
                                product_key = CASE WHEN cve_catalog.source LIKE 'curated%' THEN cve_catalog.product_key WHEN excluded.product_key != '' THEN excluded.product_key ELSE cve_catalog.product_key END,
                                title = CASE WHEN cve_catalog.source LIKE 'curated%' AND excluded.source = 'cisa-kev' THEN cve_catalog.title WHEN excluded.title != '' THEN excluded.title ELSE cve_catalog.title END,
                                severity = CASE WHEN cve_catalog.cvss > 0 THEN cve_catalog.severity ELSE excluded.severity END,
                                cvss = CASE WHEN cve_catalog.cvss > 0 THEN cve_catalog.cvss ELSE excluded.cvss END,
                                cvss_vector = CASE WHEN cve_catalog.cvss_vector != '' THEN cve_catalog.cvss_vector ELSE excluded.cvss_vector END,
                                epss_score = CASE WHEN excluded.epss_score > 0 THEN excluded.epss_score ELSE cve_catalog.epss_score END,
                                epss_percentile = CASE WHEN excluded.epss_percentile > 0 THEN excluded.epss_percentile ELSE cve_catalog.epss_percentile END,
                                cwe = CASE WHEN cve_catalog.cwe != '' THEN cve_catalog.cwe ELSE excluded.cwe END,
                                mitre_technique = CASE WHEN cve_catalog.mitre_technique != '' THEN cve_catalog.mitre_technique ELSE excluded.mitre_technique END,
                                fixed_version = CASE WHEN cve_catalog.fixed_version != '' THEN cve_catalog.fixed_version ELSE excluded.fixed_version END,
                                affected_lt = CASE WHEN cve_catalog.affected_lt != '' THEN cve_catalog.affected_lt ELSE excluded.affected_lt END,
                                is_kev = MAX(cve_catalog.is_kev, excluded.is_kev),
                                ransomware_use = CASE WHEN excluded.ransomware_use != '' THEN excluded.ransomware_use ELSE cve_catalog.ransomware_use END,
                                due_date = CASE WHEN excluded.due_date != '' THEN excluded.due_date ELSE cve_catalog.due_date END,
                                description = CASE WHEN cve_catalog.source LIKE 'curated%' AND excluded.source = 'cisa-kev' THEN cve_catalog.description WHEN excluded.description != '' THEN excluded.description ELSE cve_catalog.description END,
                                required_action = CASE WHEN excluded.required_action != '' THEN excluded.required_action ELSE cve_catalog.required_action END,
                                references_json = CASE WHEN excluded.references_json != '[]' AND excluded.references_json != '' THEN excluded.references_json ELSE cve_catalog.references_json END,
                                source = CASE WHEN (cve_catalog.source LIKE 'curated%' AND excluded.source = 'cisa-kev') OR (cve_catalog.source = 'cisa-kev' AND excluded.source = 'curated') THEN 'curated+cisa-kev' ELSE excluded.source END,
                                updated_at = excluded.updated_at
                            """,
                            (
                                cve_id,
                                vendor,
                                product,
                                product_key,
                                title,
                                severity,
                                cvss,
                                cvss_vector,
                                epss_score,
                                epss_percentile,
                                cwe,
                                mitre,
                                fixed_version,
                                affected_lt,
                                is_kev,
                                ransomware,
                                due_date,
                                description,
                                required_action,
                                refs_json,
                                source,
                                updated_at,
                            ),
                        )
                    else:
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO cve_catalog (
                                cve_id, vendor, product, product_key, title, severity, cvss, cvss_vector,
                                epss_score, epss_percentile, cwe, mitre_technique, fixed_version, affected_lt,
                                is_kev, ransomware_use, due_date, description, required_action,
                                references_json, source, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                cve_id,
                                vendor,
                                product,
                                product_key,
                                title,
                                severity,
                                cvss,
                                cvss_vector,
                                epss_score,
                                epss_percentile,
                                cwe,
                                mitre,
                                fixed_version,
                                affected_lt,
                                is_kev,
                                ransomware,
                                due_date,
                                description,
                                required_action,
                                refs_json,
                                source,
                                updated_at,
                            ),
                        )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return len(records)

    def get_all_cve_ids(self) -> set[str]:
        """Return all CVE IDs currently present in cve_catalog."""
        rows = self._get_conn().execute("SELECT cve_id FROM cve_catalog").fetchall()
        return {str(r["cve_id"]) for r in rows}

    def update_epss_scores(self, scores: dict[str, tuple[float, float]]) -> int:
        """Atomically enrich catalog rows with FIRST EPSS scores and percentiles."""
        if not scores:
            return 0
        updated = 0
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                for cve_id, (epss, pct) in scores.items():
                    cur = conn.execute(
                        "UPDATE cve_catalog SET epss_score = ?, epss_percentile = ? WHERE cve_id = ?",
                        (float(epss), float(pct), cve_id.strip().upper()),
                    )
                    updated += max(0, int(cur.rowcount or 0))
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return updated

    def enrich_nvd_metadata(self, records: list[dict[str, Any]]) -> int:
        """Atomically enrich non-curated fields with NVD CVSS, vector, CWE, bounds, and references."""
        if not records:
            return 0
        updated = 0
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                for rec in records:
                    cve_id = str(rec.get("cve_id") or "").strip().upper()
                    if not cve_id:
                        continue
                    cvss = float(rec.get("cvss") or 0.0)
                    cvss_vector = str(rec.get("cvss_vector") or "").strip()
                    severity = str(rec.get("severity") or "").strip().lower()
                    cwe = str(rec.get("cwe") or "").strip()
                    fixed_version = str(rec.get("fixed_version") or "").strip()
                    affected_lt = str(rec.get("affected_lt") or "").strip()
                    refs = rec.get("references")
                    refs_json = json.dumps(refs, ensure_ascii=False) if isinstance(refs, list) and refs else ""
                    cur = conn.execute(
                        """
                        UPDATE cve_catalog SET
                            cvss = CASE WHEN source LIKE 'curated%' AND cvss > 0 THEN cvss WHEN ? > 0 THEN ? ELSE cvss END,
                            cvss_vector = CASE WHEN source LIKE 'curated%' AND cvss_vector != '' THEN cvss_vector WHEN ? != '' THEN ? ELSE cvss_vector END,
                            severity = CASE WHEN source LIKE 'curated%' AND cvss > 0 THEN severity WHEN ? != '' THEN ? ELSE severity END,
                            cwe = CASE WHEN cwe != '' THEN cwe WHEN ? != '' THEN ? ELSE cwe END,
                            fixed_version = CASE WHEN fixed_version != '' THEN fixed_version WHEN ? != '' THEN ? ELSE fixed_version END,
                            affected_lt = CASE WHEN affected_lt != '' THEN affected_lt WHEN ? != '' THEN ? ELSE affected_lt END,
                            references_json = CASE WHEN ? != '' THEN ? ELSE references_json END
                        WHERE cve_id = ?
                        """,
                        (
                            cvss,
                            cvss,
                            cvss_vector,
                            cvss_vector,
                            severity,
                            severity,
                            cwe,
                            cwe,
                            fixed_version,
                            fixed_version,
                            affected_lt,
                            affected_lt,
                            refs_json,
                            refs_json,
                            cve_id,
                        ),
                    )
                    updated += max(0, int(cur.rowcount or 0))
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return updated

    def save_cve_sync_meta(
        self,
        feed_name: str,
        *,
        catalog_version: str,
        date_released: str,
        record_count: int,
        last_error: str = "",
    ) -> dict[str, Any]:
        synced_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO cve_sync_meta
                    (feed_name, catalog_version, date_released, record_count, synced_at, last_error)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (feed_name, catalog_version, date_released, record_count, synced_at, last_error),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return {
            "feed_name": feed_name,
            "catalog_version": catalog_version,
            "date_released": date_released,
            "record_count": record_count,
            "synced_at": synced_at,
            "last_error": last_error,
        }

    def get_cve_sync_meta(self) -> dict[str, Any]:
        conn = self._get_conn()
        total = int(conn.execute("SELECT COUNT(*) FROM cve_catalog").fetchone()[0])
        kev = int(conn.execute("SELECT COUNT(*) FROM cve_catalog WHERE is_kev = 1").fetchone()[0])
        curated = int(
            conn.execute("SELECT COUNT(*) FROM cve_catalog WHERE source LIKE 'curated%'").fetchone()[0]
        )
        epss_enriched = int(conn.execute("SELECT COUNT(*) FROM cve_catalog WHERE epss_score > 0").fetchone()[0])
        cvss_enriched = int(conn.execute("SELECT COUNT(*) FROM cve_catalog WHERE cvss > 0").fetchone()[0])
        rows = conn.execute(
            "SELECT feed_name, catalog_version, date_released, record_count, synced_at, last_error FROM cve_sync_meta ORDER BY feed_name"
        ).fetchall()
        feeds = [
            {
                "feed_name": str(r["feed_name"]),
                "catalog_version": str(r["catalog_version"]),
                "date_released": str(r["date_released"]),
                "record_count": int(r["record_count"]),
                "synced_at": str(r["synced_at"]),
                "last_error": str(r["last_error"]),
            }
            for r in rows
        ]
        return {
            "total_cves": total,
            "kev_count": kev,
            "curated_count": curated,
            "epss_enriched_count": epss_enriched,
            "cvss_enriched_count": cvss_enriched,
            "feeds": feeds,
        }

    @staticmethod
    def _row_to_cve(r: sqlite3.Row) -> dict[str, Any]:
        keys = set(r.keys())
        raw_refs = str(r["references_json"]) if "references_json" in keys else "[]"
        try:
            parsed_refs = json.loads(raw_refs) if raw_refs else []
            if not isinstance(parsed_refs, list):
                parsed_refs = []
        except json.JSONDecodeError:
            parsed_refs = []
        return {
            "cve_id": str(r["cve_id"]),
            "vendor": str(r["vendor"]),
            "product": str(r["product"]),
            "product_key": str(r["product_key"]),
            "title": str(r["title"]),
            "severity": str(r["severity"]),
            "cvss": float(r["cvss"]),
            "cvss_vector": str(r["cvss_vector"]) if "cvss_vector" in keys else "",
            "epss_score": float(r["epss_score"]) if "epss_score" in keys else 0.0,
            "epss_percentile": float(r["epss_percentile"]) if "epss_percentile" in keys else 0.0,
            "cwe": str(r["cwe"]),
            "mitre_technique": str(r["mitre_technique"]),
            "fixed_version": str(r["fixed_version"]),
            "affected_lt": str(r["affected_lt"]),
            "is_kev": bool(r["is_kev"]),
            "ransomware_use": str(r["ransomware_use"]),
            "due_date": str(r["due_date"]),
            "description": str(r["description"]),
            "required_action": str(r["required_action"]),
            "references": parsed_refs,
            "source": str(r["source"]),
            "updated_at": str(r["updated_at"]),
        }

    def query_cves(
        self,
        *,
        q: str = "",
        product_key: str = "",
        kev_only: bool = False,
        severity: str = "",
        sort: str = "risk",
        limit: int = 40,
    ) -> list[dict[str, Any]]:
        bounded = max(1, min(limit, 100))
        clauses: list[str] = []
        params: list[Any] = []
        if q.strip():
            like = f"%{q.strip()}%"
            clauses.append(
                "(cve_id LIKE ? OR vendor LIKE ? OR product LIKE ? OR product_key LIKE ? OR title LIKE ? OR description LIKE ? OR cwe LIKE ?)"
            )
            params.extend([like, like, like, like, like, like, like])
        if product_key.strip():
            clauses.append("product_key = ?")
            params.append(product_key.strip().lower())
        if kev_only:
            clauses.append("is_kev = 1")
        if severity.strip():
            clauses.append("severity = ?")
            params.append(severity.strip().lower())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_map = {
            "risk": "is_kev DESC, cvss DESC, epss_score DESC, cve_id DESC",
            "epss": "epss_score DESC, is_kev DESC, cvss DESC, cve_id DESC",
            "cvss": "cvss DESC, is_kev DESC, epss_score DESC, cve_id DESC",
            "newest": "cve_id DESC, is_kev DESC",
        }
        order_sql = order_map.get(sort.strip().lower(), order_map["risk"])
        sql = f"SELECT * FROM cve_catalog {where_sql} ORDER BY {order_sql} LIMIT ?"  # nosec B608
        params.append(bounded)
        rows = self._get_conn().execute(sql, params).fetchall()
        return [self._row_to_cve(r) for r in rows]

    def get_cves_by_product_keys(self, product_keys: list[str], limit: int = 30) -> list[dict[str, Any]]:
        clean_keys = sorted({k.strip().lower() for k in product_keys if k.strip()})
        if not clean_keys:
            return []
        bounded = max(1, min(limit, 100))
        placeholders = ",".join("?" for _ in clean_keys)
        sql = (
            f"SELECT * FROM cve_catalog WHERE product_key IN ({placeholders}) "  # nosec B608
            "ORDER BY is_kev DESC, cvss DESC, epss_score DESC, cve_id DESC LIMIT ?"
        )
        rows = self._get_conn().execute(sql, [*clean_keys, bounded]).fetchall()
        return [self._row_to_cve(r) for r in rows]

    def get_cve(self, cve_id: str) -> dict[str, Any] | None:
        clean_id = cve_id.strip().upper()
        if not clean_id:
            return None
        row = self._get_conn().execute("SELECT * FROM cve_catalog WHERE cve_id = ?", (clean_id,)).fetchone()
        return self._row_to_cve(row) if row is not None else None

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

    def prune_old_records(self, *, keep_days: int = 30) -> dict[str, int]:
        """Delete expired scans, rate events, and cooldown rows to bound disk usage."""
        now_ts = time.time()
        scan_cutoff = now_ts - max(1, keep_days) * 86400.0
        rl_cutoff = now_ts - 86400.0
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                scans_del = conn.execute("DELETE FROM scans WHERE created_ts < ?", (scan_cutoff,)).rowcount
                rate_del = conn.execute("DELETE FROM rate_events WHERE created_ts < ?", (rl_cutoff,)).rowcount
                cool_del = conn.execute("DELETE FROM target_cooldowns WHERE last_ts < ?", (rl_cutoff,)).rowcount
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return {
            "scans_deleted": max(0, int(scans_del or 0)),
            "rate_events_deleted": max(0, int(rate_del or 0)),
            "cooldowns_deleted": max(0, int(cool_del or 0)),
        }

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
