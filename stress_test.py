#!/usr/bin/env python3
"""Repeatable TCP concurrency, latency & security fuzz stress-test for ScopeScan Engine.

Spins up a live threaded WSGI server on an ephemeral loopback port against a temporary
SQLite WAL database, pounds it with real HTTP TCP connections across concurrent workers,
verifies rate-limiting, security fuzzing, latency percentiles (p50/p95/p99), throughput,
zero 5xx responses, and post-storm SQLite integrity.
"""

from __future__ import annotations

import http.client
import json
import statistics
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import server as server_mod
from scopescan import remediation, web
from scopescan.config import AppConfig


def _mock_scan(domain: str) -> dict[str, object]:
    return {
        "engine_version": "2.1.0",
        "target": domain,
        "root_domain": domain,
        "addresses": ["93.184.216.34"],
        "pinned_ip": "93.184.216.34",
        "reachable": True,
        "modules_run": ["headers", "tls", "dns", "hygiene", "wire"],
        "duration_ms": 120,
        "security_score": 94,
        "grade": "A",
        "applicability_score": 6,
        "verdict": "low",
        "server": "nginx",
        "powered_by": "(none)",
        "is_nginx": True,
        "nginx_family": "nginx",
        "cdn_detected": None,
        "https_ok": True,
        "http_redirects_https": True,
        "missing_headers": [],
        "missing_cross_origin": [],
        "header_quality_issues": [],
        "summary": {"passed": 10, "issues": 0, "total": 10},
        "checks": [],
        "details": {"headers": {"response_headers": {"server": "nginx"}}},
        "remediation": remediation.generate_remediation_kit(
            target=domain,
            root=domain,
            server_header="nginx",
            missing_headers=[],
            missing_cross_origin=[],
            is_nginx=True,
            cdn_detected=None,
            dns_info={},
        ),
        "hardening_snippet": "server_tokens off;\n",
        "scanned_at": "2026-12-14T16:00:00Z",
        "note": "Stress fixture",
    }


def _http_call(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, float]:
    t0 = time.perf_counter()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        resp.read()
        return resp.status, (time.perf_counter() - t0) * 1000.0
    finally:
        conn.close()


def run_stress_suite(*, workers: int = 24, total_requests: int = 1000) -> int:
    repo_dir = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        cfg = AppConfig(
            mode="saas",
            db_path=root / "stress.db",
            scope_path=root / "scope.txt",
            reports_dir=root / "reports",
            ui_html_path=repo_dir / "index.html",
            rate_limit_per_min=30,
            target_cooldown_sec=5,
            cache_ttl_sec=300,
            trust_cf_proxy=True,
        )
        app = web.create_app(cfg)
        seed = app.storage.save_scan(_mock_scan("bench.example"))
        scan_id = str(seed["scan_id"])

        httpd = server_mod._ThreadedWSGIServer(("127.0.0.1", 0), server_mod._QuietHandler)
        httpd.set_app(app)
        port = httpd.server_address[1]
        # Suppress stderr access log spam during 1000-req storm
        server_mod._QuietHandler.log_message = lambda self, format, *args: None  # type: ignore[method-assign]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()

        try:
            # Phase 1: High-concurrency mixed TCP workload (reads, cached scans, badges, SARIF, HEAD)
            read_mix = [
                ("GET", "/", None, None),
                ("HEAD", "/api/health", None, None),
                ("GET", "/api/health", None, None),
                ("GET", "/api/scans", None, None),
                ("GET", f"/r/{scan_id}", None, None),
                ("GET", f"/api/scans/{scan_id}", None, None),
                ("GET", f"/api/scans/{scan_id}/sarif", None, None),
                ("GET", "/badge/bench.example.svg", None, None),
                ("GET", "/api/history/bench.example", None, None),
                ("GET", "/api/cves?product=nginx&limit=20", None, None),
                ("GET", "/api/cves/meta", None, None),
                ("GET", "/api/cves/CVE-2023-44487/dossier?domain=bench.example&server=nginx", None, None),
                (
                    "POST",
                    "/api/scan",
                    json.dumps({"domain": "bench.example"}).encode("utf-8"),
                    {"Content-Type": "application/json"},
                ),
            ]

            t_start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(
                    pool.map(
                        lambda i: _http_call(port, *read_mix[i % len(read_mix)]),
                        range(total_requests),
                    )
                )
            elapsed = time.perf_counter() - t_start
            statuses = Counter(st for st, _ in results)
            latencies = sorted(ms for _, ms in results)
            p50 = statistics.median(latencies)
            p95 = latencies[int(len(latencies) * 0.95)]
            p99 = latencies[int(len(latencies) * 0.99)]
            rps = total_requests / elapsed

            # Phase 2: Concurrent write + SQLite WAL rate-limit enforcement + security fuzz storm
            fuzz_cases = [
                ("POST", "/api/scan", b"{broken-json", {"Content-Type": "application/json"}),
                ("POST", "/api/scan", b"{" + b"A" * 20000, {"Content-Type": "application/json"}),
                ("POST", "/api/scan", json.dumps({"domain": "169.254.169.254"}).encode(), {"Content-Type": "application/json"}),
                ("POST", "/api/scan", json.dumps({"domain": "localhost"}).encode(), {"Content-Type": "application/json"}),
                ("GET", "/r/../../etc/passwd", None, None),
                ("GET", "/api/scans/..%2F..%2Fetc%2Fpasswd", None, None),
                ("DELETE", "/api/health", None, None),
                ("POST", "/api/audit/verified", json.dumps({"domain": "unverified.example"}).encode(), {"Content-Type": "application/json"}),
            ]
            with (
                patch.object(web, "run_passive_audit", side_effect=lambda d, **kw: _mock_scan(d)),
                ThreadPoolExecutor(max_workers=16) as pool,
            ):
                # 60 live write requests from ONE IP (limit=30/min -> must produce 30 x 200 + 30 x 429)
                rl_results = list(
                    pool.map(
                        lambda i: _http_call(
                            port,
                            "POST",
                            "/api/scan",
                            json.dumps({"domain": f"w{i}.example", "force": True}).encode("utf-8"),
                            {"Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.55"},
                        ),
                        range(60),
                    )
                )
                fuzz_results = list(pool.map(lambda i: _http_call(port, *fuzz_cases[i % len(fuzz_cases)]), range(120)))

            rl_counts = Counter(st for st, _ in rl_results)
            fuzz_counts = Counter(st for st, _ in fuzz_results)
            integrity = app.storage.check_integrity()

            report = {
                "phase1_mixed_tcp": {
                    "workers": workers,
                    "requests": total_requests,
                    "elapsed_sec": round(elapsed, 3),
                    "throughput_rps": round(rps, 1),
                    "latency_ms": {"p50": round(p50, 2), "p95": round(p95, 2), "p99": round(p99, 2), "max": round(latencies[-1], 2)},
                    "statuses": dict(statuses),
                },
                "phase2_write_ratelimit": dict(rl_counts),
                "phase3_security_fuzz": dict(fuzz_counts),
                "sqlite_integrity": integrity,
            }
            print(json.dumps(report, indent=2))

            assert all(st == 200 for st in statuses), f"Unexpected status in Phase 1: {statuses}"
            assert rl_counts[200] == 30 and rl_counts[429] == 30, f"Rate limiter drift: {rl_counts}"
            assert not any(st >= 500 for st in fuzz_counts), f"5xx under fuzzing: {fuzz_counts}"
            assert integrity == "ok", f"SQLite integrity failed: {integrity}"
            return 0
        finally:
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=2)


if __name__ == "__main__":
    raise SystemExit(run_stress_suite())
