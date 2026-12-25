#!/usr/bin/env python3
"""Zero-dependency HTTP latency & CPU-saturation benchmark for low-level-labs.org.

Measures p50/p95/p99 latency against both local Nginx (127.0.0.1/api/health) and
public HTTPS (https://low-level-labs.org/api/health) while idle and under bounded
multi-core CPU load, plus optional build-time overhead comparison (direct vs lowprio).
Never reads access logs or modifies system configuration.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
LOWPRIO_SH = HERE / "run_lowprio.sh"

_BURN_SNIPPET = (
    "import hashlib, sys; "
    "data = b'priority-guard-cpu-burn-payload'; "
    "iters = int(sys.argv[1]); "
    "n = 0\n"
    "while iters == 0 or n < iters:\n"
    "    hashlib.pbkdf2_hmac('sha256', data, b'salt1234', 12000)\n"
    "    n += 1\n"
)


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


def probe_url(url: str, *, probes: int, host_header: str = "", timeout: float = 6.0) -> dict[str, Any]:
    latencies_ms: list[float] = []
    ok = 0
    errors = 0
    headers = {"User-Agent": "PriorityGuard-Bench/1.0"}
    if host_header:
        headers["Host"] = host_header
    for _ in range(probes):
        req = urllib.request.Request(url, headers=headers)
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                resp.read(256)
                code = resp.status
        except (urllib.error.URLError, TimeoutError, OSError):
            code = 0
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if code == 200:
            ok += 1
            latencies_ms.append(elapsed_ms)
        else:
            errors += 1
    return {
        "url": url,
        "probes": probes,
        "ok": ok,
        "errors": errors,
        "p50_ms": percentile(latencies_ms, 50),
        "p95_ms": percentile(latencies_ms, 95),
        "p99_ms": percentile(latencies_ms, 99),
        "max_ms": round(max(latencies_ms), 2) if latencies_ms else 0.0,
    }


def start_cpu_load(workers: int, *, lowprio: bool) -> list[subprocess.Popen[bytes]]:
    procs: list[subprocess.Popen[bytes]] = []
    for _ in range(workers):
        cmd = [sys.executable, "-c", _BURN_SNIPPET, "0"]
        if lowprio:
            cmd = ["bash", str(LOWPRIO_SH), *cmd]
        procs.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    time.sleep(0.6)
    return procs


def stop_procs(procs: list[subprocess.Popen[bytes]]) -> None:
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=2.0)


def time_cpu_task(*, iters: int, lowprio: bool) -> float:
    cmd = [sys.executable, "-c", _BURN_SNIPPET, str(iters)]
    if lowprio:
        cmd = ["bash", str(LOWPRIO_SH), *cmd]
    t0 = time.perf_counter()
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return round(time.perf_counter() - t0, 4)


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark site p50/p95/p99 latency idle vs CPU load.")
    parser.add_argument("--probes", type=int, default=30, help="HTTP probes per phase (default: 30)")
    parser.add_argument("--workers", type=int, default=min(os.cpu_count() or 4, 8), help="CPU burn workers")
    parser.add_argument("--lowprio-load", action="store_true", help="Run CPU load via run_lowprio.sh (CPUWeight=20)")
    parser.add_argument("--skip-public", action="store_true", help="Only probe local 127.0.0.1/api/health")
    parser.add_argument("--check-build-overhead", action="store_true", help="Compare idle task time direct vs lowprio")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON output path")
    args = parser.parse_args()

    local_url = "http://127.0.0.1/api/health"
    pub_url = "https://low-level-labs.org/api/health"

    # Quick sanity warm-up (excluded from percentiles)
    _ = probe_url(local_url, probes=2, host_header="low-level-labs.org")
    if not args.skip_public:
        _ = probe_url(pub_url, probes=1)

    report: dict[str, Any] = {
        "cpu_count": os.cpu_count() or 1,
        "workers": args.workers,
        "lowprio_load": args.lowprio_load,
        "idle": {
            "local": probe_url(local_url, probes=args.probes, host_header="low-level-labs.org"),
        },
        "under_load": {},
    }
    if not args.skip_public:
        report["idle"]["public"] = probe_url(pub_url, probes=args.probes)

    procs: list[subprocess.Popen[bytes]] = []
    try:
        procs = start_cpu_load(args.workers, lowprio=args.lowprio_load)
        report["under_load"]["local"] = probe_url(local_url, probes=args.probes, host_header="low-level-labs.org")
        if not args.skip_public:
            report["under_load"]["public"] = probe_url(pub_url, probes=args.probes)
    finally:
        stop_procs(procs)

    if args.check_build_overhead:
        # Warm single iteration, then compare direct vs run_lowprio.sh
        iters = 30
        direct_s = time_cpu_task(iters=iters, lowprio=False)
        lowprio_s = time_cpu_task(iters=iters, lowprio=True)
        overhead_pct = round(((lowprio_s - direct_s) / max(direct_s, 0.001)) * 100.0, 2)
        report["build_overhead"] = {
            "direct_sec": direct_s,
            "lowprio_sec": lowprio_s,
            "overhead_pct": overhead_pct,
            "within_5pct_budget": overhead_pct <= 5.0,
        }

    # Human-readable table
    mode = "lowprio (CPUWeight=20)" if args.lowprio_load else "normal user.slice"
    print(f"=== Priority Guard Benchmark (workers={args.workers}/{report['cpu_count']}, load={mode}) ===")
    print(f"{'Phase':<12} {'Target':<8} {'OK/Err':<8} {'p50 ms':>8} {'p95 ms':>8} {'p99 ms':>8} {'max ms':>8}")
    for phase in ("idle", "under_load"):
        for target in ("local", "public"):
            row = report[phase].get(target)
            if not row:
                continue
            print(
                f"{phase:<12} {target:<8} {row['ok']}/{row['errors']:<5} "
                f"{row['p50_ms']:>8.2f} {row['p95_ms']:>8.2f} {row['p99_ms']:>8.2f} {row['max_ms']:>8.2f}"
            )
    if "build_overhead" in report:
        bo = report["build_overhead"]
        verdict = "PASS" if bo["within_5pct_budget"] else "WARN (>5%)"
        print(
            f"Build overhead (idle): direct={bo['direct_sec']:.3f}s lowprio={bo['lowprio_sec']:.3f}s "
            f"delta={bo['overhead_pct']:+.2f}% [{verdict}]"
        )

    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Saved JSON report to {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
