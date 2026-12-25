# Cgroup v2 Priority Guard (Part 2B)

Runtime-only cgroup v2 CPU/memory prioritization for `low-level-labs.org` so heavy builds and background agents do not starve the web stack (`scopescan`, `nginx`, `cloudflared`).

## Verified Host Topology
- **Top-level slices:** `system.slice` (`scopescan.service`, `nginx.service`, `cloudflared.service`, `docker.service`) vs `user.slice` (desktop & user builds/agents).
- **Disk scheduler:** `/sys/block/nvme0n1/queue/scheduler` is `[none]` (NVMe multi-queue pass-through). `IOWeight` is intentionally **not set** and the scheduler is **not changed**.
- **Network qdisc:** `eno1` uses `fq_codel`. Do **not** switch to `CAKE` unless uplink-saturation measurements prove bufferbloat.
- **`systemd-oomd`:** `user.slice` has `ManagedOOMMemoryPressure=kill`; `scopescan.service`, `nginx.service`, and `cloudflared.service` are protected via `MemoryLow` (`64M` / `32M` / `32M`) with **no `MemoryMax` added** to `nginx` or `cloudflared`.
- **Threat-model note:** The `outspoken` user belongs to `wheel` and `docker`. Any agent running under `outspoken` effectively holds root equivalence via Docker socket mount. Real OS-level isolation requires running untrusted agents under a dedicated user without `wheel`/`docker`.
- **GPU/VRAM note:** cgroup v2 PSI does not observe GPU compute or VRAM pressure.

## Applied Weights (Runtime Only — Zero Restarts)
| Unit | `CPUWeight` | `MemoryLow` |
| --- | --- | --- |
| `system.slice` | `300` | unchanged |
| `scopescan.service` | `500` | `64M` |
| `nginx.service` | `400` | `32M` |
| `cloudflared.service` | `300` | `32M` |
| `docker.service` | `80` | unchanged |

## Usage (fish)
```fish
# 1. Baseline load benchmark (no sudo)
python3 ops/priority-guard/benchmark_p95.py --probes 30 --check-build-overhead

# 2. Arm 10-minute auto-rollback timer, then apply runtime weights
sudo systemd-run --on-active=10min --unit=priority-guard-rollback /bin/bash /home/outspoken/scope-scan-workbench/ops/priority-guard/rollback.sh
sudo bash ops/priority-guard/apply_runtime.sh

# 3. Validate under low-priority load
python3 ops/priority-guard/benchmark_p95.py --probes 30 --lowprio-load

# 4. Cancel auto-rollback timer once verified
sudo systemctl stop priority-guard-rollback.timer

# Manual rollback (never uses `systemctl revert`, preserves existing drop-ins)
sudo bash ops/priority-guard/rollback.sh

# Run heavy builds in an isolated low-priority scope
./ops/priority-guard/run_lowprio.sh <command>
```
