# Cgroup v2 Priority Guard (Part 2B)

Cgroup v2 CPU/memory prioritization for `low-level-labs.org` so heavy builds and background agents do not starve the web stack (`scopescan`, `nginx`, `cloudflared`). Supports both temporary runtime testing (`apply_runtime.sh` / `rollback.sh`) and reboot-safe persistent drop-ins (`install_persistent.sh` / `uninstall_persistent.sh`).

## Verified Host Topology
- **Top-level slices:** `system.slice` (`scopescan.service`, `nginx.service`, `cloudflared.service`, `docker.service`) vs `user.slice` (desktop & user builds/agents).
- **Disk scheduler:** `/sys/block/nvme0n1/queue/scheduler` is `[none]` (NVMe multi-queue pass-through). `IOWeight` is intentionally **not set** and the scheduler is **not changed**.
- **Network qdisc:** `eno1` uses `fq_codel`. Do **not** switch to `CAKE` unless uplink-saturation measurements prove bufferbloat.
- **`systemd-oomd`:** `user.slice` has `ManagedOOMMemoryPressure=kill`; `scopescan.service`, `nginx.service`, and `cloudflared.service` are protected via `MemoryLow` (`64M` / `32M` / `32M`) with **no `MemoryMax` added** to `nginx` or `cloudflared`.
- **Threat-model note:** The `outspoken` user belongs to `wheel` and `docker`. Any agent running under `outspoken` effectively holds root equivalence via Docker socket mount. Real OS-level isolation requires running untrusted agents under a dedicated user without `wheel`/`docker`.
- **GPU/VRAM note:** cgroup v2 PSI does not observe GPU compute or VRAM pressure.

## Applied Weights (Zero Restarts)
| Unit | `CPUWeight` | `MemoryLow` | Persistent Drop-In |
| --- | --- | --- | --- |
| `system.slice` | `300` | unchanged | `/etc/systemd/system/system.slice.d/40-priority-guard.conf` |
| `scopescan.service` | `500` | `64M` | `/etc/systemd/system/scopescan.service.d/40-priority-guard.conf` |
| `nginx.service` | `400` | `32M` | `/etc/systemd/system/nginx.service.d/40-priority-guard.conf` |
| `cloudflared.service` | `300` | `32M` | `/etc/systemd/system/cloudflared.service.d/40-priority-guard.conf` |
| `docker.service` | `80` | unchanged | `/etc/systemd/system/docker.service.d/40-priority-guard.conf` |

## Persistent Install (Reboot-Safe, SELinux-Safe)
`install_persistent.sh`:
- Stops any active `priority-guard-rollback.timer`.
- Preserves `/var/lib/scopescan-priority/baseline.json`.
- Writes only the 5 `40-priority-guard.conf` drop-ins atomically inside each target `.d/` directory and runs `restorecon -F` so Fedora SELinux Enforcing assigns `systemd_unit_file_t`.
- Removes only stale `/run/systemd/system.control/<unit>.d/50-{CPUWeight,MemoryLow}.conf` runtime overrides for those 5 units so they do not shadow `/etc/systemd/system/`.
- Runs `systemctl daemon-reload` (zero restarts), `systemd-analyze verify`, verifies both `systemctl show` and live `/sys/fs/cgroup/system.slice/...` attributes, asserts unchanged `MainPID`s, and checks local + public `/api/health` (auto-uninstalls on failure).
- Leaves all existing drop-ins untouched (never calls `systemctl revert`).

```fish
# Install persistent drop-ins and re-verify under 12-core load
sudo bash /home/outspoken/scope-scan-workbench/ops/priority-guard/install_persistent.sh
and python3 /home/outspoken/scope-scan-workbench/ops/priority-guard/benchmark_p95.py --probes 30 --workers 12 --lowprio-load

# Cleanly uninstall persistent drop-ins and restore baseline (zero restarts)
sudo bash /home/outspoken/scope-scan-workbench/ops/priority-guard/uninstall_persistent.sh
```

## Temporary Runtime Workflow (fish)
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
