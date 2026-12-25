#!/usr/bin/env bash
# Remove persistent priority-guard drop-ins and restore baseline cgroup v2 values.
# Zero service restarts, leaves all other drop-ins untouched, NEVER calls `systemctl revert`.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

DROPIN_NAME="40-priority-guard.conf"
BASELINE_FILE="/var/lib/scopescan-priority/baseline.json"
SYSTEMD_ETC="/etc/systemd/system"
RUNTIME_CTRL="/run/systemd/system.control"
ALL_UNITS=("system.slice" "scopescan.service" "nginx.service" "cloudflared.service" "docker.service")

# 1. Stop any active runtime rollback timer.
if systemctl is-active --quiet priority-guard-rollback.timer 2>/dev/null; then
  systemctl stop priority-guard-rollback.timer || true
  echo "[priority-guard] Stopped active priority-guard-rollback.timer"
fi

# 2. Remove ONLY our persistent drop-ins (rmdir only if directory becomes empty).
for unit in "${ALL_UNITS[@]}"; do
  dir="${SYSTEMD_ETC}/${unit}.d"
  target="${dir}/${DROPIN_NAME}"
  if [[ -f "${target}" ]]; then
    rm -f "${target}"
    echo "[priority-guard] Removed ${target}"
  fi
  rmdir "${dir}" 2>/dev/null || true
done

# 3. Remove ONLY stale runtime overrides for these exact 5 units.
for unit in "${ALL_UNITS[@]}"; do
  rdir="${RUNTIME_CTRL}/${unit}.d"
  if [[ -d "${rdir}" ]]; then
    rm -f "${rdir}/50-CPUWeight.conf" "${rdir}/50-MemoryLow.conf"
    rmdir "${rdir}" 2>/dev/null || true
  fi
done

# 4. Reload systemd manager configuration (zero restarts).
systemctl daemon-reload

# 5. Sync live kernel cgroupfs values back to baseline (defaults: cpu.weight=100, memory.low=0).
python3 - "${BASELINE_FILE}" <<'PY'
import json
import sys
from pathlib import Path

baseline_path = Path(sys.argv[1])
baseline = {}
if baseline_path.exists():
    try:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[priority-guard] WARN: failed to parse {baseline_path}: {exc}", file=sys.stderr)

unit_dirs = {
    "system.slice": Path("/sys/fs/cgroup/system.slice"),
    "scopescan.service": Path("/sys/fs/cgroup/system.slice/scopescan.service"),
    "nginx.service": Path("/sys/fs/cgroup/system.slice/nginx.service"),
    "cloudflared.service": Path("/sys/fs/cgroup/system.slice/cloudflared.service"),
    "docker.service": Path("/sys/fs/cgroup/system.slice/docker.service"),
}

def norm_cpu(val: str) -> str:
    if not val or val == "[not set]":
        return "100"
    return val

def norm_mem(val: str) -> str:
    if not val or val == "[not set]":
        return "0"
    return val

for unit, cdir in unit_dirs.items():
    if not cdir.is_dir():
        continue
    entry = baseline.get(unit, {})
    cpu_target = norm_cpu(str(entry.get("CPUWeight", "")).strip())
    mem_target = norm_mem(str(entry.get("MemoryLow", "")).strip())
    cpu_file = cdir / "cpu.weight"
    mem_file = cdir / "memory.low"
    if cpu_file.exists():
        cur = cpu_file.read_text(encoding="utf-8").strip()
        if cur != cpu_target:
            cpu_file.write_text(f"{cpu_target}\n", encoding="utf-8")
            print(f"[priority-guard] Restored {cpu_file}: {cur} -> {cpu_target}")
    if mem_file.exists():
        cur = mem_file.read_text(encoding="utf-8").strip()
        if cur != mem_target:
            mem_file.write_text(f"{mem_target}\n", encoding="utf-8")
            print(f"[priority-guard] Restored {mem_file}: {cur} -> {mem_target}")
PY

# 6. Verify health endpoints and print current systemd values.
echo "[priority-guard] Verifying health endpoints..."
local_code="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' -H 'Host: low-level-labs.org' http://127.0.0.1/api/health || echo 000)"
pub_code="$(curl -sS --max-time 8 -o /dev/null -w '%{http_code}' https://low-level-labs.org/api/health || echo 000)"
echo "  local  http://127.0.0.1/api/health          -> HTTP ${local_code}"
echo "  public https://low-level-labs.org/api/health -> HTTP ${pub_code}"

echo "[priority-guard] Uninstall complete. Current values:"
systemctl show "${ALL_UNITS[@]}" -p Id,CPUWeight,MemoryLow
