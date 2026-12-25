#!/usr/bin/env bash
# Install persistent reboot-safe cgroup v2 CPUWeight & MemoryLow systemd drop-ins for ScopeScan.
# Zero service restarts, SELinux-safe (systemd_unit_file_t), and never calls `systemctl revert`.
# Cleanly reversible via uninstall_persistent.sh.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DROPIN_NAME="40-priority-guard.conf"
STATE_DIR="/var/lib/scopescan-priority"
BASELINE_FILE="${STATE_DIR}/baseline.json"
SYSTEMD_ETC="/etc/systemd/system"
RUNTIME_CTRL="/run/systemd/system.control"
SERVICES=("scopescan.service" "nginx.service" "cloudflared.service" "docker.service")
ALL_UNITS=("system.slice" "${SERVICES[@]}")

# 1. Stop any active 10-minute runtime auto-rollback timer so it cannot revert persistent drop-ins.
if systemctl is-active --quiet priority-guard-rollback.timer 2>/dev/null; then
  systemctl stop priority-guard-rollback.timer || true
  echo "[priority-guard] Stopped active priority-guard-rollback.timer"
fi

# 2. Preserve original pre-change baseline on first run.
mkdir -p "${STATE_DIR}"
chmod 700 "${STATE_DIR}"
if [[ ! -f "${BASELINE_FILE}" ]]; then
  python3 - "${BASELINE_FILE}" <<'PY'
import json
import subprocess
import sys
from pathlib import Path

units = [
    "system.slice",
    "scopescan.service",
    "nginx.service",
    "cloudflared.service",
    "docker.service",
]
props = ("CPUWeight", "MemoryLow")
baseline = {}
for unit in units:
    out = subprocess.check_output(
        ["systemctl", "show", unit, f"-p{','.join(props)}"],
        text=True,
    )
    entry = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            entry[k] = v.strip()
    baseline[unit] = entry

dst = Path(sys.argv[1])
dst.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
dst.chmod(0o600)
print(f"[priority-guard] Saved baseline to {dst}")
PY
else
  echo "[priority-guard] Keeping existing baseline at ${BASELINE_FILE}"
fi

# 3. Record MainPIDs before making changes to verify zero restarts at the end.
declare -A PRE_PID
for svc in "${SERVICES[@]}"; do
  PRE_PID["${svc}"]="$(systemctl show -p MainPID --value "${svc}")"
done

# 4. Atomically write persistent drop-ins (temp file inside target .d/ + restorecon -F).
write_dropin() {
  local unit="$1"
  local content="$2"
  local dir="${SYSTEMD_ETC}/${unit}.d"
  local target="${dir}/${DROPIN_NAME}"
  local tmp

  mkdir -p "${dir}"
  chmod 0755 "${dir}"
  tmp="$(mktemp "${dir}/.40-priority-guard.XXXXXX")"
  printf '%s\n' "${content}" > "${tmp}"
  chmod 0644 "${tmp}"
  mv -f "${tmp}" "${target}"
  if command -v restorecon >/dev/null 2>&1; then
    restorecon -F "${dir}" "${target}"
  fi
  echo "[priority-guard] Wrote ${target}"
}

echo "[priority-guard] Installing persistent drop-ins..."
write_dropin "system.slice" "# Managed by scope-scan ops/priority-guard/install_persistent.sh
[Slice]
CPUWeight=300"

write_dropin "scopescan.service" "# Managed by scope-scan ops/priority-guard/install_persistent.sh
[Service]
CPUWeight=500
MemoryLow=64M"

write_dropin "nginx.service" "# Managed by scope-scan ops/priority-guard/install_persistent.sh
[Service]
CPUWeight=400
MemoryLow=32M"

write_dropin "cloudflared.service" "# Managed by scope-scan ops/priority-guard/install_persistent.sh
[Service]
CPUWeight=300
MemoryLow=32M"

write_dropin "docker.service" "# Managed by scope-scan ops/priority-guard/install_persistent.sh
[Service]
CPUWeight=80"

# 5. Remove ONLY stale runtime overrides for these exact 5 units so they do not shadow /etc/systemd/system/.
for unit in "${ALL_UNITS[@]}"; do
  rdir="${RUNTIME_CTRL}/${unit}.d"
  if [[ -d "${rdir}" ]]; then
    rm -f "${rdir}/50-CPUWeight.conf" "${rdir}/50-MemoryLow.conf"
    rmdir "${rdir}" 2>/dev/null || true
  fi
done

# 6. Reload systemd manager configuration (zero service restarts).
systemctl daemon-reload

# 7. Validate unit files; automatically uninstall on failure.
echo "[priority-guard] Verifying unit files with systemd-analyze verify..."
if ! systemd-analyze verify "${SERVICES[@]}"; then
  echo "[priority-guard] ERROR: systemd-analyze verify failed! Rolling back persistent drop-ins..." >&2
  bash "${SCRIPT_DIR}/uninstall_persistent.sh"
  exit 1
fi

# 8. Verify DropInPaths + systemd properties AND live kernel cgroupfs values.
check_systemd_prop() {
  local unit="$1"
  local prop="$2"
  local expected="$3"
  local actual
  actual="$(systemctl show -p "${prop}" --value "${unit}")"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "[priority-guard] ERROR: ${unit} ${prop}=${actual}, expected ${expected}" >&2
    bash "${SCRIPT_DIR}/uninstall_persistent.sh"
    exit 1
  fi
}

check_dropin_loaded() {
  local unit="$1"
  local paths
  paths="$(systemctl show -p DropInPaths --value "${unit}")"
  if [[ "${paths}" != *"${SYSTEMD_ETC}/${unit}.d/${DROPIN_NAME}"* ]]; then
    echo "[priority-guard] ERROR: ${unit} DropInPaths missing ${DROPIN_NAME}: ${paths}" >&2
    bash "${SCRIPT_DIR}/uninstall_persistent.sh"
    exit 1
  fi
}

sync_cgroup_attr() {
  local unit="$1"
  local path="$2"
  local expected="$3"
  if [[ -e "${path}" ]]; then
    local current
    current="$(<"${path}")"
    if [[ "${current}" != "${expected}" ]]; then
      printf '%s\n' "${expected}" > "${path}"
      echo "[priority-guard] Synced live cgroupfs ${path}: ${current} -> ${expected} (no restart)"
    fi
  else
    echo "[priority-guard] WARN: cgroupfs path not present: ${path}" >&2
  fi
}

for unit in "${ALL_UNITS[@]}"; do
  check_dropin_loaded "${unit}"
done

check_systemd_prop "system.slice"        "CPUWeight" "300"
check_systemd_prop "scopescan.service"   "CPUWeight" "500"
check_systemd_prop "scopescan.service"   "MemoryLow" "67108864"
check_systemd_prop "nginx.service"       "CPUWeight" "400"
check_systemd_prop "nginx.service"       "MemoryLow" "33554432"
check_systemd_prop "cloudflared.service" "CPUWeight" "300"
check_systemd_prop "cloudflared.service" "MemoryLow" "33554432"
check_systemd_prop "docker.service"      "CPUWeight" "80"

sync_cgroup_attr "system.slice"        "/sys/fs/cgroup/system.slice/cpu.weight"                      "300"
sync_cgroup_attr "scopescan.service"   "/sys/fs/cgroup/system.slice/scopescan.service/cpu.weight"    "500"
sync_cgroup_attr "scopescan.service"   "/sys/fs/cgroup/system.slice/scopescan.service/memory.low"    "67108864"
sync_cgroup_attr "nginx.service"       "/sys/fs/cgroup/system.slice/nginx.service/cpu.weight"        "400"
sync_cgroup_attr "nginx.service"       "/sys/fs/cgroup/system.slice/nginx.service/memory.low"        "33554432"
sync_cgroup_attr "cloudflared.service" "/sys/fs/cgroup/system.slice/cloudflared.service/cpu.weight"  "300"
sync_cgroup_attr "cloudflared.service" "/sys/fs/cgroup/system.slice/cloudflared.service/memory.low"  "33554432"
sync_cgroup_attr "docker.service"      "/sys/fs/cgroup/system.slice/docker.service/cpu.weight"       "80"

# 9. Confirm zero service restarts.
for svc in "${SERVICES[@]}"; do
  post_pid="$(systemctl show -p MainPID --value "${svc}")"
  if [[ "${post_pid}" != "${PRE_PID["${svc}"]}" ]]; then
    echo "[priority-guard] WARN: ${svc} MainPID changed (${PRE_PID["${svc}"]} -> ${post_pid})" >&2
  else
    echo "[priority-guard] Confirmed zero restart: ${svc} MainPID=${post_pid}"
  fi
done

# 10. Healthcheck local & public endpoints; auto-rollback on failure.
echo "[priority-guard] Verifying health endpoints..."
local_code="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' -H 'Host: low-level-labs.org' http://127.0.0.1/api/health || echo 000)"
pub_code="$(curl -sS --max-time 8 -o /dev/null -w '%{http_code}' https://low-level-labs.org/api/health || echo 000)"
echo "  local  http://127.0.0.1/api/health          -> HTTP ${local_code}"
echo "  public https://low-level-labs.org/api/health -> HTTP ${pub_code}"

if [[ "${local_code}" != "200" || "${pub_code}" != "200" ]]; then
  echo "[priority-guard] ERROR: Healthcheck failed! Rolling back persistent drop-ins..." >&2
  bash "${SCRIPT_DIR}/uninstall_persistent.sh"
  exit 1
fi

# 11. Summary output.
echo "[priority-guard] Active systemd properties & DropInPaths:"
systemctl show "${ALL_UNITS[@]}" -p Id,CPUWeight,MemoryLow,DropInPaths

echo "[priority-guard] Live kernel cgroupfs values:"
for f in \
  /sys/fs/cgroup/system.slice/cpu.weight \
  /sys/fs/cgroup/system.slice/scopescan.service/cpu.weight \
  /sys/fs/cgroup/system.slice/scopescan.service/memory.low \
  /sys/fs/cgroup/system.slice/nginx.service/cpu.weight \
  /sys/fs/cgroup/system.slice/nginx.service/memory.low \
  /sys/fs/cgroup/system.slice/cloudflared.service/cpu.weight \
  /sys/fs/cgroup/system.slice/cloudflared.service/memory.low \
  /sys/fs/cgroup/system.slice/docker.service/cpu.weight; do
  if [[ -r "${f}" ]]; then
    printf "  %-62s = %s\n" "${f}" "$(<"${f}")"
  fi
done

echo "[priority-guard] SELinux labels on installed drop-ins:"
ls -Z \
  "${SYSTEMD_ETC}/system.slice.d/${DROPIN_NAME}" \
  "${SYSTEMD_ETC}/scopescan.service.d/${DROPIN_NAME}" \
  "${SYSTEMD_ETC}/nginx.service.d/${DROPIN_NAME}" \
  "${SYSTEMD_ETC}/cloudflared.service.d/${DROPIN_NAME}" \
  "${SYSTEMD_ETC}/docker.service.d/${DROPIN_NAME}"

echo "[priority-guard] OK (persistent across reboots; zero restarts)."
