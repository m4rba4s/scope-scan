#!/usr/bin/env bash
# Apply runtime cgroup v2 CPUWeight & MemoryLow priorities for ScopeScan without restarting services.
# Reversible via rollback.sh (NEVER uses `systemctl revert`, so existing drop-ins stay untouched).
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="/var/lib/scopescan-priority"
BASELINE_FILE="${STATE_DIR}/baseline.json"

mkdir -p "${STATE_DIR}"
chmod 700 "${STATE_DIR}"

# Preserve the original pre-change baseline on first run.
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

echo "[priority-guard] Applying runtime cgroup v2 weights (no restarts)..."
systemctl set-property --runtime system.slice CPUWeight=300
systemctl set-property --runtime scopescan.service CPUWeight=500 MemoryLow=64M
systemctl set-property --runtime nginx.service CPUWeight=400 MemoryLow=32M
systemctl set-property --runtime cloudflared.service CPUWeight=300 MemoryLow=32M
systemctl set-property --runtime docker.service CPUWeight=80

echo "[priority-guard] Verifying health endpoints..."
local_code="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' -H 'Host: low-level-labs.org' http://127.0.0.1/api/health || echo 000)"
pub_code="$(curl -sS --max-time 8 -o /dev/null -w '%{http_code}' https://low-level-labs.org/api/health || echo 000)"
echo "  local  http://127.0.0.1/api/health          -> HTTP ${local_code}"
echo "  public https://low-level-labs.org/api/health -> HTTP ${pub_code}"

if [[ "${local_code}" != "200" || "${pub_code}" != "200" ]]; then
  echo "[priority-guard] ERROR: Healthcheck failed! Triggering automatic rollback..." >&2
  bash "${SCRIPT_DIR}/rollback.sh"
  exit 1
fi

echo "[priority-guard] Active runtime values:"
systemctl show system.slice scopescan.service nginx.service cloudflared.service docker.service -p Id,CPUWeight,MemoryLow
echo "[priority-guard] OK (runtime-only; reboot or rollback.sh restores defaults)."
