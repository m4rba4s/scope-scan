#!/usr/bin/env bash
# Restore exact pre-change runtime cgroup v2 properties saved by apply_runtime.sh.
# Offline-safe, idempotent, and NEVER calls `systemctl revert`.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

BASELINE_FILE="/var/lib/scopescan-priority/baseline.json"

if [[ ! -f "${BASELINE_FILE}" ]]; then
  echo "[priority-guard] No baseline file found at ${BASELINE_FILE}; nothing to roll back."
  exit 0
fi

python3 - "${BASELINE_FILE}" <<'PY'
import json
import subprocess
import sys
from pathlib import Path

baseline = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
for unit, props in baseline.items():
    assignments = []
    for k, v in props.items():
        if v == "[not set]" or v == "":
            assignments.append(f"{k}=")
        elif k == "MemoryLow" and v == "0":
            assignments.append(f"{k}=0")
        else:
            assignments.append(f"{k}={v}")
    if assignments:
        cmd = ["systemctl", "set-property", "--runtime", unit, *assignments]
        subprocess.run(cmd, check=True)
        print(f"[priority-guard] Restored {unit}: {' '.join(assignments)}")
PY

echo "[priority-guard] Rollback complete. Current values:"
systemctl show system.slice scopescan.service nginx.service cloudflared.service docker.service -p Id,CPUWeight,MemoryLow
