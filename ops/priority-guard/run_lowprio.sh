#!/usr/bin/env bash
# Run heavy builds or batch jobs inside an isolated low-priority user cgroup v2 scope.
# Example: ./ops/priority-guard/run_lowprio.sh cargo build --release
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <command> [args...]" >&2
  exit 2
fi

exec systemd-run --user --scope --quiet -p CPUWeight=20 -- "$@"
