#!/usr/bin/env bash
# Stop the CE process started by up.sh (keeps its data; delete $BB_STATE/ce for a fresh bootstrap).
here=$(cd "$(dirname "$0")" && pwd)
pidf=${BB_STATE:-$here/../.run}/ce/pid
[ -f "$pidf" ] || exit 0
pid=$(cat "$pidf")
if kill -0 "$pid" 2>/dev/null; then
  kill "$pid"
  for _ in $(seq 30); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  kill -9 "$pid" 2>/dev/null || true
fi
rm -f "$pidf"
