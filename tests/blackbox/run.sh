#!/usr/bin/env bash
# Full M1 black-box run: Keycloak up, CE bootstrap/provision/start, tests, teardown. Extra args go to unittest.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export BB_STATE=${BB_STATE:-$here/.run}
mkdir -p "$BB_STATE/ce/logs"   # tracer log directory, so CE logs are kept
trap '"$here/ce/down.sh"; "$here/keycloak/down.sh"' EXIT
"$here/keycloak/up.sh" && "$here/ce/up.sh" || exit 2
cd "$here" || exit 2
if (($#)); then python3 -m unittest -v "$@"; else python3 -m unittest discover -v; fi 2>&1 | tee "$BB_STATE/last-run.txt"
exit "${PIPESTATUS[0]}"
