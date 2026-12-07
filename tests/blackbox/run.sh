#!/usr/bin/env bash
# Full M1 black-box run: Keycloak up, CE bootstrap/provision/start, tests, teardown. Extra args go to unittest.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export BB_STATE=${BB_STATE:-$here/.run}
trap '"$here/ce/down.sh"; "$here/keycloak/down.sh"' EXIT
"$here/keycloak/up.sh" && "$here/ce/up.sh" || exit 2
cd "$here" && python3 -m unittest -v "${@:-discover}" 2>&1 | tee "$BB_STATE/last-run.txt"
exit "${PIPESTATUS[0]}"
