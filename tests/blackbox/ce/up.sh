#!/usr/bin/env bash
# Start CE on 127.0.0.1:18191. On first run: bootstrap + provision (see provision.py), then normal start.
# Requires Keycloak (keycloak/up.sh) to be running: the OIDC directory resolves the issuer at startup.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
state=${BB_STATE:-$here/../.run}
BIN=${CE_BIN:-$here/../../../target/debug/stalwart}
[ -x "$BIN" ] || { echo "CE binary not found: $BIN" >&2; exit 2; }
w=$state/ce; mkdir -p "$w"; chmod 700 "$w"
cfg=$w/config.json
[ -f "$w/admin_password" ] || python3 -c 'import secrets;print(secrets.token_urlsafe(18))' > "$w/admin_password"
[ -f "$w/reminder_secret" ] || python3 -c 'import secrets;print(secrets.token_hex(24))' > "$w/reminder_secret"
chmod 600 "$w/admin_password" "$w/reminder_secret"

start() {  # start <extra env...>; writes $w/pid
  env STALWART_RECOVERY_ADMIN="admin:$(cat "$w/admin_password")" STALWART_HOSTNAME=localhost \
      EPCHRONOS_REMINDER_URL=http://127.0.0.1:18192/hook EPCHRONOS_REMINDER_ALLOW_INTERNAL=true EPCHRONOS_REMINDER_SECRET="$(cat "$w/reminder_secret")" \
      "$@" "$BIN" -c "$cfg" >>"$w/stdout.log" 2>&1 &
  echo $! > "$w/pid"
  for _ in $(seq 120); do
    kill -0 "$(cat "$w/pid")" 2>/dev/null || { echo "CE exited early; see $w/stdout.log" >&2; tail -20 "$w/stdout.log" >&2; exit 1; }
    curl -s -o /dev/null http://127.0.0.1:18191/.well-known/jmap && return 0
    sleep 1
  done
  echo "CE not ready" >&2; exit 1
}
stop() { "$here/down.sh"; }

if [ ! -f "$cfg" ]; then
  start STALWART_RECOVERY_MODE_BIND=127.0.0.1 STALWART_RECOVERY_MODE_PORT=18191   # no config file => bootstrap mode
  python3 "$here/provision.py" bootstrap
  stop
  start STALWART_RECOVERY_MODE=1 STALWART_RECOVERY_MODE_BIND=127.0.0.1 STALWART_RECOVERY_MODE_PORT=18191
  python3 "$here/provision.py" configure
  stop
fi
start
echo "CE ready (pid $(cat "$w/pid"))"
