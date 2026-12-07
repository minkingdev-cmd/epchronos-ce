#!/usr/bin/env bash
# Start the disposable Keycloak (epchronos-ce-kc-t1, 127.0.0.1:18190) and import the test realm.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
state=${BB_STATE:-$here/../.run}
mkdir -p "$state" && chmod 700 "$state"
IMG=${KC_IMAGE:-quay.io/keycloak/keycloak:26.8.2}
NAME=epchronos-ce-kc-t1
sudo -n docker image inspect "$IMG" >/dev/null   # local images only, never pulls
[ -f "$state/secrets.json" ] || python3 -c '
import json,secrets,sys
open(sys.argv[1],"w").write(json.dumps({"user_password":secrets.token_urlsafe(18),"kc_admin_password":secrets.token_urlsafe(18)}))' "$state/secrets.json"
chmod 600 "$state/secrets.json"
python3 -c '
import json,sys
realm=json.load(open(sys.argv[1])); s=json.load(open(sys.argv[2]+"/secrets.json"))
for u in realm["users"]: u["credentials"]=[{"type":"password","value":s["user_password"],"temporary":False}]
json.dump(realm,open(sys.argv[2]+"/realm.rendered.json","w"))' "$here/realm.json" "$state"
chmod 644 "$state/realm.rendered.json"   # the container user must read it; contains throwaway passwords
adminpw=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["kc_admin_password"])' "$state/secrets.json")
sudo -n docker rm -f $NAME >/dev/null 2>&1 || true
sudo -n docker run -d --name $NAME -p 127.0.0.1:18190:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e "KC_BOOTSTRAP_ADMIN_PASSWORD=$adminpw" \
  -v "$state/realm.rendered.json:/opt/keycloak/data/import/realm.json:ro" \
  "$IMG" start-dev --import-realm >/dev/null
for _ in $(seq 150); do
  curl -sf http://127.0.0.1:18190/realms/epchronos-test/.well-known/openid-configuration >/dev/null && { echo "keycloak ready"; exit 0; }
  sleep 2
done
echo "keycloak not ready" >&2
sudo -n docker logs --tail 30 $NAME >&2
exit 1
