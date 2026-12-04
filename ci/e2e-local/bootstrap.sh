#!/usr/bin/env bash
# Seed the running stack through its own interfaces (nothing touches a database):
#   1. a Keycloak user with the realm role platform-admin (what the licence routes need), made with
#      Keycloak's admin REST API like tests/e2e/fixtures/stack.ts does; the realm file is not edited;
#   2. a cluster, and one single-use join code per agent (5 Linux hosts + 1 for the native Windows
#      agent), through the product's API with a Bearer token (no cookie, so no CSRF header).
# The codes go to $E2E_STATE_DIR/agents.env (compose) and $E2E_STATE_DIR/win-otp. Re-running is safe:
# the user is reused, and the codes are minted again only when agents.env is missing.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[ -f "$E2E_STATE_DIR/agents.env" ] && { log "agents.env exists: bootstrap already done"; exit 0; }
set -a; . "$E2E_STATE_DIR/stack.env"; set +a

# all calls run inside the stack's network from the tools image (curl + jq), so the host needs neither
run_inner() {
  docker run --rm --network e2e-net --memory 64m \
    -e KC_ADMIN="$E2E_KC_ADMIN" -e KC_ADMIN_PASSWORD="$E2E_KC_ADMIN_PASSWORD" \
    -e USER_NAME="$E2E_USER_NAME" -e USER_PASSWORD="$E2E_USER_PASSWORD" \
    "$E2E_PREFIX-tools:local" sh -c "$1"
}

INNER='
set -eu
KC=http://keycloak:8080
API=http://business-api:8080
tok=$(curl -sf -d grant_type=password -d client_id=admin-cli -d "username=$KC_ADMIN" --data-urlencode "password=$KC_ADMIN_PASSWORD" \
  $KC/realms/master/protocol/openid-connect/token | jq -r .access_token)
auth="Authorization: Bearer $tok"
exists=$(curl -sf -H "$auth" "$KC/admin/realms/vezha/users?username=$USER_NAME&exact=true" | jq length)
if [ "$exists" = 0 ]; then
  jq -n --arg u "$USER_NAME" --arg p "$USER_PASSWORD" \
    "{username:\$u,email:(\$u+\"@example.test\"),firstName:\"E2E\",lastName:\"Admin\",enabled:true,emailVerified:true,requiredActions:[],credentials:[{type:\"password\",value:\$p,temporary:false}]}" \
    | curl -sf -X POST -H "$auth" -H "Content-Type: application/json" -d @- "$KC/admin/realms/vezha/users" >/dev/null
fi
uid=$(curl -sf -H "$auth" "$KC/admin/realms/vezha/users?username=$USER_NAME&exact=true" | jq -r ".[0].id")
role=$(curl -sf -H "$auth" "$KC/admin/realms/vezha/roles/platform-admin")
echo "[$role]" | curl -sf -X POST -H "$auth" -H "Content-Type: application/json" -d @- "$KC/admin/realms/vezha/users/$uid/role-mappings/realm" >/dev/null
# the user token (password grant of the public client vezha-api) and the API calls
ut=$(curl -sf -d grant_type=password -d client_id=vezha-api -d "username=$USER_NAME" --data-urlencode "password=$USER_PASSWORD" -d scope=openid \
  $KC/realms/vezha/protocol/openid-connect/token | jq -r .access_token)
uauth="Authorization: Bearer $ut"
me=$(curl -s -o /dev/null -w "%{http_code}" -H "$uauth" $API/api/auth/me)
echo "me=$me" >&2
cid=$(curl -sf -X POST -H "$uauth" -H "Content-Type: application/json" -d "{\"name\":\"e2e-local\"}" $API/api/clusters | jq -r .id)
echo "CLUSTER_ID=$cid"
for i in 1 2 3 4 5 6; do
  otp=$(curl -sf -X POST -H "$uauth" -H "Content-Type: application/json" -d "{}" "$API/api/clusters/$cid/servers/generate-otp" | jq -r .otp)
  echo "OTP_$i=$otp"
done
'
out="$(run_inner "$INNER")" || die "bootstrap failed (run again after reading the output above)"
(
  umask 077
  {
    echo "E2E_CLUSTER_ID=$(echo "$out" | sed -n 's/^CLUSTER_ID=//p')"
    for i in 1 2 3 4 5; do echo "E2E_OTP_$i=$(echo "$out" | sed -n "s/^OTP_$i=//p")"; done
  } > "$E2E_STATE_DIR/agents.env"
  echo "$out" | sed -n 's/^OTP_6=//p' > "$E2E_STATE_DIR/win-otp"
  echo "$out" | sed -n 's/^CLUSTER_ID=//p' > "$E2E_STATE_DIR/cluster-id"
)
log "bootstrap done: cluster $(cat "$E2E_STATE_DIR/cluster-id"), 6 join codes (valid 10 minutes!)"
