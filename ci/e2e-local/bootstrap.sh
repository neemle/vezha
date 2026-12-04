#!/usr/bin/env bash
# Seed the running stack through its own interfaces (nothing touches a database):
#   1. a Keycloak user with the realm role platform-admin (what the licence routes need), made with
#      Keycloak's admin REST API like tests/e2e/fixtures/stack.ts does; the realm file is not edited;
#   2. a cluster, through the product's API with a Bearer token (no cookie, so no CSRF header).
# The cluster id goes to $E2E_STATE_DIR/cluster-id and agents.env. Join codes are NOT minted here:
# a cluster holds ONE outstanding code (minting a new one replaces the old), so mint-otp.sh mints
# one right before each agent joins. Re-running is safe: the user and the cluster are reused.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[ -f "$E2E_STATE_DIR/cluster-id" ] && { log "cluster-id exists: bootstrap already done"; exit 0; }
set -a; . "$E2E_STATE_DIR/stack.env"; set +a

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
ut=$(curl -sf -d grant_type=password -d client_id=vezha-api -d "username=$USER_NAME" --data-urlencode "password=$USER_PASSWORD" -d scope=openid \
  $KC/realms/vezha/protocol/openid-connect/token | jq -r .access_token)
uauth="Authorization: Bearer $ut"
echo "me=$(curl -s -o /dev/null -w "%{http_code}" -H "$uauth" $API/api/auth/me)" >&2
cid=$(curl -sf -X POST -H "$uauth" -H "Content-Type: application/json" -d "{\"name\":\"e2e-local\"}" $API/api/clusters | jq -r .id)
echo "CLUSTER_ID=$cid"
'
out="$(docker run --rm --network e2e-net --memory 64m \
  -e KC_ADMIN="$E2E_KC_ADMIN" -e KC_ADMIN_PASSWORD="$E2E_KC_ADMIN_PASSWORD" \
  -e USER_NAME="$E2E_USER_NAME" -e USER_PASSWORD="$E2E_USER_PASSWORD" \
  "$E2E_PREFIX-tools:local" sh -c "$INNER")" || die "bootstrap failed (see the output above)"
cid="$(echo "$out" | sed -n 's/^CLUSTER_ID=//p')"
[ -n "$cid" ] || die "no cluster id in the bootstrap output"
echo "$cid" > "$E2E_STATE_DIR/cluster-id"
echo "E2E_CLUSTER_ID=$cid" > "$E2E_STATE_DIR/agents.env"
log "bootstrap done: cluster $cid"
