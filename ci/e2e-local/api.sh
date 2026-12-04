#!/usr/bin/env bash
# Call the running stack's API as the generated test user (Bearer token; no cookie, so no CSRF header).
#
#   ci/e2e-local/api.sh GET  /api/auth/me
#   ci/e2e-local/api.sh POST /api/clusters/<id>/servers/generate-otp '{}'
#   ci/e2e-local/api.sh -s POST ...      -s: print only the HTTP status
#
# Runs curl inside the stack's network from the tools image (curl + jq), so the host needs neither.
# `api.sh --token` prints nothing but refreshes nothing: a token is fetched per call (they live minutes).
# The output is the response body (and a final line `HTTP <status>`).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
set -a; . "$E2E_STATE_DIR/stack.env"; set +a

STATUS_ONLY=0
[ "${1:-}" = "-s" ] && { STATUS_ONLY=1; shift; }
METHOD="${1:?method}"; PATH_="${2:?path}"; BODY="${3:-}"

docker run --rm --network e2e-net --memory 64m \
  -e USER_NAME="$E2E_USER_NAME" -e USER_PASSWORD="$E2E_USER_PASSWORD" \
  -e METHOD="$METHOD" -e PATH_="$PATH_" -e BODY="$BODY" -e STATUS_ONLY="$STATUS_ONLY" \
  "$E2E_PREFIX-tools:local" sh -c '
set -eu
ut=$(curl -sf -d grant_type=password -d client_id=vezha-api -d "username=$USER_NAME" --data-urlencode "password=$USER_PASSWORD" -d scope=openid \
  http://keycloak:8080/realms/vezha/protocol/openid-connect/token | jq -r .access_token)
args="-s -o /tmp/body -w %{http_code} -X $METHOD -H \"Authorization: Bearer $ut\""
if [ -n "$BODY" ]; then code=$(curl -s -o /tmp/body -w "%{http_code}" -X "$METHOD" -H "Authorization: Bearer $ut" -H "Content-Type: application/json" -d "$BODY" "http://business-api:8080$PATH_");
else code=$(curl -s -o /tmp/body -w "%{http_code}" -X "$METHOD" -H "Authorization: Bearer $ut" "http://business-api:8080$PATH_"); fi
[ "$STATUS_ONLY" = 1 ] || { cat /tmp/body; echo; }
echo "HTTP $code"'
