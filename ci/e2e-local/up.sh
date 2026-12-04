#!/usr/bin/env bash
# Bring the local E2E stack up.
#
#   ci/e2e-local/up.sh [--with-keys] [--no-agents]
#
# Phase 1: generate $E2E_STATE_DIR/stack.env (random credentials, once), start Postgres, TimescaleDB,
#          Redis, NATS, MinIO, Keycloak and the seven backend MODEs, wait until they are healthy.
# Phase 2: bootstrap.sh: a platform-admin test user in Keycloak, a cluster, one join code per agent.
# Phase 3: start the five Linux agent hosts (they join with their code) unless --no-agents.
#
# --with-keys sets VEZHA_SECRET_KEYS_FILE for the backend (a generated key ring). WITHOUT it the
# notification-channel routes answer 503 with the "no secret keys" notice: that is the first thing to
# check, so the default is without. Re-run `up.sh --with-keys` to switch: only the backend containers
# are recreated, the databases (tmpfs) and the agents stay.
#
# Prerequisite: images built by build.sh (e2e-backend, e2e-agent, e2e-snmpd, e2e-tools).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

WITH_KEYS=0; AGENTS=1
for a in "$@"; do
  case "$a" in
    --with-keys) WITH_KEYS=1 ;;
    --no-agents) AGENTS=0 ;;
    *) die "unknown option $a" ;;
  esac
done

for img in "$E2E_PREFIX-backend:local" "$E2E_PREFIX-agent:local" "$E2E_PREFIX-snmpd:local" "$E2E_PREFIX-tools:local"; do
  docker image inspect "$img" >/dev/null 2>&1 || die "image $img is missing: run build.sh first"
done

rand() { head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "${1:-24}"; }

# a free /24 for the stack's network (the SNMP source needs a literal IP, so the subnet is fixed)
pick_subnet() {
  local used candidate
  used="$(docker network ls -q | xargs -r docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null || true)"
  for third in 77 78 79 80 81; do
    candidate="10.${third}.77.0/24"
    echo "$used" | grep -q "10\.${third}\.77\." || { echo "$candidate"; return; }
  done
  die "no free 10.7x.77.0/24 subnet"
}

if [ ! -f "$E2E_STATE_DIR/stack.env" ]; then
  log "generating $E2E_STATE_DIR/stack.env (random credentials)"
  subnet="$(pick_subnet)"; base="${subnet%.0/24}"
  (
    umask 077
    {
      echo "E2E_PG_PASSWORD=$(rand 24)"
      echo "E2E_S3_ACCESS_KEY=e2e$(rand 8)"
      echo "E2E_S3_SECRET_KEY=$(rand 28)"
      echo "E2E_KC_ADMIN=e2e-kc-admin"
      echo "E2E_KC_ADMIN_PASSWORD=$(rand 24)"
      echo "E2E_USER_NAME=e2e-admin"
      echo "E2E_USER_PASSWORD=$(rand 20)Aa1"
      echo "E2E_API_PORT=$API_PORT"
      echo "E2E_KC_PORT=$KC_PORT"
      echo "E2E_ENROLL_PORT=$ENROLL_PORT"
      echo "E2E_INGRESS_PORT=$INGRESS_PORT"
      echo "E2E_SUBNET=$subnet"
      echo "E2E_SNMP_IP=${base}.50"
      echo "E2E_KEYS_FILE_PATH=$STATE/secret-keys"
      echo "E2E_SECRET_KEYS_FILE_ENV="
      echo "E2E_NOTIFY_PRIVATE="
      echo "E2E_RUST_LOG=info"
    } > "$E2E_STATE_DIR/stack.env"
    # the key ring of the notification-channel cipher: <key id>:<base64 of 32 random bytes>
    echo "e2ekey1:$(head -c 32 /dev/urandom | base64)" > "$E2E_STATE_DIR/secret-keys"
  )
fi

set_env() {  # key value: rewrite one line of stack.env
  local tmp="$E2E_STATE_DIR/stack.env.tmp"
  grep -v "^$1=" "$E2E_STATE_DIR/stack.env" > "$tmp" || true
  echo "$1=$2" >> "$tmp"
  mv "$tmp" "$E2E_STATE_DIR/stack.env"
}
if [ "$WITH_KEYS" = 1 ]; then set_env E2E_SECRET_KEYS_FILE_ENV /run/secrets/e2e-secret-keys; else set_env E2E_SECRET_KEYS_FILE_ENV ""; fi

require_free_memory 18
log "starting infrastructure and the backend MODEs"
c up -d --remove-orphans
log "waiting for business-api to be healthy (the schema is applied at its first start)"
for i in $(seq 1 120); do
  st="$(docker inspect -f '{{.State.Health.Status}}' e2e-business-api 2>/dev/null || echo none)"
  [ "$st" = healthy ] && break
  sleep 5
done
[ "$st" = healthy ] || { docker logs --tail 40 e2e-business-api 2>&1 | tail -40; die "business-api is not healthy after 10 minutes"; }

log "bootstrap: test user, cluster, join codes"
bash "$E2E_DIR/bootstrap.sh"

if [ "$AGENTS" = 1 ]; then
  # One code per agent, minted right before it joins (a cluster holds one outstanding code).
  # An agent container that already holds its enrolment is only STARTED (docker start): recreating it
  # (compose does that whenever its environment changes) would lose /etc/vezha, so the compose
  # environment of an agent must never be re-applied after its join. A recreated container of a
  # server that is already known to the cluster RECONNECTS (a reconnect code) instead of joining anew.
  cid="$(cat "$E2E_STATE_DIR/cluster-id")"
  servers_json="$(bash "$E2E_DIR/api.sh" GET "/api/clusters/$cid/servers" | head -1)"
  n=0
  for svc in agent-web01 agent-docker01 agent-stats01 agent-log01 agent-snmp01; do
    n=$((n + 1))
    name="e2e-$svc"; host="e2e-${svc#agent-}"
    if docker ps -a --format '{{.Names}}' | grep -qx "$name" && docker cp "$name:/etc/vezha/agent.toml" - >/dev/null 2>&1; then
      log "$svc is enrolled: docker start"
      docker start "$name" >/dev/null
      continue
    fi
    sid="$(echo "$servers_json" | sed -n "s/.*\"id\":\"\([^\"]*\)\",\"clusterId\":\"[^\"]*\",\"name\":\"$host\".*/\1/p")"
    if [ -n "$sid" ]; then
      log "joining $svc as the known server $sid (reconnect code)"
      body="$(bash "$E2E_DIR/api.sh" POST "/api/clusters/$cid/servers/$sid/reconnect-otp" '{}')"
      export "E2E_RECONNECT_ID=$sid"
    else
      log "joining $svc (new server)"
      body="$(bash "$E2E_DIR/api.sh" POST "/api/clusters/$cid/servers/generate-otp" '{}')"
      export "E2E_RECONNECT_ID="
    fi
    otp="$(echo "$body" | sed -n 's/.*"otp":"\([^"]*\)".*/\1/p')"
    [ -n "$otp" ] || die "no code for $svc: $(echo "$body" | tail -2)"
    export "E2E_OTP_$n=$otp"
    c --profile agents up -d --no-deps --force-recreate "$svc"
    for i in $(seq 1 30); do
      docker logs "$name" 2>&1 | grep -q 'Config saved' && break
      [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || { docker logs --tail 10 "$name" 2>&1 | cut -c1-200; die "$svc exited during its join"; }
      sleep 2
    done
    unset "E2E_OTP_$n" E2E_RECONNECT_ID
  done
  # the throw-away app containers of the docker host (they share its network namespace)
  for app in app-nginx app-redis; do
    if [ "$(docker inspect -f '{{.State.Running}}' "e2e-$app" 2>/dev/null)" = true ]; then continue; fi
    c --profile agents up -d --no-deps --force-recreate "$app"
  done
fi
log "up. SPA: http://localhost:$API_PORT   Keycloak: http://localhost:$KC_PORT   (credentials: $E2E_STATE_DIR/stack.env)"
c ps --format 'table {{.Name}}\t{{.Status}}'
