#!/usr/bin/env bash
# End-to-end and security regression of the MCP read-only file access, with REAL processes (VEZHA-25 A7).
#
#   scripts/mcp-e2e.sh [all|build|up|test|down]        (default: all)
#
# `all` builds the backend and the agent, starts a throwaway stack, runs the suite, collects the logs,
# tears everything down and removes what it made, in one command. It exits non-zero when ANY test fails,
# when the planted-secret scan finds the secret anywhere it must not be, or when something could not be
# started. `build`, `up`, `test` and `down` are the same steps one at a time (a development loop: `up`
# once, `test` as often as you like against a stack whose users, cluster and agents `test` creates itself
# each time, `down` at the end; if `test` is run twice on one `up`, run `down` and `up` in between, the
# agents are enrolled once per stack).
#
# What it starts (every name starts with E2E_PREFIX, default `vezha-mcp-e2e`; nothing else is touched):
#   -net            a Docker network; nothing is published on the host
#   -pg -redis -nats -kc      Postgres, Redis, NATS (JetStream), Keycloak (the realm of docker/keycloak)
#   -api            business-api, MCP ON (MCP_ENABLED=1), the agent gRPC embedded on 5002
#   -api-off        business-api on the same database, MCP_ENABLED UNSET (the kill switch)
#   -enroll         the enrolment service (the agent's join)
#   -ingress        a SECOND node for the agent gRPC: an agent on it is reached from -api over NATS (the relay)
#   -agent-main     a real agent, [mcp_fs] roots /srv/mcp, on -api's gRPC
#   -agent-narrow   a real agent whose host policy is only /srv/mcp/pub
#   -agent-nocap    a real agent WITHOUT [mcp_fs] (the capability is absent)
#   -agent-live     a real agent whose agent.toml the suite edits while it runs
#   -agent-relay    a real agent on -ingress (another node)
#   -psql -runner   a Postgres client (reads the audit table) and the container that runs the suite
# The runner talks to the Docker socket (pause, exec, logs of the containers above ONLY: the client
# refuses any other name), so the host needs a Docker whose socket is /var/run/docker.sock (Docker
# Desktop's included). The runner reaches the stack by container name.
#
# Environment (all optional):
#   E2E_PREFIX            name prefix of every container, network and image          (vezha-mcp-e2e)
#   E2E_RUST_IMAGE        image that builds the backend and the agent (Rust >= 1.100, glibc) and that
#                         the backend and the agents run in                          (rust:1.100)
#   E2E_CARGO_VOLUME      an existing Docker volume to use as CARGO_HOME (the crate cache); none = cold
#   E2E_TARGET_VOLUME     an existing Docker volume for the cargo target directory; none = inside the container
#   E2E_TARGET_SUBDIR     directory inside that volume                               (<prefix>)
#   E2E_CARGO_OFFLINE=1   build with CARGO_NET_OFFLINE (needs a warm E2E_CARGO_VOLUME)
#   E2E_PROFILE           debug (default) or release
#   E2E_SKIP_BUILD=1      use the image <prefix>-bin:1 that an earlier `build` left
#   E2E_KEEP=1            do not tear down at the end (then run `down` yourself)
#   E2E_OUT               directory for the logs and results (a new temporary one by default; kept on a
#                         failure, removed on success unless E2E_KEEP_OUT=1)
#   E2E_PLANT             a planted failure, for the suite's self-test (see below)
#   E2E_ONLY              a regular expression: run only the test groups whose name matches
#
# Planted failures (E2E_PLANT=<name>): the build applies a one-line mutation to a COPY of the source
# inside the build container (the repository is never touched) and the suite must go red:
#   deny       the agent's deny-list says nothing is denied          -> the deny-list group
#   tokenlog   the backend logs the credential it accepted           -> the planted-secret scan
#   slotleak   the per-server slot is never given back               -> the hang-up group
#   hangup     the call runs in the handler, not in a task of its own -> the hang-up group
#
# Exit codes: 0 green; 1 a test or the scan failed; 2 the stack could not be built or started.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
P=${E2E_PREFIX:-vezha-mcp-e2e}
NET=$P-net
IMAGE=$P-bin:1
RUST_IMAGE=${E2E_RUST_IMAGE:-rust:1.100}
PROFILE=${E2E_PROFILE:-debug}
PLANT=${E2E_PLANT:-}
SOCKET=/var/run/docker.sock
# Git Bash on Windows rewrites /paths in arguments; harmless elsewhere
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

phase=${1:-all}
case "$phase" in all | build | up | test | down) ;; *) echo "usage: $0 [all|build|up|test|down]" >&2; exit 2 ;; esac

log() { printf '[mcp-e2e %s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 2; }
now() { date +%s; }
rand() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }

command -v docker >/dev/null || die "docker is not installed"
docker info >/dev/null 2>&1 || die "the Docker engine does not answer"

if [ -n "${E2E_OUT:-}" ]; then OUT=$E2E_OUT; else OUT=${TMPDIR:-/tmp}/$P-out; fi

all_names() { docker ps -a --format '{{.Names}}' | grep -E "^${P}-" || true; }

# ---- teardown ----------------------------------------------------------------------------------
down() {
  local n
  log "tearing down the containers, the network and the image of '$P'"
  # one stop for all of them (they stop in parallel)
  # shellcheck disable=SC2046
  [ -z "$(all_names)" ] || docker stop -t 2 $(all_names) >/dev/null 2>&1 || true
  for n in $(all_names); do docker rm "$n" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  if [ "${E2E_KEEP_IMAGE:-0}" != 1 ] && [ "${E2E_SKIP_BUILD:-0}" != 1 ]; then docker rmi "$IMAGE" >/dev/null 2>&1 || true; fi
  local left
  left=$(all_names)
  [ -z "$left" ] || log "WARNING: containers left behind: $left"
}

# ---- build -------------------------------------------------------------------------------------
plant_source() {
  local file marker
  case "$PLANT" in
    '') return 0 ;;
    deny)
      file=agent/src/mcp/deny.rs; marker='E2E_PLANT_DENY'
      docker exec "$P-build" sed -i '/^pub fn denied(components/a\    if true { return false; } // E2E_PLANT_DENY' "/w/$file" ;;
    tokenlog)
      file=rust-backend/crates/vezha-backend/src/mcp/protocol.rs; marker='E2E_PLANT_TOKENLOG'
      docker exec "$P-build" sed -i '/let plain = bearer.ok_or_else(|| Denial::InvalidToken.into_api_error())?;/a\    tracing::info!("mcp credential accepted: {}", plain); // E2E_PLANT_TOKENLOG' "/w/$file" ;;
    slotleak)
      file=rust-backend/crates/vezha-backend/src/mcp/limits.rs; marker='E2E_PLANT_SLOTLEAK'
      docker exec "$P-build" sed -i '/^impl Drop for ReadSlot {/,/fn drop/{/fn drop/a\        if true { return; } // E2E_PLANT_SLOTLEAK
}' "/w/$file" ;;
    hangup)
      file=rust-backend/crates/vezha-backend/src/mcp/tools/mod.rs; marker='E2E_PLANT_HANGUP'
      # the work of the call moves from a spawned task (which a hung-up client cannot cancel) into the handler's own future
      docker exec "$P-build" perl -0pi -e 's/let task = tokio::spawn\(async move \{(.*?)\n    \}\);\n    match task\.await \{/let task = async move { \/\/ E2E_PLANT_HANGUP\n        Ok::<Result<ToolReply, Failure>, tokio::task::JoinError>((async move {$1\n    }).await) };\n    match task.await {/s' "/w/$file" ;;
    *) die "unknown E2E_PLANT '$PLANT' (deny, tokenlog, slotleak, hangup)" ;;
  esac
  docker exec "$P-build" grep -q "$marker" "/w/$file" || die "the planted failure '$PLANT' did not apply to $file"
  log "planted failure '$PLANT' applied to a copy of $file"
}

build() {
  local t0; t0=$(now)
  docker image inspect "$IMAGE" >/dev/null 2>&1 && [ "${E2E_SKIP_BUILD:-0}" = 1 ] && { log "build skipped: using $IMAGE"; return 0; }
  log "building the backend and the agent ($PROFILE) in $RUST_IMAGE"
  local vols=() env=()
  [ -z "${E2E_CARGO_VOLUME:-}" ] || vols+=(-v "$E2E_CARGO_VOLUME:/cargo-home")
  [ -z "${E2E_TARGET_VOLUME:-}" ] || vols+=(-v "$E2E_TARGET_VOLUME:/target")
  env+=(-e CARGO_HOME=/cargo-home)
  [ -z "${E2E_CARGO_VOLUME:-}" ] && env=(-e CARGO_HOME=/usr/local/cargo)
  docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
  docker run -d --name "$P-build" --network "$NET" "${vols[@]}" "${env[@]}" "$RUST_IMAGE" sleep infinity >/dev/null
  docker exec "$P-build" mkdir -p /w
  # the working tree as it is now (tracked and new files, uncommitted edits included), no frontend
  (cd "$ROOT" && git ls-files -z --cached --others --exclude-standard -- . ':!frontend' | tar --null -T - -cf -) | docker cp - "$P-build:/w"
  plant_source
  local sub=${E2E_TARGET_SUBDIR:-$P} target offline='' rel=''
  [ -n "${E2E_TARGET_VOLUME:-}" ] && target=/target/$sub || target=/build-target
  [ "${E2E_CARGO_OFFLINE:-0}" = 1 ] && offline='export CARGO_NET_OFFLINE=true'
  [ "$PROFILE" = release ] && rel=--release
  docker exec -i "$P-build" bash -s <<EOF
set -euo pipefail
export PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
$offline
INC=\$(find "\${CARGO_HOME:-/usr/local/cargo}/registry/src" -path '*protoc-bin-vendored-linux-x86_64-*/include' -type d 2>/dev/null | head -1 || true)
if [ -z "\$INC" ]; then
  apt-get update -qq >/dev/null && apt-get install -y -qq protobuf-compiler libprotobuf-dev >/dev/null
  INC=/usr/include
fi
export PROTOC_INCLUDE="\$INC"
cd /w/rust-backend && CARGO_TARGET_DIR=$target/be cargo build --locked $rel -p vezha-backend 2>&1 | tail -3
cd /w/agent && CARGO_TARGET_DIR=$target/ag cargo build --locked $rel 2>&1 | tail -3
cp $target/be/$PROFILE/vezha-backend /usr/local/bin/vezha-backend
cp $target/ag/$PROFILE/vezha-agent /usr/local/bin/vezha-agent
EOF
  docker commit "$P-build" "$IMAGE" >/dev/null
  docker stop -t 2 "$P-build" >/dev/null; docker rm "$P-build" >/dev/null
  log "build done in $(( $(now) - t0 )) s"
}

# ---- the stack ---------------------------------------------------------------------------------
wait_for() { # what, shell test run in a throwaway container on the network, seconds (before the runner exists)
  local what=$1 cmd=$2 secs=${3:-90} i
  for i in $(seq 1 "$secs"); do
    if docker run --rm --network "$NET" alpine:3 sh -c "$cmd" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  die "$what did not come up within $secs s"
}

wait_http() { # what, url, seconds: polled from the runner (node), once a second
  local what=$1 url=$2 secs=${3:-90}
  docker exec "$P-runner" node -e "
    const end = Date.now() + $secs * 1000;
    (async () => { for (;;) { try { const r = await fetch('$url'); if (r.ok) return; } catch {} if (Date.now() > end) process.exit(1); await new Promise(r => setTimeout(r, 1000)); } })();" \
    || die "$what did not come up within $secs s"
}

backend() { # name, extra docker args..., then -e vars
  local name=$1; shift
  docker run -d --name "$P-$name" --network "$NET" \
    -e "ConnectionStrings__BusinessDb=Host=$P-pg;Port=5432;Database=postgres;Username=postgres" \
    -e "REDIS_CONNECTION=$P-redis:6379" -e "NATS_URL=nats://$P-nats:4222" \
    -e "OIDC_ISSUER_URL=http://$P-kc:8180/realms/vezha" -e OIDC_CLIENT_ID=vezha-api \
    -e KEYCLOAK_ADMIN="$KC_USER" -e KEYCLOAK_ADMIN_PASSWORD="$KC_PASS" \
    -e "NATS_MESSAGE_KEY=$NATS_KEY" -e NATS_REQUIRE_SIGNED=true \
    -e "RUST_LOG=info,vezha_backend=debug,vezha_backend::mcp=trace" -e NO_COLOR=1 \
    "$@" "$IMAGE" /usr/local/bin/vezha-backend >/dev/null
}

agent() { # name, ingress port
  local name=$1
  docker run -d --name "$P-agent-$name" --hostname "a7-$name" --network "$NET" -e NO_COLOR=1 "$IMAGE" \
    sh -c 'until [ -e /run/e2e-ready ]; do sleep 0.3; done; exec /usr/local/bin/vezha-agent -v run' >/dev/null
  tar -C "$ROOT/tests/e2e/mcp-fs/fixtures" -cf - make-fixtures.sh | docker cp - "$P-agent-$name:/"
  docker exec -e "E2E_SECRET_CONTENT=$SECRET_CONTENT" -e "E2E_SECRET_NAME=$SECRET_NAME" "$P-agent-$name" sh /make-fixtures.sh
}

up() {
  local t0; t0=$(now)
  docker image inspect "$IMAGE" >/dev/null 2>&1 || die "no image $IMAGE: run '$0 build' first"
  mkdir -p "$OUT"
  KC_USER=e2e-admin; KC_PASS=$(rand 12)Aa1; NATS_KEY=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
  SECRET_CONTENT=VZSECRET-CONTENT-$(rand 8); SECRET_NAME=VZSECRET-NAME-$(rand 8)
  docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null

  log "infrastructure: Postgres, Redis, NATS, Keycloak"
  PG_NETWORK=$NET PG_CONTAINER=$P-pg bash "$ROOT/scripts/ci/start-postgres.sh" -c max_connections=200 >/dev/null
  docker run -d --rm --tmpfs /data --name "$P-redis" --network "$NET" redis:7-alpine >/dev/null
  docker run -d --rm --tmpfs /data --name "$P-nats" --network "$NET" nats:2-alpine --jetstream --store_dir /data -m 8222 >/dev/null
  docker create --name "$P-kc" --network "$NET" -e KC_BOOTSTRAP_ADMIN_USERNAME="$KC_USER" -e KC_BOOTSTRAP_ADMIN_PASSWORD="$KC_PASS" \
    -e "KC_HOSTNAME=http://$P-kc:8180" quay.io/keycloak/keycloak:26.1 start-dev --http-port=8180 --import-realm >/dev/null
  tar -C "$ROOT/docker/keycloak" --transform 's,^vezha-realm.json,import/vezha-realm.json,' -cf - vezha-realm.json | docker cp - "$P-kc:/opt/keycloak/data"
  docker start "$P-kc" >/dev/null
  docker run -d --name "$P-psql" --network "$NET" -e PGHOST="$P-pg" -e PGUSER=postgres postgres:17-alpine sleep infinity >/dev/null
  wait_for "Postgres" "nc -z $P-pg 5432" 60

  log "the backend: api (MCP on), api-off (MCP unset), enrolment, a second ingress node"
  backend api -e MODE=business-api -e PORT=8080 -e INSECURE_DEV_COOKIES=1 -e MCP_ENABLED=1 -e MCP_TOOL_TIMEOUT_SECS=5
  backend api-off -e MODE=business-api -e PORT=8080 -e INSECURE_DEV_COOKIES=1 -e VEZHA_GRPC_PORT=5012
  backend enroll -e MODE=enrollment -e PORT=5001
  backend ingress -e MODE=ingress -e PORT=5003 -e VEZHA_GRPC_PORT=5003

  log "five agents (not yet enrolled)"
  local a
  for a in main narrow nocap live relay; do agent "$a"; done

  log "the runner"
  docker run -d --name "$P-runner" --network "$NET" -v "$SOCKET:/var/run/docker.sock" \
    -e "E2E_PREFIX=$P" -e "E2E_KC_URL=http://$P-kc:8180" -e "E2E_API_URL=http://$P-api:8080" -e "E2E_API_OFF_URL=http://$P-api-off:8080" \
    -e "E2E_NATS_HOST=$P-nats" -e "E2E_KC_ADMIN=$KC_USER" -e "E2E_KC_ADMIN_PASSWORD=$KC_PASS" \
    -e "E2E_SECRET_CONTENT=$SECRET_CONTENT" -e "E2E_SECRET_NAME=$SECRET_NAME" -e E2E_OUT_DIR=/work/out \
    -e "E2E_PLANT=$PLANT" -e "E2E_ONLY=${E2E_ONLY:-}" -e E2E_PROFILE="$PROFILE" \
    node:24 sleep infinity >/dev/null
  docker exec "$P-runner" mkdir -p /work
  tar -C "$ROOT/tests/e2e/mcp-fs" --exclude=node_modules --exclude=out -cf - . | docker cp - "$P-runner:/work"
  # the registry is the one thing from outside the stack: retry it, a flaky network must not look like a failed suite
  docker exec "$P-runner" sh -c 'mkdir -p /work/out && cd /work && for i in 1 2 3 4 5; do timeout 150 npm ci --no-audit --no-fund --loglevel=error --fetch-retries=5 --fetch-retry-mintimeout=3000 && exit 0; sleep 15; done; exit 1' \
    || die "npm ci failed in the runner (is the npm registry reachable?)"

  wait_http "Keycloak" "http://$P-kc:8180/realms/vezha/.well-known/openid-configuration" 120
  wait_http "business-api" "http://$P-api:8080/api/auth/oidc-config" 60
  wait_http "business-api (MCP unset)" "http://$P-api-off:8080/api/auth/oidc-config" 60
  log "the stack is up in $(( $(now) - t0 )) s"
}

# ---- the suite ---------------------------------------------------------------------------------
collect() {
  mkdir -p "$OUT"
  local n
  for n in $(all_names); do
    case "$n" in "$P-runner" | "$P-build") continue ;; esac
    docker logs "$n" > "$OUT/${n#"$P"-}.log" 2>&1 || true
  done
  docker cp "$P-runner:/work/out/." "$OUT/" >/dev/null 2>&1 || true
}

run_tests() {
  local t0 rc=0; t0=$(now)
  docker ps --format '{{.Names}}' | grep -qx "$P-runner" || die "no stack: run '$0 up' first"
  log "running the suite"
  # the sources again (a development loop edits them between two runs); node_modules stays
  tar -C "$ROOT/tests/e2e/mcp-fs" --exclude=node_modules --exclude=out -cf - . | docker cp - "$P-runner:/work"
  docker exec "$P-runner" sh -c 'cd /work && node --test --test-concurrency=1 --test-reporter=spec --test-reporter-destination=stdout --test-reporter=junit --test-reporter-destination=/work/out/junit.xml tests/main.test.mjs' || rc=$?
  collect
  log "the suite took $(( $(now) - t0 )) s, exit $rc; results in $OUT"
  return "$rc"
}

# ---- main --------------------------------------------------------------------------------------
T_ALL=$(now)
rc=0
trap 'rc=$?; if [ "$phase" = all ] && [ "${E2E_KEEP:-0}" != 1 ]; then down; fi; log "total ${SECONDS} s (exit $rc)"; exit $rc' EXIT
case "$phase" in
  build) build ;;
  up) build; up ;;
  test) run_tests || rc=1 ;;
  down) down ;;
  all)
    build
    up
    run_tests || rc=1
    ;;
esac
if [ "$phase" = all ] && [ "$rc" = 0 ] && [ "${E2E_KEEP_OUT:-0}" != 1 ]; then
  for f in "$OUT"/*; do [ -f "$f" ] && rm -f "$f"; done
  rmdir "$OUT" 2>/dev/null || true
fi
exit "$rc"
