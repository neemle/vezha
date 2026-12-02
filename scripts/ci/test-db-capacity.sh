#!/usr/bin/env bash
# Self-test of the database tier's capacity guard (VEZHA-238) against a REAL server with too few
# connections: the whole tier (`backend-tests.sh db`, 8 test threads, hundreds of tests creating
# databases at once) must fail FAST, with ONE refusal message, no bare "too many clients already", no leaked
# database and a single closing message from the gate.
#
#   test-db-capacity.sh [CAP]            (CAP = max_connections of the low server; default 20)
#
# The server is the pinned pg.lite of start-postgres.sh (the image is read from that file) started with
# `-c max_connections=CAP` on 127.0.0.1:${PG_CAP_PORT:-54331}, stopped on exit. Without Docker (or to use
# a server you started yourself) set VEZHA_LOWCAP_DATABASE_URL to the admin URL of a server whose
# max_connections is below 200; the script then starts and stops nothing. Needs bash, cargo (the pinned
# toolchain), psql (optional: without it the leftover-database check is skipped with a notice). Not part
# of the CI workflow (it needs a second Postgres); run it when the harness or the gate changes.
# Exit 0 when every check holds.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

cap=${1:-20}
case "$cap" in '' | *[!0-9]*) echo "usage: $0 [CAP]" >&2; exit 2 ;; esac
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
bound=${VEZHA_LOWCAP_MAX_SECONDS:-120}
log=$(mktemp)
container=""
cleanup() {
  [ -z "$container" ] || docker stop "$container" >/dev/null 2>&1 || true
  rm -f "$log"
}
trap cleanup EXIT

if [ -n "${VEZHA_LOWCAP_DATABASE_URL:-}" ]; then
  url=$VEZHA_LOWCAP_DATABASE_URL
else
  command -v docker >/dev/null 2>&1 || { echo "test-db-capacity: no docker; set VEZHA_LOWCAP_DATABASE_URL" >&2; exit 2; }
  image=$(sed -n "s/^IMAGE='\\(.*\\)'\$/\\1/p" scripts/ci/start-postgres.sh)
  [ -n "$image" ] || { echo "test-db-capacity: no IMAGE= line in scripts/ci/start-postgres.sh" >&2; exit 2; }
  port=${PG_CAP_PORT:-54331}
  container="vezha-ci-pgcap-$$"
  docker run -d --rm --name "$container" -p "127.0.0.1:${port}:5432" \
    -e POSTGRES_HOST_AUTH_METHOD=trust "$image" -c "max_connections=${cap}" >/dev/null
  url="postgres://postgres@127.0.0.1:${port}/postgres"
  bash scripts/ci/wait-for-tcp.sh 127.0.0.1 "$port" 60 --postgres
fi

fail=0
check() { # check DESCRIPTION COMMAND [ARGS...]: holds when the command succeeds
  local what=$1
  shift
  if "$@"; then echo "test-db-capacity: ok: ${what}"; else echo "test-db-capacity: FAIL: ${what}" >&2; fail=1; fi
}
not() { ! "$@"; }

# Compile first, so that the time bound measures the tier and not the build.
(cd rust-backend && cargo test -p vezha-backend --locked --no-run >/dev/null 2>&1) || {
  echo "test-db-capacity: the test build failed" >&2
  exit 1
}

started=$SECONDS
set +e
VEZHA_TEST_DATABASE_URL=$url bash scripts/ci/backend-tests.sh db >"$log" 2>&1
rc=$?
set -e
took=$((SECONDS - started))

message_with_a_url() { grep -F 'allows only max_connections=' "$log" | grep -qF 'postgres://'; }
distinct=$(grep -ohE 'the disposable Postgres allows only max_connections=.*section 2\.' "$log" | sort -u | wc -l)
closing=$(grep -c '^backend-tests: db: FAIL: the disposable Postgres has too few connections' "$log" || true)

check "the gate failed (exit ${rc})" test "$rc" -ne 0
check "it failed fast (${took} s, bound ${bound} s)" test "$took" -le "$bound"
check "exactly one distinct refusal message (${distinct})" test "$distinct" -eq 1
check "the refusal names the server's cap (${cap})" grep -qF "allows only max_connections=${cap}," "$log"
# The refusal text quotes "sorry, too many clients already"; a REAL server error is `FATAL: sorry, ...`. With a cap
# far below the need, a test can meet it on its first connection, before the check can run; it must then carry the
# harness's pointer ("has no free connection"), so a bare FATAL is the failure.
fatal=$(grep -cE 'FATAL: +sorry, too many clients' "$log" || true)
explained=$(grep -c 'the disposable Postgres has no free connection' "$log" || true)
check "every server FATAL 'too many clients' carries the capacity pointer (${fatal} FATAL, ${explained} explained)" test "$fatal" -le "$explained"
check "no LEAKED DATABASE line" not grep -qF 'pg_test_harness: LEAKED DATABASE' "$log"
check "the gate says its closing message once (${closing})" test "$closing" -eq 1
check "no connection URL (no 'postgres://') in the refusal" not message_with_a_url
if command -v psql >/dev/null 2>&1; then
  # Test databases only: a template of an earlier run at a higher cap may legitimately be on the server.
  left=$(psql "$url" -Atc "select count(*) from pg_database where datname ~ '^vezha_t_[0-9a-f]{32}\$'")
  check "no test database was created or left on the server (${left})" test "$left" -eq 0
else
  echo "test-db-capacity: NOTICE: no psql; the leftover-database check is skipped"
fi

if [ "$fail" -ne 0 ]; then
  echo "test-db-capacity: FAILED; the tail of the gate log:" >&2
  tail -25 "$log" >&2
  exit 1
fi
echo "test-db-capacity: OK (max_connections=${cap}: one message, no leak, ${took} s)"
