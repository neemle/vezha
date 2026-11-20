#!/usr/bin/env bash
# Self-test of the database tier's capacity guard (VEZHA-238) against a REAL server with too few
# connections: the whole tier (`backend-tests.sh db`, 8 test threads, hundreds of tests creating
# databases at once) must fail FAST, with ONE refusal message, no "too many clients already", no leaked
# database and a single closing message from the gate.
#
#   test-db-capacity.sh [CAP]            (CAP = max_connections of the low server; default 20)
#
# The server is the pinned pg.lite of start-postgres.sh (the image is read from that file) started with
# `-c max_connections=CAP` on 127.0.0.1:${PG_CAP_PORT:-54331}, stopped on exit. Without Docker (or to use
# a server you started yourself) set VEZHA_LOWCAP_DATABASE_URL to the admin URL of a server whose
# max_connections is below 100; the script then starts and stops nothing. Needs bash, cargo (the pinned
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
check() { # check DESCRIPTION CONDITION-EXIT-CODE
  if [ "$2" -eq 0 ]; then echo "test-db-capacity: ok: $1"; else echo "test-db-capacity: FAIL: $1" >&2; fail=1; fi
}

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

check "the gate failed (exit $rc)" "$([ "$rc" -ne 0 ] && echo 0 || echo 1)"
check "it failed fast (${took} s, bound ${bound} s)" "$([ "$took" -le "$bound" ] && echo 0 || echo 1)"
distinct=$(grep -ohE 'the disposable Postgres allows only max_connections=.*section 2\.' "$log" | sort -u | wc -l)
check "exactly one distinct refusal message (${distinct})" "$([ "$distinct" -eq 1 ] && echo 0 || echo 1)"
check "the refusal names the server's cap (${cap})" "$(grep -qF "allows only max_connections=${cap}," "$log" && echo 0 || echo 1)"
# The refusal text quotes "sorry, too many clients already"; a REAL server error is `FATAL: sorry, ...`.
check "no real FATAL 'too many clients' error from the server" "$(grep -qE 'FATAL: +sorry, too many clients' "$log" && echo 1 || echo 0)"
check "no LEAKED DATABASE line" "$(grep -qF 'pg_test_harness: LEAKED DATABASE' "$log" && echo 1 || echo 0)"
closing=$(grep -c '^backend-tests: db: FAIL: the disposable Postgres has too few connections' "$log" || true)
check "the gate says its closing message once (${closing})" "$([ "$closing" -eq 1 ] && echo 0 || echo 1)"
check "no database name or password in the message (no 'postgres://')" "$(grep -F 'allows only max_connections=' "$log" | grep -qF 'postgres://' && echo 1 || echo 0)"
if command -v psql >/dev/null 2>&1; then
  left=$(psql "$url" -Atc "select count(*) from pg_database where datname like 'vezha\\_t\\_%' or datname like 'vezha\\_tpl\\_%'")
  check "no test database or template was created or left on the server (${left})" "$([ "$left" -eq 0 ] && echo 0 || echo 1)"
else
  echo "test-db-capacity: NOTICE: no psql; the leftover-database check is skipped"
fi

if [ "$fail" -ne 0 ]; then
  echo "test-db-capacity: FAILED; the tail of the gate log:" >&2
  tail -25 "$log" >&2
  exit 1
fi
echo "test-db-capacity: OK (max_connections=${cap}: one message, no leak, ${took} s)"
