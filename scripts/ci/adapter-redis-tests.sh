#!/usr/bin/env bash
# The tests of vezha-adapter-redis that need a REAL Redis server (VEZHA-36 O2): `rust-backend/crates/vezha-adapter-redis/tests/real_redis.rs`.
# Every one of them is `#[ignore]`d, so the plain tier (`backend-tests.sh plain`, no server, no VEZHA_TEST_* variable) lists them as ignored and runs
# none; this runner is the way to run them. It is NOT part of the CI workflows yet (no Redis service there: GitHub CI quota); the proposal for the
# wiring is in rust-backend/TESTING.md, `## VEZHA-36 O2`.
#
#   VEZHA_TEST_REDIS_URL=redis://host:6379 scripts/ci/adapter-redis-tests.sh
#
# against a DISPOSABLE server (`docker run --rm --name <name> --network <net> redis:7-alpine`): the tests write the real key families of the
# backend (`vezha:telemetry:*`, `vezha:hello-nonce:*`) and FLUSH databases 1 and 2 (their contract suites use fixed ids). The URL carries no
# database. The runner refuses to run without the variable, runs `cargo test -p vezha-adapter-redis --tests --locked -- --ignored` (every test
# file of the crate), and checks that the number of tests that PASSED is the number the test binaries list as ignored (a test that stays ignored
# or is filtered out cannot pass unseen). REDIS_TEST_THREADS (default 4) is the test-thread count. Exit 0: all passed and all counted; 1: a
# failure or a count mismatch; 2: not run.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

[ -n "${VEZHA_TEST_REDIS_URL:-}" ] || { echo "adapter-redis-tests: VEZHA_TEST_REDIS_URL is not set (a disposable Redis server, see rust-backend/TESTING.md)" >&2; exit 2; }
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root/rust-backend" || exit 2

# EVERY test target of the crate (`--tests`: the library's unit tests and each file of tests/): a real-Redis test written in a new file of tests/
# is run by the runner, and the count of passed tests is the SUM over the binaries, compared with the number of ignored tests all of them list.
listed=$(cargo test -p vezha-adapter-redis --tests --locked -- --ignored --list 2>/dev/null | grep -c ': test$' || true)
[ "$listed" -gt 0 ] || { echo "adapter-redis-tests: the test binaries list no ignored test (the filter or the build is broken)" >&2; exit 2; }

log=$(mktemp)
trap 'rm -f "$log"' EXIT
timeout "${REDIS_TEST_TIMEOUT:-600}" cargo test -p vezha-adapter-redis --tests --locked -- --ignored --test-threads "${REDIS_TEST_THREADS:-4}" 2>&1 | tee "$log"
code=${PIPESTATUS[0]}
passed=$(sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed.*/\1/p' "$log" | awk '{ s += $1 } END { print s + 0 }')
if [ "$code" -ne 0 ] || [ "$passed" -eq 0 ]; then
  echo "adapter-redis-tests: FAILED (cargo exit $code)" >&2
  exit 1
fi
if [ "$passed" -ne "$listed" ]; then
  echo "adapter-redis-tests: $passed passed but the binary lists $listed ignored tests" >&2
  exit 1
fi
echo "adapter-redis-tests: OK: $passed real-Redis tests passed (all $listed listed)"
