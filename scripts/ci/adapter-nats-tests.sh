#!/usr/bin/env bash
# The tests of vezha-adapter-nats that need a REAL NATS server (VEZHA-36 O1a): `rust-backend/crates/vezha-adapter-nats/tests/real_nats.rs`.
# Every one of them is `#[ignore]`d, so the plain tier (`backend-tests.sh plain`, no server, no VEZHA_TEST_* variable) lists them as ignored and runs
# none; this runner is the way to run them. It is NOT part of the CI workflows yet (no NATS service there: GitHub CI quota); the proposal for the
# wiring is in rust-backend/TESTING.md, `## VEZHA-36 O1a`.
#
#   VEZHA_TEST_NATS_URL=nats://host:4222 VEZHA_TEST_NATS_MONITOR=host:8222 scripts/ci/adapter-nats-tests.sh
#
# against a DISPOSABLE server (`docker run --rm --name <name> --network <net> nats:2 -m 8222`): the tests publish to the real subjects of the backend
# (`vezha.telemetry.accepted`, `vezha.cmd.<id>`, ...). The monitoring port is read by the tests that count the subscriptions of one connection.
# The runner refuses to run without both variables, runs `cargo test -p vezha-adapter-nats --tests --locked -- --ignored` (every test file of the crate: real_nats.rs and qa_real_nats.rs), and checks that the
# number of tests that PASSED is the number the test binary lists (a test that stays ignored or is filtered out cannot pass unseen).
# NATS_TEST_THREADS (default 4) is the test-thread count. Exit 0: all passed and all counted; 1: a failure or a count mismatch; 2: not run.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

[ -n "${VEZHA_TEST_NATS_URL:-}" ] || { echo "adapter-nats-tests: VEZHA_TEST_NATS_URL is not set (a disposable NATS server, see rust-backend/TESTING.md)" >&2; exit 2; }
[ -n "${VEZHA_TEST_NATS_MONITOR:-}" ] || { echo "adapter-nats-tests: VEZHA_TEST_NATS_MONITOR is not set (host:8222 of the server started with -m 8222)" >&2; exit 2; }
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root/rust-backend" || exit 2

# QA (VEZHA-36 O1a): EVERY test target of the crate (`--tests`: the library's unit tests and each file of tests/), not `--test real_nats`: a
# real-NATS test written in a new file of tests/ was never run by the runner (and was in no floor either), and the count of passed tests is
# the SUM over the binaries, compared with the number of ignored tests all of them list.
listed=$(cargo test -p vezha-adapter-nats --tests --locked -- --ignored --list 2>/dev/null | grep -c ': test$' || true)
[ "$listed" -gt 0 ] || { echo "adapter-nats-tests: the test binaries list no ignored test (the filter or the build is broken)" >&2; exit 2; }

log=$(mktemp)
trap 'rm -f "$log"' EXIT
timeout "${NATS_TEST_TIMEOUT:-600}" cargo test -p vezha-adapter-nats --tests --locked -- --ignored --test-threads "${NATS_TEST_THREADS:-4}" 2>&1 | tee "$log"
code=${PIPESTATUS[0]}
passed=$(sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed.*/\1/p' "$log" | awk '{ s += $1 } END { print s + 0 }')
if [ "$code" -ne 0 ] || [ "$passed" -eq 0 ]; then
  echo "adapter-nats-tests: FAILED (cargo exit $code)" >&2
  exit 1
fi
if [ "$passed" -ne "$listed" ]; then
  echo "adapter-nats-tests: $passed passed but the binary lists $listed ignored tests" >&2
  exit 1
fi
echo "adapter-nats-tests: OK: $passed real-NATS tests passed (all $listed listed)"
