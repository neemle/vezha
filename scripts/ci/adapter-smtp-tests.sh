#!/usr/bin/env bash
# The tests of vezha-adapter-smtp that open a socket (VEZHA-36 O4): every file of `rust-backend/crates/vezha-adapter-smtp/tests/` (contract, wire,
# failures, tls, timeouts, attack, logs). Each of them is `#[ignore]`d, so the plain tier (`backend-tests.sh plain`) lists them as ignored and runs none;
# this runner is the way to run them. It is NOT part of the CI workflows yet (GitHub CI quota); the proposal for the wiring is in rust-backend/TESTING.md,
# `## VEZHA-36 O4`.
#
#   scripts/ci/adapter-smtp-tests.sh
#
# The files `tests/qa_o4_python_relay.rs` and `tests/qa_o4_secrets.rs` (VEZHA-36 O4 QA) run the adapter against an INDEPENDENT relay, `tests/fixtures/qa_relay.py`
# (python 3 standard library only: its own SMTP code, OpenSSL for TLS): `python3` must be on PATH (a missing one fails those tests with one clear message).
# No external service is needed: the "relay" is the recording SMTP server of `tests/support/server.rs` (a loopback listener that speaks ESMTP, STARTTLS
# with a test CA made by rcgen, AUTH PLAIN / LOGIN, and misbehaves on demand), started by each test on its own port, so the tests are independent and run
# in parallel. No mail server image (MailHog, mailpit, smtp4dev) is used: none is cached where these tests are run, and the tests need to script the
# failures (a stall at every step, garbage, a hang-up, a certificate for another host) which an off-the-shelf server does not.
# The runner runs `cargo test -p vezha-adapter-smtp --tests --locked -- --ignored` and checks that the number of tests that PASSED is the number the test
# binaries list as ignored (a test that stays ignored or is filtered out cannot pass unseen).
# SMTP_TEST_THREADS (default 4) is the test-thread count; SMTP_TEST_TIMEOUT (default 600) the bound in seconds.
# Exit 0: all passed and all counted; 1: a failure or a count mismatch; 2: not run.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root/rust-backend" || exit 2

# EVERY test target of the crate (`--tests`: the library's unit tests and each file of tests/), and the count of passed tests is the SUM over the binaries,
# compared with the number of ignored tests all of them list.
listed=$(cargo test -p vezha-adapter-smtp --tests --locked -- --ignored --list 2>/dev/null | grep -c ': test$' || true)
[ "$listed" -gt 0 ] || { echo "adapter-smtp-tests: the test binaries list no ignored test (the filter or the build is broken)" >&2; exit 2; }

log=$(mktemp)
trap 'rm -f "$log"' EXIT
timeout "${SMTP_TEST_TIMEOUT:-600}" cargo test -p vezha-adapter-smtp --tests --locked -- --ignored --test-threads "${SMTP_TEST_THREADS:-4}" 2>&1 | tee "$log"
code=${PIPESTATUS[0]}
passed=$(sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed.*/\1/p' "$log" | awk '{ s += $1 } END { print s + 0 }')
if [ "$code" -ne 0 ] || [ "$passed" -eq 0 ]; then
  echo "adapter-smtp-tests: FAILED (cargo exit $code)" >&2
  exit 1
fi
if [ "$passed" -ne "$listed" ]; then
  echo "adapter-smtp-tests: $passed passed but the binaries list $listed ignored tests" >&2
  exit 1
fi
echo "adapter-smtp-tests: OK: $passed socket tests of the adapter passed (all $listed listed)"

# VEZHA-36 O4b: the backend's END-TO-END mail tests (`notify::mail_e2e_tests` of `vezha-backend`): the two send paths (the verification mail's facade and
# the notification worker) through `Ports` into the adapter over REAL STARTTLS, against the adapter's scripted relay (its `tests/support/{server,pki}.rs`
# are included by path) and against the independent python relay (`python3` on PATH). They are `#[ignore]`d like the adapter's, in the backend's `--ignored`
# tier by name but NOT in its floor (the db tier of backend-tests.sh skips them: they need no database and run here), and they are counted the same way:
# the number that passed must be the number the binary lists for the filter.
filter='notify::mail_e2e_tests::'
listed_be=$(cargo test -p vezha-backend --bin vezha-backend --locked -- --ignored --list "$filter" 2>/dev/null | grep -c ': test$' || true)
[ "$listed_be" -gt 0 ] || { echo "adapter-smtp-tests: the backend binary lists no ignored test for $filter (the filter or the build is broken)" >&2; exit 2; }
log_be=$(mktemp)
trap 'rm -f "$log" "$log_be"' EXIT
timeout "${SMTP_TEST_TIMEOUT:-600}" cargo test -p vezha-backend --bin vezha-backend --locked -- --ignored --test-threads "${SMTP_TEST_THREADS:-4}" "$filter" 2>&1 | tee "$log_be"
code_be=${PIPESTATUS[0]}
passed_be=$(sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed.*/\1/p' "$log_be" | awk '{ s += $1 } END { print s + 0 }')
if [ "$code_be" -ne 0 ] || [ "$passed_be" -eq 0 ]; then
  echo "adapter-smtp-tests: FAILED: the backend end-to-end tests (cargo exit $code_be)" >&2
  exit 1
fi
if [ "$passed_be" -ne "$listed_be" ]; then
  echo "adapter-smtp-tests: $passed_be backend end-to-end tests passed but the binary lists $listed_be" >&2
  exit 1
fi
echo "adapter-smtp-tests: OK: $passed_be backend end-to-end mail tests passed (all $listed_be listed)"
