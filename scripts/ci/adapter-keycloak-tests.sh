#!/usr/bin/env bash
# The tests of vezha-adapter-keycloak that need a REAL Keycloak (VEZHA-36 O3): `rust-backend/crates/vezha-adapter-keycloak/tests/real_keycloak.rs`.
# Every one of them is `#[ignore]`d, so the plain tier (`backend-tests.sh plain`, no server, no VEZHA_TEST_* variable) lists them as ignored and runs
# none; this runner is the way to run them. It is NOT part of the CI workflows yet (no Keycloak service there: GitHub CI quota); the proposal for the
# wiring is in rust-backend/TESTING.md, `## VEZHA-36 O3`.
#
#   VEZHA_TEST_KEYCLOAK_URL=http://host:8080 scripts/ci/adapter-keycloak-tests.sh
#
# against a DISPOSABLE Keycloak 26.1 (the image the stack runs) started with the realm of the crate's `tests/fixtures/test-realm.json`:
#
#   docker run -d --name <name> --network <net> -v <dir holding test-realm.json>:/opt/keycloak/data/import:ro \
#     -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=test-only-admin-password -e KC_HTTP_ENABLED=true \
#     -e KC_HOSTNAME_STRICT=false quay.io/keycloak/keycloak:26.1 start-dev --import-realm
#
# The tests create users with unique addresses, a service-account client and (the rotation test) a signing key in the realm `vezha`: never point
# them at a deployment. VEZHA_TEST_KEYCLOAK_ADMIN_USER / VEZHA_TEST_KEYCLOAK_ADMIN_PASSWORD default to the bootstrap admin of the command above.
# A server started like the stack (KC_HOSTNAME=https://auth.example.test, KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true, KC_PROXY_HEADERS=xforwarded) puts that host into
# the `iss` of its tokens: set VEZHA_TEST_EXTERNAL_ISSUER=https://auth.example.test/realms/vezha and both the adapter's and the backend's tests configure it.
# The runner refuses to run without VEZHA_TEST_KEYCLOAK_URL, runs `cargo test -p vezha-adapter-keycloak --tests --locked -- --ignored` (every test
# file of the crate: the ignored tests are the ones of real_keycloak.rs), and checks that the number of tests that PASSED is the number the test
# binaries list (a test that stays ignored or is filtered out cannot pass unseen). KEYCLOAK_TEST_THREADS (default 4) is the test-thread count; the
# whole run takes about a minute (the token-lifetime test waits for a real 20 s token to expire, twice). Since VEZHA-36 O3b it then runs the BACKEND's
# real-Keycloak tests (`vezha-backend`, `identity_real_keycloak_tests`: the identity facades through `Ports` into the adapter, see the end of this file;
# the end-to-end ones also need VEZHA_TEST_DATABASE_URL). Exit 0: all passed and all counted; 1: a failure or a count mismatch; 2: not run.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

[ -n "${VEZHA_TEST_KEYCLOAK_URL:-}" ] || { echo "adapter-keycloak-tests: VEZHA_TEST_KEYCLOAK_URL is not set (a disposable Keycloak with tests/fixtures/test-realm.json, see rust-backend/TESTING.md)" >&2; exit 2; }
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root/rust-backend" || exit 2

# EVERY test target of the crate (`--tests`: the library's unit tests and each file of tests/), not `--test real_keycloak`: a real-Keycloak test
# written in a new file of tests/ would otherwise never be run by the runner (nor be in any floor), and the count of passed tests is the SUM over
# the binaries, compared with the number of ignored tests all of them list.
listed=$(cargo test -p vezha-adapter-keycloak --tests --locked -- --ignored --list 2>/dev/null | grep -c ': test$' || true)
[ "$listed" -gt 0 ] || { echo "adapter-keycloak-tests: the test binaries list no ignored test (the filter or the build is broken)" >&2; exit 2; }

log=$(mktemp)
trap 'rm -f "$log"' EXIT
timeout "${KEYCLOAK_TEST_TIMEOUT:-900}" cargo test -p vezha-adapter-keycloak --tests --locked -- --ignored --test-threads "${KEYCLOAK_TEST_THREADS:-4}" 2>&1 | tee "$log"
code=${PIPESTATUS[0]}
passed=$(sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed.*/\1/p' "$log" | awk '{ s += $1 } END { print s + 0 }')
if [ "$code" -ne 0 ] || [ "$passed" -eq 0 ]; then
  echo "adapter-keycloak-tests: FAILED (cargo exit $code)" >&2
  exit 1
fi
if [ "$passed" -ne "$listed" ]; then
  echo "adapter-keycloak-tests: $passed passed but the binaries list $listed ignored tests" >&2
  exit 1
fi
echo "adapter-keycloak-tests: OK: $passed real-Keycloak tests passed (all $listed listed)"

# --- the backend's real tests (VEZHA-36 O3b), AFTER the adapter's (the adapter's first test creates the service-account client `vezha-service` in the
# realm, which the backend's tests use): `identity_real_keycloak_tests` of vezha-backend run the backend's identity facades through `Ports` into the adapter
# against the same server (the golden of the facades recorded on the reference code, and, with a disposable Postgres in VEZHA_TEST_DATABASE_URL, the
# `real_keycloak_e2e_*` tests: the auth paths of the backend through the router, the database and the real Keycloak). Without VEZHA_TEST_DATABASE_URL
# the e2e tests are skipped, said so, and not counted. They are #[ignore]d and their names carry `real_keycloak`, which the db tier skips (`backend-tests.sh`).
backend_args=(-p vezha-backend --bin vezha-backend --locked)
filters=(identity_real_keycloak_tests::)
if [ -z "${VEZHA_TEST_DATABASE_URL:-}" ]; then
  filters+=(--skip real_keycloak_e2e)
  echo "adapter-keycloak-tests: VEZHA_TEST_DATABASE_URL is not set: the backend's end-to-end tests (real_keycloak_e2e_*) are skipped" >&2
fi
blisted=$(cargo test "${backend_args[@]}" -- --ignored --list "${filters[@]}" 2>/dev/null | grep -c ': test$' || true)
[ "$blisted" -gt 0 ] || { echo "adapter-keycloak-tests: the backend binary lists no real-Keycloak test (the filter or the build is broken)" >&2; exit 2; }
blog=$(mktemp)
trap 'rm -f "$log" "$blog"' EXIT
timeout "${KEYCLOAK_TEST_TIMEOUT:-900}" cargo test "${backend_args[@]}" -- --ignored --test-threads "${KEYCLOAK_TEST_THREADS:-4}" "${filters[@]}" 2>&1 | tee "$blog"
code=${PIPESTATUS[0]}
bpassed=$(sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed.*/\1/p' "$blog" | awk '{ s += $1 } END { print s + 0 }')
if [ "$code" -ne 0 ] || [ "$bpassed" -eq 0 ]; then
  echo "adapter-keycloak-tests: the backend's real tests FAILED (cargo exit $code)" >&2
  exit 1
fi
if [ "$bpassed" -ne "$blisted" ]; then
  echo "adapter-keycloak-tests: the backend: $bpassed passed but the binary lists $blisted ignored real-Keycloak tests" >&2
  exit 1
fi
echo "adapter-keycloak-tests: OK: $bpassed real-Keycloak tests of the backend passed (all $blisted listed)"
