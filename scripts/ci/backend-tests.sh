#!/usr/bin/env bash
# Backend tests exactly as CI runs them (VEZHA-50, VEZHA-54). See rust-backend/TESTING.md.
#
#   backend-tests.sh [plain|db|all]        (default: all)
#
#   plain  `cargo test --workspace`: every test that needs no database (the `plain` line of the floor file)
#   db     `cargo test -p vezha-backend -p vezha-adapter-postgres -- --ignored --test-threads 8 --skip real_keycloak --skip real_redis --skip real_nats --skip mail_e2e --skip real_netfault`: the #[ignore]d tier
#          (the `db` line; since VEZHA-35 PG0b the adapter crate's pool and integration tests are in it) against the disposable Postgres
#          in VEZHA_TEST_DATABASE_URL. `--skip real_keycloak` (VEZHA-36 O3b): the backend's tests that need a REAL Keycloak
#          (`identity_real_keycloak_tests`, #[ignore]d like the db tests but needing VEZHA_TEST_KEYCLOAK_URL, which this tier does not have)
#          are the Keycloak runner's (`scripts/ci/adapter-keycloak-tests.sh`), in no floor. `--skip real_redis` (VEZHA-36 O2b): the same for the
#          backend's tests that need a REAL Redis (`redis_golden_real_tests`: what the three Redis call sites leave on a real server),
#          which are the Redis runner's (`scripts/ci/adapter-redis-tests.sh`), in no floor. `--skip real_nats` (VEZHA-36 O1b): the same for the
#          backend's tests that need a REAL NATS server (`grpc_modes::nats_dispatch::o1b_real_tests`: the request site against an ingress node's
#          listener, a browser frame, the config subscriber; keyed and unkeyed), which are the NATS runner's
#          (`scripts/ci/adapter-nats-tests.sh`, which counts them), in no floor. `--skip mail_e2e` (VEZHA-36 O4b): the backend's end-to-end
#          mail tests (`notify::mail_e2e_tests`: the two send paths through `Ports` into the SMTP adapter over real STARTTLS; sockets and `python3`,
#          no database) are the SMTP runner's (`scripts/ci/adapter-smtp-tests.sh`, which counts them), in no floor. `--skip real_netfault`
#          (VEZHA-35 PG2c-5): the tests that make the kernel of the machine DROP the packets to the database (`iptables`, `CAP_NET_ADMIN`:
#          the pools' `tcp_user_timeout` and keepalive against a real black hole, the adapter's `tests/real_netfault.rs` and the backend's
#          `pg2c5_netfault_tests`) are the network-fault runner's (`scripts/ci/netfault-tests.sh`, which counts them), in no floor
#   all    plain, then db
#
# Every mode first asserts that no environment switch that changes what the tests record
# is set, and finally checks that no snapshot file changed (update mode makes every
# comparison pass, so a green run alone proves nothing about snapshots).
#
# A tier is only green when it really ran tests (the VEZHA-54 failure class was a "green"
# job that ran none): the `test result:` lines must exist and the summed `passed` count must
# reach the floor in ci/baselines/test-floor.txt. A count ABOVE the floor fails too (VEZHA-193: the
# floor is raised in the commit that adds tests; FLOOR_SLACK, default 0, is the allowed difference: CI
# sets 0 on main and the integration / gate branches, 25 elsewhere; below the floor always fails).
#
# Every tier is bounded by `timeout` (VEZHA_CI_PLAIN_TIMEOUT, default 1200 s; VEZHA_CI_DB_TIMEOUT,
# default 5400 s: the db tier passed 1100 tests and ran ~22 min on a hosted runner; at 2071 tests it ran 2078 s on the first full run
# and passed the old 2400 s bound on the second, compile included; at 2220 tests it took 4350 s in a container limited to 4 CPUs on a
# loaded host (the hosted run of 542cb7c5, 2199 tests, took 1975 s): 5400 s is 2.7 times the hosted time where 3900 s was 1.97 times), so a Postgres that accepts connections and never answers cannot hang the
# job until the CI job limit.
#
# Requirements for the db tier (TESTING.md section 2): VEZHA_TEST_DATABASE_URL is an
# ADMIN URL (superuser, direct session connection, always the same database); plain
# `cargo test`, not nextest; NO_PROXY must cover 127.0.0.1 or the in-process servers are
# reached through a proxy and answer 401 (set here); a server with max_connections of at least
# 200 (start-postgres.sh sets it; the harness refuses a lower one with one clear message, VEZHA-238)
# and the tier fails when the harness reports a test database it could not remove.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

mode=${1:-all}
case "$mode" in plain | db | all) ;; *) echo "usage: $0 [plain|db|all]" >&2; exit 2 ;; esac

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
floor_file="$root/ci/baselines/test-floor.txt"
# VEZHA-193: how many passed tests a tier may have ABOVE its floor before the gate fails. FLOOR_SLACK (default 0
# = strict: the floor is the real count, and a commit that adds tests raises it in the same commit; a lagging floor
# was a NOTICE nobody read: commits c5db2d1 / c23f1eb added tests and left the floor behind). CI sets 0 on main and
# on the integration / gate branches and a small slack (25) on every other branch and pull request, so a branch that
# adds tests need not re-set the floor while others merge; the integrator re-sets it in the merge commit. The slack
# never relaxes the check BELOW the floor. The only slack there is, in one place.
floor_slack=${FLOOR_SLACK:-0}
case "$floor_slack" in
  *[!0-9]* | ???*)
    echo "backend-tests: FAIL: FLOOR_SLACK='${FLOOR_SLACK}' is not a number of at most 2 digits (default 0)." >&2
    exit 1
    ;;
esac
floor_slack=$((10#$floor_slack))

# --- guards -------------------------------------------------------------------------
# VEZHA_UPDATE_SNAPSHOTS / VEZHA_UPDATE_SNAPSHOT: update mode (the second is the route
# inventory). VEZHA_CASE: runs a subset only. The rest change responses (the tests also
# check them, but a clear message here is cheaper than a failure 2 minutes in).
bad=0
for var in VEZHA_UPDATE_SNAPSHOTS VEZHA_UPDATE_SNAPSHOT VEZHA_CASE VEZHA_TOPN_DEFAULT \
  VEZHA_PROCESS_ENTRY_LIMIT INSECURE_DEV_COOKIES ALLOW_SELF_SERVE_REGISTRATION \
  PROMETHEUS_BEARER_TOKEN VEZHA_TIMESCALE_RETENTION_DAYS; do
  if [ -n "${!var:-}" ]; then
    echo "backend-tests: ${var} is set; it must be unset in CI (rust-backend/TESTING.md)." >&2
    bad=1
  fi
done
[ "$bad" -eq 0 ] || exit 1

if [ "$mode" != plain ] && [ -z "${VEZHA_TEST_DATABASE_URL:-}" ]; then
  echo "backend-tests: VEZHA_TEST_DATABASE_URL is not set; the db tier needs a disposable Postgres" >&2
  echo "  (scripts/ci/start-postgres.sh, then scripts/ci/wait-for-tcp.sh; see ci/README.md)." >&2
  exit 1
fi

if [ ! -f "$floor_file" ]; then
  echo "backend-tests: FAIL: ${floor_file} is missing (the zero-test floor)." >&2
  exit 1
fi

# GNU timeout is part of coreutils (always on ubuntu-latest). Without it (e.g. macOS) a local run
# is unbounded, but CI must never be.
if ! command -v timeout >/dev/null 2>&1; then
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "backend-tests: FAIL: GNU timeout not found on this runner; refusing to run the tiers unbounded." >&2
    exit 1
  fi
  echo "backend-tests: WARNING: no 'timeout' command; the tiers are NOT time-bounded in this run." >&2
  timeout() { shift 2; "$@"; } # drop '--kill-after=N' and the duration, run unbounded
fi

# Loopback must bypass any proxy of the runner (the production HTTP client honours it).
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,${NO_PROXY}}"
export no_proxy="$NO_PROXY"

log_dir=$(mktemp -d)
trap 'rm -rf "$log_dir"' EXIT

# floor_of TIER: the committed minimum of passed tests ('plain 1288' / 'db 977' lines).
#   Exactly one line per tier, a number of at most 9 digits without a leading zero (CRLF tolerated): a missing,
#   duplicated, non-numeric, zero-padded or huge value fails closed (the comparisons below would otherwise
#   error out and read as "false", or read 0120 as octal, or wrap around).
floor_of() {
  awk -v tier="$1" '
    { sub(/\r$/, "") }
    $1 == tier { n++; if ($2 ~ /^(0|[1-9][0-9]*)$/ && length($2) <= 9) v = $2; else bad = 1 }
    END { if (n != 1 || bad) exit 1; print v }
  ' "$floor_file"
}

# check_floor TIER LOG: fail unless the tier really ran the floor of tests (not fewer, and not more than
# floor_slack more).
check_floor() {
  local tier=$1 log=$2 floor results passed
  if ! floor=$(floor_of "$tier"); then
    echo "backend-tests: FAIL: ${floor_file} needs exactly one '${tier} <number>' line (digits only, at most 9, no leading zero); found none, a duplicate or a malformed one." >&2
    return 1
  fi
  # An example line (illustrative numbers): `test result: ok. 205 passed; 0 failed; 152 ignored; ...`, once per test binary.
  results=$(grep -c '^test result:' "$log" || true)
  if [ "$results" -eq 0 ]; then
    echo "backend-tests: FAIL: ${tier} tier printed no 'test result:' line at all: no test ran (the VEZHA-54 failure class)." >&2
    return 1
  fi
  passed=$(awk '/^test result:/ { if (match($0, /[0-9]+ passed/)) p += substr($0, RSTART, RLENGTH - 7) } END { print p + 0 }' "$log")
  if [ "$passed" -eq 0 ]; then
    echo "backend-tests: FAIL: ${tier} tier ran 0 tests (${results} test binaries reported)." >&2
    return 1
  fi
  if [ "$passed" -lt "$floor" ]; then
    echo "backend-tests: FAIL: ${tier} tier passed ${passed} tests, below the committed floor of ${floor} (ci/baselines/test-floor.txt)." >&2
    echo "  Tests went missing (a cfg that compiles them out, a deleted module, a failed filter). If tests were removed ON PURPOSE," >&2
    echo "  lower '${tier} ${floor}' in ci/baselines/test-floor.txt in the same commit." >&2
    return 1
  fi
  if [ "$passed" -gt $((floor + floor_slack)) ]; then
    echo "backend-tests: FAIL: ${tier} tier passed ${passed} tests, more than ${floor_slack} above the committed floor of ${floor} (ci/baselines/test-floor.txt): the floor lags." >&2
    echo "  Tests were added without raising the floor, so a later loss of those tests would pass unnoticed. Set '${tier} ${passed}' in" >&2
    echo "  ci/baselines/test-floor.txt, in the same commit that adds the tests (allowed slack: FLOOR_SLACK=${floor_slack}; CI allows 25 on a branch or pull request, 0 on main)." >&2
    return 1
  fi
  echo "backend-tests: ${tier}: ${passed} passed (floor ${floor}) in ${results} test binaries."
}

# run_tier NAME BOUND_SECONDS COMMAND...: run (bounded), tee into a log, report the counts, check the floor.
run_tier() {
  local name=$1 bound=$2 started=$SECONDS rc
  shift 2
  echo "::group::backend-tests: ${name}" 2>/dev/null || true
  echo "backend-tests: ${name}: (timeout ${bound} s) $*"
  set +e
  (cd rust-backend && timeout --kill-after=15 "$bound" "$@") 2>&1 | tee "$log_dir/${name}.log"
  rc=${PIPESTATUS[0]}
  set -e
  echo "::endgroup::" 2>/dev/null || true
  # VEZHA-238: a test database that its cleanup could not remove (after retries) is written to the
  # log by the harness with this marker, even when the test itself passed. Never silent.
  if [ "$name" = db ] && grep -qF 'pg_test_harness: LEAKED DATABASE' "$log_dir/${name}.log"; then
    echo "backend-tests: ${name}: FAIL: the harness could not remove test database(s) (leaked; lines below)." >&2
    grep -F 'pg_test_harness: LEAKED DATABASE' "$log_dir/${name}.log" >&2 || true
    echo "  A server that is full or restarting during the run; see rust-backend/TESTING.md, \"Stale databases\"." >&2
    return 1
  fi
  # VEZHA-238: a server with max_connections below the tier's need makes the harness refuse every test
  # database (one panic per test, all alike). Say it once, at the end, where the eye is.
  if [ "$name" = db ] && grep -qF 'the disposable Postgres allows only max_connections=' "$log_dir/${name}.log"; then
    echo "backend-tests: ${name}: FAIL: the disposable Postgres has too few connections; the harness refused every test database (once per test above):" >&2
    grep -m1 -oE 'the disposable Postgres allows only max_connections=.*' "$log_dir/${name}.log" >&2 || true
    return 1
  fi
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    echo "backend-tests: ${name}: FAIL: TIMED OUT after ${bound} s (exit ${rc})." >&2
    echo "  A test is hanging. For the db tier the usual cause is a Postgres that accepts TCP connections but never answers:" >&2
    echo "  check the container log (docker logs) and VEZHA_TEST_DATABASE_URL. Bound: VEZHA_CI_PLAIN_TIMEOUT / VEZHA_CI_DB_TIMEOUT." >&2
    return 1
  fi
  if [ "$rc" -ne 0 ]; then
    echo "backend-tests: ${name}: FAILED (exit ${rc}) after $((SECONDS - started)) s" >&2
    return 1
  fi
  awk -v tier="$name" -v secs="$((SECONDS - started))" '
    /^test result:/ { p += $4; f += $6; i += $8 }
    END { printf "backend-tests: %s: %d passed, %d failed, %d ignored (summed over test binaries) in %d s\n", tier, p, f, i, secs }
  ' "$log_dir/${name}.log"
  check_floor "$name" "$log_dir/${name}.log"
}

if [ "$mode" = plain ] || [ "$mode" = all ]; then
  run_tier plain "${VEZHA_CI_PLAIN_TIMEOUT:-1200}" cargo test --workspace --locked
fi
if [ "$mode" = db ] || [ "$mode" = all ]; then
  run_tier db "${VEZHA_CI_DB_TIMEOUT:-5400}" cargo test -p vezha-backend -p vezha-adapter-postgres --locked -- --ignored --test-threads 8 --skip real_keycloak --skip real_redis --skip real_nats --skip mail_e2e --skip real_netfault
fi

# --- snapshot drift ---------------------------------------------------------------------
# Snapshots are committed files; a test run must leave them untouched, and must not have
# created new ones (a missing snapshot fails the tests, so a new file means update mode).
echo "backend-tests: snapshot drift check"
if ! git diff --exit-code --stat -- '*.snap'; then
  echo "backend-tests: FAIL: the test run changed committed snapshot files (diff above)." >&2
  exit 1
fi
untracked=$(git ls-files --others --exclude-standard -- '*.snap')
if [ -n "$untracked" ]; then
  echo "backend-tests: FAIL: the test run created snapshot files:" >&2
  echo "$untracked" >&2
  exit 1
fi
echo "backend-tests: OK (${mode}); snapshots unchanged."
