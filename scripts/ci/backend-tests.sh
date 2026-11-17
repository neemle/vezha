#!/usr/bin/env bash
# Backend tests exactly as CI runs them (VEZHA-50, VEZHA-54). See rust-backend/TESTING.md.
#
#   backend-tests.sh [plain|db|all]        (default: all)
#
#   plain  `cargo test --workspace`: every test that needs no database (~205 tests)
#   db     `cargo test -p vezha-backend -- --ignored --test-threads 8`: the #[ignore]d tier
#          (~152 tests) against the disposable Postgres in VEZHA_TEST_DATABASE_URL
#   all    plain, then db
#
# Every mode first asserts that no environment switch that changes what the tests record
# is set, and finally checks that no snapshot file changed (update mode makes every
# comparison pass, so a green run alone proves nothing about snapshots).
#
# Requirements for the db tier (TESTING.md section 2): VEZHA_TEST_DATABASE_URL is an
# ADMIN URL (superuser, direct session connection, always the same database); plain
# `cargo test`, not nextest; NO_PROXY must cover 127.0.0.1 or the in-process servers are
# reached through a proxy and answer 401 (set here).
set -euo pipefail

mode=${1:-all}
case "$mode" in plain | db | all) ;; *) echo "usage: $0 [plain|db|all]" >&2; exit 2 ;; esac

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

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

# Loopback must bypass any proxy of the runner (the production HTTP client honours it).
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,${NO_PROXY}}"
export no_proxy="$NO_PROXY"

log_dir=$(mktemp -d)
trap 'rm -rf "$log_dir"' EXIT

# run_tier NAME COMMAND...: run, tee into a log, print the summed `test result:` counts.
run_tier() {
  local name=$1
  shift
  local started=$SECONDS
  echo "::group::backend-tests: ${name}" 2>/dev/null || true
  echo "backend-tests: ${name}: $*"
  if ! (cd rust-backend && "$@") 2>&1 | tee "$log_dir/${name}.log"; then
    echo "backend-tests: ${name}: FAILED after $((SECONDS - started)) s" >&2
    echo "::endgroup::" 2>/dev/null || true
    return 1
  fi
  echo "::endgroup::" 2>/dev/null || true
  awk -v tier="$name" -v secs="$((SECONDS - started))" '
    /^test result:/ { p += $4; f += $6; i += $8 }
    END { printf "backend-tests: %s: %d passed, %d failed, %d ignored (summed over test binaries) in %d s\n", tier, p, f, i, secs }
  ' "$log_dir/${name}.log"
}

if [ "$mode" = plain ] || [ "$mode" = all ]; then
  run_tier plain cargo test --workspace --locked
fi
if [ "$mode" = db ] || [ "$mode" = all ]; then
  run_tier db cargo test -p vezha-backend --locked -- --ignored --test-threads 8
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
