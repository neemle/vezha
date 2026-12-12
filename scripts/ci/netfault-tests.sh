#!/usr/bin/env bash
# The tests that make the KERNEL of this machine drop the packets to the database (VEZHA-35 PG2c-5, F-A of the PG2c-4 QA):
# the pools' `tcp_user_timeout` and TCP keepalive against a REAL black hole. `rust-backend/crates/vezha-adapter-postgres/tests/real_netfault.rs`
# (the adapter's pool) and `pg2c5_netfault_tests` of vezha-backend (the in-tree pool); both use `tests/common/netfault.rs`, which runs
# `iptables` (a DROP rule for ONE server address and port, both directions, tagged `vezha-netfault`, removed when the test ends and by the
# next run if a test was killed) and `ss -o` (the keepalive timer as the kernel holds it).
# Every one of them is `#[ignore]`d and carries `real_netfault` in its name, which the database tier skips (`backend-tests.sh`,
# `--skip real_netfault`), so they are in no floor; the number that PASSED must be the number the binaries list under the filter.
# It is NOT part of the CI workflows (the hosted runner has no `CAP_NET_ADMIN` in a job container and the quota is the owner's; the
# proposal is in rust-backend/TESTING.md, `## VEZHA-35 PG2c-5`).
#
#   VEZHA_TEST_DATABASE_URL=postgres://postgres@host:5432/postgres VEZHA_TEST_DATABASE_ALLOW_REMOTE=1 scripts/ci/netfault-tests.sh
#
# against a DISPOSABLE server, from a machine where this process is root or has `CAP_NET_ADMIN` and `iptables` and `ss` (iproute2) are installed,
# e.g. a container started with `--cap-add NET_ADMIN` on the server's network. THE FIREWALL OF THE MACHINE IS CHANGED for the seconds a
# hole is open (a rule that matches only the server's address and port); never run it on a machine that must keep that connection.
# The runner sets VEZHA_TEST_NETFAULT=1 (the tests refuse to run without it), runs the tests ONE AT A TIME (one hole at a time), the
# adapter's first and the backend's after, and checks the counts. NETFAULT_TEST_TIMEOUT (default 900 s) bounds each of the two cargo
# runs. Exit 0: all passed and all counted; 1: a failure or a count mismatch; 2: not run.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

[ -n "${VEZHA_TEST_DATABASE_URL:-}" ] || { echo "netfault-tests: VEZHA_TEST_DATABASE_URL is not set (a disposable Postgres, see rust-backend/TESTING.md)" >&2; exit 2; }
command -v iptables >/dev/null 2>&1 || { echo "netfault-tests: iptables is not installed (the tests drop packets with it)" >&2; exit 2; }
case "$VEZHA_TEST_DATABASE_URL" in
  *'@['* | *'//['*) # an IPv6 literal (PG2c-6: the helper makes an IPv6 hole with ip6tables)
    command -v ip6tables >/dev/null 2>&1 || { echo "netfault-tests: the URL is an IPv6 address and ip6tables is not installed" >&2; exit 2; }
    ;;
esac
command -v ss >/dev/null 2>&1 || { echo "netfault-tests: ss (iproute2) is not installed (the tests read the keepalive timer with it)" >&2; exit 2; }
# a rule can only be added by root or with CAP_NET_ADMIN: try one that matches nothing, and remove it
if ! iptables -w 10 -A OUTPUT -d 192.0.2.1 -p tcp --dport 9 -j DROP 2>/dev/null; then
  echo "netfault-tests: this process cannot change the firewall (root or CAP_NET_ADMIN needed: docker run --cap-add NET_ADMIN)" >&2
  exit 2
fi
iptables -w 10 -D OUTPUT -d 192.0.2.1 -p tcp --dport 9 -j DROP 2>/dev/null || true

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root/rust-backend" || exit 2
export VEZHA_TEST_NETFAULT=1

# run_part LABEL FILTER CARGO_ARGS...: list the ignored tests that match, run them one at a time, compare the counts
run_part() {
  local label=$1 args=("${@:2}") listed log code passed
  listed=$(cargo test "${args[@]}" --locked -- --ignored --list real_netfault 2>/dev/null | grep -c ': test$' || true)
  [ "$listed" -gt 0 ] || { echo "netfault-tests: $label: the binaries list no real_netfault test (the filter or the build is broken)" >&2; return 2; }
  log=$(mktemp)
  timeout "${NETFAULT_TEST_TIMEOUT:-900}" cargo test "${args[@]}" --locked -- --ignored --test-threads 1 --nocapture real_netfault 2>&1 | tee "$log"
  code=${PIPESTATUS[0]}
  passed=$(sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed.*/\1/p' "$log" | awk '{ s += $1 } END { print s + 0 }')
  rm -f "$log"
  if [ "$code" -ne 0 ] || [ "$passed" -eq 0 ]; then
    echo "netfault-tests: $label FAILED (cargo exit $code)" >&2
    return 1
  fi
  if [ "$passed" -ne "$listed" ]; then
    echo "netfault-tests: $label: $passed passed but the binaries list $listed real_netfault tests" >&2
    return 1
  fi
  echo "netfault-tests: OK: $label: $passed real-network tests passed (all $listed listed)"
}

status=0
run_part "adapter" -p vezha-adapter-postgres --test real_netfault || status=$?
if [ "$status" -eq 0 ]; then
  run_part "backend" -p vezha-backend --bin vezha-backend || status=$?
fi
# a hole a killed test left behind is a firewall rule with the tag: say so
if iptables -w 10 -S 2>/dev/null | grep -q 'vezha-netfault'; then
  echo "netfault-tests: WARNING: a vezha-netfault rule is still in the firewall (a test was killed): iptables -S | grep vezha-netfault" >&2
fi
exit "$status"
