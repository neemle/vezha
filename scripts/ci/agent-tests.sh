#!/usr/bin/env bash
# The host agent's tests exactly as CI runs them (VEZHA-223; the backend counterpart is
# backend-tests.sh, VEZHA-50/54).
#
#   agent-tests.sh
#
# Runs `cargo test --locked` in agent/ (the default features, no `enigo`): the unit tests of the
# agent, including the Unix-only ones (the docker_input validators and the tests that serve a
# fake Docker API on a unix socket, VEZHA-196). They need no Docker daemon, no network and no
# root; they do need Linux (or macOS): on Windows those tests are compiled out and the count
# would fall under the floor, so run the script in a Linux container there (ci/README.md).
# No system `protoc` is needed: agent/build.rs runs tonic-prost-build with a vendored protoc
# (protoc-bin-vendored; a PROTOC in the environment still wins).
#
# The run is only green when it really ran tests (the VEZHA-54 failure class was a "green" job
# that ran none): the `test result:` lines must exist, no test may have failed, and the summed
# `passed` count must reach the `agent` floor in ci/baselines/test-floor.txt. Higher counts never
# fail; the script prints the line to raise the floor to.
#
# The run is bounded by `timeout` (VEZHA_CI_AGENT_TIMEOUT, default 900 s), so a test that hangs
# (a fake socket nobody answers, a pty that never ends) fails with a clear message instead of
# waiting for the CI job limit.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

if [ "$#" -ne 0 ]; then
  echo "usage: $0   (no arguments; the bound is VEZHA_CI_AGENT_TIMEOUT, in seconds)" >&2
  exit 2
fi

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
floor_file="$root/ci/baselines/test-floor.txt"
tier=agent

# Environment switches that change what the run records (the backend script has the same guard for
# its own switches). RUST_TEST_NOCAPTURE=1 makes passing tests print their output into the stream the
# `test result:` lines are counted from, so a test that prints such a line (or a child process of one)
# would inflate the count; unset it. None of the agent's tests read a VEZHA_* variable.
if [ -n "${RUST_TEST_NOCAPTURE:-}" ]; then
  echo "agent-tests: RUST_TEST_NOCAPTURE is set; it must be unset in CI (it prints the tests' own output into the stream the counts are read from)." >&2
  exit 1
fi

case "$(uname -s)" in
  Linux | Darwin) ;;
  *)
    echo "agent-tests: this machine is $(uname -s): the Unix-only tests would be compiled out and the count would not mean anything; run it on Linux (a container, see ci/README.md)." >&2
    exit 1
    ;;
esac

bound=${VEZHA_CI_AGENT_TIMEOUT:-900}
case "$bound" in
  '' | *[!0-9]* | 0)
    echo "agent-tests: VEZHA_CI_AGENT_TIMEOUT must be a positive number of seconds (got '${bound}')." >&2
    exit 2
    ;;
esac

if [ ! -d agent ]; then
  echo "agent-tests: FAIL: ${root}/agent is missing." >&2
  exit 1
fi
if [ ! -f "$floor_file" ]; then
  echo "agent-tests: FAIL: ${floor_file} is missing (the zero-test floor)." >&2
  exit 1
fi

# GNU timeout is part of coreutils (always on ubuntu-latest). Without it (e.g. macOS) a local run
# is unbounded, but CI must never be.
if ! command -v timeout >/dev/null 2>&1; then
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "agent-tests: FAIL: GNU timeout not found on this runner; refusing to run the tests unbounded." >&2
    exit 1
  fi
  echo "agent-tests: WARNING: no 'timeout' command; the tests are NOT time-bounded in this run." >&2
  timeout() { shift 2; "$@"; } # drop '--kill-after=N' and the duration, run unbounded
fi

log_dir=$(mktemp -d)
trap 'rm -rf "$log_dir"' EXIT
log="$log_dir/${tier}.log"

# floor_of TIER: the committed minimum of passed tests ('agent 58' line). Stricter than the awk of
# backend-tests.sh: the tier must have EXACTLY ONE line (first word the tier) and its second word must be
# 1 to 9 digits. Two lines would give a two-line value, and `[ "$passed" -lt "$floor" ]` then fails with
# status 2, which `if` reads as false: the floor check would be skipped and the run would pass.
floor_of() {
  awk -v tier="$1" '$1 == tier { n++; v = $2 } END { if (n == 1 && v ~ /^[0-9]+$/ && length(v) <= 9) { print v; exit 0 } exit 1 }' "$floor_file"
}

if ! floor=$(floor_of "$tier"); then
  echo "agent-tests: FAIL: no '${tier} <number>' line (exactly one, 1 to 9 digits) in ${floor_file}." >&2
  exit 1
fi

echo "::group::agent-tests" 2>/dev/null || true
echo "agent-tests: (timeout ${bound} s) cargo test --locked, in agent/"
started=$SECONDS
set +e
(cd agent && timeout --kill-after=15 "$bound" cargo test --locked) 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
set -e
echo "::endgroup::" 2>/dev/null || true

# 124 is `timeout` itself, 137 is the SIGKILL of --kill-after; the same codes before the bound has
# run out are something else (137: the kernel's out-of-memory killer, for one), so they are not
# called a timeout.
elapsed=$((SECONDS - started))
if { [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; } && [ "$elapsed" -ge "$bound" ]; then
  echo "agent-tests: FAIL: TIMED OUT after ${bound} s (exit ${rc})." >&2
  echo "  A test is hanging (a fake Docker socket or a pty nobody ends, a lock). Bound: VEZHA_CI_AGENT_TIMEOUT." >&2
  exit 1
fi
if [ "$rc" -ne 0 ]; then
  echo "agent-tests: FAILED (exit ${rc}) after ${elapsed} s" >&2
  if [ "$rc" -eq 137 ]; then
    echo "  Exit 137 before the bound ran out: the process was killed (SIGKILL), usually by the out-of-memory killer; not a timeout." >&2
  fi
  exit 1
fi

# `test result: ok. 58 passed; 0 failed; 0 ignored; ...` once per test binary (and per doc-test run).
results=$(grep -c '^test result:' "$log" || true)
if [ "$results" -eq 0 ]; then
  echo "agent-tests: FAIL: cargo test printed no 'test result:' line at all: no test ran (the VEZHA-54 failure class)." >&2
  exit 1
fi
read -r passed failed ignored < <(awk '
  /^test result:/ {
    if (match($0, /[0-9]+ passed/)) p += substr($0, RSTART, RLENGTH - 7)
    if (match($0, /[0-9]+ failed/)) f += substr($0, RSTART, RLENGTH - 7)
    if (match($0, /[0-9]+ ignored/)) i += substr($0, RSTART, RLENGTH - 8)
  }
  END { print p + 0, f + 0, i + 0 }' "$log")
echo "agent-tests: ${passed} passed, ${failed} failed, ${ignored} ignored (summed over ${results} test binaries) in $((SECONDS - started)) s"

if [ "$failed" -ne 0 ]; then
  echo "agent-tests: FAIL: ${failed} test(s) failed although cargo exited 0." >&2
  exit 1
fi
if [ "$passed" -eq 0 ]; then
  echo "agent-tests: FAIL: ran 0 tests (${results} test binaries reported)." >&2
  exit 1
fi
if [ "$passed" -lt "$floor" ]; then
  echo "agent-tests: FAIL: passed ${passed} tests, below the committed floor of ${floor} (ci/baselines/test-floor.txt)." >&2
  echo "  Tests went missing (a cfg that compiles them out, a deleted module, a feature that is off). If tests were removed ON PURPOSE," >&2
  echo "  lower '${tier} ${floor}' in ci/baselines/test-floor.txt in the same commit." >&2
  exit 1
fi
if [ "$passed" -gt "$floor" ]; then
  echo "agent-tests: NOTICE: passed ${passed} tests, above the floor of ${floor}; raise it: set '${tier} ${passed}' in ci/baselines/test-floor.txt."
fi
echo "agent-tests: OK: ${passed} passed (floor ${floor}) in ${results} test binaries."
