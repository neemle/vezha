#!/usr/bin/env bash
# The host agent's tests on a Windows runner, only the sets of ci/windows-test-sets.txt (VEZHA-26 R1, slice
# run8-ci-r1; the checks of one set live in windows-agent-tests-check.sh).
#
#   windows-agent-tests.sh [SET...]      (no argument: every set of the file, in file order)
#
# Why not `cargo test` as a whole: the agent suite has about 1700 tests, written to run on Linux; a Windows runner is
# a real Windows host with its own Remote Desktop settings, and a test that reached them (the RDP bridge's host guard
# flips fDenyTSConnections and starts TermService) would change the runner. Since the VncPlatform seam (R4a) no test
# can reach them (every host in the tests is a double, and a source scan pins that nobody names the real one), but the
# job does not rely on it alone: it runs an EXPLICIT ALLOW-LIST of module paths, one `cargo test` per set, and
# windows-agent-tests-check.sh fails a set when any test outside its list ran, when an entry ran nothing, when a test
# failed, or when fewer tests passed than the set's floor (`agent-windows-<set>` in ci/baselines/test-floor.txt).
# A run with no filter at all is refused here (cargo would run everything).
#
# One `cargo test --locked --bin vezha-agent -- <filters of the set>` per set (the unit tests of the agent binary only:
# the integration-test executables are not built or run; default features, NOT `enigo`: the enigo build would let a
# test that reaches the input layer move the runner's real mouse). The first set compiles the test executable, the
# others reuse it. Every set is bounded by `timeout` (VEZHA_CI_WINDOWS_SET_TIMEOUT seconds per set, default 480; the
# first set also builds: VEZHA_CI_WINDOWS_BUILD_TIMEOUT, default 1800), so a test that hangs fails with a message instead
# of waiting for the job limit. All sets run even when one fails (the report is complete); the exit status is 1 when
# any set failed. Self-test: scripts/ci/test-agent-tests.sh (a fake cargo, no Windows needed).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
sets_file=${VEZHA_CI_WINDOWS_SETS_FILE:-$root/ci/windows-test-sets.txt}
floor_file=${VEZHA_CI_WINDOWS_FLOOR_FILE:-$root/ci/baselines/test-floor.txt}
checker="$root/scripts/ci/windows-agent-tests-check.sh"

# Environment switches that change what the run records (agent-tests.sh has the same guard).
if [ -n "${RUST_TEST_NOCAPTURE:-}" ]; then
  echo "windows-agent-tests: RUST_TEST_NOCAPTURE is set; it must be unset in CI (it prints the tests' own output into the stream the counts are read from)." >&2
  exit 1
fi

positive() {
  case "$2" in
    '' | *[!0-9]* | 0)
      echo "windows-agent-tests: $1 must be a positive number of seconds (got '$2')." >&2
      exit 2
      ;;
  esac
}
set_bound=${VEZHA_CI_WINDOWS_SET_TIMEOUT:-480}
build_bound=${VEZHA_CI_WINDOWS_BUILD_TIMEOUT:-1800}
positive VEZHA_CI_WINDOWS_SET_TIMEOUT "$set_bound"
positive VEZHA_CI_WINDOWS_BUILD_TIMEOUT "$build_bound"

for f in "$sets_file" "$floor_file" "$checker"; do
  [ -f "$f" ] || { echo "windows-agent-tests: FAIL: ${f} is missing." >&2; exit 1; }
done
[ -d agent ] || { echo "windows-agent-tests: FAIL: ${root}/agent is missing." >&2; exit 1; }

# GNU timeout is part of coreutils (Git for Windows ships it). CI must never run unbounded.
if ! command -v timeout >/dev/null 2>&1; then
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "windows-agent-tests: FAIL: GNU timeout not found on this runner; refusing to run the tests unbounded." >&2
    exit 1
  fi
  echo "windows-agent-tests: WARNING: no 'timeout' command; the tests are NOT time-bounded in this run." >&2
  timeout() { shift 2; "$@"; }
fi

# The sets of the file, in file order, each once.
all_sets=$(tr -d '\r' <"$sets_file" | awk '!/^[[:space:]]*(#.*)?$/ && !seen[$1]++ { print $1 }')
if [ -z "$all_sets" ]; then
  echo "windows-agent-tests: FAIL: ${sets_file} defines no set." >&2
  exit 1
fi
# a line must be `SET ENTRY` and nothing else (a third word would be silently ignored)
if tr -d '\r' <"$sets_file" | awk '!/^[[:space:]]*(#.*)?$/ && NF != 2 { bad = 1 } END { exit !bad }'; then
  echo "windows-agent-tests: FAIL: a line of ${sets_file} is not 'SET ENTRY'." >&2
  exit 1
fi

# an entry is a Rust path of at least two segments: a module (`vnc::rdp::`) or one test name; a one-segment path
# (`vnc::`, `adapters::`) names a whole subtree and is refused
bad_entry=$(tr -d '\r' <"$sets_file" | awk '!/^[[:space:]]*(#.*)?$/ { print $2 }' | grep -Ev '^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)+(::)?$' || true)
if [ -n "$bad_entry" ]; then
  echo "windows-agent-tests: FAIL: an entry of ${sets_file} is not a module path or a test name of at least two segments: $(echo $bad_entry)" >&2
  exit 1
fi
bad_set=$(printf '%s\n' "$all_sets" | grep -Ev '^[a-z0-9]+(-[a-z0-9]+)*$' || true)
if [ -n "$bad_set" ]; then
  echo "windows-agent-tests: FAIL: a set name of ${sets_file} is not lower case letters, digits and '-': $(echo $bad_set)" >&2
  exit 1
fi

if [ "$#" -gt 0 ]; then
  wanted=$(printf '%s\n' "$@")
  for s in $wanted; do
    printf '%s\n' "$all_sets" | grep -qx -- "$s" || { echo "windows-agent-tests: FAIL: no set '${s}' in ${sets_file} (sets: $(echo $all_sets))." >&2; exit 2; }
  done
else
  wanted=$all_sets
fi

log_dir=$(mktemp -d)
trap 'rm -rf "$log_dir"' EXIT
failed_sets=""
first=1
total_started=$SECONDS
for set_name in $wanted; do
  # the filters of the set: its entries, nothing else. An empty list is refused: `cargo test` with no filter runs everything.
  # (A set is listed only when it has an entry, so today the refusal below cannot fire and has no test; it stays so that
  # a later change of how the sets are read cannot run cargo unfiltered.)
  filters=()
  while IFS= read -r entry; do
    [ -n "$entry" ] && filters+=("$entry")
  done < <(tr -d '\r' <"$sets_file" | awk -v s="$set_name" '!/^[[:space:]]*(#.*)?$/ && $1 == s { print $2 }')
  if [ "${#filters[@]}" -eq 0 ]; then
    echo "windows-agent-tests: FAIL: the set '${set_name}' has no filter; refusing to run cargo test unfiltered." >&2
    exit 1
  fi
  bound=$set_bound
  [ "$first" = 1 ] && bound=$build_bound
  first=0
  log="$log_dir/${set_name}.log"
  echo "::group::agent tests (Windows): set ${set_name}" 2>/dev/null || true
  echo "windows-agent-tests: set ${set_name} (${#filters[@]} filters, timeout ${bound} s): cargo test --locked --bin vezha-agent -- ${filters[*]}"
  started=$SECONDS
  set +e
  (cd agent && timeout --kill-after=15 "$bound" cargo test --locked --bin vezha-agent -- "${filters[@]}") 2>&1 | tee "$log"
  rc=${PIPESTATUS[0]}
  set -e
  echo "::endgroup::" 2>/dev/null || true
  elapsed=$((SECONDS - started))
  if { [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; } && [ "$elapsed" -ge "$bound" ]; then
    echo "windows-agent-tests: FAIL: set ${set_name} TIMED OUT after ${bound} s (exit ${rc}): a test hangs, or the build is slower than VEZHA_CI_WINDOWS_BUILD_TIMEOUT." >&2
    failed_sets="$failed_sets $set_name"
    continue
  fi
  if [ "$rc" -ne 0 ]; then
    echo "windows-agent-tests: FAIL: set ${set_name}: cargo test exited ${rc} after ${elapsed} s." >&2
    failed_sets="$failed_sets $set_name"
    continue
  fi
  if bash "$checker" "$set_name" "$log" "$floor_file" "$sets_file"; then
    echo "windows-agent-tests: set ${set_name} done in ${elapsed} s"
  else
    echo "windows-agent-tests: FAIL: set ${set_name}: the checks of the log failed (above)." >&2
    failed_sets="$failed_sets $set_name"
  fi
done

if [ -n "$failed_sets" ]; then
  echo "windows-agent-tests: FAILED sets:${failed_sets} (in $((SECONDS - total_started)) s)" >&2
  exit 1
fi
echo "windows-agent-tests: OK: every set passed ($(echo $wanted)) in $((SECONDS - total_started)) s"
