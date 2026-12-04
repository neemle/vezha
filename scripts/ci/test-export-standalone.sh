#!/usr/bin/env bash
# Self-test of the structural checks of export-standalone.sh (VEZHA-59 M3): each PLANTED defect of the allow-list, the
# overlay or the floor copy makes `export-standalone.sh --check-only` fail naming the reason; the real tree passes.
# The cargo steps (build + tests of the export) are covered by the job itself and by the planted run recorded in
# rust-backend/TESTING.md ("VEZHA-59 round 1"): a proto-less export makes the build red.
#
#   test-export-standalone.sh
#
# Exports the COMMITTED tree of this repository several times (about 30 s each; the scan is part of the export) into
# temp directories; nothing in the working tree is touched. Needs bash, git, tar, awk, sed, python3.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
script="$root/scripts/ci/export-standalone.sh"
allow="$root/ci/public-export/allowlist.txt"
overlay="$root/ci/public-export/overlay.txt"
floor="$root/ci/baselines/test-floor.txt"

failures=0
cases=0
planted=0
rc=0
out=""

check() { # check NAME EXPECTED-RC PATTERN
  local name=$1 want=$2 pattern=${3:-}
  cases=$((cases + 1))
  if [ "$rc" -ne "$want" ]; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc, expected $want"
    printf '%s\n' "$out" | tail -15 | sed 's/^/    | /'
  elif [ -n "$pattern" ] && ! printf '%s\n' "$out" | grep -Eq -- "$pattern"; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc as expected, but the output does not match /$pattern/"
    printf '%s\n' "$out" | tail -15 | sed 's/^/    | /'
  elif [ "$want" -ne 0 ]; then
    planted=$((planted + 1))
    echo "ok (red as planted, exit $rc): $name"
  else
    echo "ok (exit 0): $name"
  fi
}
run() { # run ARGS...: export-standalone.sh --check-only ARGS into a fresh directory
  rc=0
  out=$(bash "$script" --check-only "$@" 2>&1) || rc=$?
}

run
check "PASS the real tree: structure and floors in step" 0 'OK \(--check-only\)'

# the floor leaks: the private file is exported whole again (allow-list line back, overlay line gone)
{ cat "$allow"; echo 'ci/baselines/test-floor.txt'; } >"$tmp/allow-leak.txt"
grep -v 'test-floor' "$overlay" >"$tmp/overlay-noflo.txt"
run --allowlist "$tmp/allow-leak.txt" --overlay "$tmp/overlay-noflo.txt"
check "PLANTED the whole private test-floor.txt back in the allow-list (backend floors leak)" 1 'lines of other tiers \(.*(plain|db)'

# the floor is missing: neither the allow-list nor the overlay carries it
run --overlay "$tmp/overlay-noflo.txt"
check "PLANTED the overlay line of the floor file removed (the exported tree has none)" 1 'the export has no ci/baselines/test-floor.txt'

# the export omits the contracts the build script names
grep -vE '^proto/\*\*' "$allow" >"$tmp/allow-noproto.txt"
run --allowlist "$tmp/allow-noproto.txt"
check "PLANTED the allow-list without proto/** (agent/build.rs names files that are not exported)" 1 'build\.rs names \.\./proto/.*not in the export'

# the export omits the lock file (cargo build --locked would not have it)
{ cat "$allow"; echo '!agent/Cargo.lock'; } >"$tmp/allow-nolock.txt"
run --allowlist "$tmp/allow-nolock.txt"
check "PLANTED agent/Cargo.lock excluded from the export" 1 'the export has no agent/Cargo\.lock'

# the two floor copies drift apart
sed -E 's/^agent ([0-9]+)$/agent 1\1/' "$floor" >"$tmp/floor-drift.txt"
run --private-floor "$tmp/floor-drift.txt"
check "PLANTED a private agent floor that differs from the exported one" 1 "floor drift: 'agent'"

sed -E 's/^agent-windows-rdp ([0-9]+)$/agent-windows-rdp 1\1/' "$floor" >"$tmp/floor-drift2.txt"
run --private-floor "$tmp/floor-drift2.txt"
check "PLANTED a private agent-windows-rdp floor that differs from the exported one" 1 "floor drift: 'agent-windows-rdp'"

# VEZHA-26 R1 (run8-ci-r1): one agent-windows-<set> line per set, all of them compared
sed -E 's/^agent-windows-files ([0-9]+)$/agent-windows-files 1\1/' "$floor" >"$tmp/floor-drift3.txt"
run --private-floor "$tmp/floor-drift3.txt"
check "PLANTED a private agent-windows-files floor that differs from the exported one" 1 "floor drift: 'agent-windows-files'"
{ cat "$floor"; echo "agent-windows-newset 5"; } >"$tmp/floor-extra.txt"
run --private-floor "$tmp/floor-extra.txt"
check "PLANTED a set floor line that only the private copy has" 1 "the exported floor file has no single 'agent-windows-newset <number>' line"

# the golden file list (QA Q2/Q4): the exported file set is the reviewed one, nothing more, nothing less
golden="$root/ci/public-export/expected-files.txt"
{ cat "$allow"; echo 'tools/arch-check/Cargo.toml'; } >"$tmp/allow-extra.txt"
run --allowlist "$tmp/allow-extra.txt"
check "PLANTED the allow-list publishes one more file (a private build file): the golden list is not edited" 1 'published, not in the golden list: tools/arch-check/Cargo\.toml'
{ cat "$allow"; echo '!agent/clippy.toml'; } >"$tmp/allow-less.txt"
run --allowlist "$tmp/allow-less.txt"
check "PLANTED a file that neither build nor tests read (agent/clippy.toml) dropped from the export" 1 'in the golden list, not exported: agent/clippy\.toml'
grep -v '^agent/build\.rs$' "$golden" >"$tmp/golden-less.txt"
run --manifest "$tmp/golden-less.txt"
check "PLANTED a golden list that lacks a published file" 1 'published, not in the golden list: agent/build\.rs'

# the export directory must be outside the repository
rc=0
out=$(bash "$script" --check-only --keep "$root/export-standalone-x" 2>&1) || rc=$?
check "PLANTED --keep inside the repository (the build would see the private tree)" 2 'must be outside the repository'

# show_log: a failed self-test of the export prints its log (a hosted run once failed with only `ok` lines in the last 20 lines of the
# log, the script having died silently under set -e). The function is cut out of the script and run on fixture logs: a short log is
# printed whole with the exit code; a long one is printed as its FAIL-like lines plus its last 120 lines, so a failure early in
# the log and a silent death at its end are both visible.
sl_src="$tmp/show-log.sh"
awk '/^show_log\(\) \{$/ { p = 1 } p { print } p && /^\}$/ { exit }' "$script" >"$sl_src"
if [ -s "$sl_src" ] && bash -n "$sl_src"; then
  i=0; while [ "$i" -lt 40 ]; do echo "  ok    short case $i"; i=$((i + 1)); done >"$tmp/log-short.txt"
  { i=0; while [ "$i" -lt 600 ]; do
      echo "  ok    long case $i"
      [ "$i" != 77 ] || echo "  FAIL  planted failure at line 78"
      i=$((i + 1))
    done; } >"$tmp/log-long.txt"
  rc=0; out=$(bash -c '. "$1"; show_log "$2" 3' _ "$sl_src" "$tmp/log-short.txt" 2>&1) || rc=$?
  check "show_log: a short log is printed whole, with the exit code" 0 'exit code 3, 40 lines'
  rc=0; printf '%s\n' "$out" | grep -q 'short case 0$' && printf '%s\n' "$out" | grep -q 'short case 39$' || rc=1
  check "show_log: ... its first and its last line are both there" 0
  rc=0; out=$(bash -c '. "$1"; show_log "$2" 1' _ "$sl_src" "$tmp/log-long.txt" 2>&1) || rc=$?
  check "show_log: a long log names its exit code and its size" 0 'exit code 1, 601 lines'
  rc=0; printf '%s\n' "$out" | grep -q 'planted failure at line 78' || rc=1
  check "show_log: a long log still shows a FAIL line that is far above its tail" 0
  rc=0; printf '%s\n' "$out" | grep -q 'long case 599$' && printf '%s\n' "$out" | grep -q 'long case 480$' && ! printf '%s\n' "$out" | grep -q 'long case 479$' || rc=1
  check "show_log: ... and exactly the last 120 lines of it (case 480 to 599)" 0
else
  rc=1; out="the function show_log() is missing from export-standalone.sh"
  check "show_log: the function exists" 0
fi

echo
echo "test-export-standalone: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-export-standalone: FAILED" >&2
  exit 1
fi
echo "test-export-standalone: OK"
