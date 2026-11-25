#!/usr/bin/env bash
# Self-test of scripts/ci/agent-tests.sh (VEZHA-223): runs the script against a FAKE `cargo` that
# prints canned `test result:` lines, and checks that the script passes when the floor is met and
# fails on every way a "green" agent test job could be empty or broken.
#
#   test-agent-tests.sh
#
# Runs on the committed/working tree without touching it (a copy of the script and the floor file
# live in a mktemp directory, removed on exit; no real cargo, no compile). Needs bash, awk, grep,
# coreutils (`timeout`, `sleep`), Linux or macOS. Exit 0 when every case behaves as expected.
# The awk programs given to edit_floor are single-quoted on purpose ($2 is awk's, not the shell's).
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

# The hanging-cargo cases need a real GNU `timeout`: without it agent-tests.sh runs unbounded (a local
# convenience) and a cargo that ignores SIGTERM would hang this self-test forever. Fail at once instead.
command -v timeout >/dev/null 2>&1 || {
  echo "test-agent-tests: GNU timeout not found (coreutils; on macOS: brew install coreutils, and put its gnubin directory first in PATH)." >&2
  exit 2
}

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# A copy of the tree the script reads: itself, the floor file, an agent/ directory to run in.
fresh() {
  rm -rf "$tmp/t"
  mkdir -p "$tmp/t/scripts/ci" "$tmp/t/ci/baselines" "$tmp/t/agent" "$tmp/bin"
  cp "$root/scripts/ci/agent-tests.sh" "$tmp/t/scripts/ci/"
  cp "$root/ci/baselines/test-floor.txt" "$tmp/t/ci/baselines/"
  rm -f "$tmp/out" "$tmp/args" "$tmp/pwd"
}

# The fake cargo: records its arguments and directory, prints $FAKE_OUT, exits $FAKE_RC; with
# FAKE_HANG set it never returns (the timeout case).
#   FAKE_HANG=1       never returns (the timeout case); FAKE_HANG=ignore-term ignores SIGTERM as well,
#                     so only the --kill-after SIGKILL ends it (exit 137, not 124)
#   FAKE_ERR=FILE     also prints that file on stderr (the stdout/stderr interleaving of the real cargo)
#   FAKE_BIG=N        prints N lines of test names first (a very large log)
cat >"$tmp/bin-cargo" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$FAKE_ARGS"
pwd >"$FAKE_PWD"
if [ "${FAKE_HANG:-}" = ignore-term ]; then
  trap '' TERM
  while true; do sleep 1; done
fi
if [ -n "${FAKE_HANG:-}" ]; then exec sleep 30; fi
if [ -n "${FAKE_BIG:-}" ]; then
  seq 1 "$FAKE_BIG" | sed -e 's/^/test some::module::test_number_/; s/$/ ... ok/'
fi
cat "$FAKE_OUT"
if [ -n "${FAKE_ERR:-}" ]; then cat "$FAKE_ERR" >&2; fi
exit "${FAKE_RC:-0}"
EOF
mkdir -p "$tmp/bin"
cp "$tmp/bin-cargo" "$tmp/bin/cargo"
chmod +x "$tmp/bin/cargo"

# cargo_prints LINES...: what the fake cargo prints on stdout
cargo_prints() { printf '%s\n' "$@" >"$tmp/fake-out"; }
result() { echo "test result: $1. $2 passed; $3 failed; ${4:-0} ignored; 0 measured; 0 filtered out; finished in 0.42s"; }

floor=$(awk '$1 == "agent" && $2 ~ /^[0-9]+$/ { print $2 }' "$root/ci/baselines/test-floor.txt")
if [ -z "$floor" ]; then
  echo "test-agent-tests: no 'agent <number>' line in ci/baselines/test-floor.txt" >&2
  exit 1
fi

failures=0
# run NAME WANT_EXIT WANT_TEXT [ENV=VALUE...]: run the script in the copy against the fake cargo,
# compare the exit status, and look for WANT_TEXT (fixed string; '-' = no text expected) in the output
run() {
  local name=$1 want=$2 text=$3 rc=0
  shift 3
  (cd "$tmp/t" && env PATH="$tmp/bin:$PATH" FAKE_OUT="$tmp/fake-out" FAKE_ARGS="$tmp/args" FAKE_PWD="$tmp/pwd" "$@" \
    bash scripts/ci/agent-tests.sh >"$tmp/out" 2>&1) || rc=$?
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL $name: script exit $rc, expected $want"
    sed -e 's/^/     | /' "$tmp/out"
    failures=$((failures + 1))
  elif [ "$text" != "-" ] && ! grep -qF -- "$text" "$tmp/out"; then
    echo "FAIL $name: exit $rc as expected, but the output lacks: $text"
    sed -e 's/^/     | /' "$tmp/out"
    failures=$((failures + 1))
  else
    echo "ok   $name"
  fi
}

# --- the floor file itself: the backend's awk must still read its two tiers, and not the agent line
# floor_of is the REAL function of backend-tests.sh, cut out of it (a copy here could drift from it);
# it reads the global floor_file
# shellcheck disable=SC2034
floor_file="$root/ci/baselines/test-floor.txt"
sed -n '/^floor_of() {$/,/^}$/p' "$root/scripts/ci/backend-tests.sh" >"$tmp/backend-floor-of.sh"
if ! grep -q '^floor_of()' "$tmp/backend-floor-of.sh"; then
  echo "FAIL backend-tests.sh: no floor_of function found to check the floor file against"
  failures=$((failures + 1))
fi
# shellcheck source=/dev/null
. "$tmp/backend-floor-of.sh"
for tier in plain db agent; do
  n=$(awk -v tier="$tier" '$1 == tier' "$root/ci/baselines/test-floor.txt" | wc -l)
  v=$(floor_of "$tier" || true)
  if [ "$n" -eq 1 ] && [[ $v =~ ^[0-9]+$ ]] && [ "$v" -gt 0 ]; then
    echo "ok   test-floor.txt: exactly one '$tier <n>' line ($v)"
  else
    echo "FAIL test-floor.txt: '$tier' has $n line(s), parsed value '$v'"
    failures=$((failures + 1))
  fi
done

# --- behaviour of the script
fresh; cargo_prints "running tests" "$(result ok "$floor" 0)"
run "floor met exactly" 0 "OK: ${floor} passed (floor ${floor})"
grep -q NOTICE "$tmp/out" && { echo "FAIL floor met exactly: a raise-it notice at the floor itself"; failures=$((failures + 1)); } || echo "ok   no notice at the floor"
if [ "$(cat "$tmp/args")" = "test --locked" ] && [ "$(cat "$tmp/pwd")" = "$tmp/t/agent" ]; then
  echo "ok   cargo was called as 'cargo test --locked' in agent/"
else
  echo "FAIL cargo call: args '$(cat "$tmp/args")', directory '$(cat "$tmp/pwd")'"
  failures=$((failures + 1))
fi

fresh; cargo_prints "$(result ok $((floor + 2)) 0)"
run "above the floor: passes and says to raise it" 0 "set 'agent $((floor + 2))'"

fresh; cargo_prints "$(result ok $((floor - 20)) 0)" "$(result ok 15 0)" "$(result ok 5 0 1)" "$(result ok 0 0)"
run "counts are summed over test binaries" 0 "OK: ${floor} passed (floor ${floor}) in 4 test binaries"

fresh; cargo_prints "$(result ok $((floor - 1)) 0)"
run "one test below the floor" 1 "below the committed floor of ${floor}"

fresh; cargo_prints "$(result ok 0 0)"
run "zero tests" 1 "ran 0 tests"

fresh; cargo_prints "$(result ok 0 0)" "$(result ok 0 0 3)"
run "zero tests, only ignored ones" 1 "ran 0 tests"

fresh; cargo_prints "Finished test profile" "running 0 tests"
run "no 'test result:' line at all" 1 "no 'test result:' line at all"

fresh; cargo_prints "test tests::boom ... FAILED" "$(result FAILED $((floor - 1)) 1)"
run "a failing test (cargo exits 101)" 1 "FAILED (exit 101)" FAKE_RC=101

fresh; cargo_prints "$(result ok "$floor" 0)"
run "a compile error (cargo exits 101, no test line)" 1 "FAILED (exit 101)" FAKE_RC=101

fresh; cargo_prints "$(result FAILED "$floor" 1)"
run "a failed count although cargo exited 0" 1 "failed although cargo exited 0"

fresh; : >"$tmp/fake-out"
run "the timeout: a hanging cargo is killed and fails" 1 "TIMED OUT after 2 s" FAKE_HANG=1 VEZHA_CI_AGENT_TIMEOUT=2

fresh; cargo_prints "$(result ok "$floor" 0)"
run "a zero timeout is refused" 2 "must be a positive number" VEZHA_CI_AGENT_TIMEOUT=0
run "a non-numeric timeout is refused" 2 "must be a positive number" VEZHA_CI_AGENT_TIMEOUT=soon

fresh; sed -e '/^agent /d' "$tmp/t/ci/baselines/test-floor.txt" >"$tmp/f" && cp "$tmp/f" "$tmp/t/ci/baselines/test-floor.txt"; cargo_prints "$(result ok "$floor" 0)"
run "no agent line in the floor file" 1 "no 'agent <number>' line"

fresh; sed -e 's/^agent .*/agent lots/' "$tmp/t/ci/baselines/test-floor.txt" >"$tmp/f" && cp "$tmp/f" "$tmp/t/ci/baselines/test-floor.txt"; cargo_prints "$(result ok "$floor" 0)"
run "a non-numeric agent floor" 1 "no 'agent <number>' line"

fresh; rm "$tmp/t/ci/baselines/test-floor.txt"; cargo_prints "$(result ok "$floor" 0)"
run "no floor file" 1 "test-floor.txt is missing"

fresh; rmdir "$tmp/t/agent"; cargo_prints "$(result ok "$floor" 0)"
run "no agent/ directory" 1 "agent is missing"

# --- QA round (VEZHA-223): the floor line, the counting, the environment, the exit codes, the cleanup
# edit_floor AWK_PROGRAM: change the floor file of the copy (awk, not sed: \r and \n in a sed replacement are GNU only)
edit_floor() { awk "$1" "$tmp/t/ci/baselines/test-floor.txt" >"$tmp/f" && cp "$tmp/f" "$tmp/t/ci/baselines/test-floor.txt"; }
# no_cargo_call: cargo must not have been started (a bad floor fails BEFORE the run)
no_cargo_call() {
  if [ ! -e "$tmp/args" ]; then echo "ok   $1: cargo was not started"; else echo "FAIL $1: cargo was started"; failures=$((failures + 1)); fi
}

fresh; printf 'agent 99\n' >>"$tmp/t/ci/baselines/test-floor.txt"; cargo_prints "$(result ok "$floor" 0)"
run "two 'agent' lines are refused (a two-line floor would silently skip the check)" 1 "no 'agent <number>' line"
no_cargo_call "two agent lines"

fresh; edit_floor '/^agent / { $2 = "99999999999999999999" } { print }'; cargo_prints "$(result ok "$floor" 0)"
run "an agent floor of 20 digits is refused (it would break the integer comparison)" 1 "no 'agent <number>' line"

fresh; edit_floor '/^agent / { $0 = $0 "   " } { print }'; cargo_prints "$(result ok "$floor" 0)"
run "an agent line with trailing spaces is read" 0 "OK: ${floor} passed (floor ${floor})"

fresh; edit_floor '{ printf "%s\r\n", $0 }'; cargo_prints "$(result ok "$floor" 0)"
run "a floor file with CRLF line ends fails closed (the number is not a number)" 1 "no 'agent <number>' line"

fresh; edit_floor '/^agent / { $2 = "0" $2 } { print }'; cargo_prints "$(result ok "$floor" 0)"
run "a leading zero is decimal, not octal (agent 058 is 58)" 0 "OK: ${floor} passed"

fresh; edit_floor '/^agent / { print "# agent 99 (a comment naming the tier)"; print "agentx 99"; print "  agent " $2; next } { print }'; cargo_prints "$(result ok "$floor" 0)"
run "comment lines and other first words are not agent lines; leading blanks are fine" 0 "OK: ${floor} passed (floor ${floor})"

fresh; cargo_prints "$(result ok "$floor" 0 0 3 9)"
run "a result line with measured and filtered out counts" 0 "OK: ${floor} passed (floor ${floor}) in 1 test binaries"

fresh; cargo_prints "$(result ok "$((floor - 10))" 0)" "$(result ok 10 0)" "$(result FAILED 4 1)" "$(result ok 0 0)"
run "a failed count in the third of four binaries, cargo exit 0" 1 "1 test(s) failed although cargo exited 0"

fresh; cargo_prints "$(result ok "$floor" 0)" "$(result ok 0 0)"
run "a trailing doc-tests binary with no test is fine" 0 "OK: ${floor} passed (floor ${floor}) in 2 test binaries"

fresh; cargo_prints "   $(result ok 999 0)" "stray text $(result ok 999 0)" "$(result ok "$floor" 0)"
run "indented and mid-line 'test result:' text is not counted" 0 "OK: ${floor} passed (floor ${floor}) in 1 test binaries"

fresh; : >"$tmp/fake-out"; result ok "$floor" 0 >"$tmp/fake-err"
run "the result line on stderr is read as well (2>&1)" 0 "OK: ${floor} passed (floor ${floor})" FAKE_ERR="$tmp/fake-err"

fresh; cargo_prints "$(result ok "$floor" 0)"
run "a very large log (150000 lines) is read" 0 "OK: ${floor} passed (floor ${floor})" FAKE_BIG=150000

fresh; cargo_prints "$(result ok 999 0)"
run "RUST_TEST_NOCAPTURE is refused (tests could print 'test result:' lines into the counted stream)" 1 "RUST_TEST_NOCAPTURE is set" RUST_TEST_NOCAPTURE=1
no_cargo_call "RUST_TEST_NOCAPTURE"

fresh; cargo_prints "$(result ok "$floor" 0)"
(cd "$tmp/t" && env PATH="$tmp/bin:$PATH" FAKE_OUT="$tmp/fake-out" FAKE_ARGS="$tmp/args" FAKE_PWD="$tmp/pwd" bash scripts/ci/agent-tests.sh --nope >"$tmp/out" 2>&1) && rc=0 || rc=$?
if [ "$rc" -eq 2 ] && grep -qF "usage:" "$tmp/out"; then echo "ok   an argument is refused (exit 2)"; else echo "FAIL an argument: exit $rc"; failures=$((failures + 1)); fi

# exit codes 124 / 137 that did NOT come from the timeout are not called a timeout
fresh; cargo_prints "$(result ok "$floor" 0)"
run "exit 137 at once (the out-of-memory killer) is a failure, not a timeout" 1 "FAILED (exit 137)" FAKE_RC=137
grep -q 'TIMED OUT' "$tmp/out" && { echo "FAIL exit 137: called a timeout"; failures=$((failures + 1)); } || echo "ok   exit 137 at once: not called a timeout"
fresh; cargo_prints "$(result ok "$floor" 0)"
run "exit 124 at once (not from timeout) is a failure, not a timeout" 1 "FAILED (exit 124)" FAKE_RC=124

# a cargo that ignores SIGTERM is ended by --kill-after (exit 137 AFTER the bound): still a timeout
fresh; : >"$tmp/fake-out"
run "a cargo that ignores SIGTERM: killed after the bound, reported as a timeout (exit 137)" 1 "TIMED OUT after 1 s (exit 137)" FAKE_HANG=ignore-term VEZHA_CI_AGENT_TIMEOUT=1

# the temp directory (the log) is removed after a normal run, a failure and a SIGTERM
mkdir -p "$tmp/td"
fresh; cargo_prints "$(result ok "$floor" 0)"
run "a normal run leaves no temp directory" 0 "OK:" TMPDIR="$tmp/td"
if [ -z "$(ls -A "$tmp/td")" ]; then echo "ok   no temp directory left after a normal run"; else echo "FAIL left in TMPDIR: $(ls -A "$tmp/td")"; failures=$((failures + 1)); fi
fresh; cargo_prints "$(result ok 1 0)"
run "a run below the floor leaves no temp directory" 1 "below the committed floor" TMPDIR="$tmp/td"
if [ -z "$(ls -A "$tmp/td")" ]; then echo "ok   no temp directory left after a failed run"; else echo "FAIL left in TMPDIR: $(ls -A "$tmp/td")"; failures=$((failures + 1)); fi
fresh; cargo_prints "$(result ok "$floor" 0)"
cd "$tmp/t"
env TMPDIR="$tmp/td" PATH="$tmp/bin:$PATH" FAKE_OUT="$tmp/fake-out" FAKE_ARGS="$tmp/args" FAKE_PWD="$tmp/pwd" FAKE_HANG=1 \
  bash scripts/ci/agent-tests.sh >"$tmp/out" 2>&1 &
script_pid=$!
cd "$root"
waited=0
while [ -z "$(ls -A "$tmp/td")" ] && [ "$waited" -lt 50 ]; do sleep 0.1; waited=$((waited + 1)); done
kill -TERM "$script_pid" 2>/dev/null || true
wait "$script_pid" 2>/dev/null || true
if [ -z "$(ls -A "$tmp/td")" ] && [ "$waited" -lt 50 ]; then echo "ok   no temp directory left after SIGTERM to the script"; else echo "FAIL temp directory after SIGTERM: waited $waited, left: $(ls -A "$tmp/td")"; failures=$((failures + 1)); fi

# --- the checks of the `Agent tests (Windows)` job (windows-agent-tests-check.sh, VEZHA-26 R1 QA-fix):
# fake `cargo test` logs, no Windows needed. The floor is the real 'agent-windows-rdp' line.
wfloor=$(awk '$1 == "agent-windows-rdp" && $2 ~ /^[0-9]+$/ { print $2 }' "$root/ci/baselines/test-floor.txt")
if [ -z "$wfloor" ]; then
  echo "FAIL test-floor.txt: no 'agent-windows-rdp <number>' line (the floor of the Windows job)"
  failures=$((failures + 1))
  wfloor=1
fi
wcheck="$root/scripts/ci/windows-agent-tests-check.sh"

# winlog FILE WIRE HOST OTHER: a fake log with that many passing tests of vnc::rdp::wire_tests::,
# vnc::rdp_host::tests:: and of other modules, then one `test result:` line
winlog() {
  local f=$1 wire=$2 host=$3 other=$4 i
  : >"$f"
  for ((i = 1; i <= wire; i++)); do echo "test vnc::rdp::wire_tests::case_$i ... ok" >>"$f"; done
  for ((i = 1; i <= host; i++)); do echo "test vnc::rdp_host::tests::case_$i ... ok" >>"$f"; done
  for ((i = 1; i <= other; i++)); do echo "test grpc::client::tests::case_$i ... ok" >>"$f"; done
  echo "test result: ok. $((wire + host + other)) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s" >>"$f"
}
# wrun NAME WANT TEXT LOG [FLOOR_FILE]
wrun() {
  local name=$1 want=$2 text=$3 lg=$4 ff=${5:-$root/ci/baselines/test-floor.txt} rc=0
  bash "$wcheck" "$lg" "$ff" >"$tmp/wout" 2>&1 || rc=$?
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL $name: windows check exit $rc, expected $want"
    sed -e 's/^/     | /' "$tmp/wout"
    failures=$((failures + 1))
  elif [ "$text" != "-" ] && ! grep -qF -- "$text" "$tmp/wout"; then
    echo "FAIL $name: exit $rc as expected, but the output lacks: $text"
    sed -e 's/^/     | /' "$tmp/wout"
    failures=$((failures + 1))
  else
    echo "ok   $name"
  fi
}

winlog "$tmp/w.log" $((wfloor - 3)) 3 10
wrun "windows job: exactly the floor of RDP tests passes" 0 "floor ${wfloor})" "$tmp/w.log"
winlog "$tmp/w.log" $((wfloor - 4)) 3 10
wrun "windows job: one RDP test fewer than the floor fails" 1 "below the committed floor of ${wfloor}" "$tmp/w.log"
winlog "$tmp/w.log" $((wfloor + 2)) 3 10
wrun "windows job: more RDP tests than the floor passes and prints the line to raise it" 0 "raise it: set 'agent-windows-rdp $((wfloor + 5))'" "$tmp/w.log"
winlog "$tmp/w.log" $((wfloor - 3)) 3 500
wrun "windows job: tests of other modules do not make up for missing RDP tests" 0 "floor ${wfloor})" "$tmp/w.log"
winlog "$tmp/w.log" $((wfloor - 4)) 3 500
wrun "windows job: 500 other tests do not hide one missing RDP test" 1 "below the committed floor" "$tmp/w.log"
winlog "$tmp/w.log" 0 3 0
wrun "windows job: no passing test of vnc::rdp::wire_tests fails" 1 "no passing test of vnc::rdp::wire_tests::" "$tmp/w.log"
winlog "$tmp/w.log" "$wfloor" 0 0
wrun "windows job: no passing test of vnc::rdp_host::tests fails" 1 "no passing test of vnc::rdp_host::tests::" "$tmp/w.log"
winlog "$tmp/w.log" $((wfloor - 3)) 3 0
echo "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s" >>"$tmp/w.log"
wrun "windows job: a failed test fails even with the RDP floor met" 1 "a test failed" "$tmp/w.log"
printf 'running 0 tests\n' >"$tmp/w.log"
wrun "windows job: no test result line fails" 1 "no test ran" "$tmp/w.log"
: >"$tmp/w.log"
wrun "windows job: an empty log fails" 1 "no test ran" "$tmp/w.log"
wrun "windows job: a missing log fails" 1 "does not exist" "$tmp/no-such.log"
winlog "$tmp/w.log" $((wfloor - 3)) 3 0
sed -e 's/$/\r/' "$tmp/w.log" >"$tmp/w-crlf.log"
wrun "windows job: a log with CRLF line ends is read the same (equal to the floor)" 0 "floor ${wfloor})" "$tmp/w-crlf.log"
# a 'test ... FAILED' line is not a passing test
winlog "$tmp/w.log" $((wfloor - 4)) 3 0
echo "test vnc::rdp::wire_tests::broken ... FAILED" >>"$tmp/w.log"
wrun "windows job: a FAILED line is not counted as a passing RDP test" 1 "below the committed floor" "$tmp/w.log"
# a prefix collision: vnc::rdp_hostile:: is neither module
winlog "$tmp/w.log" $((wfloor - 4)) 3 0
echo "test vnc::rdp_hostile::tests::x ... ok" >>"$tmp/w.log"
wrun "windows job: a module that only starts with the same letters is not counted" 1 "below the committed floor" "$tmp/w.log"
# the floor file: missing line, two lines, not a number
winlog "$tmp/w.log" $((wfloor - 3)) 3 0
grep -v '^agent-windows-rdp' "$root/ci/baselines/test-floor.txt" >"$tmp/ff-none.txt"
wrun "windows job: a floor file without the line fails" 1 "no 'agent-windows-rdp <number>' line" "$tmp/w.log" "$tmp/ff-none.txt"
{ cat "$root/ci/baselines/test-floor.txt"; echo "agent-windows-rdp 1"; } >"$tmp/ff-two.txt"
wrun "windows job: a floor file with two lines fails (the floor of 1 would let anything through)" 1 "exactly one" "$tmp/w.log" "$tmp/ff-two.txt"
sed -e 's/^agent-windows-rdp .*/agent-windows-rdp many/' "$root/ci/baselines/test-floor.txt" >"$tmp/ff-nan.txt"
wrun "windows job: a floor that is not a number fails" 1 "exactly one" "$tmp/w.log" "$tmp/ff-nan.txt"
wrun "windows job: a missing floor file fails" 1 "is missing" "$tmp/w.log" "$tmp/no-such-floor.txt"
# the agent tier reads its own line only: the Windows line does not disturb it
if [ "$(awk '$1 == "agent"' "$root/ci/baselines/test-floor.txt" | wc -l)" -eq 1 ]; then
  echo "ok   test-floor.txt: the agent-windows-rdp line is not an 'agent' line"
else
  echo "FAIL test-floor.txt: more than one 'agent' line"
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "test-agent-tests: $failures case(s) failed" >&2
  exit 1
fi
echo "test-agent-tests: all cases behave as expected"
