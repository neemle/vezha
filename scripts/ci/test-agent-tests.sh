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

# --- the `Agent tests (Windows)` job (VEZHA-26 R1, slice run8-ci-r1): the real set and floor files, the checks of one set
# (windows-agent-tests-check.sh) on fake `cargo test` logs and the runner (windows-agent-tests.sh) against a fake cargo.
# No Windows needed. The sets and the floors it reads are temp copies, except the first block, which reads the real ones.
wsets="$root/ci/windows-test-sets.txt"
wfloors="$root/ci/baselines/test-floor.txt"
wcheck="$root/scripts/ci/windows-agent-tests-check.sh"
wrunner="$root/scripts/ci/windows-agent-tests.sh"

# The real files agree: every set has exactly one floor line `agent-windows-<set> <n>` (n > 0), every
# `agent-windows-*` floor line names a set, the entries are well formed (two segments or more), no entry twice,
# and the set `rdp` (the first one) is there.
if [ ! -f "$wsets" ]; then
  echo "FAIL ci/windows-test-sets.txt is missing"
  failures=$((failures + 1))
else
  real_sets=$(tr -d '\r' <"$wsets" | awk '!/^[[:space:]]*(#.*)?$/ && !seen[$1]++ { print $1 }')
  [ -n "$real_sets" ] || { echo "FAIL ci/windows-test-sets.txt defines no set"; failures=$((failures + 1)); }
  for s in $real_sets; do
    n=$(awk -v t="agent-windows-$s" '$1 == t' "$wfloors" | wc -l)
    v=$(awk -v t="agent-windows-$s" '$1 == t { print $2 }' "$wfloors")
    if [ "$n" -eq 1 ] && [[ $v =~ ^[0-9]+$ ]] && [ "$v" -gt 0 ]; then
      echo "ok   test-floor.txt: exactly one 'agent-windows-$s <n>' line ($v) for the set $s"
    else
      echo "FAIL test-floor.txt: the set '$s' has $n floor line(s) 'agent-windows-$s', parsed value '$v'"
      failures=$((failures + 1))
    fi
  done
  for t in $(awk '$1 ~ /^agent-windows-/ { print $1 }' "$wfloors"); do
    if ! printf '%s\n' "$real_sets" | grep -qx -- "${t#agent-windows-}"; then
      echo "FAIL test-floor.txt: '$t' is a floor of no set in ci/windows-test-sets.txt"
      failures=$((failures + 1))
    fi
  done
  if printf '%s\n' "$real_sets" | grep -qx rdp; then echo "ok   ci/windows-test-sets.txt: the set rdp is there"; else echo "FAIL the set rdp is missing"; failures=$((failures + 1)); fi
  dup=$(tr -d '\r' <"$wsets" | awk '!/^[[:space:]]*(#.*)?$/ { print $2 }' | sort | uniq -d)
  if [ -z "$dup" ]; then echo "ok   ci/windows-test-sets.txt: no entry twice"; else echo "FAIL ci/windows-test-sets.txt: entries twice: $dup"; failures=$((failures + 1)); fi
  badw=$(tr -d '\r' <"$wsets" | awk '!/^[[:space:]]*(#.*)?$/ { if (NF != 2) print "(not SET ENTRY) " $0; else print $2 }' | grep -Ev '^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)+(::)?$' || true)
  if [ -z "$badw" ]; then echo "ok   ci/windows-test-sets.txt: every line is 'SET ENTRY', every entry a path of two segments or more"; else echo "FAIL ci/windows-test-sets.txt: $badw"; failures=$((failures + 1)); fi
  # no entry may name a module that can touch the machine: the services, the registry, the firewall, the RDP bridge's real host
  danger=$(tr -d '\r' <"$wsets" | awk '!/^[[:space:]]*(#.*)?$/ { print $2 }' | grep -E '^(service|grpc|upgrade|enrol|terminal|process|adapters::platform|adapters::collectors)::|^adapters::commands::(upgrade|session|docker|dirwatch|forensics)' || true)
  if [ -z "$danger" ]; then echo "ok   ci/windows-test-sets.txt: no entry in a module that touches services, the upgrade, terminals or processes"; else echo "FAIL ci/windows-test-sets.txt: dangerous entries: $danger"; failures=$((failures + 1)); fi
fi

# (run8-ci-r1-qa) the deny pattern above names services, grpc, upgrade, terminals and some adapters; it did not name the whole
# `adapters::commands` test modules (they dispatch every command family, upgrade and Docker included, with the default
# handlers), the real screen (`vnc::capture`, `vnc::win_desktop`), the input layer, the `mcp`/`metrics`/`integrity` code that
# starts processes, the top-level upgrade tripwires, nor a whole `adapters::declarative::` subtree (about 1 000 tests). A MODULE
# entry (ending in `::`) in any of them is a review point that the self-test turns red; a full test name is not matched here
# (the one allowed name of `adapters::commands::tests` is read by hand, see the header of the sets file).
if [ -f "$wsets" ]; then
  danger2=$(tr -d '\r' <"$wsets" | awk '!/^[[:space:]]*(#.*)?$/ { print $2 }' \
    | grep '::$' | grep -E '^(vnc::(capture|win_desktop|input)::|adapters::commands::(tests|qa_tests|dispatch_golden_tests)::|adapters::commands::$|adapters::declarative::$|adapters::$|mcp::|metrics::|integrity::|upgrade::|qa8_tests::|vezha61b[a-z]*_tests::|wake_lock::|sampling::|ports::|tls::|events::|config::|wire::)' || true)
  if [ -z "$danger2" ]; then echo "ok   ci/windows-test-sets.txt: no module entry in the whole commands tests, the real screen, the input layer, mcp, metrics, integrity, the upgrade tripwires or a whole declarative subtree"; else echo "FAIL ci/windows-test-sets.txt: module entries a runner must not run: $danger2"; failures=$((failures + 1)); fi
fi

# the temp copies: two sets, one with a full test name, floors for both
cat >"$tmp/w-sets.txt" <<'EOF'
# the sets of the self-test
alpha  vnc::rdp::
alpha  vnc::rdp_host::
beta   adapters::declarative::log_tests::
beta   adapters::commands::tests::one_exact_test_name
EOF
cat >"$tmp/w-floor.txt" <<'EOF'
agent 10
agent-windows-alpha 6
agent-windows-beta 5
EOF

# winlog FILE ALPHA_RDP ALPHA_HOST OTHER: a fake log with that many passing tests of vnc::rdp::wire_tests::,
# vnc::rdp_host::tests:: and of a module outside every set, then one `test result:` line
winlog() {
  local f=$1 wire=$2 host=$3 other=$4 i
  : >"$f"
  for ((i = 1; i <= wire; i++)); do echo "test vnc::rdp::wire_tests::case_$i ... ok" >>"$f"; done
  for ((i = 1; i <= host; i++)); do echo "test vnc::rdp_host::tests::case_$i ... ok" >>"$f"; done
  for ((i = 1; i <= other; i++)); do echo "test grpc::client::tests::case_$i ... ok" >>"$f"; done
  echo "test result: ok. $((wire + host + other)) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s" >>"$f"
}
# wrun NAME WANT TEXT SET LOG [FLOOR_FILE [SETS_FILE]]
wrun() {
  local name=$1 want=$2 text=$3 set=$4 lg=$5 ff=${6:-$tmp/w-floor.txt} sf=${7:-$tmp/w-sets.txt} rc=0
  bash "$wcheck" "$set" "$lg" "$ff" "$sf" >"$tmp/wout" 2>&1 || rc=$?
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

# --- the checks of one set
winlog "$tmp/w.log" 3 3 0
wrun "windows set: exactly the floor of tests passes" 0 "set alpha: 6 tests passed (floor 6)" alpha "$tmp/w.log"
winlog "$tmp/w.log" 3 2 0
wrun "windows set: one test fewer than the floor fails" 1 "below the committed floor of 6" alpha "$tmp/w.log"
winlog "$tmp/w.log" 5 3 0
wrun "windows set: more tests than the floor passes and prints the line to raise it" 0 "raise it: set 'agent-windows-alpha 8'" alpha "$tmp/w.log"
winlog "$tmp/w.log" 3 3 1
wrun "windows set: a passing test of a module outside the allow-list FAILS the set (a filter matched too much)" 1 "1 test(s) outside the allow-list" alpha "$tmp/w.log"
grep -q 'grpc::client::tests::case_1' "$tmp/wout" && echo "ok   windows set: the outside test is named in the output" || { echo "FAIL windows set: the outside test is not named"; failures=$((failures + 1)); }
winlog "$tmp/w.log" 3 3 500
wrun "windows set: 500 outside tests fail it, they never make up for missing ones" 1 "500 test(s) outside the allow-list" alpha "$tmp/w.log"
winlog "$tmp/w.log" 3 3 0
echo "test grpc::client::tests::skipped ... ignored" >>"$tmp/w.log"
wrun "windows set: an ignored test outside the allow-list fails too" 1 "outside the allow-list" alpha "$tmp/w.log"
winlog "$tmp/w.log" 0 6 0
wrun "windows set: an entry with no passing test fails (vnc::rdp::)" 1 "no passing test for these entries" alpha "$tmp/w.log"
grep -qF 'vnc::rdp::' "$tmp/wout" && echo "ok   windows set: the empty entry is named" || { echo "FAIL windows set: the empty entry is not named"; failures=$((failures + 1)); }
winlog "$tmp/w.log" 6 0 0
wrun "windows set: no passing test of the second entry fails (vnc::rdp_host::)" 1 "vnc::rdp_host::" alpha "$tmp/w.log"
winlog "$tmp/w.log" 3 3 0
echo "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s" >>"$tmp/w.log"
wrun "windows set: a failed test fails even with the floor met" 1 "a test failed" alpha "$tmp/w.log"
winlog "$tmp/w.log" 3 3 0
echo "test vnc::rdp::wire_tests::broken ... FAILED" >>"$tmp/w.log"
wrun "windows set: a FAILED line fails" 1 "a test failed" alpha "$tmp/w.log"
printf 'running 0 tests\n' >"$tmp/w.log"
wrun "windows set: no test result line fails" 1 "no test ran" alpha "$tmp/w.log"
: >"$tmp/w.log"
wrun "windows set: an empty log fails" 1 "no test ran" alpha "$tmp/w.log"
wrun "windows set: a missing log fails" 1 "does not exist" alpha "$tmp/no-such.log"
winlog "$tmp/w.log" 3 3 0
sed -e 's/$/\r/' "$tmp/w.log" >"$tmp/w-crlf.log"
wrun "windows set: a log with CRLF line ends is read the same (equal to the floor)" 0 "(floor 6)" alpha "$tmp/w-crlf.log"
# a prefix collision: vnc::rdp_hostile:: is neither module, so it is OUTSIDE
winlog "$tmp/w.log" 3 3 0
echo "test vnc::rdp_hostile::tests::x ... ok" >>"$tmp/w.log"
wrun "windows set: a module that only starts with the same letters is outside the allow-list" 1 "vnc::rdp_hostile::tests::x" alpha "$tmp/w.log"
# a name that merely CONTAINS a module path (a substring match of the cargo filter) is outside too
winlog "$tmp/w.log" 3 3 0
echo "test other::vnc::rdp::tests::x ... ok" >>"$tmp/w.log"
wrun "windows set: a name that contains the module path but does not start with it is outside" 1 "other::vnc::rdp::tests::x" alpha "$tmp/w.log"
# (run8-ci-r1-qa) an IGNORED test is no passing test: not for the floor, not for an entry. libtest prints `ignored, REASON` for a
# test with `#[ignore = "..."]` (the real native logs have such lines), and a plain `ignored` for one without a reason
winlog "$tmp/w.log" 3 2 0
for i in 1 2 3; do echo "test vnc::rdp::wire_tests::skipped_$i ... ignored, a reason" >>"$tmp/w.log"; done
echo "test vnc::rdp_host::tests::skipped_plain ... ignored" >>"$tmp/w.log"
wrun "windows set: ignored tests (with and without a reason) do not make up the floor" 1 "below the committed floor of 6" alpha "$tmp/w.log"
winlog "$tmp/w.log" 0 6 0
echo "test vnc::rdp::wire_tests::only_ignored ... ignored" >>"$tmp/w.log"
wrun "windows set: an entry that has only an ignored test has no passing test" 1 "vnc::rdp::" alpha "$tmp/w.log"
winlog "$tmp/w.log" 3 3 0
echo "test vnc::rdp::wire_tests::skipped ... ignored, a reason" >>"$tmp/w.log"
wrun "windows set: an ignored test of the set with a reason is fine and not counted" 0 "(floor 6)" alpha "$tmp/w.log"
# (run8-ci-r1-qa) a test line is a line that STARTS with `test `: an indented one or one with text before it is not a test line
winlog "$tmp/w.log" 3 2 0
echo "  test vnc::rdp_host::tests::indented ... ok" >>"$tmp/w.log"
echo "junk test vnc::rdp_host::tests::prefixed ... ok" >>"$tmp/w.log"
wrun "windows set: an indented line and a line with text before 'test ...' are not passing tests" 1 "below the committed floor of 6" alpha "$tmp/w.log"
# (run8-ci-r1-qa) a set whose name is the beginning of another set's name reads its own entries only
printf 'al vnc::rdp::\nalpha vnc::rdp_host::\n' >"$tmp/p-sets.txt"
printf 'agent-windows-al 3\nagent-windows-alpha 3\n' >"$tmp/p-floor.txt"
winlog "$tmp/w.log" 3 3 0
wrun "windows set: a set named like the start of another set reads only its own entries (the tests of the other are outside)" 1 "outside the allow-list" al "$tmp/w.log" "$tmp/p-floor.txt" "$tmp/p-sets.txt"
# (run8-ci-r1-qa) a full-name entry whose one test is ignored has no passing test either
{
  for i in 1 2 3 4 5; do echo "test adapters::declarative::log_tests::t$i ... ok"; done
  echo "test adapters::commands::tests::one_exact_test_name ... ignored"
  echo "test result: ok. 5 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.42s"
} >"$tmp/w.log"
wrun "windows set: a full-name entry whose test is ignored has no passing test" 1 "one_exact_test_name" beta "$tmp/w.log"
# the set with one full test name
{
  for i in 1 2 3 4; do echo "test adapters::declarative::log_tests::t$i ... ok"; done
  echo "test adapters::commands::tests::one_exact_test_name ... ok"
  echo "test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s"
} >"$tmp/w.log"
wrun "windows set: a full test name is an entry (set beta at its floor)" 0 "set beta: 5 tests passed (floor 5)" beta "$tmp/w.log"
sed -e 's/one_exact_test_name/one_exact_test_name_2/' "$tmp/w.log" >"$tmp/w2.log"
wrun "windows set: a longer name that begins with the full-name entry is outside, not matched" 1 "one_exact_test_name_2" beta "$tmp/w2.log"
# the set's own tests do not count for another set
winlog "$tmp/w.log" 3 3 0
wrun "windows set: the log of one set does not pass as the log of another (outside, then missing)" 1 "outside the allow-list" beta "$tmp/w.log"
# the floor file: missing line, two lines, not a number, missing file
winlog "$tmp/w.log" 3 3 0
grep -v '^agent-windows-alpha' "$tmp/w-floor.txt" >"$tmp/ff-none.txt"
wrun "windows set: a floor file without the line fails" 1 "no 'agent-windows-alpha <number>' line" alpha "$tmp/w.log" "$tmp/ff-none.txt"
{ cat "$tmp/w-floor.txt"; echo "agent-windows-alpha 1"; } >"$tmp/ff-two.txt"
wrun "windows set: a floor file with two lines fails (the floor of 1 would let anything through)" 1 "exactly one" alpha "$tmp/w.log" "$tmp/ff-two.txt"
sed -e 's/^agent-windows-alpha .*/agent-windows-alpha many/' "$tmp/w-floor.txt" >"$tmp/ff-nan.txt"
wrun "windows set: a floor that is not a number fails" 1 "exactly one" alpha "$tmp/w.log" "$tmp/ff-nan.txt"
wrun "windows set: a missing floor file fails" 1 "does not exist" alpha "$tmp/w.log" "$tmp/no-such-floor.txt"
# the sets file: unknown set, missing file, a bad entry, a one-segment entry (a whole subtree)
{ cat "$tmp/w-floor.txt"; echo "agent-windows-gamma 1"; } >"$tmp/ff-gamma.txt"
wrun "windows set: a set that the sets file does not define fails (no allow-list: it would run everything)" 1 "has no entry" gamma "$tmp/w.log" "$tmp/ff-gamma.txt"
wrun "windows set: a missing sets file fails" 1 "does not exist" alpha "$tmp/w.log" "$tmp/w-floor.txt" "$tmp/no-such-sets.txt"
printf 'alpha vnc::\n' >"$tmp/bad-sets.txt"
wrun "windows set: a one-segment entry (a whole module tree) fails" 1 "at least two segments" alpha "$tmp/w.log" "$tmp/w-floor.txt" "$tmp/bad-sets.txt"
printf 'alpha vnc::rdp::*\n' >"$tmp/bad-sets.txt"
wrun "windows set: an entry with a wildcard fails" 1 "at least two segments" alpha "$tmp/w.log" "$tmp/w-floor.txt" "$tmp/bad-sets.txt"
wrun "windows set: an upper-case set name fails" 2 "lower case" ALPHA "$tmp/w.log"
# the agent tier reads its own line only: the Windows lines do not disturb it
if [ "$(awk '$1 == "agent"' "$root/ci/baselines/test-floor.txt" | wc -l)" -eq 1 ]; then
  echo "ok   test-floor.txt: the agent-windows-* lines are not 'agent' lines"
else
  echo "FAIL test-floor.txt: more than one 'agent' line"
  failures=$((failures + 1))
fi

# --- the runner (windows-agent-tests.sh) against a fake cargo: one call per set, the filters of the set and no
# other, never an unfiltered call. The fake prints one passing test for each module filter x 3 (floors are 3 per
# module entry) and one for a full-name entry; FAKE_EXTRA adds a test outside every list, FAKE_RC is its exit status.
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FAKE_ARGS"
if [ -n "${FAKE_HANG:-}" ]; then exec sleep 30; fi
after=0
for a in "$@"; do
  if [ "$after" = 1 ]; then
    case "$a" in
      *::) for i in 1 2 3; do echo "test ${a}tests::case_$i ... ok"; done ;;
      *) echo "test $a ... ok" ;;
    esac
  fi
  [ "$a" = "--" ] && after=1
done
[ -n "${FAKE_EXTRA:-}" ] && echo "test $FAKE_EXTRA ... ok"
echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s"
exit "${FAKE_RC:-0}"
EOF
chmod +x "$tmp/bin/cargo"
cat >"$tmp/r-sets.txt" <<'EOF'
alpha  vnc::rdp::
alpha  vnc::rdp_host::
beta   adapters::declarative::log_tests::
beta   adapters::commands::tests::one_exact_test_name
EOF
cat >"$tmp/r-floor.txt" <<'EOF'
agent-windows-alpha 6
agent-windows-beta 4
EOF
# rrun NAME WANT TEXT [ARG...]: the real runner with the fake cargo and the temp set/floor files; FAKE_* from the environment
rrun() {
  local name=$1 want=$2 text=$3 rc=0
  shift 3
  : >"$tmp/rargs"
  env PATH="$tmp/bin:$PATH" FAKE_ARGS="$tmp/rargs" VEZHA_CI_WINDOWS_SETS_FILE="${RSETS:-$tmp/r-sets.txt}" VEZHA_CI_WINDOWS_FLOOR_FILE="${RFLOOR:-$tmp/r-floor.txt}" \
    bash "$wrunner" "$@" >"$tmp/rout" 2>&1 || rc=$?
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL $name: runner exit $rc, expected $want"
    sed -e 's/^/     | /' "$tmp/rout"
    failures=$((failures + 1))
  elif [ "$text" != "-" ] && ! grep -qF -- "$text" "$tmp/rout"; then
    echo "FAIL $name: exit $rc as expected, but the output lacks: $text"
    sed -e 's/^/     | /' "$tmp/rout"
    failures=$((failures + 1))
  else
    echo "ok   $name"
  fi
}
rrun "windows runner: every set passes with its own cargo call" 0 "OK: every set passed (alpha beta)"
if [ "$(wc -l <"$tmp/rargs")" -eq 2 ] && sed -n 1p "$tmp/rargs" | grep -qx 'test --locked --bin vezha-agent -- vnc::rdp:: vnc::rdp_host::' \
  && sed -n 2p "$tmp/rargs" | grep -qx 'test --locked --bin vezha-agent -- adapters::declarative::log_tests:: adapters::commands::tests::one_exact_test_name'; then
  echo "ok   windows runner: two calls, the first with the filters of alpha and the second with those of beta, the unit tests of the agent bin only"
else
  echo "FAIL windows runner: the cargo calls were:"
  sed -e 's/^/     | /' "$tmp/rargs"
  failures=$((failures + 1))
fi
if grep -qvE -- ' -- [A-Za-z_]' "$tmp/rargs"; then
  echo "FAIL windows runner: a cargo call without a filter after '--'"
  failures=$((failures + 1))
else
  echo "ok   windows runner: no cargo call without a filter"
fi
rrun "windows runner: one named set runs only that set" 0 "OK: every set passed (beta)" beta
[ "$(wc -l <"$tmp/rargs")" -eq 1 ] && echo "ok   windows runner: one call for one set" || { echo "FAIL windows runner: $(wc -l <"$tmp/rargs") calls for one set"; failures=$((failures + 1)); }
rrun "windows runner: an unknown set is refused before any cargo call" 2 "no set 'gamma'" gamma
[ ! -s "$tmp/rargs" ] && echo "ok   windows runner: no cargo call for an unknown set" || { echo "FAIL windows runner: cargo was called for an unknown set"; failures=$((failures + 1)); }
FAKE_EXTRA=grpc::client::tests::leak rrun "windows runner: a test outside the allow-list fails the set, and the other set still runs" 1 "FAILED sets: alpha beta"
FAKE_RC=101 rrun "windows runner: a cargo failure (a failing test or a compile error) fails the run" 1 "cargo test exited 101"
FAKE_RC=101 rrun "windows runner: a cargo failure in one set does not stop the other sets (both are reported)" 1 "FAILED sets: alpha beta"
FAKE_HANG=1 VEZHA_CI_WINDOWS_BUILD_TIMEOUT=1 VEZHA_CI_WINDOWS_SET_TIMEOUT=1 rrun "windows runner: a hanging cargo is a timeout, not a hang" 1 "TIMED OUT after 1 s"
VEZHA_CI_WINDOWS_SET_TIMEOUT=abc rrun "windows runner: a bound that is not a number is refused" 2 "must be a positive number"
RUST_TEST_NOCAPTURE=1 rrun "windows runner: RUST_TEST_NOCAPTURE is refused" 1 "RUST_TEST_NOCAPTURE"
# (run8-ci-r1-qa) only the FIRST set gets the build bound (it compiles); every other set gets the per-set bound
FAKE_HANG=1 VEZHA_CI_WINDOWS_BUILD_TIMEOUT=3 VEZHA_CI_WINDOWS_SET_TIMEOUT=1 rrun "windows runner: the first set has the build bound (3 s here)" 1 "set alpha TIMED OUT after 3 s"
if grep -qF "set beta TIMED OUT after 1 s" "$tmp/rout"; then echo "ok   windows runner: the second set has the per-set bound (1 s here), not the build bound"; else echo "FAIL windows runner: the second set did not time out after the per-set bound"; sed -e 's/^/     | /' "$tmp/rout"; failures=$((failures + 1)); fi
# (run8-ci-r1-qa) `timeout 0` means NO limit: a bound of 0 must be refused like a word is
VEZHA_CI_WINDOWS_SET_TIMEOUT=0 rrun "windows runner: a per-set bound of 0 is refused (timeout 0 is no timeout at all)" 2 "must be a positive number"
VEZHA_CI_WINDOWS_BUILD_TIMEOUT=0 rrun "windows runner: a build bound of 0 is refused" 2 "must be a positive number"
VEZHA_CI_WINDOWS_SET_TIMEOUT=-5 rrun "windows runner: a negative bound is refused" 2 "must be a positive number"
printf 'agent-windows-alpha 7\nagent-windows-beta 4\n' >"$tmp/r-floor-high.txt"
RFLOOR="$tmp/r-floor-high.txt" rrun "windows runner: a count below the floor fails that set (alpha 6 < 7)" 1 "below the committed floor of 7"
printf 'agent-windows-beta 4\n' >"$tmp/r-floor-nolines.txt"
RFLOOR="$tmp/r-floor-nolines.txt" rrun "windows runner: a set with no floor line fails" 1 "no 'agent-windows-alpha <number>' line"
printf 'alpha vnc::\n' >"$tmp/r-sets-wide.txt"
RSETS="$tmp/r-sets-wide.txt" rrun "windows runner: a one-segment entry (a whole module tree) is refused before any cargo call" 1 "at least two segments"
[ ! -s "$tmp/rargs" ] && echo "ok   windows runner: no cargo call for a wide entry" || { echo "FAIL windows runner: cargo was called for a wide entry"; failures=$((failures + 1)); }
printf 'alpha vnc::rdp:: extra\n' >"$tmp/r-sets-three.txt"
RSETS="$tmp/r-sets-three.txt" rrun "windows runner: a line that is not 'SET ENTRY' is refused" 1 "is not 'SET ENTRY'"
printf '# only a comment\n\n' >"$tmp/r-sets-empty.txt"
RSETS="$tmp/r-sets-empty.txt" rrun "windows runner: a sets file without a set is refused (it would run nothing, or everything)" 1 "defines no set"
printf 'Alpha vnc::rdp::\n' >"$tmp/r-sets-upper.txt"
RSETS="$tmp/r-sets-upper.txt" rrun "windows runner: an upper-case set name is refused" 1 "lower case letters"
RSETS="$tmp/no-such-sets.txt" rrun "windows runner: a missing sets file is refused" 1 "is missing"
# the real runner never calls cargo without a filter: read the source for the one cargo call
calls=$(grep -c 'cargo test' "$wrunner" || true)
if grep -q 'cargo test --locked --bin vezha-agent -- "${filters\[@\]}"' "$wrunner"; then
  echo "ok   windows runner: the one cargo call has the form 'cargo test --locked --bin vezha-agent -- \"\${filters[@]}\"'"
else
  echo "FAIL windows runner: the cargo call is not of the pinned form (calls naming 'cargo test': $calls)"
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "test-agent-tests: $failures case(s) failed" >&2
  exit 1
fi
echo "test-agent-tests: all cases behave as expected"
