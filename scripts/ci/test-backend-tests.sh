#!/usr/bin/env bash
# Self-test of the floor check of scripts/ci/backend-tests.sh (VEZHA-193): runs the script against a
# FAKE `cargo` that prints canned `test result:` lines, and checks that a tier passes only when its
# passed count EQUALS the floor in ci/baselines/test-floor.txt (plus FLOOR_SLACK, default 0; CI passes 0 on main and 25 on a branch): a count
# above the floor fails ("the floor lags"), a count below it fails, and the other ways a "green" tier
# can be empty or broken still fail. Same style as test-agent-tests.sh.
#
#   test-backend-tests.sh
#
# Runs on a copy of the script in a mktemp directory (a throw-away git repository, because the script's
# last step is the snapshot drift check; its own floor file, so the numbers here do not move when the
# real floors do; no real cargo, no compile, no database). Needs bash, git, awk, grep, sed, coreutils
# (`timeout`). Exit 0 when every case behaves as expected.
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

command -v timeout >/dev/null 2>&1 || {
  echo "test-backend-tests: GNU timeout not found (coreutils; on macOS: brew install coreutils, and put its gnubin directory first in PATH)." >&2
  exit 2
}
command -v git >/dev/null 2>&1 || { echo "test-backend-tests: git not found." >&2; exit 2; }

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The floors of the copy (not the real ones). 'agent' is there as in the real file: it must be ignored.
plain_floor=120
db_floor=40

# A copy of the tree the script reads: itself, a floor file, rust-backend/ to run in, a git repository.
fresh() {
  rm -rf "$tmp/t"
  mkdir -p "$tmp/t/scripts/ci" "$tmp/t/ci/baselines" "$tmp/t/rust-backend" "$tmp/bin"
  cp "$root/scripts/ci/backend-tests.sh" "$tmp/t/scripts/ci/"
  printf '# floors of the self-test\nplain %s\ndb %s\nagent 7\n' "$plain_floor" "$db_floor" >"$tmp/t/ci/baselines/test-floor.txt"
  (cd "$tmp/t" && git init -q . && git add -A >/dev/null 2>&1) || { echo "test-backend-tests: git init failed" >&2; exit 2; }
  rm -f "$tmp/args"
}

# The fake cargo: records its arguments, prints $FAKE_PLAIN for `cargo test --workspace ...` and $FAKE_DB for
# the `--ignored` run, exits $FAKE_RC.
cat >"$tmp/bin-cargo" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FAKE_ARGS"
case "$*" in
  *--ignored*) cat "$FAKE_DB" ;;
  *) cat "$FAKE_PLAIN" ;;
esac
exit "${FAKE_RC:-0}"
EOF
mkdir -p "$tmp/bin"
cp "$tmp/bin-cargo" "$tmp/bin/cargo"
chmod +x "$tmp/bin/cargo"

result() { echo "test result: $1. $2 passed; $3 failed; ${4:-0} ignored; 0 measured; 0 filtered out; finished in 0.42s"; }
# plain_prints LINES... / db_prints LINES...: what the fake cargo prints for each tier
plain_prints() { printf '%s\n' "$@" >"$tmp/fake-plain"; }
db_prints() { printf '%s\n' "$@" >"$tmp/fake-db"; }

failures=0
# run NAME MODE WANT_EXIT WANT_TEXT [ENV=VALUE...]: run the script in the copy against the fake cargo, compare the
# exit status, and look for WANT_TEXT (fixed string; '-' = no text expected) in the output
run() {
  local name=$1 mode=$2 want=$3 text=$4 rc=0
  shift 4
  (cd "$tmp/t" && env -u FLOOR_SLACK PATH="$tmp/bin:$PATH" FAKE_PLAIN="$tmp/fake-plain" FAKE_DB="$tmp/fake-db" FAKE_ARGS="$tmp/args" \
    VEZHA_TEST_DATABASE_URL=postgres://fake@localhost:1/postgres "$@" \
    bash scripts/ci/backend-tests.sh "$mode" >"$tmp/out" 2>&1) || rc=$?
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
no_text() {
  if grep -qF -- "$2" "$tmp/out"; then echo "FAIL $1: the output has: $2"; failures=$((failures + 1)); else echo "ok   $1"; fi
}

# --- the real script: the slack comes from FLOOR_SLACK in one place and its default is 0 (strict)
slack=$(grep -c '^floor_slack=${FLOOR_SLACK:-0}$' "$root/scripts/ci/backend-tests.sh" || true)
if [ "$slack" = 1 ] && [ "$(grep -c '^floor_slack=[0-9]' "$root/scripts/ci/backend-tests.sh" || true)" = 0 ]; then
  echo "ok   backend-tests.sh: one 'floor_slack=\${FLOOR_SLACK:-0}' line (strict unless CI says otherwise)"
else
  echo "FAIL backend-tests.sh: expected exactly one 'floor_slack=\${FLOOR_SLACK:-0}' line (a different default is a decision: change this check with it)"
  failures=$((failures + 1))
fi

# --- plain tier
fresh; plain_prints "running tests" "$(result ok "$plain_floor" 0)"
run "plain: count equals the floor" plain 0 "plain: ${plain_floor} passed (floor ${plain_floor})"
no_text "plain: no notice at the floor" "NOTICE"
if [ "$(cat "$tmp/args")" = "test --workspace --locked" ]; then echo "ok   plain: cargo was called as 'cargo test --workspace --locked'"; else echo "FAIL plain cargo call: '$(cat "$tmp/args")'"; failures=$((failures + 1)); fi

fresh; plain_prints "$(result ok $((plain_floor + 1)) 0)"
run "plain: ONE test above the floor fails (the floor lags)" plain 1 "the floor lags"
grep -qF "Set 'plain $((plain_floor + 1))' in" "$tmp/out" && echo "ok   plain: the failure names the exact line to set" || { echo "FAIL plain: the failure does not name the line to set"; failures=$((failures + 1)); }

fresh; plain_prints "$(result ok $((plain_floor + 25)) 0)"
run "plain: many tests above the floor fail" plain 1 "${plain_floor}"

fresh; plain_prints "$(result ok $((plain_floor - 1)) 0)"
run "plain: one test below the floor fails" plain 1 "below the committed floor of ${plain_floor}"

fresh; plain_prints "$(result ok $((plain_floor - 70)) 0)" "$(result ok 60 0)" "$(result ok 10 0 4)" "$(result ok 0 0)"
run "plain: counts are summed over test binaries (equal)" plain 0 "plain: ${plain_floor} passed (floor ${plain_floor}) in 4 test binaries"

fresh; plain_prints "$(result ok $((plain_floor - 70)) 0)" "$(result ok 61 0)" "$(result ok 10 0 4)"
run "plain: summed over binaries, one above the floor fails" plain 1 "the floor lags"

fresh; plain_prints "$(result ok 0 0)"
run "plain: zero tests fail" plain 1 "ran 0 tests"

fresh; plain_prints "Finished test profile" "running 0 tests"
run "plain: no 'test result:' line at all fails" plain 1 "no 'test result:' line at all"

fresh; plain_prints "test result: ok. lots passed; 0 failed; 0 ignored"
run "plain: a result line with no number fails closed (no test counted)" plain 1 "ran 0 tests"

fresh; plain_prints "$(result ok $((plain_floor - 1)) 0)" "test result: ok. many passed; 0 failed; 0 ignored"
run "plain: an unreadable result line adds nothing (the rest is below the floor)" plain 1 "below the committed floor"

fresh; plain_prints "     Running unittests src/main.rs" "$(result ok $((plain_floor - 3)) 0)" "   Doc-tests vezha_common" "$(result ok 0 0 2)" "$(result ok 3 0)"
run "plain: doc-test and extra binaries' result lines are summed" plain 0 "plain: ${plain_floor} passed (floor ${plain_floor}) in 3 test binaries"

fresh; plain_prints "test tests::boom ... FAILED" "$(result FAILED $((plain_floor - 1)) 1)"
run "plain: a failing test (cargo exits 101) fails" plain 1 "FAILED (exit 101)" FAKE_RC=101

# --- db tier
fresh; db_prints "$(result ok "$db_floor" 0)"
run "db: count equals the floor" db 0 "db: ${db_floor} passed (floor ${db_floor})"
if [ "$(cat "$tmp/args")" = "test -p vezha-backend -p vezha-adapter-postgres --locked -- --ignored --test-threads 8 --skip real_keycloak --skip real_redis --skip real_nats --skip mail_e2e --skip real_netfault" ]; then echo "ok   db: cargo was called with --ignored and --skip real_keycloak --skip real_redis --skip real_nats --skip mail_e2e --skip real_netfault"; else echo "FAIL db cargo call: '$(cat "$tmp/args")'"; failures=$((failures + 1)); fi
fresh; db_prints "$(result ok $((db_floor + 1)) 0)"
run "db: ONE test above the floor fails (the floor lags)" db 1 "the floor lags"
grep -qF "Set 'db $((db_floor + 1))' in" "$tmp/out" && echo "ok   db: the failure names the exact line to set" || { echo "FAIL db: the failure does not name the line to set"; failures=$((failures + 1)); }

fresh; db_prints "$(result ok $((db_floor - 1)) 0)"
run "db: one test below the floor fails" db 1 "below the committed floor of ${db_floor}"

fresh; db_prints "$(result ok 0 0 5)"
run "db: only ignored tests, zero passed, fails" db 1 "ran 0 tests"

# --- both tiers
fresh; plain_prints "$(result ok "$plain_floor" 0)"; db_prints "$(result ok "$db_floor" 0)"
run "all: both tiers at their floors pass" all 0 "OK (all); snapshots unchanged."

fresh; plain_prints "$(result ok "$plain_floor" 0)"; db_prints "$(result ok $((db_floor + 3)) 0)"
run "all: the plain tier at its floor does not excuse a lagging db floor" all 1 "db tier passed $((db_floor + 3)) tests"

fresh; plain_prints "$(result ok $((plain_floor + 1)) 0)"; db_prints "$(result ok "$db_floor" 0)"
run "all: a lagging plain floor fails before the db tier runs" all 1 "plain tier passed $((plain_floor + 1)) tests"
if [ "$(grep -c . "$tmp/args")" -eq 1 ]; then echo "ok   all: cargo was started once (the db tier did not run)"; else echo "FAIL all: cargo calls: $(cat "$tmp/args")"; failures=$((failures + 1)); fi

# --- the floor file
fresh; sed -e '/^plain /d' "$tmp/t/ci/baselines/test-floor.txt" >"$tmp/f" && cp "$tmp/f" "$tmp/t/ci/baselines/test-floor.txt"; plain_prints "$(result ok "$plain_floor" 0)"
run "no plain line in the floor file fails" plain 1 "exactly one 'plain <number>' line"

fresh; rm "$tmp/t/ci/baselines/test-floor.txt"; plain_prints "$(result ok "$plain_floor" 0)"
run "no floor file fails" plain 1 "test-floor.txt is missing"

fresh; sed -e 's/^agent 7$/agent 7000/' "$tmp/t/ci/baselines/test-floor.txt" >"$tmp/f" && cp "$tmp/f" "$tmp/t/ci/baselines/test-floor.txt"; plain_prints "$(result ok "$plain_floor" 0)"
run "the agent line of the floor file is not this script's business" plain 0 "plain: ${plain_floor} passed"

# --- floor file shapes (QA of VEZHA-193): every malformed shape fails closed, with the one message
floor_case() { # NAME WANT_EXIT WANT_TEXT PRINTF_FORMAT...: a floor file written with printf, plain tier at 120 passed
  local name=$1 want=$2 text=$3
  shift 3
  fresh
  printf "$@" >"$tmp/t/ci/baselines/test-floor.txt"
  plain_prints "$(result ok "$plain_floor" 0)"
  run "floor file: $name" plain "$want" "$text"
}
floor_case "a duplicated plain line fails (the comparison would otherwise error out and read as false)" 1 "exactly one 'plain <number>' line" 'plain 100\nplain 120\ndb 40\n'
floor_case "a duplicated plain line with the same value fails too" 1 "exactly one 'plain <number>' line" 'plain 120\nplain 120\ndb 40\n'
floor_case "a non-numeric value fails" 1 "exactly one 'plain <number>' line" 'plain abc\ndb 40\n'
floor_case "a value with trailing letters fails" 1 "exactly one 'plain <number>' line" 'plain 120abc\ndb 40\n'
floor_case "a zero-padded value fails (0120 would be octal in the arithmetic)" 1 "exactly one 'plain <number>' line" 'plain 0120\ndb 40\n'
floor_case "an invalid octal value fails (08)" 1 "exactly one 'plain <number>' line" 'plain 08\ndb 40\n'
floor_case "a value wider than 64 bits fails (it used to pass: the comparison errored out as false)" 1 "exactly one 'plain <number>' line" 'plain 99999999999999999999\ndb 40\n'
floor_case "a negative value fails" 1 "exactly one 'plain <number>' line" 'plain -5\ndb 40\n'
floor_case "a decimal value fails" 1 "exactly one 'plain <number>' line" 'plain 120.0\ndb 40\n'
floor_case "no value fails" 1 "exactly one 'plain <number>' line" 'plain\ndb 40\n'
floor_case "an empty floor file fails" 1 "exactly one 'plain <number>' line" ''
floor_case "a commented-out plain line is no line" 1 "exactly one 'plain <number>' line" '# plain 120\ndb 40\n'
floor_case "CRLF line endings are read" 0 "plain: ${plain_floor} passed" 'plain 120\r\ndb 40\r\n'
floor_case "no newline at the end of the file" 0 "plain: ${plain_floor} passed" 'db 40\nplain 120'
floor_case "another tier whose name starts with the tier's is not the tier" 0 "plain: ${plain_floor} passed" 'plain2 999\nplain 120\ndb 40\n'
floor_case "a trailing comment after the number is allowed" 0 "plain: ${plain_floor} passed" 'plain 120 # the count\ndb 40\n'

# --- the slack: FLOOR_SLACK, default 0 (the mode switch CI uses: 0 on main, 25 on a branch); the boundary is exact
# and below the floor ALWAYS fails
for slack in 3 25; do
  fresh; plain_prints "$(result ok $((plain_floor + slack)) 0)"
  run "FLOOR_SLACK=$slack: floor + $slack passes" plain 0 "plain: $((plain_floor + slack)) passed (floor ${plain_floor})" FLOOR_SLACK=$slack
  plain_prints "$(result ok $((plain_floor + slack + 1)) 0)"
  run "FLOOR_SLACK=$slack: floor + $((slack + 1)) fails" plain 1 "more than $slack above the committed floor" FLOOR_SLACK=$slack
  plain_prints "$(result ok $((plain_floor - 1)) 0)"
  run "FLOOR_SLACK=$slack: below the floor still fails" plain 1 "below the committed floor" FLOOR_SLACK=$slack
  db_prints "$(result ok $((db_floor + slack)) 0)"
  run "FLOOR_SLACK=$slack: the db tier takes the slack too" db 0 "db: $((db_floor + slack)) passed" FLOOR_SLACK=$slack
  db_prints "$(result ok $((db_floor - 1)) 0)"
  run "FLOOR_SLACK=$slack: the db tier below its floor fails" db 1 "below the committed floor" FLOOR_SLACK=$slack
done
fresh; plain_prints "$(result ok $((plain_floor + 1)) 0)"
run "FLOOR_SLACK=0 spelled out: floor + 1 fails" plain 1 "the floor lags" FLOOR_SLACK=0
run "FLOOR_SLACK empty (an unset CI expression): strict" plain 1 "the floor lags" FLOOR_SLACK=
run "FLOOR_SLACK=00: strict, not octal trouble" plain 1 "the floor lags" FLOOR_SLACK=00
plain_prints "$(result ok $((plain_floor + 8)) 0)"
run "FLOOR_SLACK=08: read as 8, not as invalid octal" plain 0 "plain: $((plain_floor + 8)) passed" FLOOR_SLACK=08
rm -f "$tmp/args"
for bad in abc -1 1.5 100 "1 2" 0x10; do
  plain_prints "$(result ok "$plain_floor" 0)"
  run "FLOOR_SLACK='$bad' is refused (it must not turn the gate off)" plain 1 "FLOOR_SLACK=" "FLOOR_SLACK=$bad"
done
if [ ! -e "$tmp/args" ]; then echo "ok   a bad FLOOR_SLACK stops before cargo runs"; else echo "FAIL a bad FLOOR_SLACK did not stop before cargo"; failures=$((failures + 1)); fi

# --- the real floor file is readable by the real function (the numbers themselves are checked by backend-tests.sh)
floor_file="$root/ci/baselines/test-floor.txt"
sed -n '/^floor_of() {$/,/^}$/p' "$root/scripts/ci/backend-tests.sh" >"$tmp/floor-of.sh"
# shellcheck source=/dev/null
. "$tmp/floor-of.sh"
for tier in plain db; do
  v=$(floor_of "$tier" || true)
  if [[ $v =~ ^[0-9]+$ ]] && [ "$v" -gt 0 ]; then echo "ok   test-floor.txt: '$tier' reads as $v"; else echo "FAIL test-floor.txt: '$tier' parsed as '$v'"; failures=$((failures + 1)); fi
done

if [ "$failures" -ne 0 ]; then
  echo "test-backend-tests: $failures case(s) failed" >&2
  exit 1
fi
echo "test-backend-tests: all cases behave as expected"
