#!/usr/bin/env bash
# Self-test of the floor check of scripts/ci/backend-tests.sh (VEZHA-193): runs the script against a
# FAKE `cargo` that prints canned `test result:` lines, and checks that a tier passes only when its
# passed count EQUALS the floor in ci/baselines/test-floor.txt (plus the one named slack, 0): a count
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
  (cd "$tmp/t" && env PATH="$tmp/bin:$PATH" FAKE_PLAIN="$tmp/fake-plain" FAKE_DB="$tmp/fake-db" FAKE_ARGS="$tmp/args" \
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

# --- the real script: the slack is one named constant and it is 0
slack=$(sed -n 's/^floor_slack=\([0-9][0-9]*\)$/\1/p' "$root/scripts/ci/backend-tests.sh")
if [ "$(printf '%s\n' "$slack" | grep -c .)" -eq 1 ] && [ "$slack" = 0 ]; then
  echo "ok   backend-tests.sh: one 'floor_slack=0' line (floors are raised in the commit that adds tests)"
else
  echo "FAIL backend-tests.sh: expected exactly one 'floor_slack=0' line, got: '${slack}' (a deliberate slack is a decision: change this check with it)"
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

fresh; plain_prints "test tests::boom ... FAILED" "$(result FAILED $((plain_floor - 1)) 1)"
run "plain: a failing test (cargo exits 101) fails" plain 1 "FAILED (exit 101)" FAKE_RC=101

# --- db tier
fresh; db_prints "$(result ok "$db_floor" 0)"
run "db: count equals the floor" db 0 "db: ${db_floor} passed (floor ${db_floor})"
if [ "$(cat "$tmp/args")" = "test -p vezha-backend --locked -- --ignored --test-threads 8" ]; then echo "ok   db: cargo was called with --ignored"; else echo "FAIL db cargo call: '$(cat "$tmp/args")'"; failures=$((failures + 1)); fi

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
run "no plain line in the floor file fails" plain 1 "no 'plain <number>' line"

fresh; rm "$tmp/t/ci/baselines/test-floor.txt"; plain_prints "$(result ok "$plain_floor" 0)"
run "no floor file fails" plain 1 "test-floor.txt is missing"

fresh; sed -e 's/^agent 7$/agent 7000/' "$tmp/t/ci/baselines/test-floor.txt" >"$tmp/f" && cp "$tmp/f" "$tmp/t/ci/baselines/test-floor.txt"; plain_prints "$(result ok "$plain_floor" 0)"
run "the agent line of the floor file is not this script's business" plain 0 "plain: ${plain_floor} passed"

# --- the one named slack: the boundary is exact (a copy of the script with floor_slack=3)
fresh; sed -i -e 's/^floor_slack=0$/floor_slack=3/' "$tmp/t/scripts/ci/backend-tests.sh"
if ! grep -q '^floor_slack=3$' "$tmp/t/scripts/ci/backend-tests.sh"; then echo "FAIL slack copy: the sed did not change floor_slack"; failures=$((failures + 1)); fi
plain_prints "$(result ok $((plain_floor + 3)) 0)"
run "slack 3: floor + 3 passes" plain 0 "plain: $((plain_floor + 3)) passed (floor ${plain_floor})"
plain_prints "$(result ok $((plain_floor + 4)) 0)"
run "slack 3: floor + 4 fails" plain 1 "more than 3 above the committed floor"
plain_prints "$(result ok $((plain_floor - 1)) 0)"
run "slack 3: below the floor still fails" plain 1 "below the committed floor"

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
