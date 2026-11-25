#!/usr/bin/env bash
# Self-test of scripts/ci/audit-gate.sh and its waiver checks in scripts/ci/baseline.py (VEZHA-224 / VEZHA-191).
#
#   test-audit-gate.sh
#
# Runs the REAL audit-gate.sh against a FAKE `cargo` that prints canned `cargo audit --json` reports (no network,
# no advisory database, no compile) in a copy of the script tree inside a mktemp directory (removed on exit), and
# checks that the gate
#   - passes when every reported advisory is in the baseline with a complete, unexpired waiver record,
#   - FAILS on an advisory that is not in the baseline (the planted new advisory),
#   - FAILS on an expired waiver (Expires in the past), on one that expires today, on a missing field, a TODO
#     line (what --refresh writes) and an Expires that is not a date, for a single entry and for entries that
#     share one record,
#   - tolerates an expired record whose advisory is no longer reported (fixed),
#   - FAILS when cargo audit prints no report,
# and, last, that every waiver record in the COMMITTED ci/baselines/audit-*.txt is complete (checked as of a past
# date, so this part does not turn red on the expiry day: the gate itself does that).
# The expiry date is compared in baseline.py; audit-gate.sh has no date override, so the cases that need a chosen
# "today" call `baseline.py compare-audit ... --today D` directly.
#
# Needs bash, python3, coreutils. Exit 0 when every case behaves as expected.
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0
# The real clock (UTC) unless a case sets WAIVER_TODAY itself; `near` is inside the 180-day horizon of the gate.
unset WAIVER_TODAY WAIVER_TODAY_TEST_OK
near=$(python3 -I -c 'import datetime as d; print(d.datetime.now(d.timezone.utc).date() + d.timedelta(days=90))')
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1" >&2; failures=$((failures + 1)); }

# The fake tool: `cargo audit --version` prints a version; `cargo audit --json` in directory D prints
# $FAKE_DIR/D.json (D is rust-backend or agent) and exits 1 like the real one does with findings.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
[ "${1:-}" = audit ] || { echo "fake cargo: unexpected $*" >&2; exit 99; }
if [ "${2:-}" = "--version" ]; then echo "cargo-audit-audit 0.0.0-fake"; exit 0; fi
d=$(basename "$PWD")
[ -f "$FAKE_DIR/$d.json" ] && cat "$FAKE_DIR/$d.json"
exit 1
EOF
chmod +x "$tmp/bin/cargo"

# fresh: a copy of the gate and its helper with an empty banned list and two one-package lockfiles
fresh() {
  rm -rf "$tmp/t" "$tmp/fake"
  mkdir -p "$tmp/t/scripts/ci" "$tmp/t/ci/baselines" "$tmp/t/rust-backend" "$tmp/t/agent" "$tmp/fake"
  cp "$root/scripts/ci/audit-gate.sh" "$root/scripts/ci/baseline.py" "$tmp/t/scripts/ci/"
  printf '# none\n' >"$tmp/t/ci/baselines/banned-crates.txt"
  printf '[[package]]\nname = "demo"\nversion = "1.0.0"\n' | tee "$tmp/t/rust-backend/Cargo.lock" >"$tmp/t/agent/Cargo.lock"
  printf '# empty\n' | tee "$tmp/t/ci/baselines/audit-backend.txt" >"$tmp/t/ci/baselines/audit-agent.txt"
  printf '{"vulnerabilities":{"list":[]},"warnings":{}}\n' | tee "$tmp/fake/rust-backend.json" >"$tmp/fake/agent.json"
}

# report DIR ID:crate ... -> the JSON of cargo audit with those findings as `unsound` warnings
report() {
  local dir=$1 items="" sep="" pair
  shift
  for pair in "$@"; do
    items="$items$sep{\"kind\":\"unsound\",\"package\":{\"name\":\"${pair#*:}\",\"version\":\"0.7.17\"},\"advisory\":{\"id\":\"${pair%%:*}\",\"title\":\"t ${pair%%:*}\"}}"
    sep=","
  done
  printf '{"vulnerabilities":{"list":[]},"warnings":{"unsound":[%s]}}\n' "$items" >"$tmp/fake/$dir.json"
}

# record EXPIRES [OMITTED-FIELD] -> a waiver record (all nine fields; Approval names a source, Record is a comment id)
record() {
  local f
  for f in Waiver Scope Rationale Risk Controls Expires Approval Record Follow-up; do
    [ "$f" = "${2:-}" ] && continue
    case "$f" in
      Waiver) echo "# Waiver: W-TEST-1" ;;
      Expires) echo "# Expires: $1" ;;
      Approval) echo "# Approval: owner standing delegation, see the Record comment" ;;
      Record) echo "# Record: 00000000-0000-4000-8000-000000000001" ;;
      *) echo "# $f: text of $f" ;;
    esac
  done
}

# gate EXPECT_RC LABEL [grep pattern of the output]: run the copied gate for the agent tree
gate() {
  local expect=$1 label=$2 pattern=${3:-} rc=0
  FAKE_DIR="$tmp/fake" PATH="$tmp/bin:$PATH" bash "$tmp/t/scripts/ci/audit-gate.sh" agent >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" -ne "$expect" ]; then
    fail "$label (exit $rc, wanted $expect)"
    sed 's/^/     | /' "$tmp/out" >&2
  elif [ -n "$pattern" ] && ! grep -q -E -- "$pattern" "$tmp/out"; then
    fail "$label (exit ok, output lacks /$pattern/)"
    sed 's/^/     | /' "$tmp/out" >&2
  else
    pass "$label"
  fi
}
setbase() { # setbase FILE: stdin -> the agent baseline
  cat >"$tmp/t/ci/baselines/audit-agent.txt"
}

# ---------------------------------------------------------------- the gate itself
fresh
report agent RUSTSEC-2026-0001:demo
{ record "$near"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 0 "valid unexpired waiver passes" "valid waiver record"

fresh
report agent RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo
{ record "$near"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "planted NEW advisory (not in the baseline) fails" "RUSTSEC-2026-0002.*not in the baseline|not in the baseline"

fresh
report agent RUSTSEC-2026-0001:demo
{ record 2020-01-01; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "expired waiver (Expires 2020-01-01) fails" "EXPIRED on 2020-01-01"

fresh
report agent RUSTSEC-2026-0001:demo
{ record "$(date -u +%Y-%m-%d)"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "waiver that expires TODAY fails (expired at the start of its date)" "EXPIRED"

fresh
report agent RUSTSEC-2026-0001:demo
{ record "$near" Approval; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "record without Approval fails" "missing: Approval"

fresh
report agent RUSTSEC-2026-0001:demo
{ record "$near" Follow-up; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "record without Follow-up fails" "missing: Follow-up"

fresh
report agent RUSTSEC-2026-0001:demo
{ echo "# TODO(owner): waiver record required (rulebook 5.3.3). Added by --refresh"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "--refresh TODO line instead of a record fails" "incomplete"

fresh
report agent RUSTSEC-2026-0001:demo
{ record soon; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Expires that is not a date fails" "not a YYYY-MM-DD date"

fresh
report agent RUSTSEC-2026-0001:demo
{ record "$near" | sed 's/^# Risk: .*/# Risk: TODO/'; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "a TODO inside a field fails" "TODO"

fresh
report agent RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo
{ record "$near"; echo "RUSTSEC-2026-0001 demo"; echo "RUSTSEC-2026-0002 demo"; } | setbase
gate 0 "two entries that share one record both pass" "valid waiver record"

fresh
report agent RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo
{ record 2020-01-01; echo "RUSTSEC-2026-0001 demo"; echo "RUSTSEC-2026-0002 demo"; } | setbase
gate 1 "two entries that share one EXPIRED record both fail" "EXPIRED"
if [ "$(grep -c -E '^  !  RUSTSEC-2026-000[12] +demo' "$tmp/out")" = 2 ]; then pass "  ... and both are named"; else fail "  ... both entries must be named"; fi

fresh
report agent RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo
{ record "$near"; echo "RUSTSEC-2026-0001 demo"; echo; record 2020-01-01; echo "RUSTSEC-2026-0002 demo"; } | setbase
gate 1 "an expired record next to a valid one fails (blank line separates records)" "RUSTSEC-2026-0002 +demo +waiver W-TEST-1 EXPIRED"

fresh
report agent RUSTSEC-2026-0002:demo
{ record "$near"; echo "RUSTSEC-2026-0002 demo"; echo; record 2020-01-01; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 0 "an expired record whose advisory is no longer reported (fixed) is tolerated" "no longer reported"

fresh
printf 'not json\n' >"$tmp/fake/agent.json"
gate 1 "cargo audit without a report fails closed" "no report"

# ---------------------------------------------------------------- F4: Approval must name a source, Expires has a horizon, Record is required
plus() { python3 -I -c 'import datetime as d, sys; print(d.datetime.now(d.timezone.utc).date() + d.timedelta(days=int(sys.argv[1])))' "$1"; }
approval_case() { # approval_case EXPECT_RC LABEL APPROVAL-TEXT [pattern]
  fresh
  report agent RUSTSEC-2026-0001:demo
  { record "$near" | sed "s|^# Approval: .*|# Approval: $3|"; echo "RUSTSEC-2026-0001 demo"; } | setbase
  gate "$1" "$2" "${4:-}"
}
approval_case 1 "Approval PENDING fails" "PENDING" "Approval is a placeholder"
approval_case 1 "Approval pending (lower case, padded to 20+ chars) fails" "pending, the owner will say later" "placeholder \('pending'\)"
approval_case 1 "Approval tbd fails" "tbd" "Approval is a placeholder"
approval_case 1 "Approval TBD with a source word still fails" "TBD see the Record comment later" "placeholder \('TBD'\)"
approval_case 1 "Approval todo fails" "todo" "Approval is a placeholder"
approval_case 1 "Approval n/a fails" "n/a" "Approval is a placeholder"
approval_case 1 "Approval none fails" "none" "Approval is a placeholder"
approval_case 1 "Approval x fails" "x" "Approval is a placeholder or too short"
approval_case 1 "Approval of 19 characters fails (floor is 20)" "see Record comments" "too short \(19 chars"
approval_case 1 "Approval of 20+ characters that names no source fails" "the owner agreed to it ok" "names no source"
approval_case 0 "Approval of exactly 20 characters with a source passes" "see Record comment.." "valid waiver record"
approval_case 0 "Approval with a comment id passes" "approved in comment 10a89e12-e9a2-4622-8f4a-ebc939fec1b0" "valid waiver record"
approval_case 0 "Approval with a message reference passes" "owner message 2026-11-25 14:02 UTC" "valid waiver record"
approval_case 0 "the real Approval wording passes" "owner standing delegation 2026-11-25 (decide and deliver without waiting), see Record comment; owner may revoke" "valid waiver record"

fresh
report agent RUSTSEC-2026-0001:demo
{ record "$near" | sed '/^# Approval: /d'; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "empty (absent) Approval fails" "missing: Approval"

fresh
report agent RUSTSEC-2026-0001:demo
{ record "$(plus 181)"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Expires 181 days away fails (horizon 180)" "more than 180 days"
fresh
report agent RUSTSEC-2026-0001:demo
{ record "$(plus 180)"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 0 "Expires exactly 180 days away passes" "valid waiver record"
fresh
report agent RUSTSEC-2026-0001:demo
{ record 9999-12-31; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Expires 9999-12-31 fails" "more than 180 days"
fresh
report agent RUSTSEC-2026-0001:demo
{ record "$(plus -1)"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Expires yesterday (UTC) fails" "EXPIRED"
fresh
report agent RUSTSEC-2026-0001:demo
{ record "$(plus 0)"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Expires today (UTC) fails" "EXPIRED"
fresh
report agent RUSTSEC-2026-0001:demo
{ record "$(plus 1)"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 0 "Expires tomorrow (UTC) passes" "valid waiver record"

fresh
report agent RUSTSEC-2026-0001:demo
{ record "$near" Record; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "record without a Record field fails" "missing: Record"
fresh
report agent RUSTSEC-2026-0001:demo
{ record "$near" | sed 's/^# Record: .*/# Record: see the tracker/'; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Record that is not a comment id fails" "Record is not a tracker comment id"
fresh
report agent RUSTSEC-2026-0001:demo
{ record "$near" | sed 's/^# Record: .*/# Record: 00000000-0000-4000-8000-00000000000/'; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Record with a truncated id fails" "Record is not a tracker comment id"

# ---------------------------------------------------------------- F5: dates are UTC, WAIVER_TODAY is test-only
tool="$root/scripts/ci/baseline.py"
utc_before=$(date -u +%Y-%m-%d)
# two POSIX zones 26 hours apart: whatever the instant, their local dates differ (UTC+14 against UTC-12)
local_east=$(TZ=UTC-14 python3 -I -c 'import datetime; print(datetime.date.today())')
local_west=$(TZ=UTC+12 python3 -I -c 'import datetime; print(datetime.date.today())')
if [ "$local_east" = "$local_west" ]; then
  fail "TZ emulation: date.today() is the same in UTC+14 and UTC-12 ($local_east): this system ignores TZ, the UTC check below would pass vacuously"
else
  pass "TZ emulation works here (local date $local_east in UTC+14, $local_west in UTC-12)"
fi
east=$(env -u WAIVER_TODAY TZ=UTC-14 python3 -I "$tool" today)
west=$(env -u WAIVER_TODAY TZ=UTC+12 python3 -I "$tool" today)
utc_after=$(date -u +%Y-%m-%d)
if [ "$east" = "$west" ] && { [ "$east" = "$utc_before" ] || [ "$east" = "$utc_after" ]; }; then
  pass "baseline.py today is the UTC date in UTC+14 and UTC-12 alike ($east)"
else
  fail "baseline.py today uses the local date: $east in UTC+14, $west in UTC-12, UTC is $utc_before"
fi
got=$(env -u CI WAIVER_TODAY=2000-01-01 python3 -I "$tool" today)
[ "$got" = 2000-01-01 ] && pass "WAIVER_TODAY is honoured outside CI" || fail "WAIVER_TODAY outside CI gave $got"
got=$(CI=true WAIVER_TODAY=2000-01-01 python3 -I "$tool" today)
{ [ "$got" = "$utc_before" ] || [ "$got" = "$(date -u +%Y-%m-%d)" ]; } && pass "WAIVER_TODAY is IGNORED when CI=true ($got is the real date)" || fail "WAIVER_TODAY must be ignored when CI=true, got $got"
got=$(CI=true WAIVER_TODAY=2000-01-01 WAIVER_TODAY_TEST_OK=1 python3 -I "$tool" today)
[ "$got" = 2000-01-01 ] && pass "WAIVER_TODAY with CI=true needs the test script's explicit WAIVER_TODAY_TEST_OK=1" || fail "WAIVER_TODAY with WAIVER_TODAY_TEST_OK=1 gave $got"
if env -u CI WAIVER_TODAY=soon python3 -I "$tool" today >"$tmp/out" 2>&1; then fail "a WAIVER_TODAY that is not a date must stop the tool"; else pass "WAIVER_TODAY that is not a date stops the tool"; fi

# the whole gate under a chosen UTC day (audit-gate.sh passes no date: it takes baseline.py's today)
fresh
report agent RUSTSEC-2026-0001:demo
{ record 2030-09-13; echo "RUSTSEC-2026-0001 demo"; } | setbase   # 90 days after the chosen day 2030-06-15
CI=false WAIVER_TODAY=2030-09-12 gate 0 "gate with WAIVER_TODAY=2030-09-12: waiver (Expires 2030-09-13) in force" "valid waiver record"
CI=false WAIVER_TODAY=2030-09-13 gate 1 "gate with WAIVER_TODAY=2030-09-13: waiver expired on its date" "EXPIRED on 2030-09-13"
CI=false WAIVER_TODAY=2030-06-14 gate 0 "gate with WAIVER_TODAY=2030-06-14: 91 days to Expires, still inside the horizon" "valid waiver record"
CI=false WAIVER_TODAY=2030-03-01 gate 1 "gate with WAIVER_TODAY=2030-03-01: Expires is more than 180 days away" "more than 180 days"
fresh
report agent RUSTSEC-2026-0001:demo
{ record "$near"; echo "RUSTSEC-2026-0001 demo"; } | setbase
CI=true WAIVER_TODAY=2099-01-01 gate 0 "CI=true: WAIVER_TODAY=2099-01-01 is ignored by the gate (the real clock decides)" "valid waiver record"

# ---------------------------------------------------------------- refresh keeps shared records and flags new entries
fresh
report agent RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo RUSTSEC-2026-0003:other
{ echo "# header"; echo; record "$near"; echo "RUSTSEC-2026-0001 demo"; echo "RUSTSEC-2026-0002 demo"; } | setbase
rc=0
FAKE_DIR="$tmp/fake" PATH="$tmp/bin:$PATH" bash "$tmp/t/scripts/ci/audit-gate.sh" --refresh agent >"$tmp/out" 2>&1 || rc=$?
b="$tmp/t/ci/baselines/audit-agent.txt"
if [ "$rc" = 0 ] && [ "$(grep -c '^# Waiver:' "$b")" = 1 ] && grep -q '^# TODO(owner): waiver record required' "$b" \
  && awk '/^RUSTSEC-2026-0001 demo/{a=NR} /^RUSTSEC-2026-0002 demo/{b=NR} END{exit !(b==a+1)}' "$b"; then
  pass "--refresh keeps a shared record once (entries stay adjacent) and writes a TODO for the new entry"
else
  fail "--refresh round trip"; sed 's/^/     | /' "$b" >&2
fi
gate 1 "after --refresh the TODO entry fails the gate until a record is written" "incomplete"

# ---------------------------------------------------------------- the date comparison, with a chosen today
fresh
tool="$tmp/t/scripts/ci/baseline.py"
printf 'RUSTSEC-2026-0001\tdemo\tunsound\tt\n' >"$tmp/cur.tsv"
{ record 2027-02-23; echo "RUSTSEC-2026-0001 demo"; } >"$tmp/b.txt"
cmp_at() { # cmp_at TODAY EXPECT_RC LABEL
  local rc=0
  python3 -I "$tool" compare-audit "$tmp/b.txt" "$tmp/cur.tsv" test hint --today "$1" >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" = "$2" ]; then pass "$3"; else fail "$3 (exit $rc, wanted $2)"; sed 's/^/     | /' "$tmp/out" >&2; fi
}
cmp_at 2027-02-22 0 "the day before Expires (2027-02-22): in force"
cmp_at 2027-02-23 1 "on Expires (2027-02-23): expired"
cmp_at 2027-03-01 1 "after Expires: expired"

# ---------------------------------------------------------------- the committed baselines
for t in backend agent; do
  f="$root/ci/baselines/audit-$t.txt"
  # every entry of the file, as if cargo audit reported all of them, checked as of the baseline date 2026-11-25 (structure only: a later date would turn this red on its own)
  grep -E '^[A-Za-z0-9-]+ [A-Za-z0-9_-]+$' "$f" | awk '{printf "%s\t%s\tunsound\tt\n", $1, $2}' >"$tmp/cur.tsv" || true
  rc=0
  python3 -I "$tool" compare-audit "$f" "$tmp/cur.tsv" "committed $t" hint --today 2026-11-25 >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" = 0 ]; then
    pass "committed audit-$t.txt: $(wc -l <"$tmp/cur.tsv" | tr -d ' ') entries, every waiver record complete"
  else
    fail "committed audit-$t.txt: a record is incomplete"; sed 's/^/     | /' "$tmp/out" >&2
  fi
done

if [ "$failures" -ne 0 ]; then
  echo "test-audit-gate: $failures case(s) FAILED" >&2
  exit 1
fi
echo "test-audit-gate: all cases passed"
