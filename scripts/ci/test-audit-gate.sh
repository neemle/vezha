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

# record EXPIRES [OMITTED-FIELD] -> a waiver record (all eight fields)
record() {
  local f
  for f in Waiver Scope Rationale Risk Controls Expires Approval Follow-up; do
    [ "$f" = "${2:-}" ] && continue
    case "$f" in
      Waiver) echo "# Waiver: W-TEST-1" ;;
      Expires) echo "# Expires: $1" ;;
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
{ record 2099-01-01; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 0 "valid unexpired waiver passes" "valid waiver record"

fresh
report agent RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo
{ record 2099-01-01; echo "RUSTSEC-2026-0001 demo"; } | setbase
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
{ record 2099-01-01 Approval; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "record without Approval fails" "missing: Approval"

fresh
report agent RUSTSEC-2026-0001:demo
{ record 2099-01-01 Follow-up; echo "RUSTSEC-2026-0001 demo"; } | setbase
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
{ record 2099-01-01 | sed 's/^# Risk: .*/# Risk: TODO/'; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "a TODO inside a field fails" "TODO"

fresh
report agent RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo
{ record 2099-01-01; echo "RUSTSEC-2026-0001 demo"; echo "RUSTSEC-2026-0002 demo"; } | setbase
gate 0 "two entries that share one record both pass" "valid waiver record"

fresh
report agent RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo
{ record 2020-01-01; echo "RUSTSEC-2026-0001 demo"; echo "RUSTSEC-2026-0002 demo"; } | setbase
gate 1 "two entries that share one EXPIRED record both fail" "EXPIRED"
if [ "$(grep -c -E '^  !  RUSTSEC-2026-000[12] +demo' "$tmp/out")" = 2 ]; then pass "  ... and both are named"; else fail "  ... both entries must be named"; fi

fresh
report agent RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo
{ record 2099-01-01; echo "RUSTSEC-2026-0001 demo"; echo; record 2020-01-01; echo "RUSTSEC-2026-0002 demo"; } | setbase
gate 1 "an expired record next to a valid one fails (blank line separates records)" "RUSTSEC-2026-0002 +demo +waiver W-TEST-1 EXPIRED"

fresh
report agent RUSTSEC-2026-0002:demo
{ record 2099-01-01; echo "RUSTSEC-2026-0002 demo"; echo; record 2020-01-01; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 0 "an expired record whose advisory is no longer reported (fixed) is tolerated" "no longer reported"

fresh
printf 'not json\n' >"$tmp/fake/agent.json"
gate 1 "cargo audit without a report fails closed" "no report"

# ---------------------------------------------------------------- refresh keeps shared records and flags new entries
fresh
report agent RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo RUSTSEC-2026-0003:other
{ echo "# header"; echo; record 2099-01-01; echo "RUSTSEC-2026-0001 demo"; echo "RUSTSEC-2026-0002 demo"; } | setbase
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
  # every entry of the file, as if cargo audit reported all of them, checked as of 2000-01-01 (structure only)
  grep -E '^[A-Za-z0-9-]+ [A-Za-z0-9_-]+$' "$f" | awk '{printf "%s\t%s\tunsound\tt\n", $1, $2}' >"$tmp/cur.tsv" || true
  rc=0
  python3 -I "$tool" compare-audit "$f" "$tmp/cur.tsv" "committed $t" hint --today 2000-01-01 >"$tmp/out" 2>&1 || rc=$?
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
