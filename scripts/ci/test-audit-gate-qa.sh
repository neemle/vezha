#!/usr/bin/env bash
# Independent QA cases for the audit gate (VEZHA-224 / VEZHA-191 QA, run 8). Complements scripts/ci/test-audit-gate.sh
# (which is NOT changed): it covers what mutation testing of baseline.py showed that file does not pin, and it prints
# the known gaps of the waiver checks as `GAP` lines (informational: they do not fail this script).
#
#   test-audit-gate-qa.sh
#
# Same method as test-audit-gate.sh: the real audit-gate.sh against a fake `cargo` in a mktemp copy of the tree (removed
# on exit), no network. Needs bash, python3, coreutils. Exit 0 when every REQUIRED case behaves as expected.
# Mutations of baseline.py that test-audit-gate.sh alone did not kill, and the case here that kills each:
#   M06 empty field value accepted           -> "empty Approval/Scope/... value fails"
#   M14 comment after an entry keeps block   -> "a new record directly after an entry replaces the one above"
#   M18/M19/M21 Scope/Controls/Rationale     -> "record without <field> fails"
#   M23 vulnerabilities ignored              -> the "vulnerability" cases (rsa RUSTSEC-2023-0071 is one in real reports)
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0
# The real clock (UTC); `near` is inside the 180-day horizon of the gate.
unset WAIVER_TODAY WAIVER_TODAY_TEST_OK
near=$(python3 -I -c 'import datetime as d; print(d.datetime.now(d.timezone.utc).date() + d.timedelta(days=90))')
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1" >&2; failures=$((failures + 1)); }
gap() { echo "GAP  $1"; }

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

fresh() {
  rm -rf "$tmp/t" "$tmp/fake"
  mkdir -p "$tmp/t/scripts/ci" "$tmp/t/ci/baselines" "$tmp/t/rust-backend" "$tmp/t/agent" "$tmp/fake"
  cp "$root/scripts/ci/audit-gate.sh" "$root/scripts/ci/baseline.py" "$tmp/t/scripts/ci/"
  printf '# none\n' >"$tmp/t/ci/baselines/banned-crates.txt"
  printf '[[package]]\nname = "demo"\nversion = "1.0.0"\n' | tee "$tmp/t/rust-backend/Cargo.lock" >"$tmp/t/agent/Cargo.lock"
  printf '# empty\n' | tee "$tmp/t/ci/baselines/audit-backend.txt" >"$tmp/t/ci/baselines/audit-agent.txt"
  printf '{"vulnerabilities":{"list":[]},"warnings":{}}\n' | tee "$tmp/fake/rust-backend.json" >"$tmp/fake/agent.json"
}

# report KIND VERSION ID:crate ... : kind `vulnerability` goes to vulnerabilities.list, any other kind to warnings.<kind>
report() {
  local kind=$1 version=$2 items="" sep="" pair
  shift 2
  for pair in "$@"; do
    items="$items$sep{\"kind\":\"$kind\",\"package\":{\"name\":\"${pair#*:}\",\"version\":\"$version\"},\"advisory\":{\"id\":\"${pair%%:*}\",\"title\":\"t ${pair%%:*}\"}}"
    sep=","
  done
  if [ "$kind" = vulnerability ]; then
    printf '{"vulnerabilities":{"list":[%s]},"warnings":{}}\n' "$items" >"$tmp/fake/agent.json"
  else
    printf '{"vulnerabilities":{"list":[]},"warnings":{"%s":[%s]}}\n' "$kind" "$items" >"$tmp/fake/agent.json"
  fi
}

# record EXPIRES [OMITTED-FIELD [EMPTY]]: all nine fields; the omitted one is left out, or (third argument) written empty
record() {
  local f
  for f in Waiver Scope Rationale Risk Controls Expires Approval Record Follow-up; do
    if [ "$f" = "${2:-}" ]; then
      [ -n "${3:-}" ] && echo "# $f:"
      continue
    fi
    case "$f" in
      Waiver) echo "# Waiver: W-QA-1" ;;
      Expires) echo "# Expires: $1" ;;
      Approval) echo "# Approval: owner standing delegation, see the Record comment" ;;
      Record) echo "# Record: 00000000-0000-4000-8000-000000000002" ;;
      *) echo "# $f: text of $f" ;;
    esac
  done
}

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
setbase() { cat >"$tmp/t/ci/baselines/audit-agent.txt"; }
# probe EXPECT_RC: gate result without asserting (for GAP lines); prints the exit code
probe() {
  local rc=0
  FAKE_DIR="$tmp/fake" PATH="$tmp/bin:$PATH" bash "$tmp/t/scripts/ci/audit-gate.sh" agent >"$tmp/out" 2>&1 || rc=$?
  echo "$rc"
}

# ---------------------------------------------------------------- every field is required, and non-empty (M06, M18, M19, M21)
for f in Waiver Scope Rationale Risk Controls Expires Approval Record Follow-up; do
  fresh
  report unsound 0.7.17 RUSTSEC-2026-0001:demo
  { record "$near" "$f"; echo "RUSTSEC-2026-0001 demo"; } | setbase
  gate 1 "record without $f fails" "missing: .*$f"
  fresh
  report unsound 0.7.17 RUSTSEC-2026-0001:demo
  { record "$near" "$f" empty; echo "RUSTSEC-2026-0001 demo"; } | setbase
  gate 1 "empty $f value fails" "(missing: .*$f|not a YYYY-MM-DD)"
done

# ---------------------------------------------------------------- `vulnerability` entries (M23): rsa RUSTSEC-2023-0071 is one
fresh
report vulnerability 0.10.0-rc.18 RUSTSEC-2023-0071:rsa
gate 1 "a reported vulnerability that is not in the baseline fails" "RUSTSEC-2023-0071"
fresh
report vulnerability 0.10.0-rc.18 RUSTSEC-2023-0071:rsa
{ record "$near"; echo "RUSTSEC-2023-0071 rsa"; } | setbase
gate 0 "a reported vulnerability with a valid record passes" "valid waiver record"
fresh
report vulnerability 0.10.0-rc.18 RUSTSEC-2023-0071:rsa
{ record 2020-01-01; echo "RUSTSEC-2023-0071 rsa"; } | setbase
gate 1 "a reported vulnerability with an expired record fails" "EXPIRED on 2020-01-01"

# ---------------------------------------------------------------- record boundaries (M14)
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo
{ record "$near"; echo "RUSTSEC-2026-0001 demo"; record 2020-01-01; echo "RUSTSEC-2026-0002 demo"; } | setbase
gate 1 "a new record directly after an entry (no blank line) replaces the one above: expired second record fails" "RUSTSEC-2026-0002 +demo +waiver W-QA-1 EXPIRED"
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo RUSTSEC-2026-0002:demo
{ record "$near"; echo "RUSTSEC-2026-0001 demo"; echo "# note without a record"; echo "RUSTSEC-2026-0002 demo"; } | setbase
gate 1 "an entry after a bare comment (no blank line) does not inherit the record above" "RUSTSEC-2026-0002 +demo"

# ---------------------------------------------------------------- input forms
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo
{ record "$near"; echo "RUSTSEC-2026-0001 demo"; } | sed 's/$/\r/' | setbase
gate 0 "a CRLF baseline (Windows checkout with autocrlf) with a valid record passes" "valid waiver record"
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo
{ record 2020-01-01; echo "RUSTSEC-2026-0001 demo"; } | sed 's/$/\r/' | setbase
gate 1 "a CRLF baseline with an expired record fails" "EXPIRED"
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo
{ record "$near" | sed 's/^# Approval:/# approval:/'; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "a lower-case field name does not count as the field" "missing: Approval"
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo
{ record "$near (renewed)"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Expires with trailing text fails" "not a YYYY-MM-DD"
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo
{ record "${near}T00:00:00Z"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Expires as a timestamp fails" "not a YYYY-MM-DD"
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo
{ record "2020/01/01"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "a past date in another notation fails (not parsed as a far date)" "not a YYYY-MM-DD"
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo
{ record "$near"; echo "RUSTSEC-2026-0001 demo"; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "a duplicate entry is a hard error" "duplicate entry"

# ---------------------------------------------------------------- the committed baselines expire on the stated date
tool="$root/scripts/ci/baseline.py"
f="$root/ci/baselines/audit-agent.txt"
grep -E '^[A-Za-z0-9-]+ [A-Za-z0-9_-]+$' "$f" | awk '{printf "%s\t%s\tunsound\tt\n", $1, $2}' >"$tmp/cur.tsv"
for spec in "2026-11-25 0 in force today" "2027-02-22 0 in force the day before" "2027-02-23 1 expired on the date" "2027-06-01 1 expired later"; do
  set -- $spec
  rc=0
  python3 -I "$tool" compare-audit "$f" "$tmp/cur.tsv" committed hint --today "$1" >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" = "$2" ]; then pass "committed audit-agent.txt (all 13 entries reported) as of $1: $3"; else fail "committed audit-agent.txt as of $1 (exit $rc, wanted $2)"; sed 's/^/     | /' "$tmp/out" >&2; fi
done
n=$(wc -l <"$tmp/cur.tsv" | tr -d ' ')
[ "$n" = 13 ] && pass "committed audit-agent.txt lists 13 entries" || fail "committed audit-agent.txt lists $n entries, wanted 13"

# ---------------------------------------------------------------- former GAPs, closed by the QA-fix batch (F4: Approval and Expires)
# (the cases of the placeholders, the 20-character floor, the source check, the 180-day horizon and the Record field are in
# test-audit-gate.sh; these three are the ones this file used to print as GAP lines)
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo
{ record "$near" | sed 's/^# Approval: .*/# Approval: PENDING/'; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Approval: PENDING fails" "Approval is a placeholder"
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo
{ record "$near" | sed 's/^# Approval: .*/# Approval: x/'; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Approval: x fails" "Approval is a placeholder or too short"
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo
{ record 9999-12-31; echo "RUSTSEC-2026-0001 demo"; } | setbase
gate 1 "Expires 9999-12-31 fails (180-day horizon)" "more than 180 days"

# ---------------------------------------------------------------- KNOWN GAPS (informational)
fresh
report unsound 9.9.9 RUSTSEC-2026-0001:demo
{ record "$near" | sed 's/^# Scope: .*/# Scope: demo 0.7.17 only/'; echo "RUSTSEC-2026-0001 demo"; } | setbase
[ "$(probe)" = 0 ] && gap "the waiver key is (id, crate): the same advisory on another VERSION stays waived; the target scope is checked by check-waiver-scope.sh (Scope-targets), not by audit-gate.sh"
fresh
report unsound 0.7.17 RUSTSEC-2026-0001:demo RUSTSEC-2026-9999:demo
{ record "$near"; echo "RUSTSEC-2026-0001 demo"; echo "RUSTSEC-2026-9999 demo"; } | setbase
[ "$(probe)" = 0 ] && gap "a NEW advisory line appended under an existing record (no blank line) inherits that waiver without its own approval"

if [ "$failures" -ne 0 ]; then
  echo "test-audit-gate-qa: $failures case(s) FAILED" >&2
  exit 1
fi
echo "test-audit-gate-qa: all required cases passed"
