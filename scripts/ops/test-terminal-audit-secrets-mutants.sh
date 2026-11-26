#!/usr/bin/env bash
# Planted failures for scripts/ops/test-terminal-audit-secrets.sh (VEZHA-204): eight mutants of the detect and
# redact SQL files, each of which the self-test must show RED, for the expected reason:
#
#   1 an UPDATE in the detect file            5 an UPDATE of the wrong event type
#   2 the command text selected (detect)      6 a non-idempotent marker (a pattern matches it)
#   3 the expected_rows guard missing         7 an extra key rewritten
#   4 apply as the default (not a dry run)   8 a missing timeout (lock_timeout)
#
# Each mutant runs twice: (a) the whole self-test, where the static layer must reject it (no Docker needed for
# that), and (b) with DYNAMIC_ONLY=1, where only the database checks run (Docker needed), to show that the data
# layer catches the failure too, independently of the static checker. Mutant 3 removes BOTH the pre-UPDATE guard
# and the post-UPDATE count check: the two are separate layers, and either alone is still caught (the post check
# alone refuses a wrong expected_rows; that is the reason the mutant removes both).
#
#   test-terminal-audit-secrets-mutants.sh [static]     with `static` only layer (a) runs (no Docker)
#
# Environment: PSQL_IMAGE, PG_NETWORK (as in the self-test), REQUIRE_DB=1 is implied for layer (b).
# Exit 0 when every mutant is red in every layer that was run. Temp files are removed on exit.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
detect="$root/scripts/ops/detect-terminal-audit-secrets.sql"
redact="$root/scripts/ops/redact-terminal-audit-secrets.sql"
selftest="$root/scripts/ops/test-terminal-audit-secrets.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mode=${1:-all}
only=${2:-}   # optional: a space-separated list of mutant names to run (m1 ... m8), default all

fail() { echo "FAIL: $*" >&2; exit 1; }
n_red=0

# mutate NAME FILE SED-EXPRESSION: $tmp/NAME.sql is FILE with the edit; the edit must change the file
mutate() {
  sed -e "$3" "$2" >"$tmp/$1.sql"
  cmp -s "$2" "$tmp/$1.sql" && fail "mutant $1: the edit did not change the file"
  return 0
}

# red NAME DETECT-FILE REDACT-FILE EXPECTED-TEXT [dynamic]: the self-test must fail and its error must hold EXPECTED-TEXT
red() {
  local name=$1 d=$2 r=$3 text=$4 layer=${5:-static} rc=0
  if [ -n "$only" ] && ! printf " %s " "$only" | grep -q -F " $name "; then return 0; fi
  if [ "$layer" = dynamic ]; then
    DYNAMIC_ONLY=1 REQUIRE_DB=1 PG_NAME="r8d204-pgm-$name" DETECT_SQL=$d REDACT_SQL=$r bash "$selftest" >"$tmp/out.txt" 2>"$tmp/err.txt" || rc=$?
  else
    DETECT_SQL=$d REDACT_SQL=$r bash "$selftest" >"$tmp/out.txt" 2>"$tmp/err.txt" || rc=$?
  fi
  [ "$rc" != 0 ] || fail "mutant $name ($layer): the self-test PASSED (it must be red)"
  grep -q -F -- "$text" "$tmp/err.txt" || { cat "$tmp/err.txt" >&2; fail "mutant $name ($layer): red for another reason than '$text'"; }
  echo "red: mutant $name ($layer): $(grep -m1 '^FAIL' "$tmp/err.txt" | cut -c 1-170)"
  n_red=$((n_red + 1))
}

# (the control, the unmutated files passing the whole self-test, is the self-test run itself: a mutant is red
# here because the error text names ITS edit)
mutate m1-update-in-detect "$detect" 's/^ROLLBACK;/UPDATE audit_log SET metadata = NULL;\nROLLBACK;/'
mutate m2-command-selected "$detect" 's/count(\*) AS single_token_candidates,/max(t.cmd) AS single_token_candidates,/'
mutate m3-guard-missing-a "$redact" "s/(:'expected_rows'::bigint = :'would_change'::bigint) AS guard_ok/true AS guard_ok/"
sed -e "s/(:'changed'::bigint = :'expected_rows'::bigint) AS post_ok/true AS post_ok/" "$tmp/m3-guard-missing-a.sql" >"$tmp/m3-guard-missing.sql"
mutate m4-apply-default "$redact" 's/^  \\set apply 0$/  \\set apply 1/'
# the UPDATE of the apply selects the rows of every Terminal* action (the SECOND filter of the file)
awk 'BEGIN { n = 0 } { if (index($0, "WHERE a.action = \x27TerminalCommand\x27 AND jsonb_typeof") > 0) { n++; if (n == 2) sub(/a\.action = \x27TerminalCommand\x27/, "a.action LIKE \x27Terminal%\x27") } print }' "$redact" >"$tmp/m5-wrong-event.sql"
sed -i -e "s/WHERE a.id = hit.id AND a.action = 'TerminalCommand'/WHERE a.id = hit.id/" "$tmp/m5-wrong-event.sql"
cmp -s "$redact" "$tmp/m5-wrong-event.sql" && fail "mutant m5: the edit did not change the file"
mutate m6-non-idempotent "$redact" 's/\[redacted: secret-shaped\]/[redacted: password=secret-shaped]/g'
mutate m7-extra-key "$redact" "s/SET metadata = jsonb_set(a.metadata, '{command}', to_jsonb('\[redacted: secret-shaped\]'::text), false)/SET metadata = jsonb_set(jsonb_set(a.metadata, '{command}', to_jsonb('[redacted: secret-shaped]'::text), false), '{user_email}', '\"x\"', false)/"
mutate m8-no-lock-timeout "$redact" '/^SET LOCAL lock_timeout/d'

# layer (a): the static layer of the self-test rejects each of them
red m1 "$tmp/m1-update-in-detect.sql" "$redact" "statement starts with UPDATE"
red m2 "$tmp/m2-command-selected.sql" "$redact" "command text (cmd) is used outside a predicate"
red m3 "$detect" "$tmp/m3-guard-missing.sql" "the expected_rows guard"
red m4 "$detect" "$tmp/m4-apply-default.sql" "the default of apply is not 0"
red m5 "$detect" "$tmp/m5-wrong-event.sql" "the UPDATE is not exactly"
red m6 "$detect" "$tmp/m6-non-idempotent.sql" "the UPDATE is not exactly"
red m7 "$detect" "$tmp/m7-extra-key.sql" "the UPDATE is not exactly"
red m8 "$detect" "$tmp/m8-no-lock-timeout.sql" "no SET LOCAL lock_timeout"

if [ "$mode" != static ]; then
  # layer (b): the database checks alone
  red m1 "$tmp/m1-update-in-detect.sql" "$redact" "the detect file did not run" dynamic
  red m2 "$tmp/m2-command-selected.sql" "$redact" "section 3: expected ALL|2|2|2" dynamic
  red m3 "$detect" "$tmp/m3-guard-missing.sql" "was NOT refused" dynamic
  red m4 "$detect" "$tmp/m4-apply-default.sql" "did not run" dynamic
  red m5 "$detect" "$tmp/m5-wrong-event.sql" "the full apply failed" dynamic
  red m6 "$detect" "$tmp/m6-non-idempotent.sql" "the sshpass row was not redacted" dynamic
  red m7 "$detect" "$tmp/m7-extra-key.sql" "planted secret rows" dynamic
  red m8 "$detect" "$tmp/m8-no-lock-timeout.sql" "an apply succeeded while another session held a row lock" dynamic
fi
echo "PASS: $n_red red results (8 mutants x $([ "$mode" = static ] && echo 1 || echo 2) layer(s))"
