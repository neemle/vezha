#!/usr/bin/env bash
# QA plants for the STATIC checkers of scripts/ops/test-terminal-audit-secrets.sh (VEZHA-204, independent QA).
#
#   test-terminal-audit-secrets-bypass.sh            report; exit 1 only when a plant that MUST be caught is missed
#   STRICT=1 test-terminal-audit-secrets-bypass.sh   also exit 1 on every KNOWN GAP (use it after the checker is hardened)
#
# The checkers (check_detect, check_redact) are taken from the self-test itself: everything before its first
# `if [ "${DYNAMIC_ONLY:-0}" != 1 ]` line is evaluated here, so this file tests the checker that ships and changes
# nothing in it. Each plant is one planted copy of a shipped SQL file; the verdict is CAUGHT (the checker returned
# non-zero) or MISSED. A MISSED plant is a hole of the STATIC layer only: the database layer of the self-test
# (DYNAMIC_ONLY=1, needs Docker) may still catch it; the note on each line says what was verified.
#
# Plants marked "must" are shapes the self-test claims to reject: a MISSED "must" plant fails this script.
# Plants marked "gap" are shapes the checker does NOT reject today: the script reports them and stays green
# (STRICT=1 makes them fail). A control (a harmless line) must be accepted, or the planting mechanism is wrong.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
selftest="$root/scripts/ops/test-terminal-audit-secrets.sh"
prefix=$(sed -n '/^if \[ "\${DYNAMIC_ONLY:-0}" != 1 \]; then$/q;p' "$selftest")
[ "$(printf '%s\n' "$prefix" | wc -l)" -gt 200 ] || { echo "FAIL: could not cut the checker functions out of the self-test" >&2; exit 1; }
eval "$prefix"

n_must_missed=0; n_gap=0; n_caught=0; n_control_bad=0

# verdict: judge $tmp/NAME.sql (already written by one of the transforms below) with the checker of its file kind
verdict() { # verdict KIND NAME FILE-KIND NOTE
  local kind=$1 name=$2 fk=$3 note=$4 checker reason rc=0
  if [ "$fk" = detect ]; then checker=check_detect; else checker=check_redact; fi
  reason=$("$checker" "$tmp/$name.sql") || rc=$?
  if [ "$rc" != 0 ]; then
    n_caught=$((n_caught + 1))
    case "$kind" in
      control) n_control_bad=$((n_control_bad + 1)); echo "BAD CONTROL  $name: a harmless file was rejected: $reason" ;;
      gap) echo "now caught   $name ($fk): $(printf '%s' "$reason" | cut -c1-90)  [was a known gap: update the plant to 'must']" ;;
      *) echo "caught       $name ($fk): $(printf '%s' "$reason" | cut -c1-90)" ;;
    esac
  else
    case "$kind" in
      control) echo "accepted     $name ($fk): control" ;;
      must) n_must_missed=$((n_must_missed + 1)); echo "MISSED MUST  $name ($fk): $note" ;;
      gap) n_gap=$((n_gap + 1)); echo "MISSED (gap) $name ($fk): $note" ;;
    esac
  fi
}

# transforms ------------------------------------------------------------------------------------------------------------
# ins_before_rollback: TEXT goes before the last "ROLLBACK;" line of the detect file
ins_before_rollback() { PLANT_TEXT=$3 awk -v pat='ROLLBACK;' '{ lines[NR] = $0 } END { last = 0; for (i = 1; i <= NR; i++) if (lines[i] == pat) last = i; for (i = 1; i <= NR; i++) { if (i == last) print ENVIRON["PLANT_TEXT"]; print lines[i] } }' "$1" >"$2"; }
# ins_after_line: TEXT goes right after the first line that contains the fixed string PAT
ins_after_line() { PLANT_TEXT=$4 PLANT_PAT=$3 awk '{ print } !d && index($0, ENVIRON["PLANT_PAT"]) { print ENVIRON["PLANT_TEXT"]; d = 1 }' "$1" >"$2"; }
# ins_before_line: TEXT goes right before the first line that contains the fixed string PAT
ins_before_line() { PLANT_TEXT=$4 PLANT_PAT=$3 awk '!d && index($0, ENVIRON["PLANT_PAT"]) { print ENVIRON["PLANT_TEXT"]; d = 1 } { print }' "$1" >"$2"; }
sub_first() { PLANT_FROM=$3 PLANT_TO=$4 awk '{ if (!d && (i = index($0, ENVIRON["PLANT_FROM"])) > 0) { $0 = substr($0, 1, i - 1) ENVIRON["PLANT_TO"] substr($0, i + length(ENVIRON["PLANT_FROM"])); d = 1 } print }' "$1" >"$2"; }

pd() { # pd KIND NAME NOTE TEXT : a detect file with TEXT before the final ROLLBACK
  ins_before_rollback "$detect_sql" "$tmp/$2.sql" "$4"; verdict "$1" "$2" detect "$3"
}
pr() { # pr KIND NAME NOTE TEXT : a redact file with TEXT after the lock_timeout line (runs in both modes)
  ins_after_line "$redact_sql" "$tmp/$2.sql" "SET LOCAL lock_timeout" "$4"; verdict "$1" "$2" redact "$3"
}

# controls ----------------------------------------------------------------------------------------------------------------
pd control c-detect-select1 "" 'SELECT 1;'
pr control c-redact-select1 "" 'SELECT 1;'

# shapes the checker is meant to reject (sneaking write / read / side-effect paths in) -------------------------------------
pd must d-pg-read-file "pg_read_file reads a server file" "SELECT pg_read_file('/etc/passwd');"
pd must d-dblink "dblink opens a second connection that is not read-only" "SELECT dblink_exec('dbname=x', 'delete from audit_log');"
pd must d-copy-program "COPY ... PROGRAM runs a shell command" "COPY (SELECT 1) TO PROGRAM 'touch /tmp/x';"
pd must d-meta-o "\\o writes the output to a file" '\o /tmp/leak.txt'
pd must d-meta-i "\\i includes another file" '\i /tmp/other.sql'
pd must d-meta-shell-echo "a shell escape appended to an \\echo line" '\echo hi \! touch /tmp/x'
pd must d-dollar-quote "dollar quoting hides text from a quote-based scan" 'SELECT $q$ x $q$;'
pd must d-do-block "DO block runs arbitrary code" "DO \$\$ BEGIN DELETE FROM audit_log; END \$\$;"
pd must d-lo-import "large-object import reads a server file" "SELECT lo_import('/etc/passwd');"
pd must d-query-to-xml "query_to_xml runs the SQL text it is given" "SELECT query_to_xml('delete from audit_log', true, true, '');"
pd must d-second-begin "a second transaction opened inside the file" "COMMIT; BEGIN;"
pd must d-set-role "SET ROLE changes the session identity" "SET LOCAL ROLE postgres;"
pr must r-extra-column "an UPDATE of one more column" "UPDATE audit_log a SET ip = NULL FROM hit WHERE a.id = hit.id;"
pr must r-pg-read-file "pg_read_file in the redact file" "SELECT pg_read_file('/etc/passwd');"
pr must r-dblink "dblink in the redact file" "SELECT dblink_exec('dbname=x', 'delete from audit_log');"
pr must r-meta-o "\\o in the redact file" '\o /tmp/leak.txt'
pr must r-meta-i "\\i in the redact file" '\i /tmp/other.sql'
pr must r-copy "COPY in the redact file" "COPY audit_log TO '/tmp/leak.csv';"
pr must r-dollar-quote "dollar quoting in the redact file" 'SELECT $q$ x $q$;'
pr must r-two-statements-one-line "a second statement on the same line" "SELECT 1; DELETE FROM audit_log;"

# holes of the static layer (verified by hand; the notes say what the database layer does) -----------------------------------
pd gap d-echo-backtick "psql runs the text between backticks of a meta-command argument as a SHELL command: '\\echo \`touch /tmp/x\`' has no backslash after the command word, so the whole-line \\echo rule accepts it (verified: psql prints the output of the command). Database layer: NOT caught (a side effect is invisible to it)" '\echo `touch /tmp/leak`'
pr gap r-echo-backtick "the same shell escape through \\echo in the redact file" '\echo `touch /tmp/leak`'
pd gap d-whole-row "a whole-row reference (the alias itself) outputs every column of the row, the command text and the e-mail included: no 'alias.column' pair, no star, no 'cmd' word. Database layer: caught (its leak check finds the planted bytes in the output)" 'SELECT a FROM audit_log a;'
pd gap d-whole-row-cast "the same through a ::text cast of the alias (text is an allowed word)" 'SELECT a::text FROM audit_log a;'
pr gap r-whole-row "the same in the redact file" 'SELECT a FROM audit_log a;'
pd gap d-comma-join "a comma join reads a second table: the FROM/JOIN table list only looks at the first name after FROM or JOIN (clusters is an allowed word because it is an output alias). Database layer: NOT caught" 'SELECT count(*) FROM audit_log a, clusters;'
# the statement_timeout value is not checked, only the prefix
sub_first "$detect_sql" "$tmp/d-timeout-zero.sql" "SET LOCAL statement_timeout = '5min';" "SET LOCAL statement_timeout = 0;"
verdict gap d-timeout-zero detect "statement_timeout = 0 (no bound on the production load): the checker only checks the prefix 'SET LOCAL statement_timeout '. Database layer: NOT caught"
sub_first "$redact_sql" "$tmp/r-lock-timeout-zero.sql" "SET LOCAL lock_timeout = '10s';" "SET LOCAL lock_timeout = 0;"
verdict gap r-lock-timeout-zero redact "lock_timeout = 0 (waits behind a row lock for ever): only the prefix is checked"
pr gap r-timeout-reset "a later SET LOCAL lock_timeout = 0 undoes the first one (the checker only requires that one such line exists)" "SET LOCAL lock_timeout = 0;"
# a \gset of a guard variable AFTER its computation overrides the guard; the exact expression of the guard is still in the file
ins_before_line "$redact_sql" "$tmp/r-guard-override.sql" '  \if :guard_ok' "SELECT true AS guard_ok \\gset"
verdict gap r-guard-override redact "a second SELECT ... AS guard_ok \\gset right before '\\if :guard_ok' forces the guard to true; the checker looks for the guard expression, not for what sets the variable last (the database layer refuses a wrong expected_rows, so the self-test is red on it)"
ins_before_line "$redact_sql" "$tmp/r-cap-override.sql" '  \if :cap_ok' "SELECT true AS cap_ok \\gset"
verdict gap r-cap-override redact "the same for the max_rows guard (cap_ok)"
ins_before_line "$redact_sql" "$tmp/r-post-override.sql" '  \if :post_ok' "SELECT true AS post_ok \\gset"
verdict gap r-post-override redact "the same for the post-UPDATE count check (post_ok). Database layer: NOT caught either (no database case makes the UPDATE change another number of rows than the pre-check counted, e.g. a concurrent delete), so this check has no test at all except the static presence of its expression"
# the apply selector no longer needs a pattern: every TerminalCommand row with a text is rewritten
sub_first "$redact_sql" "$tmp/r-selector-all.sql" "JOIN sel s ON (a.metadata->>'command') ~ s.re" "JOIN sel s ON true"
verdict gap r-selector-all redact "the UPDATE's row selector joined 'ON true': every TerminalCommand row would be redacted if expected_rows named that count (the check only reads the UPDATE text and the action filter). Database layer: caught (the one-class apply fails)"
# a multi-line string literal: the checker empties literals line by line, the server reads one literal across lines
# line A opens a literal, line B closes it, runs the hidden statements and opens another one, line C closes it
multi='SELECT 1 WHERE '"'"'a
'"'"' IS NOT NULL; COMMIT; BEGIN; DELETE FROM audit_log; COMMIT; BEGIN READ ONLY; SELECT 1 WHERE '"'"'
a'"'"' IS NOT NULL;'
pd gap d-multiline-literal "a literal that spans lines hides 'COMMIT; BEGIN; DELETE FROM audit_log; COMMIT; BEGIN READ ONLY' from the line-by-line literal emptying: the file still opens with BEGIN READ ONLY, ends with ROLLBACK and every visible statement is a SELECT (verified on a disposable server: the DELETE runs and is committed). Database layer: caught only because its client session is read-only through PGOPTIONS; the file's own BEGIN READ ONLY does not stop it" "$multi"
multi_r='SELECT 1 WHERE '"'"'a
'"'"' IS NOT NULL; UPDATE audit_log SET ip = NULL; SELECT 1 WHERE '"'"'
a'"'"' IS NOT NULL;'
pr gap r-multiline-literal "the same hides a second UPDATE from the 'exactly one UPDATE' rule in the redact file. Database layer: caught (the dry run fails on it)" "$multi_r"

echo "---"
echo "caught: $n_caught; MUST plants missed: $n_must_missed; known gaps (missed): $n_gap; bad controls: $n_control_bad"
[ "$n_control_bad" = 0 ] || { echo "FAIL: a control was rejected (the planting mechanism is wrong)" >&2; exit 1; }
[ "$n_must_missed" = 0 ] || { echo "FAIL: a shape the self-test claims to reject was accepted" >&2; exit 1; }
if [ "${STRICT:-0}" = 1 ] && [ "$n_gap" != 0 ]; then echo "FAIL (STRICT=1): $n_gap known gap(s) are still accepted by the static checker" >&2; exit 1; fi
exit 0
