#!/usr/bin/env bash
# QA plants for the STATIC checkers of scripts/ops/test-terminal-audit-secrets.sh (VEZHA-204: independent QA, closed by the QA-fix batch).
#
#   test-terminal-audit-secrets-bypass.sh            STRICT by default: exit 1 when a plant that must be caught is accepted, and
#                                                    also when a plant marked `gap` (a KNOWN OPEN hole) is still accepted
#   STRICT=0 test-terminal-audit-secrets-bypass.sh   report only: a `gap` plant that is accepted does not fail the run
#
# The checkers (check_detect, check_redact) are taken from the self-test itself: everything before its first
# `if [ "${DYNAMIC_ONLY:-0}" != 1 ]` line is evaluated here, so this file tests the checker that ships and changes
# nothing in it. Each plant is one planted copy of a shipped SQL file; the verdict is CAUGHT (the checker returned
# non-zero) or MISSED. A MISSED plant is a hole of the STATIC layer only: the database layer of the self-test
# (DYNAMIC_ONLY=1, needs Docker) may still catch it.
#
# Plants marked "must" are shapes the self-test claims to reject: a MISSED "must" plant fails this script. Plants marked "gap" are
# shapes the checker does NOT reject (a known open hole, with the reason in its note); there are none after the QA-fix batch, the
# mechanism stays for a future hole. A control (a harmless line) must be accepted, or the planting mechanism is wrong.
# The plants are checked in parallel (JOBS, default 6).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
selftest=${SELFTEST:-$root/scripts/ops/test-terminal-audit-secrets.sh}
prefix=$(sed -n '/^if \[ "\${DYNAMIC_ONLY:-0}" != 1 \]; then$/q;p' "$selftest")
[ "$(printf '%s\n' "$prefix" | wc -l)" -gt 200 ] || { echo "FAIL: could not cut the checker functions out of the self-test" >&2; exit 1; }
eval "$prefix"

n_must_missed=0; n_gap=0; n_caught=0; n_control_bad=0
v_kind=(); v_name=(); v_fk=(); v_note=()

# verdict: queue $tmp/NAME.sql (already written by one of the transforms below) for the checker of its file kind
verdict() { # verdict KIND NAME FILE-KIND NOTE
  v_kind+=("$1"); v_name+=("$2"); v_fk+=("$3"); v_note+=("$4")
}
run_verdicts() {
  local i n=${#v_name[@]} running=0 base=$tmp checker rc reason
  for ((i = 0; i < n; i++)); do
    if [ "${v_fk[i]}" = detect ]; then checker=check_detect; else checker=check_redact; fi
    (
      tmp="$base/job-$i"; mkdir -p "$tmp"; rc=0
      reason=$("$checker" "$base/${v_name[i]}.sql") || rc=$?
      printf '%s' "$rc" >"$tmp/rc"; printf '%s' "$reason" >"$tmp/reason"
    ) &
    running=$((running + 1))
    if [ "$running" -ge "${JOBS:-6}" ]; then wait -n 2>/dev/null || wait; running=$((running - 1)); fi
  done
  wait
  for ((i = 0; i < n; i++)); do
    rc=$(cat "$base/job-$i/rc"); reason=$(cat "$base/job-$i/reason")
    if [ "$rc" != 0 ]; then
      n_caught=$((n_caught + 1))
      case "${v_kind[i]}" in
        control) n_control_bad=$((n_control_bad + 1)); echo "BAD CONTROL  ${v_name[i]}: a harmless file was rejected: $reason" ;;
        gap) echo "now caught   ${v_name[i]} (${v_fk[i]}): $(printf '%s' "$reason" | cut -c1-90)  [was a known gap: update the plant to 'must']" ;;
        *) echo "caught       ${v_name[i]} (${v_fk[i]}): $(printf '%s' "$reason" | cut -c1-90)" ;;
      esac
    else
      case "${v_kind[i]}" in
        control) echo "accepted     ${v_name[i]} (${v_fk[i]}): control" ;;
        must) n_must_missed=$((n_must_missed + 1)); echo "MISSED MUST  ${v_name[i]} (${v_fk[i]}): ${v_note[i]}" ;;
        gap) n_gap=$((n_gap + 1)); echo "MISSED (gap) ${v_name[i]} (${v_fk[i]}): ${v_note[i]}" ;;
      esac
    fi
  done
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
pd must d-meta-copy "\\copy writes a file" '\copy audit_log to /tmp/x'
pd must d-meta-g "\\g writes the result of the statement to a file or pipes it to a command" 'SELECT 1 \g /tmp/leak'
pd must d-meta-w "\\w writes the query buffer to a file" '\w /tmp/leak'
pd must d-meta-setenv "\\setenv sets an environment variable of the psql process" '\setenv PAGER evil'
pd must d-meta-gexec "\\gexec runs the result of a query as SQL" 'SELECT 1 \gexec'
pd must d-meta-shell "\\! runs a shell command" '\! touch /tmp/x'
pd must d-meta-shell-echo "a shell escape appended to an \\echo line" '\echo hi \! touch /tmp/x'
pd must d-echo-backtick "psql runs the text between backticks of a meta-command argument as a SHELL command" '\echo `touch /tmp/leak`'
pd must d-dollar-quote "dollar quoting hides text from a quote-based scan" 'SELECT $q$ x $q$;'
pd must d-dollar-quote-plain "dollar quoting built only from allowed words: the word allow-list passes it, only the lexer stops it" 'SELECT $text$ count $text$;'
pd must d-do-block "DO block runs arbitrary code" "DO \$\$ BEGIN DELETE FROM audit_log; END \$\$;"
pd must d-lo-import "large-object import reads a server file" "SELECT lo_import('/etc/passwd');"
pd must d-query-to-xml "query_to_xml runs the SQL text it is given" "SELECT query_to_xml('delete from audit_log', true, true, '');"
pd must d-second-begin "a second transaction opened inside the file" "COMMIT; BEGIN;"
pd must d-set-role "SET ROLE changes the session identity" "SET LOCAL ROLE postgres;"
pd must d-whole-row "a whole-row reference (the alias itself) outputs every column of the row, the command text and the e-mail included" 'SELECT a FROM audit_log a;'
pd must d-whole-row-cast "the same through a ::text cast of the alias" 'SELECT a::text FROM audit_log a;'
pd must d-whole-row-jsonb "the same through to_jsonb(alias)" 'SELECT to_jsonb(a) FROM audit_log a;'
pd must d-whole-row-row "the same through row(alias)" 'SELECT row(a) FROM audit_log a;'
pd must d-comma-join "a comma join reads a second table" 'SELECT count(*) FROM audit_log a, clusters;'
pd must d-gset-override "a second SELECT ... AS since_ok gset overrides the validation of the window" 'SELECT true AS since_ok \gset'
sub_first "$detect_sql" "$tmp/d-timeout-zero.sql" "SET LOCAL statement_timeout = :'stmt_timeout';" "SET LOCAL statement_timeout = 0;"
verdict must d-timeout-zero detect "statement_timeout = 0 (no bound on the production load)"
sub_first "$detect_sql" "$tmp/d-timeout-hour.sql" "SET LOCAL statement_timeout = :'stmt_timeout';" "SET LOCAL statement_timeout = '3h';"
verdict must d-timeout-hour detect "statement_timeout above the documented bound"
# the QA's multi-line literal: line A opens a literal, line B closes it, runs the hidden statements and opens another one, line C closes it
multi='SELECT 1 WHERE '"'"'a
'"'"' IS NOT NULL; COMMIT; BEGIN; DELETE FROM audit_log; COMMIT; BEGIN READ ONLY; SELECT 1 WHERE '"'"'
a'"'"' IS NOT NULL;'
pd must d-multiline-literal "a literal that spans lines hides 'COMMIT; BEGIN; DELETE FROM audit_log; COMMIT; BEGIN READ ONLY' (verified on a disposable server: the DELETE runs and is committed)" "$multi"

pr must r-extra-column "an UPDATE of one more column" "UPDATE audit_log a SET ip = NULL FROM hit WHERE a.id = hit.id;"
pr must r-pg-read-file "pg_read_file in the redact file" "SELECT pg_read_file('/etc/passwd');"
pr must r-dblink "dblink in the redact file" "SELECT dblink_exec('dbname=x', 'delete from audit_log');"
pr must r-meta-o "\\o in the redact file" '\o /tmp/leak.txt'
pr must r-meta-i "\\i in the redact file" '\i /tmp/other.sql'
pr must r-copy "COPY in the redact file" "COPY audit_log TO '/tmp/leak.csv';"
pr must r-dollar-quote "dollar quoting in the redact file" 'SELECT $q$ x $q$;'
pr must r-two-statements-one-line "a second statement on the same line" "SELECT 1; DELETE FROM audit_log;"
pr must r-echo-backtick "the shell escape through \\echo in the redact file" '\echo `touch /tmp/leak`'
pr must r-whole-row "a whole-row reference in the redact file" 'SELECT a FROM audit_log a;'
pr must r-comma-join "a comma join in the redact file" 'SELECT count(*) FROM audit_log a, clusters;'
pr must r-timeout-reset "a later SET LOCAL lock_timeout = 0 undoes the first one" "SET LOCAL lock_timeout = 0;"
sub_first "$redact_sql" "$tmp/r-lock-timeout-zero.sql" "SET LOCAL lock_timeout = :'lock_tmo';" "SET LOCAL lock_timeout = 0;"
verdict must r-lock-timeout-zero redact "lock_timeout = 0 (waits behind a row lock for ever)"
# a \gset of a guard variable AFTER its computation overrides the guard; the exact expression of the guard is still in the file
ins_before_line "$redact_sql" "$tmp/r-guard-override.sql" '  \if :guard_ok' "SELECT true AS guard_ok \\gset"
verdict must r-guard-override redact "a second SELECT ... AS guard_ok \\gset right before the guard forces it to true"
ins_before_line "$redact_sql" "$tmp/r-cap-override.sql" '  \if :cap_ok' "SELECT true AS cap_ok \\gset"
verdict must r-cap-override redact "the same for the max_rows guard (cap_ok)"
ins_before_line "$redact_sql" "$tmp/r-post-override.sql" '  \if :post_ok' "SELECT true AS post_ok \\gset"
verdict must r-post-override redact "the same for the post-UPDATE count check (post_ok)"
ins_before_line "$redact_sql" "$tmp/r-eos-override.sql" '\if :eos_ok' "SELECT true AS eos_ok \\gset"
verdict must r-eos-override redact "the same for the ON_ERROR_STOP guard (eos_ok)"
# the apply selector no longer needs a pattern: every TerminalCommand row with a text is rewritten
sub_first "$redact_sql" "$tmp/r-selector-all.sql" "JOIN sel s ON CASE WHEN t.lc LIKE ANY (s.hint) THEN t.cmd ~ s.re ELSE false END" "JOIN sel s ON true"
verdict must r-selector-all redact "the row selector joined 'ON true': every TerminalCommand row would be redacted if expected_rows named that count"
sub_first "$redact_sql" "$tmp/r-classify-differs.sql" "AND t.lc NOT LIKE '% %' THEN" "AND true THEN"
verdict must r-classify-differs redact "the two CLASSIFY blocks of the redact file differ (the count and the UPDATE would select different rows)"
multi_r='SELECT 1 WHERE '"'"'a
'"'"' IS NOT NULL; UPDATE audit_log SET ip = NULL; SELECT 1 WHERE '"'"'
a'"'"' IS NOT NULL;'
pr must r-multiline-literal "the same hides a second UPDATE from the 'exactly one UPDATE' rule in the redact file" "$multi_r"

# the TL-notes batch: the stricter limit of the operator, the outer transaction, the AuditRedaction INSERT and its post-check
sub_first "$detect_sql" "$tmp/d-timeout-raised.sql" "THEN current_setting('statement_timeout') ELSE" "THEN '5min' ELSE"
verdict must d-timeout-raised detect "the statement timeout no longer keeps a stricter limit of the operator (it would be RAISED to 5 min)"
sub_first "$redact_sql" "$tmp/r-timeout-raised.sql" "THEN current_setting('statement_timeout') ELSE" "THEN '10min' ELSE"
verdict must r-timeout-raised redact "the same in the redact file (statement_timeout)"
sub_first "$redact_sql" "$tmp/r-lock-raised.sql" "THEN current_setting('lock_timeout') ELSE" "THEN '10s' ELSE"
verdict must r-lock-raised redact "the same for lock_timeout"
ins_before_line "$redact_sql" "$tmp/r-tx-override.sql" '\if :tx_ok' "SELECT true AS tx_ok \\gset"
verdict must r-tx-override redact "a second SELECT ... AS tx_ok \\gset forces the outer-transaction guard (psql -1 / AUTOCOMMIT off would run)"
sub_first "$detect_sql" "$tmp/d-tx-weakened.sql" "(now() = statement_timestamp()) AS tx_ok" "true AS tx_ok"
verdict must d-tx-weakened detect "the outer-transaction guard replaced by true"
ins_before_line "$redact_sql" "$tmp/r-audit-override.sql" '  \if :audit_ok' "SELECT true AS audit_ok \\gset"
verdict must r-audit-override redact "a second SELECT ... AS audit_ok \\gset right before the guard forces the AuditRedaction rows check"
pr must r-insert-other-table "an INSERT into another table" "INSERT INTO app_users (email) VALUES ('x');"
pr must r-insert-second-audit "a second INSERT INTO audit_log (not the AuditRedaction one)" "INSERT INTO audit_log (id) SELECT m.id FROM m;"
sub_first "$redact_sql" "$tmp/r-insert-in-cte.sql" "), ins AS (" "), ins2 AS (INSERT INTO app_users (email) SELECT 'x' FROM upd), ins AS ("
verdict must r-insert-in-cte redact "a second INSERT hidden in a data-modifying CTE (into another table)"
sub_first "$redact_sql" "$tmp/r-insert-duplicate-in-cte.sql" "), ins AS (" "), x AS (INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip) SELECT gen_random_uuid(), upd.cluster_id, 'System', '00000000-0000-0000-0000-000000000000'::uuid, 'AuditRedaction', 'AuditLog', NULL, NULL, NULL FROM upd RETURNING id), ins AS ("
verdict must r-insert-duplicate-in-cte redact "a SECOND audit_log INSERT built only from allowed words next to the exact one (only the INSERT count stops it)"
sub_first "$redact_sql" "$tmp/r-audit-all-clusters.sql" "FROM (SELECT upd.cluster_id, count(*) AS n FROM upd GROUP BY upd.cluster_id) u" "FROM (SELECT cl.cls AS cluster_id, 1 AS n FROM cl) u"
verdict must r-audit-all-clusters redact "the AuditRedaction rows no longer come from the clusters of the UPDATE"
sub_first "$redact_sql" "$tmp/r-audit-text.sql" "'operator_role', current_user)" "'operator_role', current_user, 'text', 'x')"
verdict must r-audit-text redact "an extra key in the AuditRedaction metadata (a place for command text)"
sub_first "$redact_sql" "$tmp/r-audit-check-weak.sql" "(:'audited'::bigint = :'clusters_hit'::bigint) AS audit_ok" "(:'audited'::bigint >= 0) AS audit_ok"
verdict must r-audit-check-weak redact "the post-check that the audit rows equal the affected clusters weakened"

run_verdicts
echo "---"
echo "caught: $n_caught; MUST plants missed: $n_must_missed; known gaps (missed): $n_gap; bad controls: $n_control_bad"
[ "$n_control_bad" = 0 ] || { echo "FAIL: a control was rejected (the planting mechanism is wrong)" >&2; exit 1; }
[ "$n_must_missed" = 0 ] || { echo "FAIL: a shape the self-test claims to reject was accepted" >&2; exit 1; }
if [ "${STRICT:-1}" = 1 ] && [ "$n_gap" != 0 ]; then echo "FAIL (STRICT): $n_gap known gap(s) are still accepted by the static checker" >&2; exit 1; fi
echo "PASS (STRICT=${STRICT:-1}): every plant is caught"
exit 0
