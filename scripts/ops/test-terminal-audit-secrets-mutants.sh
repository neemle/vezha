#!/usr/bin/env bash
# Planted failures for scripts/ops/test-terminal-audit-secrets.sh (VEZHA-204): twenty-four mutants of the detect and redact SQL files (and of the
# static checker itself), each of which the test suite must show RED, for the expected reason:
#
#   1 an UPDATE in the detect file            5 an UPDATE of the wrong event type       (the eight of the first batch)
#   2 the command text selected (detect)      6 a non-idempotent marker
#   3 the expected_rows guard missing         7 an extra key rewritten
#   4 apply as the default (not a dry run)    8 a missing timeout (lock_timeout)
#   9 a class dropped from the redact file but not from the detect file          (the eight of the QA-fix batch)
#  10 a placeholder matched (the exclusion of `changeme` removed from the table)
#  11 ON_ERROR_STOP not enforced             12 the since window ignored
#  13 a backtick allowed by the static checker  14 a dollar quote allowed by the static checker
#  15 the post-UPDATE count check removed    16 an empty `classes` allowed
#
# Each mutant runs in the layers where the failure is observable: (a) static: the whole self-test, where the static layer must reject it (no
# Docker needed); (b) dynamic: the self-test with DYNAMIC_ONLY=1, only the database checks (Docker needed); (c) corpus: the corpus test
# (Docker needed) for the mutants of the pattern table; (d) bypass: the strict bypass test with a mutated copy of the self-test (the mutants of
# the static checker). Mutant 3 removes BOTH the pre-UPDATE guard and the post-UPDATE count check (either alone is caught too: mutant 15 is the
# post check alone).
#
#   test-terminal-audit-secrets-mutants.sh [static|fixbatch]   with `static` only layer (a) and (d) run (no Docker); with `fixbatch` the database layer of the eight mutants of the first batch is skipped (the QA-fix batch ran it too, once)
#
# Environment: PSQL_IMAGE, PG_NETWORK (as in the self-test), REQUIRE_DB=1 is implied for the layers that need Docker.
# Exit 0 when every mutant is red in every layer that was run. Temp files are removed on exit.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
detect="$root/scripts/ops/detect-terminal-audit-secrets.sql"
redact="$root/scripts/ops/redact-terminal-audit-secrets.sql"
selftest="$root/scripts/ops/test-terminal-audit-secrets.sh"
corpus_test="$root/scripts/ops/test-terminal-audit-secrets-corpus.sh"
bypass_test="$root/scripts/ops/test-terminal-audit-secrets-bypass.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mode=${1:-all}
only=${2:-}   # optional: a space-separated list of mutant names to run (m1 ... m16), default all

fail() { echo "FAIL: $*" >&2; exit 1; }
n_red=0

# mutate NAME FILE SED-EXPRESSION: $tmp/NAME.sql is FILE with the edit; the edit must change the file
mutate() {
  sed -e "$3" "$2" >"$tmp/$1.sql"
  cmp -s "$2" "$tmp/$1.sql" && fail "mutant $1: the edit did not change the file"
  return 0
}

selected() { [ -z "$only" ] || printf " %s " "$only" | grep -q -F " $1 "; }

# red NAME DETECT-FILE REDACT-FILE EXPECTED-TEXT [static|dynamic|corpus]: the test must fail and its error must hold EXPECTED-TEXT
red() {
  local name=$1 d=$2 r=$3 text=$4 layer=${5:-static} rc=0
  selected "$name" || return 0
  case "$layer" in
    dynamic) DYNAMIC_ONLY=1 REQUIRE_DB=1 PG_NAME="r8d204f-pgm-$name" DETECT_SQL=$d REDACT_SQL=$r bash "$selftest" >"$tmp/out.txt" 2>"$tmp/err.txt" || rc=$? ;;
    corpus) PG_NAME="r8d204f-pgc-$name" DETECT_SQL=$d REDACT_SQL=$r bash "$corpus_test" >"$tmp/out.txt" 2>"$tmp/err.txt" || rc=$? ;;
    *) MUTANT_RUN=1 STATIC_ONLY=1 DETECT_SQL=$d REDACT_SQL=$r bash "$selftest" >"$tmp/out.txt" 2>"$tmp/err.txt" || rc=$? ;;
  esac
  [ "$rc" != 0 ] || fail "mutant $name ($layer): the test PASSED (it must be red)"
  grep -q -F -- "$text" "$tmp/err.txt" || { cat "$tmp/err.txt" >&2; fail "mutant $name ($layer): red for another reason than '$text'"; }
  echo "red: mutant $name ($layer): $(grep -m1 '^FAIL' "$tmp/err.txt" | cut -c 1-170)"
  n_red=$((n_red + 1))
}

# red_bypass NAME MUTATED-SELFTEST EXPECTED-TEXT: the strict bypass test, run against a mutated copy of the static checker, must fail
red_bypass() {
  local name=$1 st=$2 text=$3 rc=0
  selected "$name" || return 0
  SELFTEST=$st STRICT=1 bash "$bypass_test" >"$tmp/out.txt" 2>"$tmp/err.txt" || rc=$?
  [ "$rc" != 0 ] || fail "mutant $name (bypass): the bypass test PASSED against a weakened checker (it must be red)"
  grep -q -F -- "$text" "$tmp/out.txt" || { cat "$tmp/out.txt" >&2; fail "mutant $name (bypass): red for another reason than '$text'"; }
  echo "red: mutant $name (bypass): $(grep -m1 -E '^MISSED' "$tmp/out.txt" | cut -c 1-150)"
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
# the QA-fix batch
mutate m9-class-dropped "$redact" "/^  ('htpasswd_batch'/d"
mutate m10-placeholder-d "$detect" 's/changeme|//g'
mutate m10-placeholder-r "$redact" 's/changeme|//g'
mutate m11-eos-d "$detect" "s/(lower(:'ON_ERROR_STOP') IN ('1', 'on', 'true', 't', 'yes', 'y')) AS eos_ok/true AS eos_ok/"
mutate m11-eos-r "$redact" "s/(lower(:'ON_ERROR_STOP') IN ('1', 'on', 'true', 't', 'yes', 'y')) AS eos_ok/true AS eos_ok/"
mutate m12-since-d "$detect" "s/AND a.created_at >= (:'since'::date)::timestamp AT TIME ZONE 'UTC'/AND true/"
mutate m12-since-r "$redact" "s/AND a.created_at >= (:'since'::date)::timestamp AT TIME ZONE 'UTC'/AND true/"
mutate m15-post-removed "$redact" "s/(:'changed'::bigint = :'expected_rows'::bigint) AS post_ok/true AS post_ok/"
mutate m16-classes-empty "$redact" "s/(:'selected_classes'::bigint > 0) AS some_classes_ok/true AS some_classes_ok/"
# the TL-notes batch (m17 to m24)
mutate m17-new-class-dropped "$redact" "/^  ('short_flag_password'/d"
# m18: the exclusion of path-valued secrets (./x, ../x, ~/x, /dir/...) removed from every place of the table (a literal removal, in both files)
mutate_lit() { PLANT_FROM=$3 PLANT_TO=$4 awk '{ while ((i = index($0, ENVIRON["PLANT_FROM"])) > 0) $0 = substr($0, 1, i - 1) ENVIRON["PLANT_TO"] substr($0, i + length(ENVIRON["PLANT_FROM"])); print }' "$2" >"$tmp/$1.sql"; cmp -s "$2" "$tmp/$1.sql" && fail "mutant $1: the edit did not change the file"; return 0; }
mutate_lit m18-path-d "$detect" '|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)' ''
mutate_lit m18-path-r "$redact" '|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)' ''
mutate m19-marker-d "$detect" "s#PRIVATE KEY( BLOCK)?-----'#PRIVATE KEY( BLOCK)?-----|[[]redacted: secret-shaped[]]'#;s#ARRAY\['%private key%'\]#ARRAY['%private key%', '%redacted%']#"
mutate m19-marker-r "$redact" "s#PRIVATE KEY( BLOCK)?-----'#PRIVATE KEY( BLOCK)?-----|[[]redacted: secret-shaped[]]'#;s#ARRAY\['%private key%'\]#ARRAY['%private key%', '%redacted%']#"
mutate m20-expected-line-missing "$redact" 's/^\\echo :expected_line$/\\echo x/'
mutate m21-audit-insert-missing "$redact" "s/INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip)/SELECT 1 FROM upd/"
mutate m23-stricter-raised-d "$detect" "s/THEN current_setting('statement_timeout') ELSE/THEN '5min' ELSE/"
mutate m23-stricter-raised-r "$redact" "s/THEN current_setting('statement_timeout') ELSE/THEN '10min' ELSE/"
mutate m24-autocommit-d "$detect" "s/(now() = statement_timestamp()) AS tx_ok/true AS tx_ok/"
mutate m24-autocommit-r "$redact" "s/(now() = statement_timestamp()) AS tx_ok/true AS tx_ok/"
# m22: the static checker lets a second INSERT through (a copy of the self-test with the two INSERT / INTO counts weakened)
sed -e 's/\[ "\$n_ins" = 1 \]/[ "$n_ins" -ge 1 ]/' -e "s/ | grep -o -w 'into' | wc -l)\" = 1 \]/ | grep -o -w 'into' | wc -l)\" -ge 1 ]/" "$selftest" >"$tmp/m22-selftest.sh"
cmp -s "$selftest" "$tmp/m22-selftest.sh" && fail "mutant m22: the edit did not change the self-test"
# the mutants of the static checker (a copy of the self-test with one check disabled)
sed -e 's/if (index(line, "`") > 0) fail(/if (0) fail(/' "$selftest" >"$tmp/m13-selftest.sh"
cmp -s "$selftest" "$tmp/m13-selftest.sh" && fail "mutant m13: the edit did not change the self-test"
sed -e 's/if (c == "$") fail(/if (c == "$") { body = body c; raw = raw c; pos += RSTART; continue } if (0) fail(/' "$selftest" >"$tmp/m14-selftest.sh"
cmp -s "$selftest" "$tmp/m14-selftest.sh" && fail "mutant m14: the edit did not change the self-test"

# layer (a): the static layer of the self-test rejects each of them
red m1 "$tmp/m1-update-in-detect.sql" "$redact" "statement starts with UPDATE"
red m2 "$tmp/m2-command-selected.sql" "$redact" "command text (cmd) is used outside a predicate"
red m3 "$detect" "$tmp/m3-guard-missing.sql" "the expected_rows guard"
red m4 "$detect" "$tmp/m4-apply-default.sql" "meta-command"
red m5 "$detect" "$tmp/m5-wrong-event.sql" "the two CLASSIFY blocks of the redact file are missing or differ"
red m6 "$detect" "$tmp/m6-non-idempotent.sql" "the UPDATE is not exactly"
red m7 "$detect" "$tmp/m7-extra-key.sql" "the UPDATE is not exactly"
red m8 "$detect" "$tmp/m8-no-lock-timeout.sql" "0 SET LOCAL lock_timeout"
red m9 "$detect" "$tmp/m9-class-dropped.sql" "differs from the first one of the redact file"
red m11 "$tmp/m11-eos-d.sql" "$tmp/m11-eos-r.sql" "the ON_ERROR_STOP guard expression is missing or weakened"
red m12 "$tmp/m12-since-d.sql" "$tmp/m12-since-r.sql" "window predicate is missing"
red m15 "$detect" "$tmp/m15-post-removed.sql" "the post-UPDATE count guard"
red m16 "$detect" "$tmp/m16-classes-empty.sql" "guard against a classes list that selects nothing"
# (m10 passes the static layer by design: the table is edited consistently in all copies; only the corpus layer sees it)
red m17 "$detect" "$tmp/m17-new-class-dropped.sql" "differs from the first one of the redact file"
red m20 "$detect" "$tmp/m20-expected-line-missing.sql" "EXPECTED_ROWS line is not printed"
red m21 "$detect" "$tmp/m21-audit-insert-missing.sql" "INSERT statements"
red m23 "$tmp/m23-stricter-raised-d.sql" "$tmp/m23-stricter-raised-r.sql" "not computed as the LEAST"
red m24 "$tmp/m24-autocommit-d.sql" "$tmp/m24-autocommit-r.sql" "outer-transaction guard"
red_bypass m22 "$tmp/m22-selftest.sh" "MISSED MUST  r-insert-duplicate-in-cte"
red_bypass m13 "$tmp/m13-selftest.sh" "MISSED MUST  d-echo-backtick"
red_bypass m14 "$tmp/m14-selftest.sh" "MISSED MUST  d-dollar-quote-plain"

if [ "$mode" != static ]; then
  # layer (b): the database checks alone
  if [ "$mode" != fixbatch ]; then
  red m1 "$tmp/m1-update-in-detect.sql" "$redact" "the detect file did not run" dynamic
  red m2 "$tmp/m2-command-selected.sql" "$redact" "section 3: expected ALL|2|2|2" dynamic
  red m3 "$detect" "$tmp/m3-guard-missing.sql" "was NOT refused" dynamic
  red m4 "$detect" "$tmp/m4-apply-default.sql" "did not run" dynamic
  red m5 "$detect" "$tmp/m5-wrong-event.sql" "the full apply failed" dynamic
  red m6 "$detect" "$tmp/m6-non-idempotent.sql" "the sshpass row was not redacted" dynamic
  red m7 "$detect" "$tmp/m7-extra-key.sql" "planted secret rows" dynamic
  red m8 "$detect" "$tmp/m8-no-lock-timeout.sql" "an apply succeeded while another session held a row lock" dynamic
  fi
  red m11 "$tmp/m11-eos-d.sql" "$tmp/m11-eos-r.sql" "NOT refused" dynamic
  red m12 "$tmp/m12-since-d.sql" "$tmp/m12-since-r.sql" "does not report 4 rows" dynamic
  red m15 "$detect" "$tmp/m15-post-removed.sql" "post-UPDATE count check is missing" dynamic
  red m16 "$detect" "$tmp/m16-classes-empty.sql" "was NOT refused" dynamic
  red m20 "$detect" "$tmp/m20-expected-line-missing.sql" "does not report 15 rows" dynamic
  red m23 "$tmp/m23-stricter-raised-d.sql" "$tmp/m23-stricter-raised-r.sql" "a stricter operator limit was raised" dynamic
  red m24 "$tmp/m24-autocommit-d.sql" "$tmp/m24-autocommit-r.sql" "was NOT refused" dynamic
  # layer (c): the corpus test
  red m17 "$detect" "$tmp/m17-new-class-dropped.sql" "counts differ" corpus
  red m18 "$tmp/m18-path-d.sql" "$tmp/m18-path-r.sql" "false positives changed" corpus
  red m19 "$tmp/m19-marker-d.sql" "$tmp/m19-marker-r.sql" "leftover matches" corpus
  red m9 "$detect" "$tmp/m9-class-dropped.sql" "counts differ" corpus
  red m10 "$tmp/m10-placeholder-d.sql" "$tmp/m10-placeholder-r.sql" "false positives changed" corpus
fi
echo "PASS: $n_red red results (24 mutants, in every layer where the failure is observable)"
