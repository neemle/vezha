#!/usr/bin/env bash
# Self-test of scripts/ops/detect-terminal-audit-secrets.sql and scripts/ops/redact-terminal-audit-secrets.sql
# (VEZHA-204).
#
#   test-terminal-audit-secrets.sh
#
# Part 1 (always, needs only bash, grep, sed, awk, tr): STATIC checks.
#   * detect file: opens with BEGIN READ ONLY, ends with ROLLBACK, between them only SELECT / WITH ... SELECT and
#     SET LOCAL statement_timeout; the only psql meta-command is a whole-line \echo; no write, DDL, session or
#     side-effect keyword; an allow-list of the one table and the columns it may read; the command text (the `cmd`
#     column) may appear only in a predicate (~, !~, LIKE, IS NULL) and never in an output list; the only JSON key
#     it reads is `command` (no user_email); no `*` but count(*).
#   * redact file: DRY RUN BY DEFAULT (`\set apply 0`), the dry run runs in BEGIN READ ONLY, the apply in a REPEATABLE
#     READ transaction; exactly ONE UPDATE, of the exact shape (audit_log, only the `command` key through jsonb_set,
#     only action = 'TerminalCommand'), inside the apply branch; the guards (expected_rows, max_rows, classes, the
#     post-UPDATE count) in the order guard -> UPDATE -> post check -> COMMIT; statement_timeout and lock_timeout;
#     only whole-line \echo / \if / \else / \endif / \set of five known variables and a trailing \gset.
#   * the pattern table of the two files (three copies in all) is byte-identical.
#   * both checkers are proved on planted files (each must be rejected for the expected reason) and on harmless
#     controls (accepted).
#   * a documentation guard on the section "VEZHA-204 terminal audit secrets" of rust-backend/TESTING.md, proved on
#     planted copies; the number of `ok:` lines written there must be the number printed here.
#
# Part 2 (needs a working Docker): a DISPOSABLE Postgres (scripts/ci/start-postgres.sh) with the backend's own
# BUSINESS_SCHEMA_SQL (cut out of main.rs) and planted rows (obviously fake CANARY / FAKE secrets, negative
# controls, other actions, rows without text). Detection: the counts, no byte of any planted value in the output, a
# write refused in the read-only session, nothing changed. Redaction: the dry run changes nothing, apply refuses
# without / with a wrong expected_rows, over max_rows, with a bad variable or class, under a read-only session
# and on a lock timeout; apply changes exactly the planted secret rows (only the `command` value, the rest of the
# JSON intact), every other row is byte-identical, a second run changes 0, detection afterwards reports 0.
#
# Environment (all optional):
#   PSQL_IMAGE    image with `psql` used as client                (default postgres:17-alpine)
#   PG_NETWORK    Docker network of the disposable Postgres and the client (default vezha-ops-test-net; created
#                 here and removed at the end when it did not exist)
#   PG_NAME       name of the disposable Postgres container        (default vezha204-pg-<pid>)
#   REQUIRE_DB=1  fail instead of skipping Part 2 when Docker is not usable
#   DETECT_SQL / REDACT_SQL   check another copy of the two files (the planted-failure runner uses this)
#   DYNAMIC_ONLY=1            skip Part 1 (the planted-failure runner proves the database part red on its own)
#
# The disposable Postgres is stopped (its --rm removes it) on every exit, and every temp file is removed.
# Exit 0 when every case behaves as expected.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
detect_sql=${DETECT_SQL:-$root/scripts/ops/detect-terminal-audit-secrets.sql}
redact_sql=${REDACT_SQL:-$root/scripts/ops/redact-terminal-audit-secrets.sql}
tmp=$(mktemp -d)
pg_name=${PG_NAME:-vezha204-pg-$$}
pg_started=0
net=${PG_NETWORK:-vezha-ops-test-net}
net_created=0
holder_pid=""

cleanup() {
  if [ -n "$holder_pid" ]; then kill "$holder_pid" >/dev/null 2>&1 || true; fi
  if [ "$pg_started" = 1 ]; then docker stop "$pg_name" >/dev/null 2>&1 || true; fi
  if [ "$net_created" = 1 ]; then docker network rm "$net" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
n_ok=0
pass() { echo "ok: $*"; n_ok=$((n_ok + 1)); }

up() { printf '%s' "$1" | tr '[:lower:]' '[:upper:]'; }

# ---- Part 1: static checks --------------------------------------------------------------------------------------------

# prep FILE MODE: fills $tmp/body (the SQL statements: no comment, no meta-command line, \gset turned into ';',
# string literals emptied) and $tmp/raw (the same with the literals kept). Prints the reason and returns 1 on a
# meta-command that is not allowed or an odd number of quotes.
prep() {
  local f=$1 mode=$2 nocomment bad allowed
  nocomment=$(sed -e '/^[[:space:]]*--/d' "$f")
  if [ "$mode" = detect ]; then
    allowed='^[0-9]+:[[:space:]]*\\echo([[:space:]][^\\]*)?$'
    bad=$(printf '%s\n' "$nocomment" | grep -n '\\' | grep -v -E "$allowed" | head -n 1 || true)
  else
    allowed='^[0-9]+:[[:space:]]*\\echo([[:space:]][^\\]*)?$|^[0-9]+:[[:space:]]*\\if[[:space:]]+:(\{\?[a-z_]+\}|[a-z_]+)[[:space:]]*$|^[0-9]+:[[:space:]]*\\(else|endif)[[:space:]]*$|^[0-9]+:[[:space:]]*\\set[[:space:]]+(apply|expected_rows|max_rows|classes|changed)[[:space:]]+[-a-z0-9]+[[:space:]]*$'
    bad=$(printf '%s\n' "$nocomment" | sed -e 's/ \\gset[[:space:]]*$//' | grep -n '\\' | grep -v -E "$allowed" | head -n 1 || true)
  fi
  [ -z "$bad" ] || { echo "a psql meta-command that is not allowed (or a backslash in SQL): $bad"; return 1; }
  printf '%s\n' "$nocomment" | sed -e 's/ \\gset[[:space:]]*$/;/' \
    | { grep -v -E '^[[:space:]]*\\(echo|if|else|endif|set)([[:space:]]|$)' || true; } >"$tmp/raw"
  if [ $(( $(tr -cd "'" <"$tmp/raw" | wc -c) % 2 )) != 0 ]; then echo "an odd number of quotes (an escaped or unbalanced literal)"; return 1; fi
  if grep -q '\$' <(sed -e "s/'[^']*'/''/g" "$tmp/raw"); then echo "a dollar sign outside a string literal (dollar quoting)"; return 1; fi
  sed -e "s/'[^']*'/''/g" "$tmp/raw" >"$tmp/body"
  return 0
}

# statements of $tmp/body, whitespace collapsed, split on ';' (one per line in $tmp/stmts)
split_stmts() {
  tr -s '[:space:]' ' ' <"$tmp/body" | tr ';' '\n' | sed -e 's/^ *//' -e 's/ *$//' -e '/^$/d' >"$tmp/stmts"
}

# the deny-list: no write, DDL, session or side-effect keyword and no pg_* / lo_* function. `update` is allowed in the
# redact file (its one UPDATE is checked separately); `end` is a CASE terminator in both files (a transaction `END` is
# stopped by the statement-start rule).
deny_words='insert|delete|drop|alter|create|truncate|grant|revoke|copy|call|do|vacuum|reindex|cluster|lock|merge|refresh|comment|commit|savepoint|prepare|execute|listen|notify|unlisten|set_config|nextval|setval|lo_[a-z0-9_]*|dblink[a-z0-9_]*|pg_[a-z0-9_]*|into|reset|discard|load|abort|declare|fetch|move|import|checkpoint|analyze|analyse|release|rollback_to'

allowed_common=' begin read only set local statement_timeout select count filter where and or not is null as from join on left order by true false rollback group rollup grouping sets distinct case when then else end like any in values with coalesce text date int bigint jsonb_typeof at time zone nulls last desc asc cmd id cluster_id actor_id day metadata action created_at cls re t a p pat audit_log '
allowed_detect_words=" $allowed_common terminal_rows rows_without_text marker_rows clusters users day_utc class rows_matched single_token_candidates "
allowed_redact_words=" $allowed_common apply_ok expected_ok max_ok do_apply classes classes_ok guard_ok cap_ok post_ok would_change unknown_classes report changed per sel hit upd s c x n unnest string_to_array string_agg rpad chr jsonb_set to_jsonb now session_user current_user update isolation level repeatable commit lock_timeout limit using returning mode at_utc operator_role rows_that_would_change rows_changed "

# check_words FILE-OF-BODY ALLOWED: every identifier of $tmp/body must be in the vocabulary
check_words() {
  local allowed=$1 w
  for w in $(tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -o -E '[a-z_][a-z0-9_]*' | sort -u); do
    case "$allowed" in *" $w "*) ;; *) echo "identifier '$w' is not in the allow-list (what this file may read or call)"; return 1 ;; esac
  done
  return 0
}

# the command text: `cmd` may appear only as `AS cmd` and in a predicate, `metadata` only as a ->/->> access (the
# redact file's one SET clause is cut out before). The only JSON key read is 'command'.
check_command_text() {
  local f=$1 b keys
  b=$(tr '[:upper:]' '[:lower:]' <"$tmp/body" | tr -s '[:space:]' ' ' \
      | sed -e 's/ as cmd\b//g' -e 's/\bt\.cmd \(!~\|~\|not like\|like\|is not null\|is null\)\([ )]\)/\2/g' \
            -e 's/a\.metadata *->>* *\x27\x27//g' -e 's/set metadata = jsonb_set(a\.metadata, \x27\x27, to_jsonb(\x27\x27::text), false)//g')
  if printf '%s' "$b" | grep -q -w 'cmd'; then echo "the command text (cmd) is used outside a predicate (it could reach the output)"; return 1; fi
  if printf '%s' "$b" | grep -q -w 'metadata'; then echo "metadata is used other than as a ->/->> access of the 'command' key"; return 1; fi
  keys=$(tr -s '[:space:]' ' ' <"$tmp/raw" | grep -o -E "\->>? *'[^']*'" | sed -e "s/^->>* *//" | sort -u | tr '\n' ' ') || true
  case "$keys" in "'command' ") ;; "") ;; *) echo "a JSON key other than 'command' is read: $keys"; return 1 ;; esac
  return 0
}

# the tables after FROM / JOIN, the alias.column pairs, and no `*` but count(*)
detect_tables=' audit_log t pat '
redact_tables=' audit_log t pat sel per hit upd unnest '
detect_pairs=' a.id a.created_at a.cluster_id a.actor_id a.action a.metadata t.day t.cmd t.id t.cluster_id t.actor_id p.cls p.re '
redact_pairs=' a.id a.action a.metadata t.id t.cmd s.cls s.re p.cls p.re per.cls per.n hit.id c.x '
check_shape() {
  local tables=$1 pairs=$2 w t
  if tr '[:upper:]' '[:lower:]' <"$tmp/body" | sed -e 's/count(\*)/count()/g' | grep -q '\*'; then echo "a star (SELECT *, x.*) reads every column: not allowed, only count(*)"; return 1; fi
  for t in $(tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -o -E '(from|join)[[:space:]]+[a-z_]+' | awk '{print $2}'); do
    case "$tables" in *" $t "*) ;; *) echo "table '$t' is not in the allow-list of tables ($tables)"; return 1 ;; esac
  done
  for w in $(tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -o -E '[a-z_]+\.[a-z_]+'); do
    case "$pairs" in *" $w "*) ;; *) echo "column '$w' is not in the allow-list of columns"; return 1 ;; esac
  done
  return 0
}

# check_detect FILE
check_detect() {
  local f=$1 n i stmt u
  prep "$f" detect || return 1
  split_stmts
  n=$(wc -l <"$tmp/stmts")
  [ "$n" -ge 2 ] || { echo "no statements"; return 1; }
  [ "$(up "$(sed -n 1p "$tmp/stmts")")" = "BEGIN READ ONLY" ] || { echo "does not open with BEGIN READ ONLY (opens with: $(sed -n 1p "$tmp/stmts"))"; return 1; }
  [ "$(up "$(sed -n "${n}p" "$tmp/stmts")")" = "ROLLBACK" ] || { echo "does not end with ROLLBACK (ends with: $(sed -n "${n}p" "$tmp/stmts"))"; return 1; }
  for ((i = 2; i < n; i++)); do
    stmt=$(sed -n "${i}p" "$tmp/stmts")
    u=$(up "$stmt")
    case "$u" in
      "SET LOCAL STATEMENT_TIMEOUT "*) ;;
      SET | "SET "*) echo "a SET other than SET LOCAL statement_timeout: $stmt"; return 1 ;;
      SELECT | "SELECT "* | "WITH "*) ;;
      *) echo "statement starts with ${u%% *} (only SELECT, WITH and SET LOCAL statement_timeout are allowed between BEGIN READ ONLY and ROLLBACK)"; return 1 ;;
    esac
  done
  if tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -n -w -E "$deny_words|update" >"$tmp/hit"; then
    echo "write, session or side-effect keyword found: $(head -n 1 "$tmp/hit")"; return 1
  fi
  grep -q -i -E '^SET LOCAL statement_timeout ' "$tmp/stmts" || { echo "no SET LOCAL statement_timeout (it bounds the production load and must stay)"; return 1; }
  check_shape "$detect_tables" "$detect_pairs" || return 1
  check_command_text "$f" || return 1
  check_words "$allowed_detect_words" || return 1
  return 0
}

# check_redact FILE
check_redact() {
  local f=$1 flat n_upd
  prep "$f" redact || return 1
  split_stmts
  # statements: only these shapes
  local stmt u
  while IFS= read -r stmt; do
    u=$(up "$stmt")
    case "$u" in
      "BEGIN READ ONLY" | "BEGIN ISOLATION LEVEL REPEATABLE READ" | ROLLBACK | COMMIT) ;;
      "SET LOCAL STATEMENT_TIMEOUT "* | "SET LOCAL LOCK_TIMEOUT "*) ;;
      SET | "SET "*) echo "a SET other than SET LOCAL statement_timeout / lock_timeout: $stmt"; return 1 ;;
      SELECT | "SELECT "* | "WITH "*) ;;
      *) echo "statement starts with ${u%% *} (not an allowed statement shape): $stmt"; return 1 ;;
    esac
  done <"$tmp/stmts"
  # (COMMIT is allowed here; its place is checked by the structure rule below)
  if tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -n -w -E "$(printf '%s' "$deny_words" | sed -e 's/|commit|/|/')" >"$tmp/hit"; then
    echo "write, session or side-effect keyword found: $(head -n 1 "$tmp/hit")"; return 1
  fi
  # exactly ONE update, and of exactly this shape: audit_log only, the command key only, TerminalCommand rows only
  n_upd=$(tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -o -w 'update' | wc -l)
  [ "$n_upd" = 1 ] || { echo "the file has $n_upd UPDATE statements (exactly one is allowed)"; return 1; }
  flat=$(tr -s '[:space:]' ' ' <"$tmp/raw")
  case "$flat" in
    *"UPDATE audit_log a SET metadata = jsonb_set(a.metadata, '{command}', to_jsonb('[redacted: secret-shaped]'::text), false) FROM hit WHERE a.id = hit.id AND a.action = 'TerminalCommand' RETURNING a.id"*) ;;
    *) echo "the UPDATE is not exactly: UPDATE audit_log a SET metadata = jsonb_set(a.metadata, '{command}', <the marker>, false) ... WHERE a.id = hit.id AND a.action = 'TerminalCommand' (a wrong event type, an extra key, another marker or another table)"; return 1 ;;
  esac
  # every action literal is TerminalCommand, and the row selection filters on it
  if printf '%s' "$flat" | grep -o -E "a\.action *[^ ]+ *'[^']*'" | grep -v -F "a.action = 'TerminalCommand'" | grep -q .; then echo "a filter on audit_log.action other than = 'TerminalCommand'"; return 1; fi
  if [ "$(printf '%s' "$flat" | grep -o -F "WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string'" | wc -l)" -lt 2 ]; then echo "a row selection without the TerminalCommand + string-command filter (it must be in the dry-run count and in the apply)"; return 1; fi
  # the dry run is the default, and a dry run is read-only
  case "$(tr '\n' ' ' <"$f" | tr -s ' ')" in
    *'\if :{?apply} \else \set apply 0 \endif'*) ;;
    *) echo "the default of apply is not 0 (the tool must be a dry run unless apply=1 is given)"; return 1 ;;
  esac
  case "$(tr '\n' ' ' <"$f" | tr -s ' ')" in
    *'\if :{?expected_rows} \else \set expected_rows -1 \endif'*) ;;
    *) echo "the default of expected_rows is not -1 (an apply without expected_rows must be refused)"; return 1 ;;
  esac
  case "$flat" in *"(:'apply' = '1') AS do_apply"*) ;; *) echo "do_apply is not (apply = '1')"; return 1 ;; esac
  # the guards and the timeouts
  case "$flat" in *"(:'expected_rows'::bigint = :'would_change'::bigint) AS guard_ok"*) ;; *) echo "the expected_rows guard (expected_rows = would_change) is missing"; return 1 ;; esac
  case "$flat" in *"(:'would_change'::bigint <= :'max_rows'::bigint) AS cap_ok"*) ;; *) echo "the max_rows guard is missing"; return 1 ;; esac
  case "$flat" in *"(:'changed'::bigint = :'expected_rows'::bigint) AS post_ok"*) ;; *) echo "the post-UPDATE count guard (changed = expected_rows) is missing"; return 1 ;; esac
  grep -q -i -E '^[[:space:]]*SET LOCAL statement_timeout = ' "$f" || { echo "no SET LOCAL statement_timeout"; return 1; }
  grep -q -i -E '^[[:space:]]*SET LOCAL lock_timeout = ' "$f" || { echo "no SET LOCAL lock_timeout"; return 1; }
  # structure: \if / \else / \endif balanced; UPDATE and COMMIT only in the apply branch, after the three guards and the
  # post check in that order; BEGIN READ ONLY and the final ROLLBACK only in the dry-run branch
  awk '
    function flags(   d) {
      in_apply = 0; in_dry = 0
      for (d = 1; d <= depth; d++) { if (cond[d] == ":do_apply" && !els[d]) in_apply = 1; if (cond[d] == ":do_apply" && els[d]) in_dry = 1 }
    }
    /^[[:space:]]*\\if[[:space:]]/ {
      flags()
      if ($2 == ":guard_ok") print "GUARDIF", NR, in_apply
      if ($2 == ":cap_ok") print "CAPIF", NR, in_apply
      if ($2 == ":post_ok") print "POSTIF", NR, in_apply
      depth++; cond[depth] = $2; els[depth] = 0; next
    }
    /^[[:space:]]*\\else/ { els[depth] = 1; next }
    /^[[:space:]]*\\endif/ { depth--; if (depth < 0) { print "unbalanced"; exit } next }
    {
      flags()
      if ($0 ~ /^[[:space:]]*UPDATE audit_log a$/) print "UPDATE", NR, in_apply
      if ($0 ~ /^[[:space:]]*COMMIT;/) print "COMMIT", NR, in_apply
      if ($0 ~ /^[[:space:]]*BEGIN ISOLATION LEVEL REPEATABLE READ;/) print "BEGINRW", NR, in_apply
      if ($0 ~ /^[[:space:]]*BEGIN READ ONLY;/) print "BEGINRO", NR, in_dry
      if ($0 ~ /^[[:space:]]*ROLLBACK;/) print "ROLLBACK", NR, in_dry
    }
    END { if (depth != 0) print "unbalanced" }
  ' <(sed -e '/^[[:space:]]*--/d' "$f") >"$tmp/struct"
  if grep -q unbalanced "$tmp/struct"; then echo "the \\if / \\else / \\endif lines are not balanced"; return 1; fi
  local k
  for k in UPDATE COMMIT BEGINRW BEGINRO ROLLBACK GUARDIF CAPIF POSTIF; do
    grep -q "^$k " "$tmp/struct" || { echo "the structure has no $k (the guard / apply / dry-run flow is incomplete)"; return 1; }
  done
  if grep -E '^(UPDATE|COMMIT|BEGINRW|GUARDIF|CAPIF|POSTIF) ' "$tmp/struct" | grep -q ' 0$'; then echo "an UPDATE / COMMIT / apply BEGIN / guard is outside the apply branch (\\if :do_apply)"; return 1; fi
  if grep -E '^(BEGINRO|ROLLBACK) ' "$tmp/struct" | grep -q ' 0$'; then echo "the read-only BEGIN or the final ROLLBACK is outside the dry-run branch (\\else of \\if :do_apply)"; return 1; fi
  local lc lg lu lp lcm
  lc=$(awk '$1=="CAPIF"{print $2}' "$tmp/struct" | head -n 1); lg=$(awk '$1=="GUARDIF"{print $2}' "$tmp/struct" | head -n 1)
  lu=$(awk '$1=="UPDATE"{print $2}' "$tmp/struct" | head -n 1); lp=$(awk '$1=="POSTIF"{print $2}' "$tmp/struct" | head -n 1)
  lcm=$(awk '$1=="COMMIT"{print $2}' "$tmp/struct" | head -n 1)
  if ! { [ "$lc" -lt "$lu" ] && [ "$lg" -lt "$lu" ] && [ "$lu" -lt "$lp" ] && [ "$lp" -lt "$lcm" ]; }; then echo "the order is not guards (max_rows, expected_rows) -> UPDATE -> post check -> COMMIT"; return 1; fi
  [ "$(grep -c '^COMMIT ' "$tmp/struct")" = 1 ] || { echo "more than one COMMIT"; return 1; }
  check_shape "$redact_tables" "$redact_pairs" || return 1
  check_command_text "$f" || return 1
  check_words "$allowed_redact_words" || return 1
  return 0
}

if [ "${DYNAMIC_ONLY:-0}" != 1 ]; then
reason=$(check_detect "$detect_sql") || fail "the detect SQL file is not a read-only, counts-only detection: $reason"
pass "static: $(basename "$detect_sql") is read-only and counts-only (BEGIN READ ONLY ... ROLLBACK, SELECT only, the command text only in predicates)"
reason=$(check_redact "$redact_sql") || fail "the redact SQL file is not a guarded, dry-run-by-default redaction: $reason"
pass "static: $(basename "$redact_sql") is dry-run by default with one guarded UPDATE of the command key of TerminalCommand rows"

# the pattern table: the same in all three places (detect once, redact twice), no quote, backslash or $ inside
table_of() { # table_of FILE N -> the N-th table
  awk -v n="$2" '/^-- PATTERN-TABLE-BEGIN/ { c++; on = (c == n); next } /^-- PATTERN-TABLE-END/ { on = 0; next } on { print }' "$1"
}
table_of "$detect_sql" 1 >"$tmp/t_d1"
table_of "$redact_sql" 1 >"$tmp/t_r1"
table_of "$redact_sql" 2 >"$tmp/t_r2"
[ "$(wc -l <"$tmp/t_d1")" -ge 11 ] || fail "the pattern table of the detect file has fewer than 11 classes"
cmp -s "$tmp/t_d1" "$tmp/t_r1" || fail "the pattern table of the detect file differs from the first one of the redact file"
cmp -s "$tmp/t_r1" "$tmp/t_r2" || fail "the two pattern tables of the redact file differ"
[ -z "$(table_of "$redact_sql" 3)" ] || fail "the redact file has a third pattern table"
pass "static: the pattern table ($(wc -l <"$tmp/t_d1") classes) is byte-identical in the detect file and in both places of the redact file"
if grep -q -E "''|[\\]" "$tmp/t_d1"; then fail "the pattern table holds an escaped quote or a backslash"; fi
pass "static: the pattern table has no escaped quote and no backslash"

# ---- the checkers are proved on planted files ---------------------------------------------------------------------------
reject_planted() { # reject_planted CHECKER NAME [EXPECTED-TEXT]
  if reason=$("$1" "$tmp/$2.sql"); then fail "$1 accepted a planted file: $2"; fi
  case "$reason" in *"${3:-}"*) ;; *) fail "planted '$2' was rejected for another reason than '$3': $reason" ;; esac
  pass "static: planted '$2' is rejected ($reason)"
}
plant_d() { sed -e "$2" "$detect_sql" >"$tmp/$1.sql"; reject_planted check_detect "$1" "${3:-}"; }
plant_r() { sed -e "$2" "$redact_sql" >"$tmp/$1.sql"; reject_planted check_redact "$1" "${3:-}"; }
# a copy with one extra line (verbatim) before the final ROLLBACK of the detect file / before the line matching $3 of the redact file
plant_dline() { # NAME LINE EXPECTED
  local l done=0
  while IFS= read -r l || [ -n "$l" ]; do
    if [ "$done" = 0 ] && [ "$l" = "ROLLBACK;" ]; then printf '%s\n' "$2"; done=1; fi
    printf '%s\n' "$l"
  done <"$detect_sql" >"$tmp/$1.sql"
  reject_planted check_detect "$1" "$3"
}
plant_rline() { # NAME LINE EXPECTED : the line goes right after the first SET LOCAL lock_timeout line
  local l
  while IFS= read -r l || [ -n "$l" ]; do
    printf '%s\n' "$l"
    case "$l" in "SET LOCAL lock_timeout"*) printf '%s\n' "$2" ;; esac
  done <"$redact_sql" >"$tmp/$1.sql"
  reject_planted check_redact "$1" "$3"
}

# detect: write / session / meta shapes, and the privacy rules
plant_d d-update 's/^ROLLBACK;/UPDATE audit_log SET metadata = NULL;\nROLLBACK;/' "statement starts with UPDATE"
plant_d d-delete 's/^ROLLBACK;/DELETE FROM audit_log;\nROLLBACK;/' "statement starts with DELETE"
plant_d d-no-read-only 's/^BEGIN READ ONLY;/BEGIN;/' "does not open with BEGIN READ ONLY"
plant_d d-commit 's/^ROLLBACK;/COMMIT;/' "does not end with ROLLBACK"
plant_d d-no-timeout '/^SET LOCAL statement_timeout/d' "no SET LOCAL statement_timeout"
plant_d d-plain-set 's/SET LOCAL statement_timeout/SET statement_timeout/' "a SET other than"
plant_dline d-set-read-only-off "SET LOCAL transaction_read_only = off;" "a SET other than"
plant_dline d-set-config "SELECT set_config('transaction_read_only', 'off', true);" "keyword found"
plant_dline d-pg-sleep "SELECT pg_sleep(60);" "keyword found"
plant_dline d-select-into "SELECT t.id INTO tmp_leak FROM audit_log t;" "keyword found"
plant_dline d-copy "COPY audit_log TO '/tmp/leak.csv';" "statement starts with COPY"
plant_dline d-meta-shell '\! touch /tmp/leak' "meta-command"
plant_dline d-meta-copy '\copy audit_log to x' "meta-command"
plant_dline d-meta-set '\set AUTOCOMMIT on' "meta-command"
plant_dline d-meta-gexec 'SELECT 1 \gexec' "meta-command"
# the command text must never reach the output (the planted failure "command text selected", static form)
plant_d d-cmd-selected 's/count(DISTINCT t.id) AS rows_matched,/t.cmd AS rows_matched,/' "command text (cmd) is used outside a predicate"
plant_d d-metadata-selected 's/a.metadata->>.command. AS cmd$/a.metadata AS cmd/' "metadata is used other than"
plant_d d-email-key "s/a.metadata->>'command' AS cmd\$/a.metadata->>'user_email' AS cmd/" "a JSON key other than 'command'"
plant_dline d-ip-column "SELECT a.ip FROM audit_log a;" "column 'a.ip' is not in the allow-list"
plant_dline d-other-table "SELECT 1 FROM app_users;" "table 'app_users' is not in the allow-list"
plant_dline d-star "SELECT * FROM audit_log;" "a star"
plant_dline d-values "VALUES (1);" "statement starts with VALUES"
# controls: the planting mechanism itself does not cause a rejection
for ok in 'SELECT 1;' '\echo == a harmless extra echo'; do
  l=""; done_=0
  while IFS= read -r l || [ -n "$l" ]; do
    if [ "$done_" = 0 ] && [ "$l" = "ROLLBACK;" ]; then printf '%s\n' "$ok"; done_=1; fi
    printf '%s\n' "$l"
  done <"$detect_sql" >"$tmp/control.sql"
  reason=$(check_detect "$tmp/control.sql") || fail "check_detect rejected a harmless control line '$ok': $reason"
done
pass "static: a harmless extra SELECT and a harmless extra \\echo are accepted by the detect checker (controls)"

# redact: the eight planted failures of the ticket and more
plant_r r-update-other-event "s/AND a.action = 'TerminalCommand'\$/AND a.action = 'TerminalOpen'/" "the UPDATE is not exactly"
plant_r r-update-extra-key "s/SET metadata = jsonb_set(a.metadata, '{command}', to_jsonb('\[redacted: secret-shaped\]'::text), false)/SET metadata = a.metadata || '{\"x\": 1}'/" "the UPDATE is not exactly"
plant_r r-marker-changed "s/\[redacted: secret-shaped\]/[redacted: password=secret-shaped]/" "the UPDATE is not exactly"
plant_r r-apply-default-on 's/^  \\set apply 0$/  \\set apply 1/' "the default of apply is not 0"
plant_r r-expected-default 's/^  \\set expected_rows -1$/  \\set expected_rows 0/' "the default of expected_rows is not -1"
plant_r r-guard-missing "s/(:'expected_rows'::bigint = :'would_change'::bigint) AS guard_ok/true AS guard_ok/" "the expected_rows guard"
plant_r r-cap-missing "s/(:'would_change'::bigint <= :'max_rows'::bigint) AS cap_ok/true AS cap_ok/" "the max_rows guard is missing"
plant_r r-post-check-missing "s/(:'changed'::bigint = :'expected_rows'::bigint) AS post_ok/true AS post_ok/" "the post-UPDATE count guard"
plant_r r-guard-if-removed '/^  \\if :guard_ok$/d' "not balanced"
plant_r r-no-lock-timeout '/^SET LOCAL lock_timeout/d' "no SET LOCAL lock_timeout"
plant_r r-no-statement-timeout '/^SET LOCAL statement_timeout/d' "no SET LOCAL statement_timeout"
plant_r r-dry-not-read-only 's/^  BEGIN READ ONLY;/  BEGIN;/' "not an allowed statement shape"
plant_r r-do-apply-always "s/(:'apply' = '1') AS do_apply/true AS do_apply/" "do_apply is not"
plant_r r-no-event-filter "s/WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string'\$/WHERE jsonb_typeof(a.metadata->'command') = 'string'/" "without the TerminalCommand + string-command filter"
plant_rline r-second-update "UPDATE audit_log SET ip = NULL;" "statement starts with UPDATE"
plant_rline r-insert "INSERT INTO audit_log (cluster_id) VALUES (NULL);" "statement starts with INSERT"
plant_rline r-delete "DELETE FROM audit_log;" "statement starts with DELETE"
plant_rline r-create "CREATE TABLE audit_redactions (i int);" "statement starts with CREATE"
plant_rline r-meta-shell '\! touch /tmp/leak' "meta-command"
plant_rline r-meta-copy '\copy audit_log to x' "meta-command"
plant_rline r-set-other-var '\set ON_ERROR_STOP off' "meta-command"
plant_rline r-set-config "SELECT set_config('transaction_read_only', 'off', true);" "keyword found"
plant_rline r-cmd-selected "SELECT t.cmd FROM t;" "command text (cmd)"
plant_rline r-other-table "SELECT 1 FROM app_users;" "table 'app_users'"
sed -e 's/^  COMMIT;$/  ROLLBACK;/' "$redact_sql" >"$tmp/r-no-commit.sql"
reject_planted check_redact r-no-commit "the structure has no COMMIT"
# a COMMIT in the dry-run branch (outside the apply branch)
sed -e 's/^  ROLLBACK;$/  COMMIT;\n  ROLLBACK;/' "$redact_sql" >"$tmp/r-commit-in-dry.sql"
reject_planted check_redact r-commit-in-dry "outside the apply branch"
# controls: a harmless extra \echo and SELECT are accepted by the redact checker
for ok in 'SELECT 1;' '\echo == a harmless extra echo'; do
  l=""
  while IFS= read -r l || [ -n "$l" ]; do
    printf '%s\n' "$l"
    case "$l" in "SET LOCAL lock_timeout"*) printf '%s\n' "$ok" ;; esac
  done <"$redact_sql" >"$tmp/control-r.sql"
  reason=$(check_redact "$tmp/control-r.sql") || fail "check_redact rejected a harmless control line '$ok': $reason"
done
pass "static: a harmless extra SELECT and a harmless extra \\echo are accepted by the redact checker (controls)"

# ---- the documentation guard ----------------------------------------------------------------------------------------
tests_md="$root/rust-backend/TESTING.md"
doc="$tmp/section.md"
sed -n '/^## VEZHA-204 terminal audit secrets$/,/^## /p' "$tests_md" | sed -e '1!{/^## /d}' >"$doc"
[ "$(wc -l <"$doc")" -gt 30 ] || fail "could not cut the section '## VEZHA-204 terminal audit secrets' out of rust-backend/TESTING.md"

# check_docs FILE: the runbook must carry the order of operations, the privacy rules, the immutability finding and the blind spot
check_docs() {
  local f=$1 p
  for p in 'Posting the result' 'counts only' 'SELECT-only role' 'replica' 'SHA-256' 'alias' 'Never paste'; do
    grep -q -F -- "$p" "$f" || { echo "the privacy paragraph lacks '$p'"; return 1; }
  done
  for p in 'Rotate FIRST' 'Take a backup' 'dry run' 'expected_rows' 'VACUUM FULL' 'WAL' 'AUDIT_DB_RETENTION_DAYS'; do
    grep -q -F -- "$p" "$f" || { echo "the order of operations lacks '$p'"; return 1; }
  done
  for p in 'NOT immutable' 'no trigger' 'No new action' 'not detectable' 'blind spot' 'VEZHA-205'; do
    grep -q -F -- "$p" "$f" || { echo "the findings paragraph lacks '$p'"; return 1; }
  done
  for p in 'secret_assignment' 'export_long_value' 'auth_header' 'mysql_password' 'url_credentials' 'sshpass' 'password_flag' 'basic_auth_flag' 'token_shape' 'private_key' 'piped_password'; do
    grep -q -F -- "$p" "$f" || { echo "the class list lacks '$p'"; return 1; }
  done
  for p in 'Status of the controls' 'NOT in force until'; do
    grep -q -F -- "$p" "$f" || { echo "the status of the controls lacks '$p'"; return 1; }
  done
  if grep -q -E 'CANARY[A-Za-z0-9]|AKIA[A-Z0-9]{16}|ghp_[A-Za-z0-9]{20}' "$f"; then echo "the section holds a secret-shaped value"; return 1; fi
  return 0
}
reason=$(check_docs "$doc") || fail "rust-backend/TESTING.md VEZHA-204 section: $reason"
pass "docs: the VEZHA-204 section has the privacy rules, the order of operations, the immutability finding, the blind spot, the class list and the status of the controls"
plant_doc() { # NAME SED EXPECTED
  sed -e "$2" "$doc" >"$tmp/$1.md"
  if reason=$(check_docs "$tmp/$1.md"); then fail "check_docs accepted a planted copy: $1"; fi
  case "$reason" in *"$3"*) ;; *) fail "planted doc '$1' was rejected for another reason than '$3': $reason" ;; esac
  pass "docs: planted '$1' is rejected ($reason)"
}
plant_doc doc-no-rotate-first 's/Rotate FIRST/Rotate/g' "lacks 'Rotate FIRST'"
plant_doc doc-no-immutable 's/NOT immutable/immutable/g' "lacks 'NOT immutable'"
plant_doc doc-no-sha256 's/SHA-256/hash/g' "lacks 'SHA-256'"
plant_doc doc-no-expected 's/expected_rows/the count/g' "lacks 'expected_rows'"
plant_doc doc-secret-value 's/^## VEZHA-204 terminal audit secrets$/&\nCANARYfake/' "holds a secret-shaped value"

doc_counts=$(grep -o -E 'prints [0-9]+ `ok:` lines \([0-9]+ static, [0-9]+ database\)' "$doc" | head -n 1 | grep -o -E '[0-9]+' | tr '\n' ' ') || true
set -- $doc_counts
[ "$#" = 3 ] || fail "rust-backend/TESTING.md VEZHA-204 section does not say 'prints N \`ok:\` lines (S static, D database)'"
doc_total=$1 doc_static=$2 doc_db=$3
[ $((doc_static + doc_db)) = "$doc_total" ] || fail "the documented count is not consistent: $doc_total total but $doc_static static + $doc_db database"
n_static=$((n_ok + 1))
[ "$n_static" = "$doc_static" ] || fail "rust-backend/TESTING.md says $doc_static static ok: lines, the self-test prints $n_static (update the count)"
pass "docs: the documented static count ($doc_static) is the real one"
else
  doc_total=-1
fi

# ---- Part 2: run both files against a disposable Postgres --------------------------------------------------------------
skip_db() {
  if [ "${REQUIRE_DB:-0}" = 1 ]; then fail "Part 2 needs Docker: $1"; fi
  echo "SKIP: Part 2 (run against a disposable Postgres): $1"
  echo "PASS (Part 1 only)"
  exit 0
}
command -v docker >/dev/null 2>&1 || skip_db "docker is not installed"
docker info >/dev/null 2>&1 || skip_db "the Docker daemon is not reachable"

psql_image=${PSQL_IMAGE:-postgres:17-alpine}
if ! docker network inspect "$net" >/dev/null 2>&1; then
  docker network create "$net" >/dev/null
  net_created=1
fi
PG_NETWORK=$net PG_CONTAINER=$pg_name bash "$root/scripts/ci/start-postgres.sh" >"$tmp/url" 2>"$tmp/start.log" \
  || { cat "$tmp/start.log" >&2; fail "start-postgres.sh failed"; }
pg_started=1

# psql through a client container on the same network; the SQL goes in on stdin (no mounts). -X: no psqlrc.
psql_run() {
  docker run --rm -i --network "$net" --entrypoint psql "$psql_image" \
    -X -q -v ON_ERROR_STOP=1 -h "$pg_name" -U postgres -d postgres "$@"
}
# the same client with the SESSION default read-only (PGOPTIONS reaches the server; psql --set does not)
psql_ro() {
  docker run --rm -i --network "$net" -e "PGOPTIONS=-c default_transaction_read_only=on" --entrypoint psql "$psql_image" \
    -X -q -v ON_ERROR_STOP=1 -h "$pg_name" -U postgres -d postgres "$@"
}
for _ in $(seq 1 60); do
  if echo 'select 1' | psql_run -At -f - >/dev/null 2>&1; then break; fi
  sleep 1
done
echo 'select 1' | psql_run -At -f - >/dev/null 2>&1 || fail "the disposable Postgres did not come up"

main_rs="$root/rust-backend/crates/vezha-backend/src/main.rs"
sed -n '/^const BUSINESS_SCHEMA_SQL: &str = r#"$/,/^"#;$/p' "$main_rs" | sed -e '1d' -e '$d' >"$tmp/schema.sql"
[ "$(wc -l <"$tmp/schema.sql")" -gt 100 ] || fail "could not cut BUSINESS_SCHEMA_SQL out of main.rs"
psql_run -f - <"$tmp/schema.sql" >"$tmp/schema.out" 2>&1 || { tail -n 20 "$tmp/schema.out" >&2; fail "BUSINESS_SCHEMA_SQL did not apply"; }
pass "db: BUSINESS_SCHEMA_SQL applied ($(wc -l <"$tmp/schema.sql") lines)"

# the audit_log table has no trigger, rule or hash chain: the UPDATE of the redaction is permitted by the schema
imm=$(echo "select (select count(*) from pg_trigger where tgrelid = 'audit_log'::regclass and not tgisinternal) + (select count(*) from pg_rewrite where ev_class = 'audit_log'::regclass) + (select count(*) from pg_policy where polrelid = 'audit_log'::regclass) + (select count(*) from information_schema.columns where table_name = 'audit_log' and column_name ~ 'hash|signature|prev')" | psql_run -At -f -)
[ "$imm" = 0 ] || fail "audit_log has $imm trigger/rule/policy/hash-chain column(s): the redaction design assumes none (the UPDATE may be forbidden)"
pass "db: audit_log is NOT immutable by schema: no trigger, rule, row policy or hash-chain column (an UPDATE is permitted)"

# ---- the planted rows (every secret is an obviously fake CANARY / FAKE value) ----
cat >"$tmp/fixture.sql" <<'SQL'
INSERT INTO app_users (id, email, password, name) VALUES
  ('a2040000-0000-0000-0000-00000000000a', 'canary-owner-a@example.test', 'x', 'owner A'),
  ('a2040000-0000-0000-0000-00000000000b', 'canary-owner-b@example.test', 'x', 'owner B');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES
  ('c2040000-0000-0000-0000-0000000000ca', 'a2040000-0000-0000-0000-00000000000a', 'cluster A', 60),
  ('c2040000-0000-0000-0000-0000000000cb', 'a2040000-0000-0000-0000-00000000000b', 'cluster B', 60);
INSERT INTO servers (id, cluster_id, name) VALUES
  ('52040000-0000-0000-0000-0000000000a1', 'c2040000-0000-0000-0000-0000000000ca', 'SA1'),
  ('52040000-0000-0000-0000-0000000000b1', 'c2040000-0000-0000-0000-0000000000cb', 'SB1');
-- TerminalCommand rows: (n, cluster A/B, user A/B, day, command). Ids d2040000-...-<n in hex>.
INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip, created_at)
SELECT ('d2040000-0000-0000-0000-' || lpad(to_hex(v.n), 12, '0'))::uuid,
       CASE v.cl WHEN 'A' THEN 'c2040000-0000-0000-0000-0000000000ca'::uuid ELSE 'c2040000-0000-0000-0000-0000000000cb'::uuid END,
       CASE v.u WHEN 'A' THEN 'a2040000-0000-0000-0000-00000000000a'::uuid ELSE 'a2040000-0000-0000-0000-00000000000b'::uuid END,
       'TerminalCommand', 'Server',
       CASE v.cl WHEN 'A' THEN '52040000-0000-0000-0000-0000000000a1'::uuid ELSE '52040000-0000-0000-0000-0000000000b1'::uuid END,
       jsonb_build_object('command', v.cmd, 'user_email', 'canary-user@example.test'),
       '192.0.2.7',
       (CASE v.d WHEN 1 THEN '2026-11-20 10:00:00+00' WHEN 2 THEN '2026-11-21 10:00:00+00' ELSE '2026-11-22 23:59:00+00' END)::timestamptz
FROM (VALUES
  -- positives (15 rows): one per class, plus a row that matches two classes (15)
  (1, 'A', 'A', 1, 'export DB_PASSWORD=CANARYfakepw1'),
  (2, 'A', 'A', 1, 'AWS_SECRET_ACCESS_KEY=CANARYfakeSecretKey0000000000000000000 aws s3 ls'),
  (3, 'B', 'B', 1, 'export DEPLOY_KEY=CANARYfake0123456789abcdefABCDEF0123456789'),
  (4, 'A', 'A', 2, 'curl -s -H ''Authorization: Bearer CANARYfakebearertoken123456'' https://example.test/api'),
  (5, 'A', 'A', 2, 'mysql -h db.example.test -u root -pCANARYfakepw5'),
  (6, 'B', 'B', 2, 'psql postgres://appuser:CANARYfakepw6@db.example.test:5432/app'),
  (7, 'B', 'B', 2, 'sshpass -p CANARYfakepw7 ssh root@host.example.test'),
  (8, 'A', 'A', 3, 'mytool login --password CANARYfakepw8'),
  (9, 'A', 'A', 3, 'curl -u admin:CANARYfakepw9 https://example.test/'),
  (10, 'B', 'B', 3, 'echo AKIAFAKEFAKEFAKEFAKE'),
  (11, 'B', 'B', 3, 'git clone https://ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE@example.test/r.git'),
  (12, 'B', 'B', 3, 'echo xoxb-FAKE-FAKE-FAKEFAKEFAKE'),
  (13, 'A', 'A', 3, 'echo -----BEGIN OPENSSH PRIVATE KEY----- > k'),
  (14, 'A', 'A', 3, 'echo CANARYfakepw14 | sudo -S apt update'),
  (15, 'A', 'A', 1, 'export API_TOKEN=CANARYfakepw15 && curl -u admin:CANARYfakepw15b https://example.test'),
  -- negative controls (21 rows): near misses that must stay untouched
  (21, 'A', 'A', 1, 'ls -la'),
  (22, 'A', 'A', 1, 'export PATH=/usr/local/bin:/usr/bin:/bin'),
  (23, 'A', 'A', 1, 'cd /etc/secrets'),
  (24, 'A', 'A', 1, 'git commit -m "rotate token"'),
  (25, 'A', 'A', 1, 'cat password.txt'),
  (26, 'A', 'A', 2, 'mysql -p'),
  (27, 'A', 'A', 2, 'mysql -h db.example.test -P 3306 -u root'),
  (28, 'A', 'A', 2, 'docker login --password-stdin'),
  (29, 'A', 'A', 2, 'ssh -p 22 host.example.test'),
  (30, 'A', 'A', 2, 'sshpass -f /root/pw ssh -p 2222 host.example.test'),
  (31, 'B', 'B', 2, 'export TOKEN=$(cat /run/token)'),
  (32, 'B', 'B', 2, 'curl -u admin:$PASS https://example.test/'),
  (33, 'B', 'B', 3, 'grep -r token= .'),
  (34, 'B', 'B', 3, 'export LONG_DIR=/home/user/some/very/long/path/name/that/is/long/enough/to/trip'),
  (35, 'B', 'B', 3, '[input not recorded: echo off]'),
  (36, 'B', 'B', 3, '[redacted: secret-shaped]'),
  (37, 'B', 'B', 3, 'echo hello | tee out.txt'),
  (38, 'B', 'B', 3, 'echo password'),
  (39, 'B', 'B', 3, 'export SHORT_TOKEN=abc'),
  (40, 'B', 'B', 3, 'psql postgres://appuser@db.example.test:5432/app'),
  (41, 'B', 'B', 3, 'echo $PATH | sed s/a/b/'),
  -- single-token lines: the blind spot (reported by detection section 3, NOT redacted)
  (51, 'A', 'A', 2, 'Passw0rdFAKE99'),
  (52, 'B', 'B', 3, 'CANARYhunter2'),
  (53, 'B', 'B', 3, 'htop')
) AS v(n, cl, u, d, cmd);
-- a positive with more keys: they must survive a redaction
UPDATE audit_log SET metadata = metadata || '{"input_mode": "unknown", "redacted": "none", "extra": {"nested": [1, 2, {"k": "v"}]}}'::jsonb
 WHERE id = 'd2040000-0000-0000-0000-000000000008';
-- other actions with a secret in the same key (never touched), and TerminalCommand rows without a text
INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, created_at) VALUES
  ('d2040000-0000-0000-0000-000000000061', 'c2040000-0000-0000-0000-0000000000ca', 'a2040000-0000-0000-0000-00000000000a', 'TerminalOpen', 'Server', '52040000-0000-0000-0000-0000000000a1', '{"command": "export DB_PASSWORD=CANARYother61"}', '2026-11-20 10:00:00+00'),
  ('d2040000-0000-0000-0000-000000000067', 'c2040000-0000-0000-0000-0000000000ca', 'a2040000-0000-0000-0000-00000000000a', 'TerminalClose', 'Server', '52040000-0000-0000-0000-0000000000a1', '{"command": "export DB_PASSWORD=CANARYother67"}', '2026-11-20 10:00:00+00'),
  ('d2040000-0000-0000-0000-000000000062', 'c2040000-0000-0000-0000-0000000000ca', 'a2040000-0000-0000-0000-00000000000a', 'TerminalCommand', 'Server', '52040000-0000-0000-0000-0000000000a1', NULL, '2026-11-20 10:00:00+00'),
  ('d2040000-0000-0000-0000-000000000063', 'c2040000-0000-0000-0000-0000000000ca', 'a2040000-0000-0000-0000-00000000000a', 'TerminalCommand', 'Server', '52040000-0000-0000-0000-0000000000a1', '{"user_email": "canary-user@example.test"}', '2026-11-20 10:00:00+00'),
  ('d2040000-0000-0000-0000-000000000064', 'c2040000-0000-0000-0000-0000000000ca', 'a2040000-0000-0000-0000-00000000000a', 'TerminalCommand', 'Server', '52040000-0000-0000-0000-0000000000a1', '{"command": 123}', '2026-11-20 10:00:00+00'),
  ('d2040000-0000-0000-0000-000000000065', 'c2040000-0000-0000-0000-0000000000ca', 'a2040000-0000-0000-0000-00000000000a', 'TerminalCommand', 'Server', '52040000-0000-0000-0000-0000000000a1', '{"command": null}', '2026-11-20 10:00:00+00'),
  ('d2040000-0000-0000-0000-000000000066', 'c2040000-0000-0000-0000-0000000000ca', 'a2040000-0000-0000-0000-00000000000a', 'TerminalCommand', 'Server', '52040000-0000-0000-0000-0000000000a1', '[1, 2]', '2026-11-20 10:00:00+00');
-- the snapshot the redaction is compared with (a table of the same shape: its rows print the same text)
CREATE TABLE audit_before AS SELECT * FROM audit_log;
SQL
psql_run -f - <"$tmp/fixture.sql" >/dev/null || fail "the fixture did not insert"

# the fingerprint of the whole audit_log (every column of every row)
fp() { echo "select md5(string_agg(a::text, '|' order by a.id)) from audit_log a" | psql_run -At -f -; }
before=$(fp)
total_rows=$(echo "select count(*) from audit_log" | psql_run -At -f -)
[ "$total_rows" = 46 ] || fail "the fixture has $total_rows audit rows, expected 46"
pass "db: the fixture is planted (46 audit rows: 15 secret-shaped, 21 negative controls, 3 single-token lines, 5 TerminalCommand rows without a text, 2 rows of other actions)"

# anything of the plants that must never reach an output: the fake secrets, the e-mail, the host names, the ids, the IP
leak_check() { # leak_check FILE NAME
  local p
  for p in CANARY FAKE canary-user canary-owner example.test d2040000 a2040000 c2040000 52040000 192.0.2 hunter Passw0rd 'export ' 'curl ' 'sshpass -' 'echo ' 'mysql -'; do
    if grep -q -F -- "$p" "$1"; then fail "$2: the output holds '$p' (a planted value, command text or identifier)"; fi
  done
}
ro_args=(-A -t -F '|')

# ---- detection ----
psql_ro "${ro_args[@]}" -f - <"$detect_sql" >"$tmp/det.out" 2>"$tmp/det.err" || { cat "$tmp/det.err" >&2; fail "the detect file did not run under PGOPTIONS default_transaction_read_only=on"; }
pass "db: the detect file runs under psql -v ON_ERROR_STOP=1 with PGOPTIONS default_transaction_read_only=on"
psql_ro -A -F '|' -f - <"$detect_sql" >"$tmp/det_h.out" 2>&1 || fail "the detect file with headers did not run"
grep -q '^ALL|44|5|1|2|2$' "$tmp/det.out" || { cat "$tmp/det.out" >&2; fail "section 1: expected ALL|44|5|1|2|2 (44 rows, 5 without text, 1 marker, 2 clusters, 2 users)"; }
grep -q '^2026-11-20|14|5|0|2|2$' "$tmp/det.out" && grep -q '^2026-11-21|12|0|0|2|2$' "$tmp/det.out" && grep -q '^2026-11-22|18|0|1|2|2$' "$tmp/det.out" \
  || { cat "$tmp/det.out" >&2; fail "section 1: the per-day rows are wrong"; }
pass "db: detect section 1: 44 TerminalCommand rows (14 / 12 / 18 per day), 5 without text, 1 echo-off marker, 2 clusters, 2 users"
grep -q '^ANY|ALL|15|2|2$' "$tmp/det.out" && grep -q '^ANY|2026-11-20|4|2|2$' "$tmp/det.out" && grep -q '^ANY|2026-11-21|4|2|2$' "$tmp/det.out" && grep -q '^ANY|2026-11-22|7|2|2$' "$tmp/det.out" \
  || { cat "$tmp/det.out" >&2; fail "section 2: the distinct secret-shaped rows are not 15 (4 / 4 / 7 per day)"; }
pass "db: detect section 2: 15 DISTINCT secret-shaped rows (a row matching two classes counts once), 4 / 4 / 7 per day"
want='secret_assignment|3 export_long_value|1 auth_header|1 mysql_password|1 url_credentials|1 sshpass|1 password_flag|1 basic_auth_flag|2 token_shape|3 private_key|1 piped_password|1'
for pair in $want; do
  c=${pair%%|*}; n=${pair##*|}
  grep -q "^$c|ALL|$n|" "$tmp/det.out" || { cat "$tmp/det.out" >&2; fail "section 2: class $c does not match $n row(s)"; }
done
pass "db: detect section 2: every one of the 11 classes matches exactly its planted rows"
grep -q '^ALL|2|2|2$' "$tmp/det.out" || { cat "$tmp/det.out" >&2; fail "section 3: expected ALL|2|2|2 (two single-token candidates)"; }
pass "db: detect section 3: the blind-spot upper bound is 2 single-token lines (reported, not redacted)"
leak_check "$tmp/det.out" "detect"
grep -v '^==' "$tmp/det_h.out" >"$tmp/det_h2.out" || true
leak_check "$tmp/det_h2.out" "detect (with headers)"
pass "db: no planted secret, command text, e-mail, id, host name or IP is in the detect output (counts only)"
if echo "UPDATE audit_log SET metadata = NULL" | psql_ro -f - >/dev/null 2>"$tmp/ro.err"; then fail "a write succeeded in a read-only session"; fi
grep -qi 'read-only transaction' "$tmp/ro.err" || { cat "$tmp/ro.err" >&2; fail "the refused write did not name the read-only transaction"; }
[ "$(fp)" = "$before" ] || fail "planted data changed by the detection"
pass "db: a write in the read-only session is refused; the planted data is unchanged by the detection"

# ---- redaction: the dry run ----
psql_run -A -t -F '|' -f - <"$redact_sql" >"$tmp/dry.out" 2>"$tmp/dry.err" || { cat "$tmp/dry.err" >&2; fail "the redact file (dry run) did not run"; }
[ "$(fp)" = "$before" ] || fail "the dry run changed the data"
grep -q '^rows_that_would_change| 15$' "$tmp/dry.out" || { cat "$tmp/dry.out" >&2; fail "the dry run does not report 15 rows"; }
grep -q 'DRY RUN: rolled back' "$tmp/dry.out" || fail "the dry run does not say it rolled back"
grep -q '^sshpass  *1$' "$tmp/dry.out" && grep -q '^token_shape  *3$' "$tmp/dry.out" || { cat "$tmp/dry.out" >&2; fail "the dry run does not report the per-class counts"; }
leak_check "$tmp/dry.out" "redact dry run"
pass "db: the dry run (the default, no variable) changes nothing, reports 15 rows and the 11 per-class counts, and prints no planted value"
psql_ro "${ro_args[@]}" -f - <"$redact_sql" >"$tmp/dry_ro.out" 2>"$tmp/dry_ro.err" || { cat "$tmp/dry_ro.err" >&2; fail "the dry run did not run under the read-only PGOPTIONS"; }
pass "db: the dry run also runs under PGOPTIONS default_transaction_read_only=on"

# refusals: each must exit non-zero and change nothing
refused() { # refused NAME EXPECTED-TEXT psql-variable-args...
  local name=$1 text=$2
  shift 2
  if psql_run -A -t -F '|' "$@" -f - <"$redact_sql" >"$tmp/ref.out" 2>"$tmp/ref.err"; then cat "$tmp/ref.out" >&2; fail "$name: the apply was NOT refused"; fi
  grep -q -F -- "$text" "$tmp/ref.out" "$tmp/ref.err" || { cat "$tmp/ref.out" "$tmp/ref.err" >&2; fail "$name: refused for another reason than '$text'"; }
  [ "$(fp)" = "$before" ] || fail "$name: the data changed although the apply was refused"
  leak_check "$tmp/ref.out" "$name"
  leak_check "$tmp/ref.err" "$name (stderr)"
  pass "db: $name: refused (exit non-zero), nothing changed"
}
refused "apply without expected_rows" "expected_rows is not the number" -v apply=1
refused "apply with a wrong expected_rows (14, the dry run says 15)" "expected_rows is not the number" -v apply=1 -v expected_rows=14
refused "apply with expected_rows above the count (16)" "expected_rows is not the number" -v apply=1 -v expected_rows=16
refused "apply over max_rows (10 < 15)" "exceed max_rows" -v apply=1 -v expected_rows=15 -v max_rows=10
refused "apply=2" "apply must be 0" -v apply=2
refused "a non-numeric expected_rows" "expected_rows must be a whole number" -v apply=1 -v expected_rows=abc
refused "an unknown class" "not in the pattern table" -v classes=nosuchclass
if psql_ro -A -t -F '|' -v apply=1 -v expected_rows=15 -f - <"$redact_sql" >"$tmp/ro_apply.out" 2>"$tmp/ro_apply.err"; then fail "an apply succeeded under the read-only session default"; fi
[ "$(fp)" = "$before" ] || fail "the data changed under the read-only session"
pass "db: an apply under PGOPTIONS default_transaction_read_only=on is refused by Postgres, nothing changed"

# the lock timeout: another session holds the row lock of a secret row; the apply gives up after 10 s instead of queueing
echo "select count(*) from audit_log where metadata->>'command' ~ 'sshpass'" | psql_run -At -f - >/dev/null
{ printf '%s\n' "BEGIN;" "SELECT 1 FROM audit_log WHERE id = 'd2040000-0000-0000-0000-000000000007' FOR UPDATE;" "SELECT pg_sleep(30);" "ROLLBACK;" | psql_run -f - >/dev/null 2>&1; } &
holder_pid=$!
sleep 3
t0=$(date +%s)
if psql_run -A -t -F '|' -v apply=1 -v expected_rows=15 -f - <"$redact_sql" >"$tmp/lock.out" 2>"$tmp/lock.err"; then fail "an apply succeeded while another session held a row lock"; fi
t1=$(date +%s)
grep -q 'lock timeout' "$tmp/lock.err" || { cat "$tmp/lock.err" >&2; fail "the apply did not stop on the lock timeout"; }
[ $((t1 - t0)) -lt 25 ] || fail "the apply waited $((t1 - t0)) s on a lock (lock_timeout is 10 s)"
kill "$holder_pid" >/dev/null 2>&1 || true
wait "$holder_pid" >/dev/null 2>&1 || true
holder_pid=""
# the holder's container is gone (--rm) once its client died; give the server a moment to drop the session
for _ in $(seq 1 20); do
  [ "$(echo "select count(*) from pg_stat_activity where state <> 'idle' and query ~ 'pg_sleep' and pid <> pg_backend_pid()" | psql_run -At -f -)" = 0 ] && break
  sleep 1
done
[ "$(fp)" = "$before" ] || fail "the data changed after the lock-timeout apply"
pass "db: with a row lock held elsewhere the apply stops on lock_timeout after about 10 s ($((t1 - t0)) s), nothing changed"

# ---- redaction: apply ----
# a narrow apply first: one class, one row
psql_run -A -t -F '|' -v apply=1 -v expected_rows=1 -v classes=sshpass -f - <"$redact_sql" >"$tmp/a1.out" 2>"$tmp/a1.err" || { cat "$tmp/a1.err" >&2; fail "the one-class apply failed"; }
grep -q 'APPLIED: committed' "$tmp/a1.out" || fail "the one-class apply did not commit"
leak_check "$tmp/a1.out" "redact apply (one class)"
c1=$(echo "select count(*) from audit_log a join audit_before b using (id) where a::text <> b::text" | psql_run -At -f -)
[ "$c1" = 1 ] || fail "the one-class apply changed $c1 rows (expected exactly 1)"
echo "select metadata->>'command' from audit_log where id = 'd2040000-0000-0000-0000-000000000007'" | psql_run -At -f - | grep -q -x '\[redacted: secret-shaped\]' || fail "the sshpass row was not redacted"
pass "db: apply with classes=sshpass and expected_rows=1 changes exactly that one row"
psql_run -A -t -F '|' -f - <"$redact_sql" >"$tmp/d14.out" 2>&1 || fail "the second dry run failed"
grep -q '^rows_that_would_change| 14$' "$tmp/d14.out" || { cat "$tmp/d14.out" >&2; fail "after the narrow apply the dry run does not report 14"; }
pass "db: after the narrow apply the dry run reports the remaining 14 rows"

psql_run -A -t -F '|' -v apply=1 -v expected_rows=14 -f - <"$redact_sql" >"$tmp/apply.out" 2>"$tmp/apply.err" || { cat "$tmp/apply.err" >&2; fail "the full apply failed"; }
grep -q 'APPLIED: committed' "$tmp/apply.out" || fail "the full apply did not commit"
leak_check "$tmp/apply.out" "redact apply"
leak_check "$tmp/apply.err" "redact apply (stderr)"
grep -q '|APPLIED|all|14|14$' "$tmp/apply.out" || { cat "$tmp/apply.out" >&2; fail "the RECORD line of the apply is wrong"; }
pass "db: the full apply with expected_rows=14 commits, prints the RECORD line, and no planted value"

# exactly the planted secret rows changed, only in the command value
ids15="select ('d2040000-0000-0000-0000-' || lpad(to_hex(g), 12, '0'))::uuid from generate_series(1, 15) g"
n_marked=$(echo "select count(*) from audit_log a join audit_before b using (id) where a.id in ($ids15) and a.metadata->>'command' = '[redacted: secret-shaped]' and (a.metadata - 'command') = (b.metadata - 'command') and a.cluster_id = b.cluster_id and a.actor_id = b.actor_id and a.action = b.action and a.ip = b.ip and a.created_at = b.created_at and a.resource_id = b.resource_id" | psql_run -At -f -)
[ "$n_marked" = 15 ] || fail "$n_marked of the 15 planted secret rows are redacted with everything else intact (expected 15)"
pass "db: exactly the 15 planted secret rows carry the marker, and every other key and column of them is unchanged"
n_other=$(echo "select count(*) from audit_log a join audit_before b using (id) where a.id not in ($ids15) and a::text <> b::text" | psql_run -At -f -)
[ "$n_other" = 0 ] || fail "$n_other row(s) that are not planted secrets changed"
[ "$(echo "select count(*) from audit_log" | psql_run -At -f -)" = "$total_rows" ] || fail "the number of audit rows changed"
pass "db: the 21 negative controls, the 3 single-token lines, the other actions and the rows without text are byte-identical"
echo "select (a.metadata = b.metadata || jsonb_build_object('command', '[redacted: secret-shaped]'))::text from audit_log a join audit_before b using (id) where a.id = 'd2040000-0000-0000-0000-000000000008'" | psql_run -At -f - | grep -q -x true \
  || fail "the JSON structure of the row with extra keys (nested object and array) was not preserved"
pass "db: the JSON structure is preserved (a row with input_mode, redacted and a nested extra object differs only in the command value)"
echo "select count(*) from audit_log where action <> 'TerminalCommand' and metadata::text ~ 'redacted: secret-shaped'" | psql_run -At -f - | grep -q -x 0 || fail "a row of another action was redacted"
pass "db: the rows of other actions (TerminalOpen, TerminalClose) with a secret-shaped command key are not touched"

# idempotent: a second run changes nothing
fp_after=$(fp)
psql_run -A -t -F '|' -f - <"$redact_sql" >"$tmp/d0.out" 2>&1 || fail "the dry run after the apply failed"
grep -q '^rows_that_would_change| 0$' "$tmp/d0.out" || { cat "$tmp/d0.out" >&2; fail "after the apply the dry run does not report 0"; }
psql_run -A -t -F '|' -v apply=1 -v expected_rows=0 -f - <"$redact_sql" >"$tmp/a0.out" 2>&1 || fail "the second apply (expected_rows=0) failed"
grep -q '|APPLIED|all|0|0$' "$tmp/a0.out" || { cat "$tmp/a0.out" >&2; fail "the second apply did not report 0 changed rows"; }
[ "$(fp)" = "$fp_after" ] || fail "the second apply changed data"
pass "db: idempotent: after the apply the dry run reports 0 and a second apply (expected_rows=0) changes 0 rows"
psql_ro "${ro_args[@]}" -f - <"$detect_sql" >"$tmp/det2.out" 2>&1 || fail "the detect file failed after the redaction"
grep -q '^ANY|ALL|0|0|0$' "$tmp/det2.out" || { cat "$tmp/det2.out" >&2; fail "after the redaction the detection does not report 0 secret-shaped rows"; }
grep -q '^ALL|2|2|2$' "$tmp/det2.out" || fail "after the redaction the blind-spot upper bound changed (the tool must not touch single-token lines)"
pass "db: re-running the detection after the redaction reports 0 secret-shaped rows; the blind-spot count (2 single-token lines) is untouched"

# the empty case: no TerminalCommand rows at all
echo "DELETE FROM audit_log" | psql_run -f - >/dev/null
psql_ro "${ro_args[@]}" -f - <"$detect_sql" >"$tmp/det0.out" 2>&1 || fail "the detect file failed on an empty audit_log"
grep -q '^ALL|0|0|0|0|0$' "$tmp/det0.out" && grep -q '^ANY|ALL|0|0|0$' "$tmp/det0.out" || { cat "$tmp/det0.out" >&2; fail "an empty audit_log is not reported as zeros"; }
psql_run -A -t -F '|' -f - <"$redact_sql" >"$tmp/dry0.out" 2>&1 || fail "the redact dry run failed on an empty audit_log"
grep -q '^rows_that_would_change| 0$' "$tmp/dry0.out" || fail "the dry run on an empty audit_log does not report 0"
pass "db: an empty audit_log: detection reports zeros, the dry run reports 0"

if [ "${DYNAMIC_ONLY:-0}" != 1 ]; then
  [ "$n_ok" = "$doc_total" ] || fail "rust-backend/TESTING.md says $doc_total ok: lines in all, the self-test printed $n_ok (update the count)"
  echo "counts: $n_ok ok: lines ($doc_static static, $((n_ok - doc_static)) database), as documented"
fi
echo "PASS"
