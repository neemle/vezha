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
# The checkers read the event stream of a small LEXER (lex_awk below), not lines: string literals are parsed across the whole file
# (a literal that spans lines, a dollar quote, a backtick, a double-quoted identifier, an inline or block comment are lexical
# errors), so a statement cannot hide inside a literal. Everything the checkers know about a file comes from the stream:
#   S <flag> <body> <raw>   one statement (flag G = ended by \gset), literals emptied in `body`, kept in `raw`
#   M <text>                one psql meta-command line

write_awks() {
  [ -f "$tmp/lex.awk" ] && return 0
  cat >"$tmp/lex.awk" <<'AWK'
function collapse(s) { gsub(/[[:space:]]+/, " ", s); sub(/^ /, "", s); sub(/ $/, "", s); return s }
function fail(m) { print "LEXERR " m; failed = 1; exit 1 }
function emit(flag,   b, r) {
  b = collapse(body); r = collapse(raw)
  if (b != "") print "S\t" flag "\t" b "\t" r >> stream
  body = ""; raw = ""
}
BEGIN { inlit = 0; body = ""; raw = ""; failed = 0; q = "\047"; re = "[\047\\\\$\"]|--|/[*]|;" }
{
  line = $0
  if (!inlit && line ~ /^[[:space:]]*--/) next
  if (index(line, "`") > 0) fail("a backtick (psql runs the text between backticks as a shell command)")
  pos = 1; n = length(line)
  while (pos <= n) {
    rest = substr(line, pos)
    if (inlit) {
      i = index(rest, q)
      if (i == 0) { raw = raw rest; pos = n + 1; continue }
      raw = raw substr(rest, 1, i - 1) q; body = body q
      if (substr(rest, i + 1, 1) == q) fail("an escaped quote inside a literal")
      inlit = 0; pos += i; continue
    }
    if (!match(rest, re)) { body = body rest; raw = raw rest; pos = n + 1; continue }
    c = substr(rest, RSTART, RLENGTH); pre = substr(rest, 1, RSTART - 1)
    body = body pre; raw = raw pre
    if (c == q) { body = body q; raw = raw q; inlit = 1; pos += RSTART; continue }
    if (c == ";") { emit("-"); pos += RSTART; continue }
    if (c == "$") fail("a dollar sign outside a string literal (dollar quoting)")
    if (c == "\"") fail("a double-quoted identifier outside a string literal")
    if (c == "--") fail("an inline comment (only whole-line comments are allowed)")
    if (c == "/*") fail("a block comment")
    meta = substr(rest, RSTART)
    mtail = meta; sub(/^\\/, "", mtail)
    if (index(mtail, "\\") > 0) fail("two backslashes on one line (two psql meta-commands, or a backslash in an argument)")
    if (meta ~ /^\\gset[[:space:]]*$/) {
      if (collapse(body) == "") fail("a gset without a statement")
      emit("G")
    }
    print "M\t" collapse(meta) >> stream
    pos = n + 1
  }
  if (inlit) fail("a string literal that spans lines")
  body = body " "; raw = raw " "
}
END { if (!failed && collapse(body) != "") { print "LEXERR a statement without a terminating semicolon"; exit 1 } }
AWK
  # the FROM-clause and alias rules (tokens of each statement)
  cat >"$tmp/from.awk" <<'AWK'
BEGIN {
  n = split("a t p s c x h m r hit upd sel pat cl hdr", arr, " "); for (i = 1; i <= n; i++) { names[arr[i]] = 1; tabs[arr[i]] = 1 }
  tabs["audit_log"] = 1; tabs["unnest"] = 1
  split("where group order having limit union returning window", tm, " "); for (i in tm) term[tm[i]] = 1
}
{
  line = tolower($0); gsub(/\047\047/, " lit ", line); nt = 0
  while (match(line, /[a-z_][a-z0-9_]*|::|[0-9]+|[^ \t]/)) { tok[++nt] = substr(line, RSTART, RLENGTH); line = substr(line, RSTART + RLENGTH) }
  tok[nt + 1] = ""; tok[0] = ""
  for (i = 1; i <= nt; i++) {
    w = tok[i]
    if (w == "from") {
      d = 0
      for (j = i + 1; j <= nt; j++) {
        tk = tok[j]
        if (tk == "(") d++
        else if (tk == ")") { if (d == 0) break; d-- }
        else if (d == 0) { if (tk == ",") { print "a comma in a FROM list (a comma join reads a second table): only audit_log and the CTEs of the file may be read"; exit 1 }; if (tk in term) break }
      }
    }
    if (!(w in names)) continue
    nx = tok[i + 1]; pv = tok[i - 1]
    if (nx == "." || pv == ".") continue
    if (nx == "as" || nx == "(") continue
    if (pv == "(" && (tok[i - 2] in names) && nx == ")") continue
    if ((pv in tabs) || pv == "from" || pv == "join") continue
    if (pv == ")" && (nx == "where" || nx == "group" || nx == "order" || nx == "left" || nx == "join" || nx == "on" || nx == "" || nx == ")")) continue
    print "a bare table alias or whole-row reference (" w "): the select list must name explicit columns (alias.column) and aggregates, never a whole row"; exit 1
  }
}
AWK
  # the \if guards: each guard has an EMPTY true branch and raises an error in its else branch
  cat >"$tmp/gates.awk" <<'AWK'
BEGIN { n = split(guards, g, " "); for (i = 1; i <= n; i++) isg[g[i]] = 1 }
function bad(m) { print m; exit 1 }
$1 == "M" && $2 ~ /^\\if :[a-z_]+$/ {
  nm = substr($2, 6)
  if (nm in isg) { seen[nm]++; cur = nm; st = 1; seteos = 0; errseen = 0; next }
}
cur != "" && $1 == "M" && $2 == "\\else" && st == 1 { st = 2; next }
cur != "" && $1 == "M" && $2 == "\\endif" {
  if (st != 2) bad("the guard " cur " has no else branch")
  if (!errseen) bad("the else branch of the guard " cur " does not raise an error (SELECT ('REFUSED...')::int)")
  if ((cur == "eos_ok" || cur == "psql_ok") && !seteos) bad("the else branch of the guard " cur " does not set ON_ERROR_STOP on first (the exit status must be non-zero)")
  cur = ""; st = 0; next
}
cur != "" && st == 1 { bad("the true branch of the guard " cur " must be empty") }
cur != "" && st == 2 {
  if ($1 == "M" && $2 == "\\set ON_ERROR_STOP on") seteos = 1
  if ($1 == "S" && toupper($3) ~ "^SELECT \\(\047\047\\)::INT$") errseen = 1
  next
}
END { for (i = 1; i <= n; i++) if (seen[g[i]] != 1) bad("the guard \\if :" g[i] " appears " seen[g[i]] + 0 " times (exactly once is required)") }
AWK
  # the guard variables are produced by exactly one \gset statement each
  cat >"$tmp/gset.awk" <<'AWK'
BEGIN { n = split(guards, g, " "); for (i = 1; i <= n; i++) isg[g[i]] = 1 }
$1 == "S" {
  s = tolower($3)
  while (match(s, / as [a-z_]+/)) { nm = substr(s, RSTART + 4, RLENGTH - 4); s = substr(s, RSTART + RLENGTH); if (nm in isg) { cnt[nm]++; if ($2 != "G") { print "the guard variable " nm " is produced by a statement that is not a gset statement"; exit 1 } } }
}
END { for (i = 1; i <= n; i++) if (cnt[g[i]] != 1) { print "the guard variable " g[i] " is produced " cnt[g[i]] + 0 " times (exactly one gset statement, no override)"; exit 1 } }
AWK
  # flow of the redact file
  cat >"$tmp/flow.awk" <<'AWK'
function flags(   d) { in_apply = 0; in_dry = 0; for (d = 1; d <= depth; d++) { if (cond[d] == ":do_apply" && !els[d]) in_apply = 1; if (cond[d] == ":do_apply" && els[d]) in_dry = 1 } }
$1 == "M" && $2 ~ /^\\if / { split($2, w, " "); flags()
  if (w[2] == ":guard_ok") print "GUARDIF", NR, in_apply
  if (w[2] == ":cap_ok") print "CAPIF", NR, in_apply
  if (w[2] == ":post_ok") print "POSTIF", NR, in_apply
  if (w[2] == ":audit_ok") print "AUDITIF", NR, in_apply
  depth++; cond[depth] = w[2]; els[depth] = 0; next }
$1 == "M" && $2 ~ /^\\elif/ { print "unbalanced"; exit }
$1 == "M" && $2 == "\\else" { els[depth] = 1; next }
$1 == "M" && $2 == "\\endif" { depth--; if (depth < 0) { print "unbalanced"; exit } next }
$1 == "M" && $2 == "\\set outcome APPLIED" { flags(); print "OUTAPPLIED", NR, in_apply; next }
$1 == "M" && $2 == "\\set outcome DRY-RUN" { flags(); print "OUTDRY", NR, in_dry; next }
$1 == "S" { flags(); b = toupper($3)
  if (b ~ /(^| )UPDATE AUDIT_LOG A SET /) print "UPDATE", NR, in_apply
  if (b == "COMMIT") print "COMMIT", NR, in_apply
  if (b == "BEGIN ISOLATION LEVEL REPEATABLE READ") print "BEGINRW", NR, in_apply
  if (b == "BEGIN READ ONLY") print "BEGINRO", NR, in_dry
  if (b == "ROLLBACK") print "ROLLBACK", NR, in_dry }
END { if (depth != 0) print "unbalanced" }
AWK
}

# lex FILE: fills $tmp/stream, $tmp/stmts (one statement per line), $tmp/body and $tmp/raw (the statements with ';', literals
# emptied / kept) and $tmp/meta (one meta-command per line). Prints the reason and returns 1 on a lexical violation.
lex() {
  local f=$1 out
  write_awks
  : >"$tmp/stream"
  out=$(awk -v stream="$tmp/stream" -f "$tmp/lex.awk" "$f") || { echo "${out#LEXERR }"; return 1; }
  awk -F'\t' '$1 == "S" { print $3 }' "$tmp/stream" >"$tmp/stmts"
  awk -F'\t' '$1 == "S" { print $3 ";" }' "$tmp/stream" >"$tmp/body"
  awk -F'\t' '$1 == "S" { print $4 ";" }' "$tmp/stream" >"$tmp/raw"
  awk -F'\t' '$1 == "M" { print $2 }' "$tmp/stream" >"$tmp/meta"
  return 0
}

known_if=' tx_ok audit_ok over_cap apply expected_rows max_rows classes since until ON_ERROR_STOP psql_ok eos_ok since_ok until_ok apply_ok expected_ok max_ok do_apply classes_ok some_classes_ok guard_ok cap_ok post_ok '
sets_common='\set psql_ok false|\set eos_ok false|\set tx_ok false|\set ON_ERROR_STOP on|\set since -infinity|\set until infinity|\set classes all'
sets_redact='\set audited 0|\set apply 0|\set expected_rows -1|\set max_rows 10000|\set changed 0|\set outcome REFUSED|\set outcome APPLIED|\set outcome DRY-RUN'
guards_detect=' psql_ok eos_ok tx_ok since_ok until_ok '
guards_redact=' psql_ok eos_ok tx_ok audit_ok since_ok until_ok apply_ok expected_ok max_ok classes_ok some_classes_ok cap_ok guard_ok post_ok '
gset_detect=' psql_ok eos_ok tx_ok stmt_timeout since_ok until_ok '
gset_redact=' psql_ok eos_ok tx_ok stmt_timeout lock_tmo expected_line over_cap audit_ok audited clusters_hit since_ok until_ok apply_ok expected_ok max_ok do_apply would_change unknown_classes selected_classes report classes_ok some_classes_ok guard_ok cap_ok changed post_ok '

# check_meta MODE: the psql meta-commands, from the allow-list: \echo, \set (an exact list of lines), \if / \elif / \else / \endif
# (on known variables), \gset (no argument), \q, \quit, \pset, \timing, \x. Everything else (\!, \copy, \i, \o, \g, \w, \setenv,
# \gexec, \cd, ...) is refused. A backtick is a lexical error, two backslashes on a line too.
check_meta() {
  local mode=$1 m w v sets
  sets=$sets_common; [ "$mode" = redact ] && sets="$sets|$sets_redact"
  while IFS= read -r m; do
    w=${m%% *}
    case "$w" in
      '\echo' | '\q' | '\quit' | '\pset' | '\timing' | '\x') ;;
      '\gset') [ "$m" = '\gset' ] || { echo "a psql meta-command that is not allowed (gset takes no argument): $m"; return 1; } ;;
      '\else' | '\endif') [ "$m" = "$w" ] || { echo "a psql meta-command that is not allowed: $m"; return 1; } ;;
      '\if' | '\elif')
        v=${m#"$w "}; v=${v#:}; v=${v#\{\?}; v=${v%\}}
        case "$m" in "$w :"*) ;; *) echo "a psql meta-command that is not allowed: $m"; return 1 ;; esac
        case "$known_if" in *" $v "*) ;; *) echo "a psql meta-command that is not allowed ($w on an unknown variable): $m"; return 1 ;; esac ;;
      '\set') case "|$sets|" in *"|$m|"*) ;; *) echo "a psql meta-command that is not allowed (a \\set that is not on the exact list; a guard variable cannot be set by hand): $m"; return 1 ;; esac ;;
      *) echo "a psql meta-command that is not allowed: $m"; return 1 ;;
    esac
  done <"$tmp/meta"
  return 0
}

# the deny-list: no write, DDL, session or side-effect keyword and no pg_* / lo_* function. `update` is allowed in the
# redact file (its one UPDATE is checked separately); `end` is a CASE terminator in both files (a transaction `END` is
# stopped by the statement-start rule).
deny_words='insert|delete|drop|alter|create|truncate|grant|revoke|copy|call|do|vacuum|reindex|cluster|lock|merge|refresh|comment|commit|savepoint|prepare|execute|listen|notify|unlisten|set_config|nextval|setval|lo_[a-z0-9_]*|dblink[a-z0-9_]*|pg_[a-z0-9_]*|into|reset|discard|load|abort|declare|fetch|move|import|checkpoint|analyze|analyse|release|rollback_to|row|to_json|row_to_json|json_build_object|jsonb_build_object|query_to_xml|xmlparse|xpath'

allowed_common=' hint array lc len length string_to_array bigint begin read only set local statement_timeout select count filter where and or not is null as from join on left order by true false rollback group rollup grouping sets distinct case when then else end like any in values with coalesce text date int bigint jsonb_typeof at time zone nulls last desc asc cmd id cluster_id actor_id day metadata action created_at cls re t a p pat audit_log s sel cl hdr m h exists interval union all lit timestamp version_num lower since_ok until_ok psql_ok eos_ok tx_ok now statement_timestamp stmt_timeout current_setting '
allowed_detect_words=" $allowed_common terminal_rows rows_without_text marker_rows clusters users day_utc class rows_matched single_token_candidates "
allowed_redact_words=" $allowed_common apply_ok expected_ok max_ok do_apply classes classes_ok some_classes_ok guard_ok cap_ok post_ok would_change unknown_classes selected_classes report changed hit upd c x n r unnest string_to_array string_agg rpad chr jsonb_set to_jsonb now session_user current_user current_setting update isolation level repeatable commit lock_timeout limit using returning outcome at_utc operator_role window_since window_until rows_that_would_change rows_changed server_version default_read_only psql_version_num ins audit_ok audited clusters_hit expected_line over_cap lock_tmo gen_random_uuid actor_type resource_type resource_id ip u insert into jsonb_build_object uuid "

# check_words ALLOWED: every identifier of $tmp/body must be in the vocabulary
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
  local b keys
  b=$(tr '[:upper:]' '[:lower:]' <"$tmp/body" | tr -s '[:space:]' ' ' \
      | sed -e 's/ as cmd\b//g' -e 's/ as lc\b//g' -e 's/\bt\.lc \(like any\|not like\)\b//g' -e 's/\bt\.cmd \(!~\|~\|not like\|like\|is not null\|is null\)\([ )]\)/\2/g' \
            -e 's/insert into audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip)//g' -e 's/a\.metadata *->>* *\x27\x27//g' -e 's/set metadata = jsonb_set(a\.metadata, \x27\x27, to_jsonb(\x27\x27::text), false)//g')
  if printf '%s' "$b" | grep -q -w 'cmd'; then echo "the command text (cmd) is used outside a predicate (it could reach the output)"; return 1; fi
  if printf '%s' "$b" | grep -q -w 'lc'; then echo "the lower-cased command text (lc) is used outside a predicate (it could reach the output)"; return 1; fi
  if printf '%s' "$b" | grep -q -w 'metadata'; then echo "metadata is used other than as a ->/->> access of the 'command' key"; return 1; fi
  keys=$(tr -s '[:space:]' ' ' <"$tmp/raw" | grep -o -E "\->>? *'[^']*'" | sed -e "s/^->>* *//" | sort -u | tr '\n' ' ') || true
  case "$keys" in "'command' ") ;; "") ;; *) echo "a JSON key other than 'command' is read: $keys"; return 1 ;; esac
  return 0
}

# the tables after FROM / JOIN, the alias.column pairs, no `*` but count(*), no comma join, no whole-row reference
detect_tables=' audit_log t pat sel cl hdr m '
redact_tables=' audit_log t pat sel cl hdr m hit upd unnest ins '
detect_pairs=' p.hint s.hint t.lc t.len a.id a.created_at a.cluster_id a.actor_id a.action a.metadata t.day t.cmd t.id t.cluster_id t.actor_id t.created_at p.cls p.re s.cls s.re m.id m.day m.cluster_id m.actor_id m.cls cl.cls h.cluster_id h.actor_id h.created_at '
redact_pairs=' p.hint s.hint t.lc t.len a.id a.action a.metadata a.created_at a.cluster_id a.actor_id t.day t.id t.cmd t.created_at t.cluster_id t.actor_id s.cls s.re p.cls p.re m.id m.day m.cluster_id m.actor_id m.cls cl.cls h.cluster_id h.actor_id h.created_at r.cls r.n hit.id c.x u.cluster_id u.n upd.cluster_id '
check_shape() {
  local tables=$1 pairs=$2 w t reason
  if tr '[:upper:]' '[:lower:]' <"$tmp/body" | sed -e 's/count(\*)/count()/g' | grep -q '\*'; then echo "a star (SELECT *, x.*) reads every column: not allowed, only count(*)"; return 1; fi
  for t in $(tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -o -E '(from|join)[[:space:]]+[a-z_]+' | awk '{print $2}'); do
    case "$tables" in *" $t "*) ;; *) echo "table '$t' is not in the allow-list of tables ($tables)"; return 1 ;; esac
  done
  for w in $(tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -o -E '[a-z_]+\.[a-z_]+'); do
    case "$pairs" in *" $w "*) ;; *) echo "column '$w' is not in the allow-list of columns"; return 1 ;; esac
  done
  reason=$(awk -f "$tmp/from.awk" "$tmp/stmts") || { echo "$reason"; return 1; }
  return 0
}

# tmo_ok VALUE MAX-SECONDS: '5min' / '10s' / '500ms', above zero and not above the bound
tmo_ok() { awk -v v="$1" -v max="$2" 'BEGIN { if (v !~ /^[0-9]+(ms|s|min)$/) exit 1; n = v + 0; if (v ~ /min$/) n *= 60; else if (v ~ /ms$/) n /= 1000; exit !(n > 0 && n <= max) }'; }

# check_timeouts MODE: exactly ONE `SET LOCAL statement_timeout = '<N>(ms|s|min)'` of at most 10 min (the documented bound), and in
# the redact file exactly ONE `SET LOCAL lock_timeout` of at most 10 s; no other SET
check_timeouts() {
  local mode=$1 n v a b flat
  flat=$(tr -s '[:space:]' ' ' <"$tmp/raw")
  n=$(grep -c -i -E '^SET LOCAL statement_timeout = ' "$tmp/raw" || true)
  [ "$n" = 1 ] || { echo "the file has $n SET LOCAL statement_timeout statements (exactly one is required: it bounds the production load)"; return 1; }
  # the value is :'stmt_timeout', computed BEFORE the transaction as the LEAST of the session's own limit and the documented bound
  # (a stricter limit of the operator is kept, never raised; 0 = no limit becomes the bound)
  grep -q -x "SET LOCAL statement_timeout = :'stmt_timeout';" "$tmp/raw" || { echo "the SET LOCAL statement_timeout is not the computed :'stmt_timeout' (the LEAST of the session limit and the documented bound): a stricter limit of the operator could be raised"; return 1; }
  v=$(printf '%s' "$flat" | sed -n -E "s/.*SELECT CASE WHEN current_setting\('statement_timeout'\)::interval > interval '0' AND current_setting\('statement_timeout'\)::interval < interval '([0-9]+) min' THEN current_setting\('statement_timeout'\) ELSE '([0-9]+)min' END AS stmt_timeout.*/\1 \2/p")
  set -- $v; a=${1:-}; b=${2:-}
  [ -n "$a" ] && [ "$a" = "$b" ] || { echo "the statement timeout is not computed as the LEAST of the session's own limit and the documented bound (the CASE expression is missing or changed): a stricter limit of the operator would be raised"; return 1; }
  tmo_ok "${b}min" 600 || { echo "statement_timeout '${b}min' is not between 1 ms and the documented bound of 10 min (no 0, no unit-less value)"; return 1; }
  if [ "$mode" = redact ]; then
    n=$(grep -c -i -E '^SET LOCAL lock_timeout = ' "$tmp/raw" || true)
    [ "$n" = 1 ] || { echo "the file has $n SET LOCAL lock_timeout statements (exactly one is required)"; return 1; }
    grep -q -x "SET LOCAL lock_timeout = :'lock_tmo';" "$tmp/raw" || { echo "the SET LOCAL lock_timeout is not the computed :'lock_tmo' (the LEAST of the session limit and the documented bound)"; return 1; }
    v=$(printf '%s' "$flat" | sed -n -E "s/.*CASE WHEN current_setting\('lock_timeout'\)::interval > interval '0' AND current_setting\('lock_timeout'\)::interval < interval '([0-9]+) sec' THEN current_setting\('lock_timeout'\) ELSE '([0-9]+)s' END AS lock_tmo.*/\1 \2/p")
    set -- $v; a=${1:-}; b=${2:-}
    [ -n "$a" ] && [ "$a" = "$b" ] || { echo "the lock timeout is not computed as the LEAST of the session's own limit and the documented bound"; return 1; }
    tmo_ok "${b}s" 10 || { echo "lock_timeout '${b}s' is not between 1 ms and the documented bound of 10 s (no 0)"; return 1; }
  fi
  return 0
}

block_of() { # block_of FILE NAME N -> the N-th block (-- NAME-BEGIN ... -- NAME-END)
  awk -v b="$2" -v n="$3" '$0 == "-- " b "-BEGIN" { c++; on = (c == n); next } $0 == "-- " b "-END" { on = 0; next } on { print }' "$1"
}

# the part every file shares: the lexer, the meta-commands, no unquoted psql variable, current_setting on two names only, the
# guards and the gset variables, the timeouts, the window predicate
check_common() {
  local mode=$1 f=$2 reason v n guards gsets flat want
  lex "$f" || return 1
  check_meta "$mode" || return 1
  if grep -o -E '(^|[^:]):[A-Za-z_][A-Za-z0-9_]*' "$tmp/body" | sed -e 's/^[^:]*://' | grep -q -v -x 'VERSION_NUM'; then echo "an unquoted psql variable interpolation (:name) in SQL text (only :'name' and :VERSION_NUM are allowed)"; return 1; fi
  for v in $(grep -o -i -E "current_setting *\( *'[^']*'" "$tmp/raw" | sed -e "s/^.*'\\([^']*\\)'\$/\\1/"); do
    case "$v" in server_version | default_transaction_read_only | statement_timeout | lock_timeout) ;; *) echo "current_setting('$v') is not on the list (server_version, default_transaction_read_only, statement_timeout, lock_timeout)"; return 1 ;; esac
  done
  if [ "$mode" = detect ]; then guards=$guards_detect; gsets=$gset_detect; else guards=$guards_redact; gsets=$gset_redact; fi
  reason=$(awk -F'\t' -v guards="$guards" -f "$tmp/gates.awk" "$tmp/stream") || { echo "$reason"; return 1; }
  reason=$(awk -F'\t' -v guards="$gsets" -f "$tmp/gset.awk" "$tmp/stream") || { echo "$reason"; return 1; }
  check_timeouts "$mode" || return 1
  flat=$(tr -s '[:space:]' ' ' <"$tmp/raw")
  case "$flat" in *"(:VERSION_NUM >= 130000) AS psql_ok"*) ;; *) echo "the psql version guard (:VERSION_NUM >= 130000) is missing"; return 1 ;; esac
  case "$flat" in *"(now() = statement_timestamp()) AS tx_ok"*) ;; *) echo "the outer-transaction guard (now() = statement_timestamp()) AS tx_ok is missing or weakened (psql -1 / AUTOCOMMIT off would be accepted)"; return 1 ;; esac
  case "$flat" in *"(lower(:'ON_ERROR_STOP') IN ('1', 'on', 'true', 't', 'yes', 'y')) AS eos_ok"*) ;; *) echo "the ON_ERROR_STOP guard expression is missing or weakened"; return 1 ;; esac
  case "$flat" in *"JOIN sel s ON CASE WHEN t.lc LIKE ANY (s.hint) THEN t.cmd ~ s.re ELSE false END"*) ;; *) echo "the classification does not join every selected class on its regular expression (a row would be flagged without a match)"; return 1 ;; esac
  # the window of created_at: every CLASSIFY block (and the two other scans of the detect file) carries it
  want=$(grep -c -x -- '-- CLASSIFY-BEGIN' "$f" || true)
  [ "$mode" = detect ] && want=$((want + 2))
  n=$(printf '%s' "$flat" | grep -o -F "a.created_at >= (:'since'::date)::timestamp AT TIME ZONE 'UTC' AND a.created_at < (:'until'::date)::timestamp AT TIME ZONE 'UTC'" | wc -l)
  [ "$n" -ge "$want" ] || { echo "the since / until window predicate is missing from a scan ($n of $want): the window would be ignored"; return 1; }
  return 0
}

# check_detect FILE
check_detect() {
  local f=$1 n i stmt u first last
  check_common detect "$f" || return 1
  n=$(wc -l <"$tmp/stmts")
  [ "$n" -ge 3 ] || { echo "no statements"; return 1; }
  # the preamble (before BEGIN READ ONLY) holds only table-less SELECT ... \gset statements (the guards)
  first=$(awk -F'\t' '$1 == "S" && toupper($3) == "BEGIN READ ONLY" { print NR; exit }' "$tmp/stream")
  [ -n "$first" ] || { echo "does not open with BEGIN READ ONLY"; return 1; }
  if awk -F'\t' -v first="$first" 'NR < first && $1 == "S" && !(toupper($3) ~ /^SELECT / && tolower($3) !~ / (from|join) /) { bad = 1 } END { exit !bad }' "$tmp/stream"; then
    echo "does not open with BEGIN READ ONLY (a statement before it is not a table-less SELECT ... gset guard)"; return 1
  fi
  [ "$(awk -F'\t' '$1 == "S" && toupper($3) == "BEGIN READ ONLY" { c++ } END { print c + 0 }' "$tmp/stream")" = 1 ] || { echo "more than one BEGIN READ ONLY"; return 1; }
  last=$(tail -n 1 "$tmp/stmts"); [ "${last^^}" = "ROLLBACK" ] || { echo "does not end with ROLLBACK (ends with: $last)"; return 1; }
  if awk -F'\t' -v first="$first" 'NR > first && $1 == "S" && $2 == "G" { bad = 1 } END { exit !bad }' "$tmp/stream"; then echo "a gset statement after BEGIN READ ONLY (the guards come first)"; return 1; fi
  i=0
  while IFS= read -r stmt; do
    i=$((i + 1))
    u=${stmt^^}
    case "$u" in
      "BEGIN READ ONLY" | ROLLBACK) ;;
      "SET LOCAL STATEMENT_TIMEOUT "*) ;;
      SET | "SET "*) echo "a SET other than SET LOCAL statement_timeout: $stmt"; return 1 ;;
      SELECT | "SELECT "* | "WITH "*) ;;
      *) echo "statement starts with ${u%% *} (only SELECT, WITH and SET LOCAL statement_timeout are allowed between BEGIN READ ONLY and ROLLBACK)"; return 1 ;;
    esac
  done <"$tmp/stmts"
  [ "$(grep -c -x 'ROLLBACK' "$tmp/stmts")" = 1 ] || { echo "more than one ROLLBACK (it must end the file, once)"; return 1; }
  if tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -n -w -E "$deny_words|update" >"$tmp/hit"; then
    echo "write, session or side-effect keyword found: $(head -n 1 "$tmp/hit")"; return 1
  fi
  check_shape "$detect_tables" "$detect_pairs" || return 1
  check_command_text || return 1
  check_words "$allowed_detect_words" || return 1
  return 0
}

# check_redact FILE
check_redact() {
  local f=$1 flat n_upd n_ins stmt u k lc lg lu lp la lcm lo ld
  check_common redact "$f" || return 1
  while IFS= read -r stmt; do
    u=${stmt^^}
    case "$u" in
      "BEGIN READ ONLY" | "BEGIN ISOLATION LEVEL REPEATABLE READ" | ROLLBACK | COMMIT) ;;
      "SET LOCAL STATEMENT_TIMEOUT "* | "SET LOCAL LOCK_TIMEOUT "*) ;;
      SET | "SET "*) echo "a SET other than SET LOCAL statement_timeout / lock_timeout: $stmt"; return 1 ;;
      SELECT | "SELECT "* | "WITH "*) ;;
      *) echo "statement starts with ${u%% *} (not an allowed statement shape): $stmt"; return 1 ;;
    esac
  done <"$tmp/stmts"
  if tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -n -w -E "$(printf '%s' "$deny_words" | sed -e 's/|commit|/|/' -e 's/^insert|//' -e 's/|into|/|/' -e 's/|jsonb_build_object|/|/')" >"$tmp/hit"; then
    echo "write, session or side-effect keyword found: $(head -n 1 "$tmp/hit")"; return 1
  fi
  block_of "$f" CLASSIFY 1 >"$tmp/cb1"; block_of "$f" CLASSIFY 2 >"$tmp/cb2"
  [ -s "$tmp/cb1" ] && cmp -s "$tmp/cb1" "$tmp/cb2" || { echo "the two CLASSIFY blocks of the redact file are missing or differ (the count and the UPDATE would select different rows)"; return 1; }
  n_upd=$(tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -o -w 'update' | wc -l)
  [ "$n_upd" = 1 ] || { echo "the file has $n_upd UPDATE statements (exactly one is allowed)"; return 1; }
  flat=$(tr -s '[:space:]' ' ' <"$tmp/raw")
  case "$flat" in
    *"UPDATE audit_log a SET metadata = jsonb_set(a.metadata, '{command}', to_jsonb('[redacted: secret-shaped]'::text), false) FROM hit WHERE a.id = hit.id AND a.action = 'TerminalCommand' RETURNING a.id, a.cluster_id"*) ;;
    *) echo "the UPDATE is not exactly: UPDATE audit_log a SET metadata = jsonb_set(a.metadata, '{command}', <the marker>, false) ... WHERE a.id = hit.id AND a.action = 'TerminalCommand' (a wrong event type, an extra key, another marker or another table)"; return 1 ;;
  esac
  # the ONE INSERT (VEZHA-204 TL notes): the AuditRedaction row per affected cluster, INTO audit_log, SELECTed from the guarded set (the rows the
  # UPDATE returned, grouped by cluster); nothing else may insert (a second INSERT, an INSERT into another table, a VALUES list)
  n_ins=$(tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -o -w 'insert' | wc -l)
  [ "$n_ins" = 1 ] || { echo "the file has $n_ins INSERT statements (exactly one is allowed: the AuditRedaction row per affected cluster)"; return 1; }
  [ "$(tr '[:upper:]' '[:lower:]' <"$tmp/body" | grep -o -w 'into' | wc -l)" = 1 ] || { echo "an INTO other than the one of the AuditRedaction INSERT (SELECT INTO / INSERT INTO another table)"; return 1; }
  case "$flat" in
    *"INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip) SELECT gen_random_uuid(), u.cluster_id, 'System', '00000000-0000-0000-0000-000000000000'::uuid, 'AuditRedaction', 'AuditLog', NULL, jsonb_build_object('classes', :'classes', 'rows_changed', u.n, 'tool_version', 'vezha-204-tl1', 'operator_role', current_user), NULL FROM (SELECT upd.cluster_id, count(*) AS n FROM upd GROUP BY upd.cluster_id) u RETURNING id"*) ;;
    *) echo "the INSERT is not exactly the AuditRedaction row: INSERT INTO audit_log (...) SELECT ... FROM (SELECT upd.cluster_id, count(*) FROM upd GROUP BY upd.cluster_id) u (one row per affected cluster; classes, rows_changed, tool_version and operator_role as the only metadata: no command text, no user id)"; return 1 ;;
  esac
  case "$flat" in *"SELECT (SELECT count(*) FROM upd) AS changed, (SELECT count(*) FROM ins) AS audited, (SELECT count(DISTINCT upd.cluster_id) FROM upd) AS clusters_hit"*) ;; *) echo "the count of the AuditRedaction rows written (audited) and of the affected clusters (clusters_hit) is missing"; return 1 ;; esac
  case "$flat" in *"(:'audited'::bigint = :'clusters_hit'::bigint) AS audit_ok"*) ;; *) echo "the post-check that the AuditRedaction rows written equal the affected clusters (audit_ok) is missing"; return 1 ;; esac
  case "$flat" in *"('EXPECTED_ROWS=' || :'would_change') AS expected_line"*) ;; *) echo "the machine-readable EXPECTED_ROWS=<N> line is missing (the dry run must not print a space that breaks \$N)"; return 1 ;; esac
  grep -q -x '\\echo :expected_line' "$tmp/meta" || { echo "the EXPECTED_ROWS line is not printed (\\echo :expected_line)"; return 1; }
  case "$flat" in *"(:'would_change'::bigint > :'max_rows'::bigint) AS over_cap"*) ;; *) echo "the dry-run warning for a count above max_rows (over_cap) is missing"; return 1 ;; esac
  case "$flat" in *"hit AS ( SELECT DISTINCT m.id FROM m )"*) ;; *) echo "the rows of the UPDATE are not exactly the rows of the classification (hit AS (SELECT DISTINCT m.id FROM m))"; return 1 ;; esac
  if printf '%s' "$flat" | grep -o -E "a\.action *[^ ]+ *'[^']*'" | grep -v -F "a.action = 'TerminalCommand'" | grep -q .; then echo "a filter on audit_log.action other than = 'TerminalCommand'"; return 1; fi
  if [ "$(printf '%s' "$flat" | grep -o -F "WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string'" | wc -l)" -lt 2 ]; then echo "a row selection without the TerminalCommand + string-command filter (it must be in the dry-run count and in the apply)"; return 1; fi
  case "$(tr '\n' ' ' <"$f" | tr -s ' ')" in
    *'\if :{?apply} \else \set apply 0 \endif'*) ;;
    *) echo "the default of apply is not 0 (the tool must be a dry run unless apply=1 is given)"; return 1 ;;
  esac
  case "$(tr '\n' ' ' <"$f" | tr -s ' ')" in
    *'\if :{?expected_rows} \else \set expected_rows -1 \endif'*) ;;
    *) echo "the default of expected_rows is not -1 (an apply without expected_rows must be refused)"; return 1 ;;
  esac
  case "$flat" in *"(:'apply' = '1') AS do_apply"*) ;; *) echo "do_apply is not (apply = '1')"; return 1 ;; esac
  case "$flat" in *"(:'expected_rows'::bigint = :'would_change'::bigint) AS guard_ok"*) ;; *) echo "the expected_rows guard (expected_rows = would_change) is missing"; return 1 ;; esac
  case "$flat" in *"(:'would_change'::bigint <= :'max_rows'::bigint) AS cap_ok"*) ;; *) echo "the max_rows guard is missing"; return 1 ;; esac
  case "$flat" in *"(:'changed'::bigint = :'expected_rows'::bigint) AS post_ok"*) ;; *) echo "the post-UPDATE count guard (changed = expected_rows) is missing"; return 1 ;; esac
  case "$flat" in *"(:'selected_classes'::bigint > 0) AS some_classes_ok"*) ;; *) echo "the guard against a classes list that selects nothing is missing"; return 1 ;; esac
  awk -F'\t' -f "$tmp/flow.awk" "$tmp/stream" >"$tmp/struct"
  if grep -q unbalanced "$tmp/struct"; then echo "the \\if / \\else / \\endif lines are not balanced"; return 1; fi
  for k in UPDATE COMMIT BEGINRW BEGINRO ROLLBACK GUARDIF CAPIF POSTIF AUDITIF OUTAPPLIED OUTDRY; do
    grep -q "^$k " "$tmp/struct" || { echo "the structure has no $k (the guard / apply / dry-run flow is incomplete)"; return 1; }
  done
  if grep -E '^(UPDATE|COMMIT|BEGINRW|GUARDIF|CAPIF|POSTIF|AUDITIF|OUTAPPLIED) ' "$tmp/struct" | grep -q ' 0$'; then echo "an UPDATE / COMMIT / apply BEGIN / guard is outside the apply branch (\\if :do_apply)"; return 1; fi
  if grep -E '^(BEGINRO|ROLLBACK|OUTDRY) ' "$tmp/struct" | grep -q ' 0$'; then echo "the read-only BEGIN, the final ROLLBACK or the dry-run outcome is outside the dry-run branch (\\else of \\if :do_apply)"; return 1; fi
  lc=$(awk '$1=="CAPIF"{print $2}' "$tmp/struct" | head -n 1); lg=$(awk '$1=="GUARDIF"{print $2}' "$tmp/struct" | head -n 1)
  lu=$(awk '$1=="UPDATE"{print $2}' "$tmp/struct" | head -n 1); lp=$(awk '$1=="POSTIF"{print $2}' "$tmp/struct" | head -n 1)
  lcm=$(awk '$1=="COMMIT"{print $2}' "$tmp/struct" | head -n 1); lo=$(awk '$1=="OUTAPPLIED"{print $2}' "$tmp/struct" | head -n 1)
  la=$(awk '$1=="AUDITIF"{print $2}' "$tmp/struct" | head -n 1)
  if ! { [ "$lc" -lt "$lu" ] && [ "$lg" -lt "$lu" ] && [ "$lu" -lt "$lp" ] && [ "$lp" -lt "$la" ] && [ "$la" -lt "$lcm" ] && [ "$lcm" -lt "$lo" ]; }; then echo "the order is not guards (max_rows, expected_rows) -> UPDATE -> post check -> audit rows check -> COMMIT -> outcome APPLIED"; return 1; fi
  [ "$(grep -c '^COMMIT ' "$tmp/struct")" = 1 ] || { echo "more than one COMMIT"; return 1; }
  ld=$(awk '$1=="ROLLBACK"{print $2}' "$tmp/struct" | head -n 1); lo=$(awk '$1=="OUTDRY"{print $2}' "$tmp/struct" | head -n 1)
  [ "$ld" -lt "$lo" ] || { echo "the dry-run outcome is set before the ROLLBACK"; return 1; }
  check_shape "$redact_tables" "$redact_pairs" || return 1
  check_command_text || return 1
  check_words "$allowed_redact_words" || return 1
  return 0
}
if [ "${DYNAMIC_ONLY:-0}" != 1 ]; then
reason=$(check_detect "$detect_sql") || fail "the detect SQL file is not a read-only, counts-only detection: $reason"
pass "static: $(basename "$detect_sql") is read-only and counts-only (BEGIN READ ONLY ... ROLLBACK, SELECT only, the command text only in predicates, guarded, windowed)"
reason=$(check_redact "$redact_sql") || fail "the redact SQL file is not a guarded, dry-run-by-default redaction: $reason"
pass "static: $(basename "$redact_sql") is dry-run by default with one guarded UPDATE of the command key of TerminalCommand rows"

# the shared blocks: the same in all places (GATE once in detect and once in redact; CLASSIFY once in detect and twice in redact; the
# pattern table is inside CLASSIFY), no quote, backslash or $ inside the table, at most 32 classes
block_of "$detect_sql" GATE 1 >"$tmp/g_d1"
block_of "$redact_sql" GATE 1 >"$tmp/g_r1"
block_of "$detect_sql" CLASSIFY 1 >"$tmp/c_d1"
block_of "$redact_sql" CLASSIFY 1 >"$tmp/c_r1"
block_of "$redact_sql" CLASSIFY 2 >"$tmp/c_r2"
block_of "$detect_sql" PATTERN-TABLE 1 >"$tmp/t_d1"
block_of "$redact_sql" PATTERN-TABLE 1 >"$tmp/t_r1"
block_of "$redact_sql" PATTERN-TABLE 2 >"$tmp/t_r2"
[ "$(wc -l <"$tmp/t_d1")" -ge 24 ] || fail "the pattern table of the detect file has fewer than 24 classes"
[ "$(wc -l <"$tmp/t_d1")" -le 32 ] || fail "the pattern table has more than 32 classes (Postgres caches 32 compiled regular expressions per session; more would recompile them for every row)"
cmp -s "$tmp/g_d1" "$tmp/g_r1" || fail "the GATE block of the detect file differs from the one of the redact file"
cmp -s "$tmp/c_d1" "$tmp/c_r1" || fail "the CLASSIFY block of the detect file differs from the first one of the redact file"
cmp -s "$tmp/c_r1" "$tmp/c_r2" || fail "the two CLASSIFY blocks of the redact file differ"
cmp -s "$tmp/t_d1" "$tmp/t_r1" && cmp -s "$tmp/t_r1" "$tmp/t_r2" || fail "the pattern tables differ"
[ -z "$(block_of "$redact_sql" CLASSIFY 3)" ] && [ -z "$(block_of "$detect_sql" CLASSIFY 2)" ] || fail "an unexpected extra CLASSIFY block"
[ -s "$tmp/g_d1" ] && [ -s "$tmp/c_d1" ] || fail "the GATE or CLASSIFY block is empty"
pass "static: the GATE block and the CLASSIFY block (with the $(wc -l <"$tmp/t_d1")-class pattern table) are byte-identical in the detect file and in the redact file (twice there)"
if grep -q -E "''|[\\]|\`" "$tmp/t_d1"; then fail "the pattern table holds an escaped quote, a backslash or a backtick"; fi
pass "static: the pattern table has no escaped quote, no backslash and no backtick"
# the planted-failure runner (test-terminal-audit-secrets-mutants.sh) only needs the checks of the shipped (mutated) files above
if [ "${MUTANT_RUN:-0}" = 1 ]; then echo "PASS (mutant run: the checks of the shipped files only)"; exit 0; fi

# ---- the checkers are proved on planted files ---------------------------------------------------------------------------
# the planted files are CHECKED IN PARALLEL (each in its own temp directory; JOBS, default 6) and judged in order afterwards
planted_names=(); planted_checker=(); planted_expect=()
reject_planted() { # reject_planted CHECKER NAME [EXPECTED-TEXT] : queues one planted file ($tmp/NAME.sql)
  planted_names+=("$2"); planted_checker+=("$1"); planted_expect+=("${3:-}")
}
run_planted() {
  local i n=${#planted_names[@]} running=0 src base=$tmp rc reason
  for ((i = 0; i < n; i++)); do
    src="$base/${planted_names[i]}.sql"
    (
      tmp="$base/job-$i"; mkdir -p "$tmp"; rc=0
      reason=$("${planted_checker[i]}" "$src") || rc=$?
      printf '%s' "$rc" >"$tmp/rc"; printf '%s' "$reason" >"$tmp/reason"
    ) &
    running=$((running + 1))
    if [ "$running" -ge "${JOBS:-6}" ]; then wait -n 2>/dev/null || wait; running=$((running - 1)); fi
  done
  wait
  for ((i = 0; i < n; i++)); do
    rc=$(cat "$base/job-$i/rc"); reason=$(cat "$base/job-$i/reason")
    [ "$rc" != 0 ] || fail "${planted_checker[i]} accepted a planted file: ${planted_names[i]}"
    case "$reason" in *"${planted_expect[i]}"*) ;; *) fail "planted '${planted_names[i]}' was rejected for another reason than '${planted_expect[i]}': $reason" ;; esac
    pass "static: planted '${planted_names[i]}' is rejected ($(printf '%s' "$reason" | cut -c1-110))"
  done
  planted_names=(); planted_checker=(); planted_expect=()
}
plant_d() { sed -e "$2" "$detect_sql" >"$tmp/$1.sql"; reject_planted check_detect "$1" "${3:-}"; }
plant_r() { sed -e "$2" "$redact_sql" >"$tmp/$1.sql"; reject_planted check_redact "$1" "${3:-}"; }
# a copy with one extra line (verbatim) before the final ROLLBACK of the detect file / after the first SET LOCAL lock_timeout line of the redact file
plant_dline() { # NAME LINE EXPECTED
  local l done=0
  while IFS= read -r l || [ -n "$l" ]; do
    if [ "$done" = 0 ] && [ "$l" = "ROLLBACK;" ]; then printf '%s\n' "$2"; done=1; fi
    printf '%s\n' "$l"
  done <"$detect_sql" >"$tmp/$1.sql"
  reject_planted check_detect "$1" "$3"
}
plant_rline() { # NAME LINE EXPECTED
  local l
  while IFS= read -r l || [ -n "$l" ]; do
    printf '%s\n' "$l"
    case "$l" in "SET LOCAL lock_timeout"*) printf '%s\n' "$2" ;; esac
  done <"$redact_sql" >"$tmp/$1.sql"
  reject_planted check_redact "$1" "$3"
}
# a copy with one extra line before the first line that equals $2 (redact file)
plant_rbefore() { # NAME LINE-BEFORE WHICH EXPECTED
  local l done=0
  while IFS= read -r l || [ -n "$l" ]; do
    if [ "$done" = 0 ] && [ "$l" = "$3" ]; then printf '%s\n' "$2"; done=1; fi
    printf '%s\n' "$l"
  done <"$redact_sql" >"$tmp/$1.sql"
  reject_planted check_redact "$1" "$4"
}

# detect: write / session / meta shapes, and the privacy rules
plant_d d-update 's/^ROLLBACK;/UPDATE audit_log SET metadata = NULL;\nROLLBACK;/' "statement starts with UPDATE"
plant_d d-delete 's/^ROLLBACK;/DELETE FROM audit_log;\nROLLBACK;/' "statement starts with DELETE"
plant_d d-no-read-only 's/^BEGIN READ ONLY;/BEGIN;/' "does not open with BEGIN READ ONLY"
plant_d d-commit 's/^ROLLBACK;/COMMIT;/' "does not end with ROLLBACK"
plant_d d-no-timeout '/^SET LOCAL statement_timeout/d' "0 SET LOCAL statement_timeout"
plant_d d-plain-set 's/SET LOCAL statement_timeout/SET statement_timeout/' "SET LOCAL statement_timeout statements"
plant_d d-timeout-zero "s/^SET LOCAL statement_timeout = :.stmt_timeout.;/SET LOCAL statement_timeout = 0;/" "is not the computed"
plant_d d-timeout-zero-q "s/^SET LOCAL statement_timeout = :.stmt_timeout.;/SET LOCAL statement_timeout = '0';/" "is not the computed"
plant_d d-timeout-1h "s/^SET LOCAL statement_timeout = :.stmt_timeout.;/SET LOCAL statement_timeout = '1h';/" "is not the computed"
plant_d d-timeout-bound-1h "s/interval '5 min'/interval '60 min'/;s/ELSE '5min' END/ELSE '60min' END/" "is not between 1 ms and the documented bound"
plant_d d-timeout-raised "s/THEN current_setting('statement_timeout') ELSE/THEN '5min' ELSE/" "not computed as the LEAST"
plant_d d-timeout-plain "s/^SELECT CASE WHEN current_setting('statement_timeout').*END AS stmt_timeout/SELECT '5min' AS stmt_timeout/" "not computed as the LEAST"
plant_dline d-set-read-only-off "SET LOCAL transaction_read_only = off;" "a SET other than"
plant_dline d-set-config "SELECT set_config('transaction_read_only', 'off', true);" "keyword found"
plant_dline d-pg-sleep "SELECT pg_sleep(60);" "keyword found"
plant_dline d-select-into "SELECT t.id INTO tmp_leak FROM audit_log t;" "keyword found"
plant_dline d-copy "COPY audit_log TO '/tmp/leak.csv';" "statement starts with COPY"
plant_dline d-meta-shell '\! touch /tmp/leak' "meta-command"
plant_dline d-meta-copy '\copy audit_log to x' "meta-command"
plant_dline d-meta-set '\set AUTOCOMMIT on' "meta-command"
plant_dline d-meta-gexec 'SELECT 1 \gexec' "meta-command"
plant_dline d-echo-backtick '\echo `touch /tmp/leak`' "a backtick"
plant_dline d-echo-two-meta '\echo hi \! touch /tmp/leak' "two backslashes"
plant_dline d-dollar-quote 'SELECT $q$ x $q$;' "dollar"
plant_dline d-block-comment 'SELECT 1; /* hidden */' "block comment"
# the QA's multi-line literal: line A opens a literal, line B closes it, runs hidden statements and opens another one, line C closes it
plant_dline d-multiline-literal "SELECT 1 WHERE 'a
' IS NOT NULL; COMMIT; BEGIN; DELETE FROM audit_log; COMMIT; BEGIN READ ONLY; SELECT 1 WHERE '
a' IS NOT NULL;" "a string literal that spans lines"
plant_dline d-multiline-literal-2 "SELECT 'a
b';" "a string literal that spans lines"
plant_dline d-comma-join "SELECT count(*) FROM audit_log a, clusters;" "a comma in a FROM list"
plant_dline d-whole-row "SELECT a FROM audit_log a;" "whole-row reference"
plant_dline d-whole-row-cast "SELECT a::text FROM audit_log a;" "whole-row reference"
plant_dline d-gset-override "SELECT true AS since_ok \\gset" "produced 2 times"
plant_d d-eos-guard-removed '/^\\if :eos_ok$/,/^\\endif$/d' "the guard \\if :eos_ok appears 0 times"
plant_d d-eos-weakened "s/^  \\\\set ON_ERROR_STOP on\$/  \\\\echo x/" "does not set ON_ERROR_STOP on first"
plant_d d-version-guard-weakened "s/(:VERSION_NUM >= 130000) AS psql_ok/(:VERSION_NUM >= 90000) AS psql_ok/" "the psql version guard"
plant_d d-window-ignored "s/AND a.created_at < (:'until'::date)::timestamp AT TIME ZONE 'UTC') t\$/) t/" "window predicate is missing"
plant_d d-unquoted-var 's/^SET LOCAL statement_timeout = .*/SET LOCAL statement_timeout = :since;/' "unquoted psql variable"
# the command text must never reach the output (the planted failure "command text selected", static form)
plant_d d-cmd-selected 's/count(DISTINCT m.id) AS rows_matched,/t.cmd AS rows_matched,/' "command text (cmd) is used outside a predicate"
plant_d d-metadata-selected 's/a.metadata->>.command. AS cmd$/a.metadata AS cmd/' "metadata is used other than"
plant_d d-email-key "s/a.metadata->>'command' AS cmd$/a.metadata->>'user_email' AS cmd/" "a JSON key other than 'command'"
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

# redact: the planted failures of the ticket and more
plant_r r-update-other-event "s/AND a.action = 'TerminalCommand'\$/AND a.action = 'TerminalOpen'/" "the UPDATE is not exactly"
plant_r r-update-extra-key "s/SET metadata = jsonb_set(a.metadata, '{command}', to_jsonb('\[redacted: secret-shaped\]'::text), false)/SET metadata = a.metadata || '{\"x\": 1}'/" "the UPDATE is not exactly"
plant_r r-marker-changed "s/\[redacted: secret-shaped\]/[redacted: password=secret-shaped]/" "the UPDATE is not exactly"
plant_r r-apply-default-on 's/^  \\set apply 0$/  \\set apply 1/' "meta-command"
plant_r r-expected-default 's/^  \\set expected_rows -1$/  \\set expected_rows 0/' "meta-command"
plant_r r-guard-missing "s/(:'expected_rows'::bigint = :'would_change'::bigint) AS guard_ok/true AS guard_ok/" "the expected_rows guard"
plant_r r-cap-missing "s/(:'would_change'::bigint <= :'max_rows'::bigint) AS cap_ok/true AS cap_ok/" "the max_rows guard is missing"
plant_r r-post-check-missing "s/(:'changed'::bigint = :'expected_rows'::bigint) AS post_ok/true AS post_ok/" "the post-UPDATE count guard"
plant_r r-classes-empty-allowed "s/(:'selected_classes'::bigint > 0) AS some_classes_ok/true AS some_classes_ok/" "selects nothing"
plant_r r-guard-if-removed '/^  \\if :guard_ok$/d' "the guard \\if :guard_ok appears 0 times"
plant_r r-post-if-removed '/^  \\if :post_ok$/,/^  \\endif$/d' "the guard \\if :post_ok appears 0 times"
plant_r r-eos-guard-removed '/^\\if :eos_ok$/,/^\\endif$/d' "the guard \\if :eos_ok appears 0 times"
plant_r r-no-lock-timeout '/^SET LOCAL lock_timeout/d' "0 SET LOCAL lock_timeout"
plant_r r-no-statement-timeout '/^SET LOCAL statement_timeout/d' "0 SET LOCAL statement_timeout"
plant_r r-lock-timeout-zero "s/^SET LOCAL lock_timeout = :.lock_tmo.;/SET LOCAL lock_timeout = 0;/" "is not the computed"
plant_r r-lock-timeout-1h "s/^SET LOCAL lock_timeout = :.lock_tmo.;/SET LOCAL lock_timeout = '1h';/" "is not the computed"
plant_r r-statement-timeout-1h "s/interval '10 min'/interval '60 min'/;s/ELSE '10min' END/ELSE '60min' END/" "statement_timeout '60min' is not between"
plant_r r-stricter-statement-timeout-raised "s/THEN current_setting('statement_timeout') ELSE/THEN '10min' ELSE/" "not computed as the LEAST"
plant_r r-stricter-lock-timeout-raised "s/THEN current_setting('lock_timeout') ELSE/THEN '10s' ELSE/" "lock timeout is not computed as the LEAST"
plant_r r-autocommit-guard-removed "s/(now() = statement_timestamp()) AS tx_ok/true AS tx_ok/" "outer-transaction guard"
plant_r r-expected-rows-line-missing "s/^\\\\echo :expected_line\$/\\\\echo x/" "EXPECTED_ROWS line is not printed"
plant_r r-expected-rows-spaced "s/('EXPECTED_ROWS=' || :'would_change') AS expected_line/('EXPECTED_ROWS = ' || :'would_change') AS expected_line/" "machine-readable EXPECTED_ROWS"
plant_r r-over-cap-warning-missing "s/(:'would_change'::bigint > :'max_rows'::bigint) AS over_cap/false AS over_cap/" "dry-run warning"
plant_r r-audit-insert-removed "s/INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip)/SELECT 1 FROM upd/" "INSERT statements"
plant_r r-audit-row-action-changed "s/'AuditRedaction'/'TerminalCommand'/" "the INSERT is not exactly the AuditRedaction row"
plant_r r-audit-row-with-command-text "s/'operator_role', current_user)/'operator_role', current_user, 'cmd', ins.id)/" "the INSERT is not exactly the AuditRedaction row"
plant_r r-audit-row-per-row "s/FROM (SELECT upd.cluster_id, count(\*) AS n FROM upd GROUP BY upd.cluster_id) u/FROM (SELECT upd.cluster_id, 1 AS n FROM upd) u/" "the INSERT is not exactly the AuditRedaction row"
plant_r r-audit-check-missing "s/(:'audited'::bigint = :'clusters_hit'::bigint) AS audit_ok/true AS audit_ok/" "post-check that the AuditRedaction rows"
plant_r r-audit-guard-removed '/^  \\if :audit_ok$/,/^  \\endif$/d' "the guard \\if :audit_ok appears 0 times"
plant_rline r-second-insert "INSERT INTO audit_log (cluster_id) VALUES (NULL);" "statement starts with INSERT"
plant_rline r-insert-other-table "INSERT INTO app_users (email) SELECT upd.cluster_id FROM upd;" "statement starts with INSERT"
plant_r r-second-insert-in-cte "s/^  ), ins AS (\$/  ), ins2 AS (INSERT INTO app_users (email) SELECT 'x' FROM upd), ins AS (/" "INSERT statements"
plant_r r-audit-cluster-missing "s/count(DISTINCT upd.cluster_id) FROM upd) AS clusters_hit/count(DISTINCT upd.cluster_id) FROM upd WHERE false) AS clusters_hit/" "(audited) and of the affected clusters (clusters_hit) is missing"
plant_r r-dry-not-read-only 's/^  BEGIN READ ONLY;/  BEGIN;/' "not an allowed statement shape"
plant_r r-do-apply-always "s/(:'apply' = '1') AS do_apply/true AS do_apply/" "do_apply is not"
plant_r r-no-event-filter "s/WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string'\$/WHERE jsonb_typeof(a.metadata->'command') = 'string'/" "without the TerminalCommand + string-command filter"
plant_r r-outcome-lies "s/^  \\\\set outcome DRY-RUN\$/  \\\\set outcome APPLIED/" "the structure has no OUTDRY"
plant_r r-window-ignored "s/AND a.created_at < (:'until'::date)::timestamp AT TIME ZONE 'UTC'\$/AND true/" "window predicate is missing"
plant_rline r-second-update "UPDATE audit_log SET ip = NULL;" "statement starts with UPDATE"
plant_rline r-insert "INSERT INTO audit_log (cluster_id) VALUES (NULL);" "statement starts with INSERT"
plant_rline r-delete "DELETE FROM audit_log;" "statement starts with DELETE"
plant_rline r-create "CREATE TABLE audit_redactions (i int);" "statement starts with CREATE"
plant_rline r-meta-shell '\! touch /tmp/leak' "meta-command"
plant_rline r-meta-copy '\copy audit_log to x' "meta-command"
plant_rline r-set-other-var '\set ON_ERROR_STOP off' "meta-command"
plant_rline r-echo-backtick '\echo `touch /tmp/leak`' "a backtick"
plant_rline r-set-config "SELECT set_config('transaction_read_only', 'off', true);" "keyword found"
plant_rline r-cmd-selected "SELECT t.cmd FROM t;" "command text (cmd)"
plant_rline r-other-table "SELECT 1 FROM app_users;" "table 'app_users'"
plant_rline r-comma-join "SELECT 1 FROM audit_log a, clusters;" "a comma in a FROM list"
plant_rline r-whole-row "SELECT a FROM audit_log a;" "whole-row reference"
plant_rline r-row-fn "SELECT row(a) FROM audit_log a;" "keyword found"
plant_rline r-dollar-quote 'SELECT $q$ x $q$;' "dollar"
plant_rline r-multiline-literal "SELECT 1 WHERE 'a
' IS NOT NULL; UPDATE audit_log SET ip = NULL; SELECT 1 WHERE '
a' IS NOT NULL;" "a string literal that spans lines"
plant_rline r-current-setting "SELECT current_setting('password');" "is not on the list"
plant_rbefore r-guard-override-guard "SELECT true AS guard_ok \\gset" '  \if :guard_ok' "produced 2 times"
plant_rbefore r-guard-override-cap "SELECT true AS cap_ok \\gset" '  \if :cap_ok' "produced 2 times"
plant_rbefore r-guard-override-post "SELECT true AS post_ok \\gset" '  \if :post_ok' "produced 2 times"
plant_rbefore r-guard-set-by-hand '\set guard_ok true' '  \if :guard_ok' "meta-command"
sed -e 's/^  COMMIT;$/  ROLLBACK;/' "$redact_sql" >"$tmp/r-no-commit.sql"
reject_planted check_redact r-no-commit "the structure has no COMMIT"
sed -e 's/^  ROLLBACK;$/  COMMIT;\n  ROLLBACK;/' "$redact_sql" >"$tmp/r-commit-in-dry.sql"
reject_planted check_redact r-commit-in-dry "outside the apply branch"
for ok in 'SELECT 1;' '\echo == a harmless extra echo'; do
  l=""
  while IFS= read -r l || [ -n "$l" ]; do
    printf '%s\n' "$l"
    case "$l" in "SET LOCAL lock_timeout"*) printf '%s\n' "$ok" ;; esac
  done <"$redact_sql" >"$tmp/control-r.sql"
  reason=$(check_redact "$tmp/control-r.sql") || fail "check_redact rejected a harmless control line '$ok': $reason"
done
pass "static: a harmless extra SELECT and a harmless extra \\echo are accepted by the redact checker (controls)"
run_planted

# ---- the documentation guard ----------------------------------------------------------------------------------------
tests_md="$root/rust-backend/TESTING.md"
doc="$tmp/section.md"
sed -n '/^## VEZHA-204 terminal audit secrets$/,/^## /p' "$tests_md" | sed -e '1!{/^## /d}' >"$doc"
[ "$(wc -l <"$doc")" -gt 30 ] || fail "could not cut the section '## VEZHA-204 terminal audit secrets' out of rust-backend/TESTING.md"
sed -n '/^## VEZHA-204 QA-fix batch$/,/^## /p' "$tests_md" | sed -e '1!{/^## /d}' >>"$doc"
sed -n '/^## VEZHA-204 TL notes batch$/,/^## /p' "$tests_md" | sed -e '1!{/^## /d}' >>"$doc"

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
  for p in 'secret_assignment' 'spaced_assignment' 'export_long_value' 'json_secret' 'auth_header' 'mysql_password' 'url_credentials' 'sshpass' 'password_flag' 'basic_auth_flag' 'login_password_flag' 'redis_password' 'htpasswd_batch' 'openssl_password' 'aws_configure_set' 'sqlcmd_password' 'vault_login' 'sql_password' 'smb_password' 'netrc_password' 'ssh_keygen_passphrase' 'token_shape' 'private_key' 'piped_password' 'key_body_line'; do
    grep -q -F -- "$p" "$f" || { echo "the class list lacks '$p'"; return 1; }
  done
  for p in 'Status of the controls' 'NOT in force until'; do
    grep -q -F -- "$p" "$f" || { echo "the status of the controls lacks '$p'"; return 1; }
  done
  for p in 'psql 13' 'ON_ERROR_STOP=1' 'tee' 'trigger' 'pgaudit' 'publication' 'since' 'maintenance window' 'recovery conflict' 'multi-line' '4096' 'recurring'; do
    grep -q -F -- "$p" "$f" || { echo "the QA-fix runbook additions lack '$p'"; return 1; }
  done
  for p in 'EXPECTED_ROWS' 'pipefail' 'AuditRedaction' 'out-of-sample' 'does NOT mean' 'weekly' 'unwindowed' 'AUTOCOMMIT' 'LEAST'; do
    grep -q -F -- "$p" "$f" || { echo "the TL-notes runbook additions lack '$p'"; return 1; }
  done
  if grep -q -E 'CANARY[A-Za-z0-9]|AKIA[A-Z0-9]{16}|ghp_[A-Za-z0-9]{20}' "$f"; then echo "the section holds a secret-shaped value"; return 1; fi
  return 0
}
reason=$(check_docs "$doc") || fail "rust-backend/TESTING.md VEZHA-204 sections: $reason"
pass "docs: the VEZHA-204 sections have the privacy rules, the order of operations, the immutability finding, the blind spot, the class list, the QA-fix runbook additions and the status of the controls"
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
plant_doc doc-no-psql13 's/psql 13/psql 12/g' "lack 'psql 13'"
plant_doc doc-no-pipefail 's/pipefail/pipe-fail/g' "lack 'pipefail'"
plant_doc doc-zero-is-clean 's/does NOT mean/means/g' "lack 'does NOT mean'"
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
if [ "${STATIC_ONLY:-0}" = 1 ]; then echo "counts: $n_ok ok: lines (static only)"; echo "PASS (static only)"; exit 0; fi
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
  (42, 'B', 'B', 3, 'echo ok [input not recorded: echo off]'),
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
[ "$total_rows" = 47 ] || fail "the fixture has $total_rows audit rows, expected 47"
pass "db: the fixture is planted (47 audit rows: 15 secret-shaped, 22 negative controls, 3 single-token lines, 5 TerminalCommand rows without a text, 2 rows of other actions)"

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
grep -q '^ALL|45|5|2|2|2$' "$tmp/det.out" || { cat "$tmp/det.out" >&2; fail "section 1: expected ALL|45|5|2|2|2 (45 rows, 5 without text, 2 marker rows, 2 clusters, 2 users)"; }
grep -q '^2026-11-20|14|5|0|2|2$' "$tmp/det.out" && grep -q '^2026-11-21|12|0|0|2|2$' "$tmp/det.out" && grep -q '^2026-11-22|19|0|2|2|2$' "$tmp/det.out" \
  || { cat "$tmp/det.out" >&2; fail "section 1: the per-day rows are wrong"; }
pass "db: detect section 1: 45 TerminalCommand rows (14 / 12 / 19 per day), 5 without text, 2 echo-off marker rows (on|off)e starts with it, one carries it after typed text), 2 clusters, 2 users"
grep -q '^ANY|ALL|15|2|2$' "$tmp/det.out" && grep -q '^ANY|2026-11-20|4|2|2$' "$tmp/det.out" && grep -q '^ANY|2026-11-21|4|2|2$' "$tmp/det.out" && grep -q '^ANY|2026-11-22|7|2|2$' "$tmp/det.out" \
  || { cat "$tmp/det.out" >&2; fail "section 2: the distinct secret-shaped rows are not 15 (4 / 4 / 7 per day)"; }
pass "db: detect section 2: 15 DISTINCT secret-shaped rows (a row matching two classes counts once), 4 / 4 / 7 per day"
want='secret_assignment|3 export_long_value|1 auth_header|1 mysql_password|1 url_credentials|1 sshpass|1 password_flag|1 basic_auth_flag|2 token_shape|3 private_key|1 piped_password|1'
for pair in $want; do
  c=${pair%%|*}; n=${pair##*|}
  grep -q "^$c|ALL|$n|" "$tmp/det.out" || { cat "$tmp/det.out" >&2; fail "section 2: class $c does not match $n row(s)"; }
done
pass "db: detect section 2: the 11 original classes match exactly their planted rows (the 14 newer classes are measured by the corpus test)"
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
grep -q '^EXPECTED_ROWS=15$' "$tmp/dry.out" || { cat "$tmp/dry.out" >&2; fail "the dry run does not report 15 rows"; }
grep -q 'DRY RUN: rolled back' "$tmp/dry.out" || fail "the dry run does not say it rolled back"
grep -q '^sshpass  *1$' "$tmp/dry.out" && grep -q '^token_shape  *3$' "$tmp/dry.out" || { cat "$tmp/dry.out" >&2; fail "the dry run does not report the per-class counts"; }
grep -q -E '\|DRY-RUN\|all\|-infinity\|infinity\|15\|0\|[0-9.]+\|(on|off)\|[0-9]+$' "$tmp/dry.out" || { cat "$tmp/dry.out" >&2; fail "the RECORD block of the dry run is wrong (outcome, window, counts, server version, default_transaction_read_only, psql version)"; }
leak_check "$tmp/dry.out" "redact dry run"
pass "db: the dry run (the default, no variable) changes nothing, reports 15 rows and the 25 per-class counts, and prints no planted value"
psql_ro "${ro_args[@]}" -f - <"$redact_sql" >"$tmp/dry_ro.out" 2>"$tmp/dry_ro.err" || { cat "$tmp/dry_ro.err" >&2; fail "the dry run did not run under the read-only PGOPTIONS"; }
pass "db: the dry run also runs under PGOPTIONS default_transaction_read_only=on"

# refusals: each must exit non-zero and change nothing
refused() { # refused NAME EXPECTED-TEXT psql-variable-args...
  local name=$1 text=$2
  shift 2
  if psql_run -A -t -F '|' "$@" -f - <"$redact_sql" >"$tmp/ref.out" 2>"$tmp/ref.err"; then cat "$tmp/ref.out" >&2; fail "$name: the apply was NOT refused"; fi
  grep -q -F -- "$text" "$tmp/ref.out" "$tmp/ref.err" || { cat "$tmp/ref.out" "$tmp/ref.err" >&2; fail "$name: refused for another reason than '$text'"; }
  [ "$(fp)" = "$before" ] || fail "$name: the data changed although the apply was refused"
  if grep -q -E 'APPLIED|RECORD|DRY RUN: rolled back' "$tmp/ref.out"; then cat "$tmp/ref.out" >&2; fail "$name: a refused run printed APPLIED / RECORD / DRY RUN (the output must state the truth)"; fi
  leak_check "$tmp/ref.out" "$name"
  leak_check "$tmp/ref.err" "$name (stderr)"
  pass "db: $name: refused (exit non-zero), nothing changed, no APPLIED / RECORD in the output"
}
# the same, with a client that does NOT set ON_ERROR_STOP (the QA saw a refused apply print APPLIED with exit 0 there)
psql_noeos() { docker run --rm -i --network "$net" --entrypoint psql "$psql_image" -X -q -h "$pg_name" -U postgres -d postgres "$@"; }
refused_noeos() { # refused_noeos NAME EXPECTED-TEXT psql-variable-args...
  local name=$1 text=$2
  shift 2
  if psql_noeos -A -t -F '|' "$@" -f - <"$redact_sql" >"$tmp/ref.out" 2>"$tmp/ref.err"; then cat "$tmp/ref.out" >&2; fail "$name: the run was NOT refused (exit 0)"; fi
  grep -q -F -- "$text" "$tmp/ref.out" || { cat "$tmp/ref.out" "$tmp/ref.err" >&2; fail "$name: refused for another reason than '$text'"; }
  if grep -q -E 'APPLIED|RECORD|DRY RUN: rolled back' "$tmp/ref.out"; then cat "$tmp/ref.out" >&2; fail "$name: a refused run printed APPLIED / RECORD / DRY RUN"; fi
  [ "$(fp)" = "$before" ] || fail "$name: the data changed although the run was refused"
  leak_check "$tmp/ref.out" "$name"
  pass "db: $name: refused (exit non-zero), nothing changed, no APPLIED / RECORD in the output"
}
refused "apply without expected_rows" "expected_rows is not the number" -v apply=1
refused "apply with a wrong expected_rows (14, the dry run says 15)" "expected_rows is not the number" -v apply=1 -v expected_rows=14
refused "apply with expected_rows above the count (16)" "expected_rows is not the number" -v apply=1 -v expected_rows=16
refused "apply over max_rows (10 < 15)" "exceed max_rows" -v apply=1 -v expected_rows=15 -v max_rows=10
refused "apply=2" "apply must be 0" -v apply=2
refused "a non-numeric expected_rows" "expected_rows must be a whole number" -v apply=1 -v expected_rows=abc
refused "an unknown class" "not in the pattern table" -v classes=nosuchclass
refused "classes that selects no class (empty)" "classes selects no class" -v classes=
refused "an apply with classes that selects no class" "classes selects no class" -v apply=1 -v expected_rows=0 -v classes=
refused "a bad since date" "since must be a date" -v since=2026-13-01
refused "a bad until date" "until must be a date" -v until=tomorrow
refused "a windowed apply with the expected_rows of the whole table (the window holds 4)" "expected_rows is not the number" -v apply=1 -v expected_rows=15 -v since=2026-11-20 -v until=2026-11-21
refused "an old psql (VERSION_NUM forced to 12.0)" "psql 13 or newer is required" -v VERSION_NUM=120000
refused "an apply with ON_ERROR_STOP=0" "run psql with -v ON_ERROR_STOP=1" -v ON_ERROR_STOP=0 -v apply=1 -v expected_rows=15
refused_noeos "an apply without ON_ERROR_STOP at all (a correct count)" "run psql with -v ON_ERROR_STOP=1" -v apply=1 -v expected_rows=15
refused_noeos "an apply without ON_ERROR_STOP and a WRONG count" "run psql with -v ON_ERROR_STOP=1" -v apply=1 -v expected_rows=3
refused_noeos "a dry run without ON_ERROR_STOP" "run psql with -v ON_ERROR_STOP=1"
# the unsupported ways to run psql (VEZHA-204 TL notes): inside an outer transaction (-1, AUTOCOMMIT off) the tool's own BEGIN would only warn and the
# isolation level and the read-only guard would not hold: refused cleanly, nothing changed
refused "a dry run under psql -1 (single transaction)" "inside a transaction already" -1
refused "an apply under psql -1 (single transaction)" "inside a transaction already" -1 -v apply=1 -v expected_rows=15
refused "a dry run with AUTOCOMMIT off" "inside a transaction already" -v AUTOCOMMIT=off
refused "an apply with AUTOCOMMIT off" "inside a transaction already" -v AUTOCOMMIT=off -v apply=1 -v expected_rows=15
# the dry run warns when the count exceeds max_rows (an apply would be refused) and still exits 0 and changes nothing
psql_run -A -t -F '|' -v max_rows=10 -f - <"$redact_sql" >"$tmp/warn.out" 2>&1 || fail "the dry run with max_rows=10 failed"
grep -q 'WARNING: the rows that would change exceed max_rows' "$tmp/warn.out" && grep -q '^EXPECTED_ROWS=15$' "$tmp/warn.out" || { cat "$tmp/warn.out" >&2; fail "the dry run above max_rows does not warn"; }
psql_run -A -t -F '|' -f - <"$redact_sql" >"$tmp/nowarn.out" 2>&1 || fail "the dry run failed"
if grep -q 'WARNING' "$tmp/nowarn.out"; then fail "the dry run below max_rows warns"; fi
[ "$(fp)" = "$before" ] || fail "the warning dry run changed the data"
pass "db: the dry run warns when the count (15) exceeds max_rows (10), exits 0 and changes nothing; below max_rows it does not warn"
# the machine-readable line: EXPECTED_ROWS=<N> is a whole line that a script can feed to the apply (no space, nothing else on it)
n_exp=$(sed -n 's/^EXPECTED_ROWS=\([0-9][0-9]*\)$/\1/p' "$tmp/dry.out")
[ "$n_exp" = 15 ] && [ "$(grep -c 'EXPECTED_ROWS' "$tmp/dry.out")" = 1 ] || fail "EXPECTED_ROWS is not one machine-readable line with 15"
if grep -q '^rows_that_would_change|' "$tmp/dry.out"; then fail "the old rows_that_would_change| N line (a space that breaks \$N) is still printed"; fi
pass "db: the dry run prints ONE machine-readable line EXPECTED_ROWS=15 (no space) and no rows_that_would_change| N line"
# the limits in force: the LEAST of the session's own limit and the documented bound; a stricter operator limit is kept, never raised
psql_opt() { docker run --rm -i --network "$net" -e "PGOPTIONS=$1" --entrypoint psql "$psql_image" -X -q -v ON_ERROR_STOP=1 -h "$pg_name" -U postgres -d postgres -A -t -F '|' "${@:2}"; }
limits_of() { # limits_of FILE PGOPTIONS -> the "limits in force" line
  psql_opt "$2" -f - <"$1" 2>&1 | grep -F 'limit' | grep -F 'in force'
}
lim=$(limits_of "$redact_sql" "-c statement_timeout=7s -c lock_timeout=2s"); case "$lim" in *"statement_timeout: 7s lock_timeout: 2s"*) ;; *) fail "a stricter operator limit was raised or changed (redact, 7s / 2s): $lim" ;; esac
lim=$(limits_of "$redact_sql" "-c statement_timeout=20min -c lock_timeout=1min"); case "$lim" in *"statement_timeout: 10min lock_timeout: 10s"*) ;; *) fail "a looser operator limit was not lowered to the documented bound (redact): $lim" ;; esac
lim=$(limits_of "$redact_sql" "-c statement_timeout=0 -c lock_timeout=0"); case "$lim" in *"statement_timeout: 10min lock_timeout: 10s"*) ;; *) fail "no limit (0) did not become the documented bound (redact): $lim" ;; esac
lim=$(limits_of "$redact_sql" "-c work_mem=4MB"); case "$lim" in *"statement_timeout: 10min lock_timeout: 10s"*) ;; *) fail "the default limits are not 10min / 10s (redact): $lim" ;; esac
lim=$(limits_of "$detect_sql" "-c statement_timeout=7s"); case "$lim" in *"statement_timeout: 7s"*) ;; *) fail "a stricter operator limit was raised (detect, 7s): $lim" ;; esac
lim=$(limits_of "$detect_sql" "-c statement_timeout=20min"); case "$lim" in *"statement_timeout: 5min"*) ;; *) fail "a looser operator limit was not lowered to 5min (detect): $lim" ;; esac
lim=$(limits_of "$detect_sql" "-c statement_timeout=0"); case "$lim" in *"statement_timeout: 5min"*) ;; *) fail "no limit (0) did not become 5min (detect): $lim" ;; esac
pass "db: the timeouts are the LEAST of the session limit and the documented bound: 7s / 2s kept, 20min / 1min lowered to 10min / 10s, 0 becomes the bound (redact), 7s kept / 20min and 0 become 5min (detect)"
# the window: a dry run of one day counts only that day (the secret rows of 2026-11-21 are 4)
psql_run -A -t -F '|' -v since=2026-11-21 -v until=2026-11-22 -f - <"$redact_sql" >"$tmp/win.out" 2>&1 || fail "the windowed dry run failed"
grep -q '^EXPECTED_ROWS=4$' "$tmp/win.out" || { cat "$tmp/win.out" >&2; fail "the dry run of the window 2026-11-21 does not report 4 rows"; }
grep -q '|DRY-RUN|all|2026-11-21|2026-11-22|4|0|' "$tmp/win.out" || fail "the RECORD block does not show the window"
psql_ro "${ro_args[@]}" -v since=2026-11-22 -f - <"$detect_sql" >"$tmp/win_d.out" 2>&1 || fail "the windowed detection failed"
grep -q '^ANY|ALL|7|2|2$' "$tmp/win_d.out" && grep -q '^ALL|19|0|2|2|2$' "$tmp/win_d.out" || { cat "$tmp/win_d.out" >&2; fail "the windowed detection (since 2026-11-22) is not 7 secret rows of 19"; }
[ "$(fp)" = "$before" ] || fail "a windowed run changed the data"
pass "db: the since / until window limits the dry run (4 rows of one day) and the detection (7 secret rows of 19 from 2026-11-22), and the RECORD block shows it"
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

# the post-UPDATE count check: a trigger planted in the test schema skips ONE row of the UPDATE (the row stays as it was), so the UPDATE
# changes 14 rows while the guard counted 15: the post check must abort, nothing is kept (a mutant without the check commits 14)
cat >"$tmp/trigger.sql" <<'SQL'
CREATE FUNCTION skip_one_row() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
  IF OLD.id = 'd2040000-0000-0000-0000-000000000005' THEN RETURN NULL; END IF;
  RETURN NEW;
END $fn$;
CREATE TRIGGER skip_one_row BEFORE UPDATE ON audit_log FOR EACH ROW EXECUTE FUNCTION skip_one_row();
SQL
psql_run -f - <"$tmp/trigger.sql" >/dev/null || fail "the trigger of the post-check test did not install"
if psql_run -A -t -F '|' -v apply=1 -v expected_rows=15 -f - <"$redact_sql" >"$tmp/post.out" 2>"$tmp/post.err"; then cat "$tmp/post.out" >&2; fail "an apply whose UPDATE changed 14 rows instead of the counted 15 was NOT refused (the post-UPDATE count check is missing)"; fi
grep -q -F 'changed a number of rows other than expected_rows' "$tmp/post.out" || { cat "$tmp/post.out" "$tmp/post.err" >&2; fail "the apply with a skipped row failed for another reason than the post check"; }
if grep -q -E 'APPLIED|RECORD' "$tmp/post.out"; then fail "the post-check refusal printed APPLIED / RECORD"; fi
leak_check "$tmp/post.out" "post check"
[ "$(fp)" = "$before" ] || fail "the data changed although the post-UPDATE count check refused (the transaction was committed)"
echo "DROP TRIGGER skip_one_row ON audit_log; DROP FUNCTION skip_one_row();" | psql_run -f - >/dev/null || fail "the trigger of the post-check test did not drop"
pass "db: the post-UPDATE count check: a trigger that skips one row makes the UPDATE change 14 of the 15 counted rows, the apply is refused, nothing is kept"

# the AuditRedaction check: a trigger planted in the test schema skips the AuditRedaction row of ONE of the two affected clusters (a missing
# cluster): the number of rows written (1) is not the number of affected clusters (2), the apply is refused, nothing is kept (UPDATE included)
cat >"$tmp/trigger2.sql" <<'SQL'
CREATE FUNCTION skip_audit_row() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
  IF NEW.action = 'AuditRedaction' AND NEW.cluster_id = 'c2040000-0000-0000-0000-0000000000cb' THEN RETURN NULL; END IF;
  RETURN NEW;
END $fn$;
CREATE TRIGGER skip_audit_row BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION skip_audit_row();
SQL
psql_run -f - <"$tmp/trigger2.sql" >/dev/null || fail "the trigger of the audit-row test did not install"
if psql_run -A -t -F '|' -v apply=1 -v expected_rows=15 -f - <"$redact_sql" >"$tmp/post2.out" 2>"$tmp/post2.err"; then cat "$tmp/post2.out" >&2; fail "an apply that wrote 1 AuditRedaction row for 2 affected clusters was NOT refused"; fi
grep -q -F 'AuditRedaction rows written are not one per affected cluster' "$tmp/post2.out" || { cat "$tmp/post2.out" "$tmp/post2.err" >&2; fail "the apply with a missing audit row failed for another reason than the audit check"; }
if grep -q -E 'APPLIED|RECORD' "$tmp/post2.out"; then fail "the audit-check refusal printed APPLIED / RECORD"; fi
leak_check "$tmp/post2.out" "audit check"
[ "$(fp)" = "$before" ] || fail "the data changed although the audit-rows check refused (the transaction was committed)"
echo "DROP TRIGGER skip_audit_row ON audit_log; DROP FUNCTION skip_audit_row();" | psql_run -f - >/dev/null || fail "the trigger of the audit-row test did not drop"
pass "db: the AuditRedaction check: a trigger that skips the audit row of one of the two affected clusters makes the apply write 1 row for 2 clusters, the apply is refused, the UPDATE is not kept either"

# ---- redaction: apply ----
# a narrow apply first: one class, one row
psql_run -A -t -F '|' -v apply=1 -v expected_rows=1 -v classes=sshpass -f - <"$redact_sql" >"$tmp/a1.out" 2>"$tmp/a1.err" || { cat "$tmp/a1.err" >&2; fail "the one-class apply failed"; }
grep -q 'APPLIED: committed' "$tmp/a1.out" || fail "the one-class apply did not commit"
leak_check "$tmp/a1.out" "redact apply (on|off)e class)"
c1=$(echo "select count(*) from audit_log a join audit_before b using (id) where a::text <> b::text" | psql_run -At -f -)
[ "$c1" = 1 ] || fail "the one-class apply changed $c1 rows (expected exactly 1)"
echo "select metadata->>'command' from audit_log where id = 'd2040000-0000-0000-0000-000000000007'" | psql_run -At -f - | grep -q -x '\[redacted: secret-shaped\]' || fail "the sshpass row was not redacted"
pass "db: apply with classes=sshpass and expected_rows=1 changes exactly that one row"
psql_run -A -t -F '|' -f - <"$redact_sql" >"$tmp/d14.out" 2>&1 || fail "the second dry run failed"
grep -q '^EXPECTED_ROWS=14$' "$tmp/d14.out" || { cat "$tmp/d14.out" >&2; fail "after the narrow apply the dry run does not report 14"; }
pass "db: after the narrow apply the dry run reports the remaining 14 rows"

psql_run -A -t -F '|' -v apply=1 -v expected_rows=14 -f - <"$redact_sql" >"$tmp/apply.out" 2>"$tmp/apply.err" || { cat "$tmp/apply.err" >&2; fail "the full apply failed"; }
grep -q 'APPLIED: committed' "$tmp/apply.out" || fail "the full apply did not commit"
leak_check "$tmp/apply.out" "redact apply"
leak_check "$tmp/apply.err" "redact apply (stderr)"
grep -q '|APPLIED|all|-infinity|infinity|14|14|' "$tmp/apply.out" || { cat "$tmp/apply.out" >&2; fail "the RECORD line of the apply is wrong"; }
pass "db: the full apply with expected_rows=14 commits, prints the RECORD line, and no planted value"
# the AuditRedaction rows: one per affected cluster and apply (1 for the narrow apply, 2 for the full one), nothing but the four counts / names in the metadata
ar=$(echo "select count(*) || '|' || coalesce(sum((metadata->>'rows_changed')::int), 0) || '|' || count(DISTINCT cluster_id) from audit_log where action = 'AuditRedaction'" | psql_run -At -f -)
[ "$ar" = '3|15|2' ] || fail "the AuditRedaction rows (count|sum of rows_changed|clusters) are '$ar', expected 3|15|2 (1 narrow + 2 full, 15 rows, 2 clusters)"
ark=$(echo "select count(*) from audit_log where action = 'AuditRedaction' and ((select array_agg(k order by k) from jsonb_object_keys(metadata) k) <> array['classes','operator_role','rows_changed','tool_version'] or actor_type <> 'System' or actor_id <> '00000000-0000-0000-0000-000000000000' or resource_type <> 'AuditLog' or resource_id is not null or ip is not null or metadata->>'operator_role' <> 'postgres' or metadata::text ~ '(CANARY|FAKE|example|@|redacted|export|curl)')" | psql_run -At -f -)
[ "$ark" = 0 ] || fail "$ark AuditRedaction row(s) carry another key, a user id, a command text, an address or a wrong actor / resource"
echo "select count(*) from audit_log where action = 'AuditRedaction' and cluster_id not in (select cluster_id from audit_before where metadata->>'command' ~ 'CANARY|FAKE|AKIA|BEGIN')" | psql_run -At -f - | grep -q -x 0 || fail "an AuditRedaction row was written for a cluster without an affected row"
pass "db: the apply wrote one AuditRedaction row per affected cluster and apply (3 rows: classes, rows_changed, tool_version and operator_role only; System actor, nil actor id, no command text, no user id, no address)"

# exactly the planted secret rows changed, only in the command value
ids15="select ('d2040000-0000-0000-0000-' || lpad(to_hex(g), 12, '0'))::uuid from generate_series(1, 15) g"
n_marked=$(echo "select count(*) from audit_log a join audit_before b using (id) where a.id in ($ids15) and a.metadata->>'command' = '[redacted: secret-shaped]' and (a.metadata - 'command') = (b.metadata - 'command') and a.cluster_id = b.cluster_id and a.actor_id = b.actor_id and a.action = b.action and a.ip = b.ip and a.created_at = b.created_at and a.resource_id = b.resource_id" | psql_run -At -f -)
[ "$n_marked" = 15 ] || fail "$n_marked of the 15 planted secret rows are redacted with everything else intact (expected 15)"
pass "db: exactly the 15 planted secret rows carry the marker, and every other key and column of them is unchanged"
n_other=$(echo "select count(*) from audit_log a join audit_before b using (id) where a.id not in ($ids15) and a::text <> b::text" | psql_run -At -f -)
[ "$n_other" = 0 ] || fail "$n_other row(s) that are not planted secrets changed"
[ "$(echo "select count(*) from audit_log where action <> 'AuditRedaction'" | psql_run -At -f -)" = "$total_rows" ] || fail "the number of audit rows changed"
pass "db: the 22 negative controls, the 3 single-token lines, the other actions and the rows without text are byte-identical"
echo "select (a.metadata = b.metadata || jsonb_build_object('command', '[redacted: secret-shaped]'))::text from audit_log a join audit_before b using (id) where a.id = 'd2040000-0000-0000-0000-000000000008'" | psql_run -At -f - | grep -q -x true \
  || fail "the JSON structure of the row with extra keys (nested object and array) was not preserved"
pass "db: the JSON structure is preserved (a row with input_mode, redacted and a nested extra object differs only in the command value)"
echo "select count(*) from audit_log where action <> 'TerminalCommand' and metadata::text ~ 'redacted: secret-shaped'" | psql_run -At -f - | grep -q -x 0 || fail "a row of another action was redacted"
pass "db: the rows of other actions (TerminalOpen, TerminalClose) with a secret-shaped command key are not touched"

# idempotent: a second run changes nothing
fp_after=$(fp)
psql_run -A -t -F '|' -f - <"$redact_sql" >"$tmp/d0.out" 2>&1 || fail "the dry run after the apply failed"
grep -q '^EXPECTED_ROWS=0$' "$tmp/d0.out" || { cat "$tmp/d0.out" >&2; fail "after the apply the dry run does not report 0"; }
psql_run -A -t -F '|' -v apply=1 -v expected_rows=0 -f - <"$redact_sql" >"$tmp/a0.out" 2>&1 || fail "the second apply (expected_rows=0) failed"
grep -q '|APPLIED|all|-infinity|infinity|0|0|' "$tmp/a0.out" || { cat "$tmp/a0.out" >&2; fail "the second apply did not report 0 changed rows"; }
[ "$(fp)" = "$fp_after" ] || fail "the second apply changed data"
pass "db: idempotent: after the apply the dry run reports 0 and a second apply (expected_rows=0) changes 0 rows"
psql_ro "${ro_args[@]}" -f - <"$detect_sql" >"$tmp/det2.out" 2>&1 || fail "the detect file failed after the redaction"
grep -q '^ANY|ALL|0|0|0$' "$tmp/det2.out" || { cat "$tmp/det2.out" >&2; fail "after the redaction the detection does not report 0 secret-shaped rows"; }
grep -q '^ALL|2|2|2$' "$tmp/det2.out" || fail "after the redaction the blind-spot upper bound changed (the tool must not touch single-token lines)"
pass "db: re-running the detection after the redaction reports 0 secret-shaped rows; the blind-spot count (2 single-token lines) is untouched"

# the window of an apply: restore the 15 secret rows from the snapshot (a direct write in the DISPOSABLE test database only), then apply
# one day: exactly the 4 rows of that day change, the 11 of the other days keep their secret-shaped text
echo "delete from audit_log where action = 'AuditRedaction'; update audit_log a set metadata = b.metadata from audit_before b where a.id = b.id and a.id in ($ids15)" | psql_run -f - >/dev/null || fail "the restore of the secret rows failed"
[ "$(fp)" = "$before" ] || fail "the restore did not bring the table back to the planted state"
# the operator's way: read EXPECTED_ROWS from the dry run of the same window (a script variable, no manual copy) and feed it to the apply
psql_run -A -t -F '|' -v since=2026-11-20 -v until=2026-11-21 -f - <"$redact_sql" >"$tmp/wdry.out" 2>&1 || fail "the dry run of the window failed"
n_win=$(sed -n 's/^EXPECTED_ROWS=\([0-9][0-9]*\)$/\1/p' "$tmp/wdry.out")
[ "$n_win" = 4 ] || fail "EXPECTED_ROWS of the window is '$n_win', expected 4"
psql_run -A -t -F "|" -v apply=1 -v expected_rows="$n_win" -v since=2026-11-20 -v until=2026-11-21 -f - <"$redact_sql" >"$tmp/wa.out" 2>"$tmp/wa.err" || { cat "$tmp/wa.err" >&2; fail "the windowed apply failed"; }
grep -q '|APPLIED|all|2026-11-20|2026-11-21|4|4|' "$tmp/wa.out" || { cat "$tmp/wa.out" >&2; fail "the RECORD block of the windowed apply is wrong"; }
leak_check "$tmp/wa.out" "windowed apply"
[ "$(echo "select count(*) from audit_log a join audit_before b using (id) where a::text <> b::text" | psql_run -At -f -)" = 4 ] || fail "the windowed apply did not change exactly 4 rows"
[ "$(echo "select count(*) from audit_log a join audit_before b using (id) where a::text <> b::text and a.created_at >= '2026-11-20' and a.created_at < '2026-11-21'" | psql_run -At -f -)" = 4 ] || fail "a row outside the window changed"
pass "db: a windowed apply (since / until, expected_rows of that window) changes exactly the 4 secret rows of that day and no row outside it"

# the empty case: no TerminalCommand rows at all
echo "DELETE FROM audit_log" | psql_run -f - >/dev/null
psql_ro "${ro_args[@]}" -f - <"$detect_sql" >"$tmp/det0.out" 2>&1 || fail "the detect file failed on an empty audit_log"
grep -q '^ALL|0|0|0|0|0$' "$tmp/det0.out" && grep -q '^ANY|ALL|0|0|0$' "$tmp/det0.out" || { cat "$tmp/det0.out" >&2; fail "an empty audit_log is not reported as zeros"; }
psql_run -A -t -F '|' -f - <"$redact_sql" >"$tmp/dry0.out" 2>&1 || fail "the redact dry run failed on an empty audit_log"
grep -q '^EXPECTED_ROWS=0$' "$tmp/dry0.out" || fail "the dry run on an empty audit_log does not report 0"
pass "db: an empty audit_log: detection reports zeros, the dry run reports 0"


# ---- key_body_line does not depend on the order of the runs or on the window (VEZHA-204 TL notes, finding 2) ----
# A pasted private key is one audit row per line: the header row and body lines of 40+ base64 characters. Before this batch a body was only found when
# the header row still matched in the SAME scan: after `classes=private_key` (the header became the marker) or in a window that started after the
# header, the bodies were left behind. Now a body is found within 10 minutes of a private-key header OR of a marker row (any class) of the same
# cluster and user, and the header scan reaches 10 minutes before `since`. A body-shaped line of ANOTHER user must stay.
kb_fixture() {
  echo "DELETE FROM audit_log" | psql_run -f - >/dev/null
  psql_run -f - >/dev/null <<'SQL'
INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip, created_at)
SELECT ('d2040000-0000-0000-0000-' || lpad(to_hex(v.n), 12, '0'))::uuid, 'c2040000-0000-0000-0000-0000000000ca',
       CASE v.u WHEN 'A' THEN 'a2040000-0000-0000-0000-00000000000a'::uuid ELSE 'a2040000-0000-0000-0000-00000000000b'::uuid END,
       'TerminalCommand', 'Server', NULL, jsonb_build_object('command', v.cmd), NULL, v.at::timestamptz
FROM (VALUES
  (241, 'A', 'echo -----BEGIN OPENSSH PRIVATE KEY----- > k', '2026-11-25 23:58:00+00'),
  (242, 'A', repeat('QkFE', 16), '2026-11-25 23:59:00+00'),
  (243, 'A', repeat('QkFE', 16), '2026-11-26 00:00:30+00'),
  (244, 'A', repeat('QkFE', 16), '2026-11-26 00:01:30+00'),
  (245, 'B', repeat('QkFE', 16), '2026-11-26 00:00:40+00'),
  (246, 'A', 'ls -la', '2026-11-26 00:00:50+00')
) AS v(n, u, cmd, at);
SQL
}
kb_marked() { echo "select count(*) from audit_log where metadata->>'command' = '[redacted: secret-shaped]'" | psql_run -At -f -; }
kb_apply() { # kb_apply EXPECTED psql-variable-args...  (EXPECTED is checked against the dry run of the same arguments, then fed to the apply: the operator's way)
  local want=$1 got
  shift
  got=$(psql_run -A -t -F '|' "$@" -f - <"$redact_sql" 2>&1 | sed -n 's/^EXPECTED_ROWS=\([0-9][0-9]*\)$/\1/p')
  [ "$got" = "$want" ] || fail "key body: the dry run ($*) reports '$got' rows, expected $want"
  psql_run -A -t -F '|' -v apply=1 -v expected_rows="$got" "$@" -f - <"$redact_sql" >"$tmp/kb.out" 2>&1 || { cat "$tmp/kb.out" >&2; fail "key body: the apply ($*) failed"; }
}
# one unwindowed pass: header + 3 bodies in one go (the other user's line and the benign line stay)
kb_fixture
kb_apply 4
[ "$(kb_marked)" = 4 ] || fail "key body: the unwindowed pass did not redact the header and its 3 body lines"
echo "select count(*) from audit_log where id in ('d2040000-0000-0000-0000-0000000000f5','d2040000-0000-0000-0000-0000000000f6') and metadata->>'command' = '[redacted: secret-shaped]'" | psql_run -At -f - | grep -q -x 0 || fail "key body: a line of another user or a benign line was redacted"
pass "db: key body: one unwindowed pass redacts the private-key header and its 3 body lines (a body-shaped line of another user and a benign line stay)"
# the order: classes=private_key first (the header becomes the marker), then the default classes: the bodies are still found (before: left behind)
kb_fixture
kb_apply 1 -v classes=private_key
[ "$(kb_marked)" = 1 ] || fail "key body: classes=private_key did not redact exactly the header"
kb_apply 3
[ "$(kb_marked)" = 4 ] || fail "key body: after classes=private_key the default run did not find the 3 bodies of the already redacted header (the order dependence)"
pass "db: key body: classes=private_key first, then the default classes: the 3 bodies of the already redacted header are found (the order no longer matters)"
# the window: the first window holds the header and one body, the second window (a later day) holds the other bodies: found through the marker rows of the first
kb_fixture
kb_apply 2 -v since=2026-11-25 -v until=2026-11-26
[ "$(kb_marked)" = 2 ] || fail "key body: the first window did not redact the header and the first body"
kb_apply 2 -v since=2026-11-26 -v until=2026-11-27
[ "$(kb_marked)" = 4 ] || fail "key body: the second window did not find the bodies of the header redacted in the first window (the window dependence)"
pass "db: key body: a header and a first body in one window, the other bodies in the next window: found through the marker rows 10 minutes before the window (the split window no longer leaves bodies behind)"
if [ "${DYNAMIC_ONLY:-0}" != 1 ]; then
  [ "$n_ok" = "$doc_total" ] || fail "rust-backend/TESTING.md says $doc_total ok: lines in all, the self-test printed $n_ok (update the count)"
  echo "counts: $n_ok ok: lines ($doc_static static, $((n_ok - doc_static)) database), as documented"
fi
echo "PASS"
