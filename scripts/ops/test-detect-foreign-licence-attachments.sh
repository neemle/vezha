#!/usr/bin/env bash
# Self-test of scripts/ops/detect-foreign-licence-attachments.sql (VEZHA-195).
#
#   test-detect-foreign-licence-attachments.sh
#
# Part 1 (always, needs only bash, grep, sed, tr): a STATIC check that the SQL file is read-only: it opens
# with BEGIN READ ONLY, ends with ROLLBACK, and between them holds only SELECT and SET LOCAL statement_timeout
# (any other SET, SET LOCAL transaction_read_only = off included, is rejected); the only psql meta-command it
# accepts is a whole-line \echo; and it names no write, DDL, session or side-effect keyword (INSERT, UPDATE,
# DELETE, DROP, ALTER, CREATE, TRUNCATE, GRANT, COPY, set_config, INTO, pg_advisory_lock*, pg_sleep, any pg_*
# function, ...). The checker is a denylist on top of an allowlist of statement shapes, not a SQL parser;
# Postgres's own BEGIN READ ONLY is the guard that holds.
# The checker is itself tested on planted copies (an UPDATE, a missing READ ONLY, a COMMIT, a CREATE, a SET
# LOCAL transaction_read_only, SET SESSION, set_config, SELECT INTO, advisory locks, pg_sleep, COPY, and the
# meta-commands \copy, \!, \set, \o, \i, \gexec) that it must reject, each for the expected reason, and on two
# harmless extra lines (a SELECT, an \echo) that it must accept.
# Section 5 of the SQL is also tested with an assignment that has TWO audit rows (it must print once).
# An ALLOW-LIST of tables and columns (the six tables and the columns the SQL reads; no `*` but count(*); the
# SET LOCAL statement_timeout line must stay) is checked and proved on planted files (a password, an e-mail, a
# secret column, other tables, a star, a missing timeout, VALUES, SHOW).
# A documentation guard reads the hygiene section of rust-backend/TESTING.md (privacy paragraph, Section 4
# wording, status of the controls, waiver record) and AGENTS.md / CLAUDE.md (the git restore --staged --worktree
# residual), proved on planted copies; the number of `ok:` lines written there must be the number printed here.
#
# Part 2 (needs a working Docker): the file is RUN with `psql -v ON_ERROR_STOP=1` against a DISPOSABLE Postgres
# (scripts/ci/start-postgres.sh) whose schema is the backend's own BUSINESS_SCHEMA_SQL, cut out of main.rs.
# Three customers' rows are planted (an own attachment, a foreign deactivated one, a foreign live one, a
# foreign one on an ended licence) and the counts and ids of the four sections are checked; a write attempted
# inside the same read-only session is refused; the planted data is unchanged afterwards.
#
# Environment (all optional):
#   PSQL_IMAGE    image that has `psql` and is allowed to run as a client   (default postgres:17-alpine)
#   PG_NETWORK    Docker network of the disposable Postgres and the client    (default vezha-ops-test-net;
#                 created here and removed at the end when it did not exist; an existing one is only used)
#   REQUIRE_DB=1  fail instead of skipping Part 2 when Docker is not usable
#
# The disposable Postgres is stopped (its --rm removes it) on every exit, and every temp file is removed.
# Exit 0 when every case behaves as expected.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
sql="$root/scripts/ops/detect-foreign-licence-attachments.sql"
tmp=$(mktemp -d)
pg_name="vezha195-pg-$$"
pg_started=0
net=${PG_NETWORK:-vezha-ops-test-net}
net_created=0

cleanup() {
  if [ "$pg_started" = 1 ]; then docker stop "$pg_name" >/dev/null 2>&1 || true; fi
  if [ "$net_created" = 1 ]; then docker network rm "$net" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
n_ok=0
pass() { echo "ok: $*"; n_ok=$((n_ok + 1)); }

# ---- Part 1: static read-only check -------------------------------------------------------------------

# upper-case a string (bash 3.2 has no ${var^^})
up() { printf '%s' "$1" | tr '[:lower:]' '[:upper:]'; }

# check_readonly FILE: prints the reason and returns 1 when FILE is not a read-only detection script.
# The accepted shape is exactly
#     BEGIN READ ONLY;  [SET LOCAL statement_timeout ...;]  SELECT ...; ...  ROLLBACK;
# plus `--` comment lines and whole-line `\echo` lines. It is an allowlist of statement shapes (the first
# statement, the last statement, and every one in between) with a denylist of keywords on top of it, so that
# a write hidden inside a SELECT (a data-modifying CTE, SELECT ... INTO, a side-effecting function) is also seen.
# It is NOT a SQL parser: Postgres's own BEGIN READ ONLY is the guard that holds, this is the early warning.
check_readonly() {
  local f=$1 nocomment bad body stmt u n i
  local -a stmts=()
  nocomment=$(sed -e '/^[[:space:]]*--/d' "$f")
  # psql meta-commands: ONLY a whole-line `\echo` is accepted. Any other backslash (\!, \copy, \set, \o, \i, \gexec,
  # \g, \c, ... also one after SQL on the same line, or a second one on an \echo line) is rejected.
  bad=$(printf '%s\n' "$nocomment" | grep -n '\\' | grep -v -E '^[0-9]+:[[:space:]]*\\echo([[:space:]][^\\]*)?$' | head -n 1 || true)
  [ -z "$bad" ] || { echo "a psql meta-command other than \\echo (or a backslash in SQL): $bad"; return 1; }
  body=$(printf '%s\n' "$nocomment" | { grep -v -E '^[[:space:]]*\\echo' || true; })
  # statements: whitespace collapsed, split on ';'
  while IFS= read -r stmt; do stmts+=("$stmt"); done < <(printf '%s\n' "$body" | tr -s '[:space:]' ' ' | tr ';' '\n' | sed -e 's/^ *//' -e 's/ *$//' -e '/^$/d')
  n=${#stmts[@]}
  [ "$n" -ge 2 ] || { echo "no statements"; return 1; }
  [ "$(up "${stmts[0]}")" = "BEGIN READ ONLY" ] \
    || { echo "does not open with BEGIN READ ONLY (opens with: ${stmts[0]})"; return 1; }
  [ "$(up "${stmts[n-1]}")" = "ROLLBACK" ] \
    || { echo "does not end with ROLLBACK (ends with: ${stmts[n-1]})"; return 1; }
  # between them: SELECT, or SET LOCAL statement_timeout (any other SET, SET LOCAL transaction_read_only = off
  # included, can lift the guard or outlive the transaction)
  for ((i = 1; i < n - 1; i++)); do
    stmt=${stmts[i]}
    u=$(up "$stmt")
    case "$u" in
      "SET LOCAL STATEMENT_TIMEOUT "*) ;;
      SET | "SET "*) echo "a SET other than SET LOCAL statement_timeout: $stmt"; return 1 ;;
      SELECT | "SELECT "*) ;;
      *) echo "statement starts with ${u%% *} (only SELECT and SET LOCAL statement_timeout are allowed between BEGIN READ ONLY and ROLLBACK)"; return 1 ;;
    esac
  done
  # no write / DDL / session / transaction-ending keyword anywhere, not even inside a SELECT (a data-modifying CTE,
  # SELECT ... INTO), and no pg_* or large-object function (pg_advisory_lock*, pg_sleep, pg_terminate_backend, ...):
  # this file needs none of them
  if printf '%s\n' "$body" | grep -n -i -w -E 'insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|call|do|vacuum|reindex|cluster|lock|merge|refresh|comment|commit|end|savepoint|prepare|execute|listen|notify|unlisten|set_config|nextval|setval|lo_[a-z0-9_]*|dblink[a-z0-9_]*|pg_[a-z0-9_]*|into|reset|discard|load|abort|declare|fetch|move|import|checkpoint|analyze|analyse' >"$tmp/hit"; then
    echo "write, session or side-effect keyword found: $(head -n 1 "$tmp/hit")"
    return 1
  fi
  # the statement timeout bounds the production load (the audit_log probe has no index): it must stay
  printf '%s\n' "${stmts[@]}" | grep -q -i -E '^SET LOCAL statement_timeout ' \
    || { echo "no SET LOCAL statement_timeout (it bounds the production load and must stay)"; return 1; }
  check_allowlist "$f" || return 1
  return 0
}

# ---- allow-list of tables and columns (TL review F3/F4) -------------------------------------------------
# The file may read ONLY the six tables and the columns below: the runbook's claim "no e-mail, password,
# secret, token or otp column is read" is tested here, not only stated. Every identifier of the SQL (whole-line
# comments, whole-line `\echo` and string literals removed) must be in the vocabulary, every alias-qualified
# column must be an allowed pair, every table after FROM / JOIN must be one of the six, and no `*` is allowed
# except count(*). Adding a column or a table is a deliberate edit of these lists, reviewed with the SQL.
allowed_tables='server_license_assignments licenses servers clusters audit_log app_users'
allowed_pairs=" $(printf '%s' '
  sla.id sla.server_id sla.license_id sla.activates_at sla.deactivated_at sla.created_at
  l.id l.customer_id l.level l.start_date l.end_date l.is_active l.paused_at l.deleted_at
  s.id s.name s.cluster_id c.id c.owner_id a.id a.action a.metadata a.created_at a.actor_id
  al.created_at al.actor_id u.id u.is_admin' | tr -s '[:space:]' ' ') "
allowed_words=" $allowed_tables $(printf '%s' '
  sla l s c a al u begin read only set local statement_timeout select count filter where and is not null as from
  join on lateral left order by limit true rollback current_date text
  id server_id license_id activates_at deactivated_at created_at customer_id level start_date end_date is_active
  paused_at deleted_at name cluster_id owner_id action metadata actor_id is_admin
  foreign_rows not_deactivated in_force_today attached_at actor_is_platform_admin assignment_id cluster_owner
  licence_customer' | tr -s '[:space:]' ' ') "

# check_allowlist FILE: prints the reason and returns 1 when FILE reads a table or column outside the allow-list.
check_allowlist() {
  local f=$1 stripped w t
  stripped=$({ grep -v -E '^[[:space:]]*(--|\\echo)' "$f" || true; } | sed -e "s/'[^']*'/''/g" -e 's/count(\*)/count()/g' | tr '[:upper:]' '[:lower:]')
  if printf '%s\n' "$stripped" | grep -q '\*'; then echo "a star (SELECT *, x.*) reads every column: not allowed, only count(*)"; return 1; fi
  for t in $(printf '%s\n' "$stripped" | grep -o -E '(from|join)[[:space:]]+[a-z_]+' | awk '{print $2}'); do
    [ "$t" = lateral ] && continue
    case " $allowed_tables " in *" $t "*) ;; *) echo "table '$t' is not in the allow-list of tables ($allowed_tables)"; return 1 ;; esac
  done
  for w in $(printf '%s\n' "$stripped" | grep -o -E '[a-z_]+\.[a-z_]+'); do
    case "$allowed_pairs" in *" $w "*) ;; *) echo "column '$w' is not in the allow-list of columns"; return 1 ;; esac
  done
  for w in $(printf '%s\n' "$stripped" | grep -o -E '[a-z_][a-z0-9_]*'); do
    case "$allowed_words" in *" $w "*) ;; *) echo "identifier '$w' is not in the allow-list (the tables and columns this file may read)"; return 1 ;; esac
  done
  return 0
}

# the committed file passes
reason=$(check_readonly "$sql") || fail "the committed SQL file is not read-only: $reason"
pass "static: $(basename "$sql") is read-only (BEGIN READ ONLY ... ROLLBACK, only SELECT inside)"

# it carries both variants of the ticket's query
grep -q 'WHERE l.customer_id <> c.owner_id;' "$sql" || fail "the plain ticket query (WHERE l.customer_id <> c.owner_id) is missing"
grep -q 'WHERE l.customer_id <> c.owner_id AND sla.deactivated_at IS NULL' "$sql" || fail "the deactivated_at IS NULL variant is missing"
pass "static: both variants of the ticket's query are present"

# the checker rejects planted write statements (a checker that cannot fail proves nothing)
# reject_planted NAME [EXPECTED-TEXT]: the file $tmp/NAME.sql must be rejected, and (when EXPECTED-TEXT is given) for
# that reason, so a case is not "rejected" by an unrelated rule
reject_planted() {
  if reason=$(check_readonly "$tmp/$1.sql"); then fail "checker accepted a planted file: $1"; fi
  case "$reason" in *"${2:-}"*) ;; *) fail "planted '$1' was rejected for another reason than '$2': $reason" ;; esac
  pass "static: planted '$1' is rejected ($reason)"
}
plant() { # plant NAME SED-EXPRESSION [EXPECTED-TEXT]
  sed -e "$2" "$sql" >"$tmp/$1.sql"
  reject_planted "$1" "${3:-}"
}
# a copy of the file with ONE extra line (verbatim, backslashes included) before the final ROLLBACK
plant_line_file() { # plant_line_file NAME LINE
  local l done=0
  while IFS= read -r l || [ -n "$l" ]; do
    if [ "$done" = 0 ] && [ "$l" = "ROLLBACK;" ]; then printf '%s\n' "$2"; done=1; fi
    printf '%s\n' "$l"
  done <"$sql" >"$tmp/$1.sql"
  [ "$done" = 1 ] || fail "plant_line_file: no final ROLLBACK; line in $sql"
}
plant_line() { # plant_line NAME LINE EXPECTED-TEXT
  plant_line_file "$1" "$2"
  reject_planted "$1" "$3"
}
plant update 's/^ROLLBACK;/UPDATE licenses SET is_active = FALSE;\nROLLBACK;/'
plant delete 's/^ROLLBACK;/DELETE FROM server_license_assignments;\nROLLBACK;/'
plant no-read-only 's/^BEGIN READ ONLY;/BEGIN;/'
plant commit 's/^ROLLBACK;/COMMIT;/'
plant create 's/^ROLLBACK;/CREATE TABLE t (i int);\nROLLBACK;/'
plant plain-set 's/SET LOCAL statement_timeout/SET statement_timeout/'
plant writable-cte 's/^FROM server_license_assignments sla$/FROM (WITH d AS (DELETE FROM licenses RETURNING 1) SELECT 1) x, server_license_assignments sla/'
# the guard-lifting and side-effect shapes a QA run found accepted (verified on Postgres 18: `BEGIN READ ONLY;
# SET LOCAL transaction_read_only = off; CREATE TABLE ...` succeeds as the first statements of the transaction)
plant_line set-local-read-only-off "SET LOCAL transaction_read_only = off;" "a SET other than SET LOCAL statement_timeout"
plant_line set-local-other "SET LOCAL search_path = pg_temp;" "a SET other than SET LOCAL statement_timeout"
plant_line set-session "SET SESSION default_transaction_read_only = off;" "a SET other than SET LOCAL statement_timeout"
plant_line set-session-characteristics "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE;" "a SET other than SET LOCAL statement_timeout"
plant_line set-config "SELECT set_config('transaction_read_only', 'off', true);" "keyword found"
plant_line select-into "SELECT * INTO tmp_leak FROM licenses;" "keyword found"
plant_line advisory-lock "SELECT pg_advisory_lock(1);" "keyword found"
plant_line advisory-xact-lock "SELECT pg_advisory_xact_lock(1);" "keyword found"
plant_line pg-sleep "SELECT pg_sleep(60);" "keyword found"
plant_line terminate "SELECT pg_terminate_backend(pg_backend_pid());" "keyword found"
plant_line copy "COPY licenses TO '/tmp/leak.csv';" "statement starts with COPY"
# psql meta-commands: only a whole-line \echo is accepted (these are client-side effects Postgres never sees)
plant_line meta-copy '\copy licenses to '"'"'/tmp/leak.csv'"'"'' "psql meta-command"
plant_line meta-shell '\! touch /tmp/leak' "psql meta-command"
plant_line meta-set '\set AUTOCOMMIT on' "psql meta-command"
plant_line meta-output '\o /tmp/leak.txt' "psql meta-command"
plant_line meta-include '\i /tmp/other.sql' "psql meta-command"
plant_line meta-gexec 'SELECT 1 \gexec' "psql meta-command"
plant_line echo-then-meta '\echo hi \! touch /tmp/leak' "psql meta-command"
# controls: a harmless extra SELECT and a harmless extra \echo are ACCEPTED, so the rejections above are caused by
# the planted text and not by the planting mechanism
for ok in 'SELECT 1;' '\echo == a harmless extra echo'; do
  plant_line_file control "$ok"
  reason=$(check_readonly "$tmp/control.sql") || fail "checker rejected a harmless control line '$ok': $reason"
done
pass "static: harmless extra SELECT and \\echo lines are accepted (controls)"

# the allow-list of tables and columns: each planted read of something the file must not read is rejected for that
# reason (a table, a column, a bare column, a star, a missing statement timeout), and the keyword-free non-SELECT
# shapes the denylist does not name are rejected by the statement-shape rule
plant_line al-password-column "SELECT u.password FROM app_users u;" "column 'u.password' is not in the allow-list"
plant_line al-bare-email "SELECT email FROM app_users;" "identifier 'email' is not in the allow-list"
plant_line al-secret-column "SELECT s.identity_secret FROM servers s;" "column 's.identity_secret' is not in the allow-list"
plant_line al-other-table "SELECT 1 FROM refresh_tokens;" "table 'refresh_tokens' is not in the allow-list"
plant_line al-otps-table "SELECT o.id FROM otps o;" "table 'otps' is not in the allow-list"
plant_line al-star "SELECT * FROM licenses;" "a star"
plant_line al-qualified-star "SELECT u.* FROM app_users u;" "a star"
plant 'al-email-in-section-5' 's/u.is_admin AS actor_is_platform_admin,/u.is_admin AS actor_is_platform_admin, u.email,/' "column 'u.email' is not in the allow-list"
plant al-no-timeout '/^SET LOCAL statement_timeout/d' "no SET LOCAL statement_timeout"
plant_line non-select-values "VALUES (1);" "statement starts with VALUES"
plant_line non-select-show "SHOW transaction_read_only;" "statement starts with SHOW"
reason=$(check_allowlist "$sql") || fail "the committed SQL file reads outside the allow-list: $reason"
pass "static: the committed file reads only the six allowed tables and their allowed columns"

# ---- the documentation guards (TL review F2, F3, F4, F5): what the runbook must say, tested on planted copies ----
tests_md="$root/rust-backend/TESTING.md"
doc="$tmp/hygiene-section.md"
sed -n '/^## VEZHA-28 \/ VEZHA-195 hygiene and runbook$/,/^## VEZHA-28 \/ VEZHA-195 QA (independent)$/p' "$tests_md" >"$doc"
[ "$(wc -l <"$doc")" -gt 20 ] || fail "could not cut the hygiene section out of rust-backend/TESTING.md"

# check_docs FILE: the runbook section must carry the privacy paragraph, the Section 4 wording, the status of the
# controls and the waiver record. Returns 1 with the reason when a phrase is missing or a retired claim is back.
check_docs() {
  local f=$1 p
  for p in 'Posting the result' 'SELECT-only role' 'replica' 'SHA-256' 'alias' 'server names' 'only the counts'; do
    grep -q -F -- "$p" "$f" || { echo "the privacy paragraph lacks '$p'"; return 1; }
  done
  for p in 'in force today by the dates and flags' 'over-report'; do
    grep -q -F -- "$p" "$f" || { echo "the Section 4 wording lacks '$p'"; return 1; }
  done
  if grep -q -F -- 'grant entitlement TODAY' "$f"; then echo "the retired claim 'grant entitlement TODAY' is back"; return 1; fi
  for p in 'Status of the controls' 'NOT in force until'; do
    grep -q -F -- "$p" "$f" || { echo "the status of the controls lacks '$p'"; return 1; }
  done
  for p in 'WAIVER-RECORD v1' '2027-02-23' 'git restore --staged --worktree'; do
    grep -q -F -- "$p" "$f" || { echo "the waiver record lacks '$p'"; return 1; }
  done
  return 0
}
reason=$(check_docs "$doc") || fail "rust-backend/TESTING.md hygiene section: $reason"
if grep -q -F -- 'grant entitlement TODAY' "$sql"; then fail "the SQL file still says 'grant entitlement TODAY' (Section 4 says: in force today)"; fi
for f in "$root/AGENTS.md" "$root/CLAUDE.md"; do
  grep -q -F -- 'git restore --staged --worktree' "$f" || fail "$(basename "$f") does not list git restore --staged --worktree among the guard residuals"
done
pass "docs: the runbook has the privacy paragraph, the Section 4 wording, the status of the controls and the waiver record; the pointer files list the guard residuals"
plant_doc() { # plant_doc NAME SED-EXPRESSION EXPECTED-TEXT
  sed -e "$2" "$doc" >"$tmp/$1.md"
  if reason=$(check_docs "$tmp/$1.md"); then fail "check_docs accepted a planted copy: $1"; fi
  case "$reason" in *"$3"*) ;; *) fail "planted doc '$1' was rejected for another reason than '$3': $reason" ;; esac
  pass "docs: planted '$1' is rejected ($reason)"
}
plant_doc doc-no-sha256 's/SHA-256/hash/g' "lacks 'SHA-256'"
plant_doc doc-no-select-only 's/SELECT-only role/read role/g' "lacks 'SELECT-only role'"
plant_doc doc-old-section-4 's/in force today by the dates and flags/grant entitlement TODAY/g' "lacks 'in force today by the dates and flags'"
plant_doc doc-in-force-claim 's/NOT in force until/in force/g' "lacks 'NOT in force until'"
plant_doc doc-no-waiver 's/WAIVER-RECORD v1/RECORD/g' "lacks 'WAIVER-RECORD v1'"
plant_doc doc-no-restore 's/git restore --staged --worktree/git restore/g' "lacks 'git restore --staged --worktree'"

# the documented count of ok: lines must equal the real one (checked at the end of Part 1 and of Part 2)
doc_counts=$(grep -o -E 'prints [0-9]+ `ok:` lines \([0-9]+ static, [0-9]+ database\)' "$doc" | head -n 1 | grep -o -E '[0-9]+' | tr '\n' ' ') || true
set -- $doc_counts
[ "$#" = 3 ] || fail "rust-backend/TESTING.md hygiene section does not say 'prints N \`ok:\` lines (S static, D database)'"
doc_total=$1 doc_static=$2 doc_db=$3
[ $((doc_static + doc_db)) = "$doc_total" ] || fail "the documented count is not consistent: $doc_total total but $doc_static static + $doc_db database"
n_static=$((n_ok + 1))   # this check itself is the last static one
[ "$n_static" = "$doc_static" ] || fail "rust-backend/TESTING.md says $doc_static static ok: lines, the self-test prints $n_static (update the count in the Self-test paragraph)"
pass "docs: the documented static count ($doc_static) is the real one"

# ---- Part 2: run it against a disposable Postgres ------------------------------------------------------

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

# psql through a client container on the same network; the SQL goes in on stdin (no mounts, so no host path
# conversion on Windows). -X: no psqlrc. ON_ERROR_STOP: the first error is the exit code.
psql_run() {
  docker run --rm -i --network "$net" --entrypoint psql "$psql_image" \
    -X -q -v ON_ERROR_STOP=1 -h "$pg_name" -U postgres -d postgres "$@"
}
# the same client with the SESSION default read-only, set the way that works: through the server option PGOPTIONS
# (psql --set default_transaction_read_only=on only sets a psql variable and does NOT reach the server)
psql_ro() {
  docker run --rm -i --network "$net" -e "PGOPTIONS=-c default_transaction_read_only=on" --entrypoint psql "$psql_image" \
    -X -q -v ON_ERROR_STOP=1 -h "$pg_name" -U postgres -d postgres "$@"
}
for _ in $(seq 1 60); do
  if echo 'select 1' | psql_run -At -f - >/dev/null 2>&1; then break; fi
  sleep 1
done
echo 'select 1' | psql_run -At -f - >/dev/null 2>&1 || fail "the disposable Postgres did not come up"

# the backend's own schema: the BUSINESS_SCHEMA_SQL raw string of main.rs
main_rs="$root/rust-backend/crates/vezha-backend/src/main.rs"
sed -n '/^const BUSINESS_SCHEMA_SQL: &str = r#"$/,/^"#;$/p' "$main_rs" | sed -e '1d' -e '$d' >"$tmp/schema.sql"
[ "$(wc -l <"$tmp/schema.sql")" -gt 100 ] || fail "could not cut BUSINESS_SCHEMA_SQL out of main.rs"
psql_run -f - <"$tmp/schema.sql" >"$tmp/schema.out" 2>&1 || { tail -n 20 "$tmp/schema.out" >&2; fail "BUSINESS_SCHEMA_SQL did not apply"; }
pass "db: BUSINESS_SCHEMA_SQL applied ($(wc -l <"$tmp/schema.sql") lines)"

# planted data: owner A (cluster CA, server SA1), customer B (licences), the attachments:
#   own        : A's licence on A's server                       -> not foreign
#   foreign_off: B's licence on SA1, deactivated yesterday       -> foreign, deactivated
#   foreign_on : B's licence on SA1, live                        -> foreign, live, in force
#   foreign_end: B's ended licence on SA1, not deactivated       -> foreign, live, NOT in force
cat >"$tmp/fixture.sql" <<'SQL'
INSERT INTO app_users (id, email, password, name) VALUES
  ('a0000000-0000-0000-0000-00000000000a', 'a@example.test', 'x', 'owner A'),
  ('b0000000-0000-0000-0000-00000000000b', 'b@example.test', 'x', 'customer B');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES
  ('c0000000-0000-0000-0000-0000000000ca', 'a0000000-0000-0000-0000-00000000000a', 'cluster A', 60);
INSERT INTO servers (id, cluster_id, name) VALUES
  ('51000000-0000-0000-0000-0000000000a1', 'c0000000-0000-0000-0000-0000000000ca', 'SA1');
INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id) VALUES
  ('10000000-0000-0000-0000-0000000000a1', 'a0000000-0000-0000-0000-00000000000a', 'Total', CURRENT_DATE - 30, 12, CURRENT_DATE + 300, 'a0000000-0000-0000-0000-00000000000a'),
  ('10000000-0000-0000-0000-0000000000b1', 'b0000000-0000-0000-0000-00000000000b', 'Total', CURRENT_DATE - 30, 12, CURRENT_DATE + 300, 'b0000000-0000-0000-0000-00000000000b'),
  ('10000000-0000-0000-0000-0000000000b2', 'b0000000-0000-0000-0000-00000000000b', 'Total', CURRENT_DATE - 30, 12, CURRENT_DATE + 300, 'b0000000-0000-0000-0000-00000000000b'),
  ('10000000-0000-0000-0000-0000000000b3', 'b0000000-0000-0000-0000-00000000000b', 'Total', CURRENT_DATE - 400, 12, CURRENT_DATE - 35, 'b0000000-0000-0000-0000-00000000000b');
INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at) VALUES
  ('a5000000-0000-0000-0000-000000000001', '51000000-0000-0000-0000-0000000000a1', '10000000-0000-0000-0000-0000000000a1', CURRENT_DATE - 30, NULL),
  ('a5000000-0000-0000-0000-000000000002', '51000000-0000-0000-0000-0000000000a1', '10000000-0000-0000-0000-0000000000b1', CURRENT_DATE - 30, CURRENT_DATE - 1),
  ('a5000000-0000-0000-0000-000000000003', '51000000-0000-0000-0000-0000000000a1', '10000000-0000-0000-0000-0000000000b2', CURRENT_DATE - 30, NULL),
  ('a5000000-0000-0000-0000-000000000004', '51000000-0000-0000-0000-0000000000a1', '10000000-0000-0000-0000-0000000000b3', CURRENT_DATE - 400, NULL);
INSERT INTO audit_log (cluster_id, actor_id, action, resource_type, resource_id, metadata) VALUES
  ('c0000000-0000-0000-0000-0000000000ca', 'a0000000-0000-0000-0000-00000000000a', 'LicenseAssign', 'Server', '51000000-0000-0000-0000-0000000000a1',
   jsonb_build_object('license_id', '10000000-0000-0000-0000-0000000000b2', 'assignment_id', 'a5000000-0000-0000-0000-000000000003'));
-- a SECOND audit row for the same assignment (a later one, by customer B): section 5 must still print the assignment ONCE,
-- with the earliest audit row (actor A)
INSERT INTO audit_log (cluster_id, actor_id, action, resource_type, resource_id, metadata, created_at) VALUES
  ('c0000000-0000-0000-0000-0000000000ca', 'b0000000-0000-0000-0000-00000000000b', 'LicenseAssign', 'Server', '51000000-0000-0000-0000-0000000000a1',
   jsonb_build_object('license_id', '10000000-0000-0000-0000-0000000000b2', 'assignment_id', 'a5000000-0000-0000-0000-000000000003'),
   NOW() + interval '1 hour');
SQL
psql_run -f - <"$tmp/fixture.sql" >/dev/null || fail "the fixture did not insert"

fp() {
  echo "select (select md5(string_agg(a::text, '|' order by a.id)) from server_license_assignments a) || (select md5(string_agg(l::text, '|' order by l.id)) from licenses l)" | psql_run -At -f -
}
before=$(fp)

# the production-style invocation: read-only session default + the file
psql_ro -A -t -F '|' -f - <"$sql" >"$tmp/out.txt" 2>"$tmp/err.txt" \
  || { cat "$tmp/err.txt" >&2; fail "the SQL file did not run (parse or execution error)"; }
pass "db: the SQL file parses and runs under psql -v ON_ERROR_STOP=1 with PGOPTIONS default_transaction_read_only=on"

# section 1: counts foreign|not_deactivated|in_force_today = 3|2|1   (own row excluded; one deactivated; one ended licence)
grep -q '^3|2|1$' "$tmp/out.txt" || { cat "$tmp/out.txt" >&2; fail "section 1 counts are not 3|2|1"; }
pass "db: section 1 counts: 3 foreign, 2 not deactivated, 1 in force today"
# section 2: three ids (…002, …003, …004), never the own row (…001)
for n in 2 3 4; do grep -q "^a5000000-0000-0000-0000-00000000000$n|" "$tmp/out.txt" || fail "foreign row $n is not reported"; done
if grep -q "^a5000000-0000-0000-0000-000000000001|" "$tmp/out.txt"; then fail "the own attachment is reported as foreign"; fi
# the row ids appear: 2 once (section 2), 3 and 4 twice (sections 2 and 3), 3 three times (also section 4)
c2=$(grep -c "^a5000000-0000-0000-0000-000000000002|" "$tmp/out.txt")
c3=$(grep -c "^a5000000-0000-0000-0000-000000000003|" "$tmp/out.txt")
c4=$(grep -c "^a5000000-0000-0000-0000-000000000004|" "$tmp/out.txt")
[ "$c2" = 1 ] && [ "$c3" = 3 ] && [ "$c4" = 2 ] || fail "section membership wrong (row2 x$c2, row3 x$c3, row4 x$c4; expected 1, 3, 2)"
pass "db: sections 2-4 hold exactly the expected rows (deactivated only in 2; live in 2 and 3; in force in 2, 3 and 4)"
# section 5: row 3 has its audit row (actor A, not a platform admin), row 4 has none (empty attached_at and actor); row 2 is deactivated and absent
grep -q "^[^|][^|]*|a0000000-0000-0000-0000-00000000000a|f|a5000000-0000-0000-0000-000000000003|a0000000-0000-0000-0000-00000000000a|b0000000-0000-0000-0000-00000000000b$" "$tmp/out.txt" || { cat "$tmp/out.txt" >&2; fail "section 5 row 3 (audited attach) is wrong"; }
grep -q "^|||a5000000-0000-0000-0000-000000000004|" "$tmp/out.txt" || fail "section 5 row 4 (no audit row) is wrong"
# row 3 has TWO audit rows (the fixture): section 5 prints it once, with the earliest one (actor A, not the later actor B)
s5=$(grep -c "|a5000000-0000-0000-0000-000000000003|a0000000-0000-0000-0000-00000000000a|b0000000-0000-0000-0000-00000000000b$" "$tmp/out.txt" || true)
[ "$s5" = 1 ] || { cat "$tmp/out.txt" >&2; fail "section 5 prints the assignment with two audit rows $s5 times (expected once)"; }
if grep -q "^[^|][^|]*|b0000000-0000-0000-0000-00000000000b|" "$tmp/out.txt"; then fail "section 5 shows the later audit row (actor B) instead of the earliest"; fi
if grep -q "|a5000000-0000-0000-0000-000000000002|" "$tmp/out.txt"; then fail "section 5 lists a deactivated row"; fi
pass "db: section 5 names the actor of the audited attach and leaves the unaudited one empty"

# a write inside the same read-only session is refused by Postgres, and nothing changed
if echo "UPDATE licenses SET is_active = FALSE" | psql_ro -f - >/dev/null 2>"$tmp/ro.err"; then
  fail "a write succeeded in a read-only session"
fi
grep -qi 'read-only transaction' "$tmp/ro.err" || { cat "$tmp/ro.err" >&2; fail "the refused write did not name the read-only transaction"; }
[ "$(fp)" = "$before" ] || fail "planted data changed"
pass "db: a write in the read-only session is refused; planted data unchanged"

# the empty case: no foreign rows -> section 1 prints 0|0|0 and the file still runs
echo "DELETE FROM server_license_assignments WHERE license_id <> '10000000-0000-0000-0000-0000000000a1'" | psql_run -f - >/dev/null
psql_ro -A -t -F '|' -f - <"$sql" >"$tmp/out0.txt" || fail "the SQL file failed on a clean database"
grep -q '^0|0|0$' "$tmp/out0.txt" || { cat "$tmp/out0.txt" >&2; fail "the clean-database count is not 0|0|0"; }
pass "db: a clean database reports 0|0|0"

# the documented total (static + database) is the real one
[ "$n_ok" = "$doc_total" ] || fail "rust-backend/TESTING.md says $doc_total ok: lines in all, the self-test printed $n_ok (update the count in the Self-test paragraph)"
echo "counts: $n_ok ok: lines ($doc_static static, $((n_ok - doc_static)) database), as documented"

echo "PASS"
