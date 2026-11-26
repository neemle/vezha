#!/usr/bin/env bash
# Detection-quality measurement for the pattern table of scripts/ops/detect-terminal-audit-secrets.sql and
# scripts/ops/redact-terminal-audit-secrets.sql (VEZHA-204, independent QA).
#
#   test-terminal-audit-secrets-corpus.sh
#
# Loads scripts/ops/corpus-terminal-audit-secrets.txt (150 realistic command lines: 60 that carry a secret VALUE, 90 that do
# not, 8 of those 90 are deliberate false-positive traps; every secret is an obviously fake CANARY / FAKE value) as
# TerminalCommand rows of a DISPOSABLE Postgres (the backend's own BUSINESS_SCHEMA_SQL), then checks that
#   * the per-row classification (the pattern table evaluated row by row here) equals what the detection file counts
#     (section 2, per class and ANY) and what the redaction dry run counts: the three agree;
#   * the apply changes exactly the rows the detection flags, only in the `command` value, and nothing else;
#   * the measured confusion matrix is the documented one: the false negatives (shapes the table does not model) and the
#     false positives (the traps) are EXACTLY the lists EXPECTED_FN / EXPECTED_FP below. A change of the pattern table that
#     moves a row in or out makes this fail on purpose: read the printed table, then update the two lists (and the numbers
#     in the report) in the same commit.
# It prints the per-class precision / recall table. Docker is required (as for test-terminal-audit-secrets.sh).
#
# Environment: PSQL_IMAGE (default postgres:17-alpine), PG_NETWORK (default vezha-ops-test-net, created and removed here
# when absent), PG_NAME (the disposable Postgres container name).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
detect_sql="$root/scripts/ops/detect-terminal-audit-secrets.sql"
redact_sql="$root/scripts/ops/redact-terminal-audit-secrets.sql"
corpus="$root/scripts/ops/corpus-terminal-audit-secrets.txt"
# the measured result on the table of the reviewed commit (update both lists together with the table)
EXPECTED_FN="P16 P17 P22 P25 P28 P29 P30 P41 P42 P46 P50 P59 P60"
EXPECTED_FP="N30 N38 N40 N41 N43 N44 N47 N51"
EXPECTED_TP=47
tmp=$(mktemp -d)
pg_name=${PG_NAME:-vezha204-corpus-pg-$$}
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

command -v docker >/dev/null 2>&1 || fail "docker is not installed"
docker info >/dev/null 2>&1 || fail "the Docker daemon is not reachable"
psql_image=${PSQL_IMAGE:-postgres:17-alpine}
if ! docker network inspect "$net" >/dev/null 2>&1; then docker network create "$net" >/dev/null; net_created=1; fi
PG_NETWORK=$net PG_CONTAINER=$pg_name bash "$root/scripts/ci/start-postgres.sh" >"$tmp/url" 2>"$tmp/start.log" || { cat "$tmp/start.log" >&2; fail "start-postgres.sh failed"; }
pg_started=1
psql_run() { docker run --rm -i --network "$net" --entrypoint psql "$psql_image" -X -q -v ON_ERROR_STOP=1 -h "$pg_name" -U postgres -d postgres "$@"; }
for _ in $(seq 1 60); do echo 'select 1' | psql_run -At -f - >/dev/null 2>&1 && break; sleep 1; done
echo 'select 1' | psql_run -At -f - >/dev/null 2>&1 || fail "the disposable Postgres did not come up"

sed -n '/^const BUSINESS_SCHEMA_SQL: &str = r#"$/,/^"#;$/p' "$root/rust-backend/crates/vezha-backend/src/main.rs" | sed -e '1d' -e '$d' >"$tmp/schema.sql"
[ "$(wc -l <"$tmp/schema.sql")" -gt 100 ] || fail "could not cut BUSINESS_SCHEMA_SQL out of main.rs"
psql_run -f - <"$tmp/schema.sql" >/dev/null 2>&1 || fail "BUSINESS_SCHEMA_SQL did not apply"

# the pattern table as VALUES rows, the corpus in COPY text format (tab separated; the file uses @@@ as the separator)
awk '/^-- PATTERN-TABLE-BEGIN/ { on = 1; next } /^-- PATTERN-TABLE-END/ { on = 0 } on' "$detect_sql" >"$tmp/pat_values.txt"
{
  cat <<'SQL'
INSERT INTO app_users (id, email, password, name) VALUES ('a2040000-0000-0000-0000-00000000000a', 'canary-owner@example.test', 'x', 'owner');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('c2040000-0000-0000-0000-0000000000ca', 'a2040000-0000-0000-0000-00000000000a', 'cluster', 60);
CREATE TABLE corpus (id text PRIMARY KEY, label text, tag text, cmd text);
COPY corpus (id, label, tag, cmd) FROM STDIN;
SQL
  grep -v '^#' "$corpus" | sed -e 's/@@@/\t/g'
  printf '%s\n' '\.'
  cat <<'SQL'
INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip, created_at)
SELECT md5(c.id)::uuid, 'c2040000-0000-0000-0000-0000000000ca', 'a2040000-0000-0000-0000-00000000000a', 'TerminalCommand', 'Server', NULL,
       jsonb_build_object('command', c.cmd, 'user_email', 'canary-user@example.test'), '192.0.2.7',
       '2026-11-20 10:00:00+00'::timestamptz + (row_number() OVER (ORDER BY c.id)) * interval '1 minute'
FROM corpus c;
CREATE TABLE audit_before AS SELECT * FROM audit_log;
CREATE TABLE pat AS SELECT * FROM (VALUES
SQL
  cat "$tmp/pat_values.txt"
  echo ") v(cls, re);"
} >"$tmp/load.sql"
psql_run -f - <"$tmp/load.sql" >/dev/null || fail "the corpus did not load"
[ "$(echo 'select count(*) from audit_log' | psql_run -At -f -)" = 150 ] || fail "the corpus is not 150 lines"

# the per-row classification and the confusion matrix
cat >"$tmp/analyze.sql" <<'SQL'
CREATE TEMP TABLE m AS
SELECT c.id, c.label, coalesce(array_agg(p.cls ORDER BY p.cls) FILTER (WHERE p.cls IS NOT NULL), '{}') AS cls
FROM corpus c LEFT JOIN pat p ON c.cmd ~ p.re GROUP BY c.id, c.label;
SELECT 'tp=' || count(*) FILTER (WHERE label = 'P' AND cls <> '{}') FROM m;
SELECT 'fn=' || coalesce(string_agg(id, ' ' ORDER BY id), '') FROM m WHERE label = 'P' AND cls = '{}';
SELECT 'fp=' || coalesce(string_agg(id, ' ' ORDER BY id), '') FROM m WHERE label = 'N' AND cls <> '{}';
SELECT 'any=' || count(*) FROM m WHERE cls <> '{}';
SELECT 'class ' || p.cls || ' matched=' || count(*) FILTER (WHERE p.cls = ANY (m.cls)) || ' tp=' || count(*) FILTER (WHERE p.cls = ANY (m.cls) AND m.label = 'P')
       || ' fp=' || count(*) FILTER (WHERE p.cls = ANY (m.cls) AND m.label = 'N')
       || ' precision=' || CASE WHEN count(*) FILTER (WHERE p.cls = ANY (m.cls)) = 0 THEN 'n/a' ELSE round(100.0 * count(*) FILTER (WHERE p.cls = ANY (m.cls) AND m.label = 'P') / count(*) FILTER (WHERE p.cls = ANY (m.cls)))::text || '%' END
FROM pat p CROSS JOIN m GROUP BY p.cls ORDER BY p.cls;
SQL
psql_run -A -t -f - <"$tmp/analyze.sql" >"$tmp/an.out"
cat "$tmp/an.out"
got_tp=$(sed -n 's/^tp=//p' "$tmp/an.out"); got_fn=$(sed -n 's/^fn=//p' "$tmp/an.out"); got_fp=$(sed -n 's/^fp=//p' "$tmp/an.out"); got_any=$(sed -n 's/^any=//p' "$tmp/an.out")
[ "$got_tp" = "$EXPECTED_TP" ] || fail "true positives: $got_tp, expected $EXPECTED_TP"
[ "$got_fn" = "$EXPECTED_FN" ] || fail "false negatives changed: '$got_fn' (expected '$EXPECTED_FN')"
[ "$got_fp" = "$EXPECTED_FP" ] || fail "false positives changed: '$got_fp' (expected '$EXPECTED_FP')"
echo "ok: the confusion matrix is the documented one (tp $got_tp of 60 secret lines, fn: $got_fn; fp: $got_fp)"

# the detection and the redaction dry run count the same rows as the per-row classification
docker run --rm -i --network "$net" -e "PGOPTIONS=-c default_transaction_read_only=on" --entrypoint psql "$psql_image" -X -q -v ON_ERROR_STOP=1 -h "$pg_name" -U postgres -d postgres -A -t -F '|' -f - <"$detect_sql" >"$tmp/det.out"
psql_run -A -t -F '|' -f - <"$redact_sql" >"$tmp/dry.out"
[ "$(grep -c '^ANY|ALL|' "$tmp/det.out")" = 1 ] || fail "no ANY|ALL row in the detection output"
det_any=$(sed -n 's/^ANY|ALL|\([0-9]*\)|.*/\1/p' "$tmp/det.out")
dry_any=$(sed -n 's/^rows_that_would_change| *//p' "$tmp/dry.out")
[ "$det_any" = "$got_any" ] && [ "$dry_any" = "$got_any" ] || fail "counts differ: per-row $got_any, detection $det_any, dry run $dry_any"
for cls in $(sed -n 's/^class \([a-z_]*\) matched=.*/\1/p' "$tmp/an.out"); do
  want=$(sed -n "s/^class $cls matched=\([0-9]*\) .*/\1/p" "$tmp/an.out")
  d=$(sed -n "s/^$cls|ALL|\([0-9]*\)|.*/\1/p" "$tmp/det.out"); [ -n "$d" ] || d=0
  r=$(sed -n "s/^$cls  *\([0-9][0-9]*\)\$/\1/p" "$tmp/dry.out")
  [ "$d" = "$want" ] && [ "$r" = "$want" ] || fail "class $cls: per-row $want, detection '$d', dry run '$r'"
done
echo "ok: per-row classification, detection (section 2) and redaction dry run agree: $got_any rows, every class"

# apply: exactly the flagged rows change, only in the command value
psql_run -A -t -F '|' -v apply=1 -v expected_rows="$got_any" -f - <"$redact_sql" >"$tmp/apply.out" || fail "the apply failed"
cat >"$tmp/post.sql" <<'SQL'
SELECT count(*) FILTER (WHERE a::text <> b::text) || ' ' ||
       count(*) FILTER (WHERE a.metadata->>'command' = '[redacted: secret-shaped]') || ' ' ||
       count(*) FILTER (WHERE (a.metadata - 'command') <> (b.metadata - 'command') OR a.cluster_id <> b.cluster_id OR a.actor_id <> b.actor_id
                         OR a.action <> b.action OR a.created_at <> b.created_at OR a.ip IS DISTINCT FROM b.ip)
FROM audit_log a JOIN audit_before b USING (id);
SELECT count(*) FROM audit_log a JOIN pat p ON (a.metadata->>'command') ~ p.re;
SQL
post=$(psql_run -A -t -f - <"$tmp/post.sql" | tr '\n' ' ')
[ "$post" = "$got_any $got_any 0 0 " ] || fail "after the apply: changed / marker / other-columns-changed / leftover matches = '$post', expected '$got_any $got_any 0 0'"
echo "ok: the apply changed exactly the $got_any flagged rows, only in the command value; nothing matches afterwards"
echo "PASS"
