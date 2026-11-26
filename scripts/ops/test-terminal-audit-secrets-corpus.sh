#!/usr/bin/env bash
# Detection-quality measurement for the pattern table of scripts/ops/detect-terminal-audit-secrets.sql and
# scripts/ops/redact-terminal-audit-secrets.sql (VEZHA-204, independent QA; pinned again by the QA-fix batch).
#
#   test-terminal-audit-secrets-corpus.sh
#
# Loads two corpora as TerminalCommand rows of a DISPOSABLE Postgres (the backend's own BUSINESS_SCHEMA_SQL):
#   * scripts/ops/corpus-terminal-audit-secrets.txt        the QA corpus: 150 realistic command lines, 60 that carry a secret VALUE (P),
#                                                          90 that do not (N, 8 of them deliberate false-positive traps)
#   * scripts/ops/corpus-terminal-audit-secrets-extra.txt  the QA-fix regression rows (ids X*): one secret row per added class and its
#                                                          traps (P / N), and secrets that are undetectable BY DESIGN (U: 5 characters
#                                                          or fewer, a bare word typed at a prompt)
# Every secret is an obviously fake CANARY / FAKE value. Then the script checks that
#   * the per-row classification (the pattern table evaluated row by row here, plus the key_body_line window rule) equals what
#     the detection file counts (section 2, per class and ANY) and what the redaction dry run counts: the three agree;
#   * the apply changes exactly the rows the detection flags, only in the `command` value, and nothing else;
#   * the measured confusion matrix is the PINNED one: the false negatives and false positives are EXACTLY the lists below, the
#     U rows stay unmatched, and recall >= 90% and precision >= 95% on the 60 QA secret rows (a floor, in addition to the exact
#     lists). A change of the table that moves a row in or out makes this fail on purpose: read the printed table, then update
#     the pinned values in the same commit.
# NOTE for the reader: the pinned numbers are measured on corpora the patterns were fitted to (the QA corpus was the brief of the
# QA-fix batch): they show that no known shape regressed, not the recall on production lines. It prints the per-class table.
# Docker is required (as for test-terminal-audit-secrets.sh).
#
# Environment: DETECT_SQL / REDACT_SQL (check mutated copies: the planted-failure runner), PSQL_IMAGE (default postgres:17-alpine), PG_NETWORK (default vezha-ops-test-net, created and removed here
# when absent), PG_NAME (the disposable Postgres container name).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
detect_sql=${DETECT_SQL:-$root/scripts/ops/detect-terminal-audit-secrets.sql}
redact_sql=${REDACT_SQL:-$root/scripts/ops/redact-terminal-audit-secrets.sql}
corpus="$root/scripts/ops/corpus-terminal-audit-secrets.txt"
corpus_x="$root/scripts/ops/corpus-terminal-audit-secrets-extra.txt"
# the pinned result (update together with the table; before the QA-fix batch: tp 47 of 60, fn 13, fp 8)
EXPECTED_TP=60        # QA corpus: secret rows matched (of 60)
EXPECTED_FN=""        # QA corpus: secret rows NOT matched
EXPECTED_FP=""        # QA corpus: benign rows matched
EXPECTED_X_TP=34      # extra corpus: secret rows matched (of 34)
EXPECTED_X_FN=""
EXPECTED_X_FP=""
EXPECTED_U_MATCHED="" # undetectable-by-design rows that a class matched (must stay empty)
MIN_RECALL=90         # percent, QA corpus
MIN_PRECISION=95      # percent, QA corpus (matched benign rows count against it)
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

# the pattern table as VALUES rows, the corpora in COPY text format (tab separated; the files use @@@ as the separator)
awk '/^-- PATTERN-TABLE-BEGIN/ { on = 1; next } /^-- PATTERN-TABLE-END/ { on = 0 } on' "$detect_sql" >"$tmp/pat_values.txt"
{
  cat <<'SQL'
INSERT INTO app_users (id, email, password, name) VALUES ('a2040000-0000-0000-0000-00000000000a', 'canary-owner@example.test', 'x', 'owner');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('c2040000-0000-0000-0000-0000000000ca', 'a2040000-0000-0000-0000-00000000000a', 'cluster', 60);
CREATE TABLE corpus (id text PRIMARY KEY, label text, tag text, cmd text);
COPY corpus (id, label, tag, cmd) FROM STDIN;
SQL
  { grep -v '^#' "$corpus"; grep -v '^#' "$corpus_x"; } | sed -e 's/@@@/\t/g'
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
  echo ") v(cls, re, hint);"
} >"$tmp/load.sql"
psql_run -f - <"$tmp/load.sql" >/dev/null || fail "the corpus did not load"
n_corpus=$(( $(grep -v -c '^#' "$corpus") + $(grep -v -c '^#' "$corpus_x") ))
[ "$(echo 'select count(*) from audit_log' | psql_run -At -f -)" = "$n_corpus" ] || fail "the corpora did not load completely ($n_corpus lines)"
[ "$(grep -v '^#' "$corpus" | wc -l)" = 150 ] || fail "the QA corpus is not 150 lines"

# the per-row classification (the regular expressions alone: the hint column is not used here, so a wrong hint shows as a difference
# with the detection file below) and the key_body_line window rule, and the confusion matrices
cat >"$tmp/analyze.sql" <<'SQL'
CREATE TEMP TABLE m0 AS SELECT c.id, p.cls FROM corpus c JOIN pat p ON c.cmd ~ p.re;
CREATE TEMP TABLE hdr AS
  SELECT a.cluster_id, a.actor_id, a.created_at FROM corpus c JOIN audit_log a ON a.id = md5(c.id)::uuid JOIN pat p ON p.cls = 'private_key' AND c.cmd ~ p.re;
CREATE TEMP TABLE m1 AS
  SELECT c.id, 'key_body_line'::text AS cls FROM corpus c JOIN audit_log a ON a.id = md5(c.id)::uuid
  WHERE c.cmd ~ '^[A-Za-z0-9+/]{40,}={0,2}$'
    AND EXISTS (SELECT 1 FROM hdr h WHERE h.cluster_id = a.cluster_id AND h.actor_id = a.actor_id AND a.created_at >= h.created_at AND a.created_at <= h.created_at + interval '10 minutes');
CREATE TEMP TABLE m AS
SELECT c.id, c.label, c.id ~ '^X' AS extra, coalesce(array_agg(x.cls ORDER BY x.cls) FILTER (WHERE x.cls IS NOT NULL), '{}') AS cls
FROM corpus c LEFT JOIN (SELECT * FROM m0 UNION ALL SELECT * FROM m1) x ON x.id = c.id GROUP BY c.id, c.label;
SELECT 'tp=' || count(*) FILTER (WHERE label = 'P' AND cls <> '{}') FROM m WHERE NOT extra;
SELECT 'fn=' || coalesce(string_agg(id, ' ' ORDER BY id), '') FROM m WHERE NOT extra AND label = 'P' AND cls = '{}';
SELECT 'fp=' || coalesce(string_agg(id, ' ' ORDER BY id), '') FROM m WHERE NOT extra AND label = 'N' AND cls <> '{}';
SELECT 'xtp=' || count(*) FILTER (WHERE label = 'P' AND cls <> '{}') FROM m WHERE extra;
SELECT 'xfn=' || coalesce(string_agg(id, ' ' ORDER BY id), '') FROM m WHERE extra AND label = 'P' AND cls = '{}';
SELECT 'xfp=' || coalesce(string_agg(id, ' ' ORDER BY id), '') FROM m WHERE extra AND label = 'N' AND cls <> '{}';
SELECT 'um=' || coalesce(string_agg(id, ' ' ORDER BY id), '') FROM m WHERE label = 'U' AND cls <> '{}';
SELECT 'any=' || count(*) FROM m WHERE cls <> '{}';
SELECT 'recall=' || round(100.0 * count(*) FILTER (WHERE label = 'P' AND cls <> '{}') / count(*) FILTER (WHERE label = 'P'), 1) FROM m WHERE NOT extra;
SELECT 'precision=' || round(100.0 * count(*) FILTER (WHERE label = 'P' AND cls <> '{}') / count(*) FILTER (WHERE cls <> '{}'), 1) FROM m WHERE NOT extra;
SELECT 'class ' || k.cls || ' matched=' || count(*) FILTER (WHERE k.cls = ANY (m.cls)) || ' tp=' || count(*) FILTER (WHERE k.cls = ANY (m.cls) AND m.label = 'P')
       || ' fp=' || count(*) FILTER (WHERE k.cls = ANY (m.cls) AND m.label IN ('N', 'U'))
       || ' precision=' || CASE WHEN count(*) FILTER (WHERE k.cls = ANY (m.cls)) = 0 THEN 'n/a' ELSE round(100.0 * count(*) FILTER (WHERE k.cls = ANY (m.cls) AND m.label = 'P') / count(*) FILTER (WHERE k.cls = ANY (m.cls)))::text || '%' END
FROM (SELECT cls FROM pat UNION ALL SELECT 'key_body_line') k CROSS JOIN m GROUP BY k.cls ORDER BY k.cls;
SQL
psql_run -A -t -f - <"$tmp/analyze.sql" >"$tmp/an.out"
cat "$tmp/an.out"
get() { sed -n "s/^$1=//p" "$tmp/an.out"; }
got_tp=$(get tp); got_fn=$(get fn); got_fp=$(get fp); got_xtp=$(get xtp); got_xfn=$(get xfn); got_xfp=$(get xfp); got_um=$(get um); got_any=$(get any)
[ "$got_tp" = "$EXPECTED_TP" ] || fail "QA corpus true positives: $got_tp, expected $EXPECTED_TP"
[ "$got_fn" = "$EXPECTED_FN" ] || fail "QA corpus false negatives changed: '$got_fn' (pinned '$EXPECTED_FN')"
[ "$got_fp" = "$EXPECTED_FP" ] || fail "QA corpus false positives changed: '$got_fp' (pinned '$EXPECTED_FP')"
[ "$got_xtp" = "$EXPECTED_X_TP" ] || fail "extra corpus true positives: $got_xtp, expected $EXPECTED_X_TP"
[ "$got_xfn" = "$EXPECTED_X_FN" ] || fail "extra corpus false negatives changed: '$got_xfn' (pinned '$EXPECTED_X_FN')"
[ "$got_xfp" = "$EXPECTED_X_FP" ] || fail "extra corpus false positives changed: '$got_xfp' (pinned '$EXPECTED_X_FP')"
[ "$got_um" = "$EXPECTED_U_MATCHED" ] || fail "an undetectable-by-design row is now matched: '$got_um' (pinned '$EXPECTED_U_MATCHED')"
recall=$(get recall); precision=$(get precision)
awk -v r="$recall" -v p="$precision" -v mr="$MIN_RECALL" -v mp="$MIN_PRECISION" 'BEGIN { exit !(r >= mr && p >= mp) }' || fail "recall $recall% / precision $precision% on the QA corpus are below the floors ($MIN_RECALL% / $MIN_PRECISION%)"
echo "ok: the confusion matrix is the pinned one (QA corpus: tp $got_tp of 60, recall $recall%, precision $precision%, fn '$got_fn', fp '$got_fp'; extra corpus: tp $got_xtp of 34; undetectable-by-design rows matched: none)"

# the detection and the redaction dry run count the same rows as the per-row classification (this also proves the hint column sound on the corpora)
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
echo "ok: per-row classification, detection (section 2) and redaction dry run agree: $got_any rows, every class (key_body_line included)"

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
