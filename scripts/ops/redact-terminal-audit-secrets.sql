-- VEZHA-204 (R2): REDACTION of secret-SHAPED command text in the TerminalCommand audit rows.
-- DRY-RUN BY DEFAULT: with no variable given it only COUNTS (per pattern class, and the rows that WOULD change) in a
-- BEGIN READ ONLY transaction and changes nothing. It is run by the OWNER with psql, after the runbook's steps
-- (detect, rotate the credentials FIRST, back up): the section "VEZHA-204 terminal audit secrets" of
-- rust-backend/TESTING.md. NO agent runs it on production data; the agents only run it on a disposable database
-- (scripts/ops/test-terminal-audit-secrets.sh).
--
--   dry run (the default, read-only):
--     psql "$BUSINESS_DB" -X -v ON_ERROR_STOP=1 -A -F '|' -f scripts/ops/redact-terminal-audit-secrets.sql
--   apply (OWNER ONLY; expected_rows is the number the dry run printed as rows_that_would_change):
--     psql "$BUSINESS_DB" -X -v ON_ERROR_STOP=1 -A -F '|' -v apply=1 -v expected_rows=<N> \
--          -f scripts/ops/redact-terminal-audit-secrets.sql
--
-- Variables (all optional, all validated):
--   apply          0 (default) = dry run, 1 = apply. Anything else is refused.
--   expected_rows  the row count the operator reviewed in the dry run. REQUIRED for apply (default -1 never matches):
--                  the UPDATE runs in a REPEATABLE READ transaction and counts the rows it changed; when that number is
--                  not expected_rows the script stops with an error and the transaction is ROLLED BACK (nothing is kept).
--   max_rows       the largest set one run may change (default 10000, ONE run = ONE batch in ONE transaction): a wrong
--                  pattern cannot mass-edit evidence. Raise it on purpose, or narrow `classes`.
--   classes        `all` (default) or a comma list of the class names of the pattern table (an unknown name is refused):
--                  the operator can leave out a class the dry run shows as too noisy.
--
-- WHAT IT CHANGES, exactly: for each audit_log row with action = 'TerminalCommand' whose metadata.command is a string
-- that one of the selected pattern classes matches, the VALUE of the `command` key becomes the marker
-- '[redacted: secret-shaped]'. Every other key of metadata (user_email, input_mode, redacted, len_class, ...), every
-- other column (id, cluster, actor, resource, ip, created_at) and every row of any other action stay as they are. It is
-- idempotent: the marker matches no pattern, so a second run changes 0 rows. It never prints the command text, a row
-- id, an actor id or an e-mail address: only counts.
--
-- TWO TIMEOUTS bound it: statement_timeout (the table is scanned: audit_log has no index on action) and lock_timeout (a
-- row lock held by something else ends the run instead of queueing behind it).
--
-- AUDIT OF THE EDIT: audit_log.action is a free TEXT column and no existing action means "evidence was redacted": this tool
-- writes NO audit_log row and adds NO new action value. The edit is visible in each row (the marker) and in the
-- RECORD block printed at the end; the OPERATOR records that block (counts, time, role, the SHA-256 of this file, the
-- commit id) on VEZHA-204 (the runbook says how). audit_log is NOT immutable by schema: it has no trigger, rule,
-- hash chain or privilege restriction (the retention worker of VEZHA-206 even DELETEs from it), so the UPDATE below is
-- permitted by the schema as it is.
--
-- The pattern table is the SAME table as in scripts/ops/detect-terminal-audit-secrets.sql (the self-test compares them byte
-- for byte): what the detection counts is exactly what this tool changes. The file holds no pg_* / lo_* call, no
-- DDL, no INSERT/DELETE; the only UPDATE is the one below (scripts/ops/test-terminal-audit-secrets.sh checks that).
\if :{?apply}
\else
  \set apply 0
\endif
\if :{?expected_rows}
\else
  \set expected_rows -1
\endif
\if :{?max_rows}
\else
  \set max_rows 10000
\endif
\if :{?classes}
\else
  \set classes all
\endif
\set changed 0

SELECT (:'apply' IN ('0', '1')) AS apply_ok,
       (:'expected_rows' ~ '^(-1|[0-9]{1,15})$') AS expected_ok,
       (:'max_rows' ~ '^[0-9]{1,15}$') AS max_ok,
       (:'apply' = '1') AS do_apply \gset
\if :apply_ok
\else
  \echo 'REFUSED: apply must be 0 (dry run, the default) or 1'
  SELECT ('REFUSED: apply must be 0 or 1')::int;
\endif
\if :expected_ok
\else
  \echo 'REFUSED: expected_rows must be a whole number (or unset)'
  SELECT ('REFUSED: expected_rows must be a whole number')::int;
\endif
\if :max_ok
\else
  \echo 'REFUSED: max_rows must be a whole number'
  SELECT ('REFUSED: max_rows must be a whole number')::int;
\endif

\if :do_apply
  \echo '== MODE: APPLY (REPEATABLE READ transaction, committed only when every guard holds)'
  BEGIN ISOLATION LEVEL REPEATABLE READ;
\else
  \echo '== MODE: DRY RUN (BEGIN READ ONLY: nothing is changed; apply=1 and expected_rows=N make it an apply)'
  BEGIN READ ONLY;
\endif
SET LOCAL statement_timeout = '10min';
SET LOCAL lock_timeout = '10s';

\echo '== 1. what the selected pattern classes match (a row can match several classes; rows_that_would_change counts each row ONCE)'
WITH pat(cls, re) AS (VALUES
-- PATTERN-TABLE-BEGIN
  ('secret_assignment', '(?i)(^|[^[:alnum:]_])[[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential)[[:alnum:]_]*=[^[:space:]$=][^[:space:]]{5,}'),
  ('export_long_value', '(?i)(^|[[:space:];&|(])export[[:space:]]+[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9][A-Za-z0-9+_=-]{31,}([[:space:]]|$)'),
  ('auth_header', '(?i)((proxy-)?authorization[[:space:]]*:[[:space:]]*(bearer|basic|token|apikey)[[:space:]]+[A-Za-z0-9._~+/=-]{12,}|(x-api-key|x-auth-token|x-access-token|private-token)[[:space:]]*:[[:space:]]*[A-Za-z0-9._~+/=-]{12,})'),
  ('mysql_password', '(^|[[:space:];&|(])(mysql|mysqldump|mysqladmin|mysqlpump|mariadb|mariadb-dump)[[:space:]]([^|;&]*[[:space:]])?-p[^[:space:]$-][^[:space:]]*'),
  ('url_credentials', '[A-Za-z][A-Za-z0-9+.-]*://[^[:space:]/:@]+:[^[:space:]/@$]+@'),
  ('sshpass', '(^|[[:space:];&|(])sshpass[[:space:]]+-p[[:space:]]*[^[:space:]$-][^[:space:]]*'),
  ('password_flag', '(?i)--(password|passwd|pass|passphrase|token|secret|client-secret|api-key|apikey|access-token|auth-token)([[:space:]]+|=)[^[:space:]$-][^[:space:]]*'),
  ('basic_auth_flag', '(^|[[:space:];&|(])(curl|wget|http|https)[[:space:]]([^|;&]*[[:space:]])?(-u|--user)[[:space:]]*[^[:space:]:]+:[^[:space:]$][^[:space:]]*'),
  ('token_shape', '(^|[^[:alnum:]_])(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{16,}|eyJ[A-Za-z0-9_-]{10,}[.]eyJ[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,})'),
  ('private_key', '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----'),
  ('piped_password', '(^|[[:space:];&(])(echo|printf)[[:space:]]+[^|]+[|][[:space:]]*(su|sudo[[:space:]]+-[[:alnum:]]*S|chpasswd|passwd|kinit|docker[[:space:]]+login|openssl[[:space:]]+passwd)([[:space:]]|$)')
-- PATTERN-TABLE-END
), sel AS (
  SELECT p.cls, p.re FROM pat p
  WHERE :'classes' = 'all' OR p.cls = ANY (string_to_array(:'classes', ','))
), t AS (
  SELECT a.id, a.metadata->>'command' AS cmd
  FROM audit_log a
  WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string'
), per AS (
  SELECT s.cls, count(DISTINCT t.id) AS n
  FROM sel s
  LEFT JOIN t ON t.cmd ~ s.re
  GROUP BY s.cls
)
SELECT (SELECT count(DISTINCT t.id) FROM t JOIN sel s ON t.cmd ~ s.re) AS would_change,
       (SELECT count(*) FROM unnest(string_to_array(:'classes', ',')) c(x)
         WHERE :'classes' <> 'all' AND c.x NOT IN (SELECT p.cls FROM pat p)) AS unknown_classes,
       (SELECT string_agg(rpad(per.cls, 22) || per.n::text, chr(10) ORDER BY per.cls) FROM per) AS report \gset
\echo :report
\echo 'rows_that_would_change|' :would_change

SELECT (:'unknown_classes'::bigint = 0) AS classes_ok,
       (:'expected_rows'::bigint = :'would_change'::bigint) AS guard_ok,
       (:'would_change'::bigint <= :'max_rows'::bigint) AS cap_ok \gset
\if :classes_ok
\else
  \echo 'REFUSED: classes names a class that is not in the pattern table'
  SELECT ('REFUSED: unknown class in classes')::int;
\endif

\if :do_apply
  \if :cap_ok
  \else
    \echo 'REFUSED: the rows to change exceed max_rows (a wrong pattern must not mass-edit evidence): ROLLBACK'
    SELECT ('REFUSED: would_change exceeds max_rows')::int;
  \endif
  \if :guard_ok
  \else
    \echo 'REFUSED: expected_rows is not the number the dry run reports: ROLLBACK, nothing changed'
    SELECT ('REFUSED: expected_rows does not equal the rows that would change')::int;
  \endif
  \echo '== 2. applying: the command value of exactly those rows becomes the marker'
  WITH pat(cls, re) AS (VALUES
-- PATTERN-TABLE-BEGIN
  ('secret_assignment', '(?i)(^|[^[:alnum:]_])[[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential)[[:alnum:]_]*=[^[:space:]$=][^[:space:]]{5,}'),
  ('export_long_value', '(?i)(^|[[:space:];&|(])export[[:space:]]+[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9][A-Za-z0-9+_=-]{31,}([[:space:]]|$)'),
  ('auth_header', '(?i)((proxy-)?authorization[[:space:]]*:[[:space:]]*(bearer|basic|token|apikey)[[:space:]]+[A-Za-z0-9._~+/=-]{12,}|(x-api-key|x-auth-token|x-access-token|private-token)[[:space:]]*:[[:space:]]*[A-Za-z0-9._~+/=-]{12,})'),
  ('mysql_password', '(^|[[:space:];&|(])(mysql|mysqldump|mysqladmin|mysqlpump|mariadb|mariadb-dump)[[:space:]]([^|;&]*[[:space:]])?-p[^[:space:]$-][^[:space:]]*'),
  ('url_credentials', '[A-Za-z][A-Za-z0-9+.-]*://[^[:space:]/:@]+:[^[:space:]/@$]+@'),
  ('sshpass', '(^|[[:space:];&|(])sshpass[[:space:]]+-p[[:space:]]*[^[:space:]$-][^[:space:]]*'),
  ('password_flag', '(?i)--(password|passwd|pass|passphrase|token|secret|client-secret|api-key|apikey|access-token|auth-token)([[:space:]]+|=)[^[:space:]$-][^[:space:]]*'),
  ('basic_auth_flag', '(^|[[:space:];&|(])(curl|wget|http|https)[[:space:]]([^|;&]*[[:space:]])?(-u|--user)[[:space:]]*[^[:space:]:]+:[^[:space:]$][^[:space:]]*'),
  ('token_shape', '(^|[^[:alnum:]_])(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{16,}|eyJ[A-Za-z0-9_-]{10,}[.]eyJ[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,})'),
  ('private_key', '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----'),
  ('piped_password', '(^|[[:space:];&(])(echo|printf)[[:space:]]+[^|]+[|][[:space:]]*(su|sudo[[:space:]]+-[[:alnum:]]*S|chpasswd|passwd|kinit|docker[[:space:]]+login|openssl[[:space:]]+passwd)([[:space:]]|$)')
-- PATTERN-TABLE-END
  ), sel AS (
    SELECT p.cls, p.re FROM pat p
    WHERE :'classes' = 'all' OR p.cls = ANY (string_to_array(:'classes', ','))
  ), hit AS (
    SELECT DISTINCT a.id
    FROM audit_log a
    JOIN sel s ON (a.metadata->>'command') ~ s.re
    WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string'
  ), upd AS (
    UPDATE audit_log a
    SET metadata = jsonb_set(a.metadata, '{command}', to_jsonb('[redacted: secret-shaped]'::text), false)
    FROM hit
    WHERE a.id = hit.id AND a.action = 'TerminalCommand'
    RETURNING a.id
  )
  SELECT count(*) AS changed FROM upd \gset
  SELECT (:'changed'::bigint = :'expected_rows'::bigint) AS post_ok \gset
  \if :post_ok
  \else
    \echo 'REFUSED: the UPDATE changed a number of rows other than expected_rows: ROLLBACK'
    SELECT ('REFUSED: changed rows differ from expected_rows')::int;
  \endif
  COMMIT;
  \echo '== APPLIED: committed'
\else
  ROLLBACK;
  \echo '== DRY RUN: rolled back, nothing was changed'
\endif

\echo '== RECORD (counts only: log it on VEZHA-204 together with the commit id and the SHA-256 of this file; no audit_log row is written by this tool)'
SELECT now() AS at_utc, session_user AS operator_role,
       CASE WHEN :'apply' = '1' THEN 'APPLIED' ELSE 'DRY RUN' END AS mode,
       :'classes' AS classes, :'would_change'::bigint AS rows_that_would_change,
       CASE WHEN :'apply' = '1' THEN :'changed' ELSE '0' END AS rows_changed;
