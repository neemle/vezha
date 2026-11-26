-- VEZHA-204 (R1): READ-ONLY detection of secret-SHAPED command text in the TerminalCommand audit rows.
-- audit_log rows with action = 'TerminalCommand' hold the typed line in metadata.command. Before VEZHA-205
-- (slices 1-2) a line typed at an echo-off prompt (sudo, ssh, su, passwd, read -s) was stored like any other
-- line, and a secret typed inline (export X=<token>, curl -H 'Authorization: Bearer ...', mysql -pPW, ...) is
-- stored today too. The runbook (order of operations, rotation, redaction, backups) is the section
-- "VEZHA-204 terminal audit secrets" of rust-backend/TESTING.md.
--
-- Run it against the BUSINESS database, ideally on a replica or a restored backup, with a SELECT-only role:
--     PGOPTIONS='-c default_transaction_read_only=on' \
--       psql "$BUSINESS_DB" -X -v ON_ERROR_STOP=1 -A -F '|' -f scripts/ops/detect-terminal-audit-secrets.sql
-- Two read-only guards apply: PGOPTIONS (the session default, it reaches the SERVER; the psql form
-- `--set default_transaction_read_only=on` does NOT) and the BEGIN READ ONLY below (it does not depend on how
-- psql is invoked). The file holds nothing but BEGIN READ ONLY / SET LOCAL statement_timeout / SELECT /
-- ROLLBACK (scripts/ops/test-terminal-audit-secrets.sh checks that). No agent runs it on production data: the
-- OWNER does, and records the COUNTS on VEZHA-204.
--
-- PRIVACY: the output is COUNTS only: per day (UTC) and per pattern class, the number of rows, of distinct
-- clusters and of distinct users. It never prints the command text, a row id, an actor id, an e-mail address,
-- an IP address or a metadata key other than `command` (which is read, never printed): the self-test plants
-- obviously fake secrets and asserts that none of their bytes reaches the output, and a static allow-list keeps
-- `command` inside predicates. A count of 1 on a day still points at one person: treat the output as
-- operator-only anyway and post only the totals (the runbook says how).
--
-- WHAT THIS CANNOT FIND (documented, not fixable in SQL): a secret typed at a password prompt is just a line
-- (`hunter2`) with no shape. 'A short single-token line directly after a row whose command ends in a password
-- prompt' is NOT detectable: the prompt text is terminal OUTPUT, which is never stored, and a row has no link
-- to the previous row but its time. Section 3 therefore reports an UPPER BOUND of such lines (single-token
-- lines of 8 to 64 characters with a letter and a digit): it is a size of the blind spot, not a finding, and
-- this tool does not redact those rows. The rotation rule of the runbook covers them.
--
-- The pattern table below is the SAME table as in scripts/ops/redact-terminal-audit-secrets.sql (the self-test
-- compares them byte for byte): what is detected here is exactly what the redaction tool would change.
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5min';

\echo '== 1. TerminalCommand rows per day (UTC): all, without text, already carrying the VEZHA-205 marker, clusters, users (ALL = the whole table)'
SELECT COALESCE(t.day::text, 'ALL') AS day_utc,
       count(*) AS terminal_rows,
       count(*) FILTER (WHERE t.cmd IS NULL) AS rows_without_text,
       count(*) FILTER (WHERE t.cmd LIKE '[input not recorded:%') AS marker_rows,
       count(DISTINCT t.cluster_id) AS clusters,
       count(DISTINCT t.actor_id) AS users
FROM (SELECT (a.created_at AT TIME ZONE 'UTC')::date AS day, a.cluster_id, a.actor_id,
             CASE WHEN jsonb_typeof(a.metadata->'command') = 'string' THEN a.metadata->>'command' END AS cmd
      FROM audit_log a
      WHERE a.action = 'TerminalCommand') t
GROUP BY ROLLUP (t.day)
ORDER BY t.day NULLS LAST;

\echo '== 2. secret-shaped rows per pattern class and day (UTC): class ANY = DISTINCT rows matched by at least one class; ALL = every day; a row can match several classes'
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
), t AS (
  SELECT a.id, (a.created_at AT TIME ZONE 'UTC')::date AS day, a.cluster_id, a.actor_id, a.metadata->>'command' AS cmd
  FROM audit_log a
  WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string'
)
SELECT COALESCE(p.cls, 'ANY') AS class,
       COALESCE(t.day::text, 'ALL') AS day_utc,
       count(DISTINCT t.id) AS rows_matched,
       count(DISTINCT t.cluster_id) AS clusters,
       count(DISTINCT t.actor_id) AS users
FROM t
JOIN pat p ON t.cmd ~ p.re
GROUP BY GROUPING SETS ((p.cls, t.day), (p.cls), (t.day), ())
ORDER BY 1, 2;

\echo '== 3. REPORT ONLY, the blind spot: single-token lines of 8 to 64 characters with a letter and a digit, per day (UTC): an UPPER BOUND of passwords typed at a prompt, NOT a finding and NOT redacted by the tool'
SELECT COALESCE(t.day::text, 'ALL') AS day_utc,
       count(*) AS single_token_candidates,
       count(DISTINCT t.cluster_id) AS clusters,
       count(DISTINCT t.actor_id) AS users
FROM (SELECT (a.created_at AT TIME ZONE 'UTC')::date AS day, a.cluster_id, a.actor_id, a.metadata->>'command' AS cmd
      FROM audit_log a
      WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string') t
WHERE t.cmd ~ '^[^[:space:]]{8,64}$' AND t.cmd ~ '[0-9]' AND t.cmd ~ '[A-Za-z]' AND t.cmd !~ '^[./~-]'
GROUP BY ROLLUP (t.day)
ORDER BY t.day NULLS LAST;

ROLLBACK;
