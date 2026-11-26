-- VEZHA-204 (R1): READ-ONLY detection of secret-SHAPED command text in the TerminalCommand audit rows.
-- audit_log rows with action = 'TerminalCommand' hold the typed line in metadata.command. Before VEZHA-205
-- (slices 1-2) a line typed at an echo-off prompt (sudo, ssh, su, passwd, read -s) was stored like any other
-- line, and a secret typed inline (export X=<token>, curl -H 'Authorization: Bearer ...', mysql -pPW, ...) is
-- stored today too. The runbook (order of operations, rotation, redaction, backups) is the section
-- "VEZHA-204 terminal audit secrets" of rust-backend/TESTING.md.
--
-- Run it against the BUSINESS database, ideally on a replica or a restored backup, with a SELECT-only role,
-- with psql 13 or newer (the file refuses an older client and a run without ON_ERROR_STOP):
--     PGOPTIONS='-c default_transaction_read_only=on' \
--       psql "$BUSINESS_DB" -X -v ON_ERROR_STOP=1 -A -F '|' -f scripts/ops/detect-terminal-audit-secrets.sql | tee detect.out
-- Optional variables (all validated): -v since=YYYY-MM-DD (UTC, inclusive) and -v until=YYYY-MM-DD (UTC, exclusive) limit
-- every section to a window of created_at (it uses the index on created_at: a large table is read in windows);
-- -v classes=a,b limits section 2 to some pattern classes (default all; key_body_line is a window class, see below).
-- Two read-only guards apply: PGOPTIONS (the session default, it reaches the SERVER; the psql form
-- `--set default_transaction_read_only=on` does NOT) and the BEGIN READ ONLY below (it does not depend on how
-- psql is invoked). The file holds nothing but BEGIN READ ONLY / SET LOCAL statement_timeout / SELECT /
-- ROLLBACK (scripts/ops/test-terminal-audit-secrets.sh checks that). No agent runs it on production data: the
-- OWNER does, and records the COUNTS on VEZHA-204. On a hot standby a long run can be cancelled by a recovery
-- conflict ("canceling statement due to conflict with recovery"): re-run it in windows, or on a restored backup.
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
-- this tool does not redact those rows. The rotation rule of the runbook covers them. Also not found: a secret of
-- 5 characters or fewer (an assignment needs 6+, a flag value is matched as typed), a secret split across the rows
-- of one pasted multi-line text (one audit row per line) or across the cut of a line over 4096 characters (it is
-- stored as several rows), and any shape no class models.
--
-- key_body_line (a WINDOW class, not a regex): a line of 40+ base64 characters with no space typed within 10 minutes after
-- a `BEGIN ... PRIVATE KEY` row of the SAME cluster and user is the body of a pasted private key (one audit row per
-- pasted line). It is heuristic (a long single-token line right after a key header is nearly always a key line).
--
-- The CLASSIFY block below (the pattern table and the CTEs that read the rows) is the SAME text as in
-- scripts/ops/redact-terminal-audit-secrets.sql (the self-test compares them byte for byte): what is detected here is
-- exactly what the redaction tool would change. The table has at most 32 classes: Postgres caches 32 compiled regular
-- expressions per session and a larger table would recompile them for every row.
-- GATE-BEGIN
\set psql_ok false
SELECT (:VERSION_NUM >= 130000) AS psql_ok \gset
\if :psql_ok
\else
  \echo 'REFUSED: psql 13 or newer is required (this client is older)'
  \set ON_ERROR_STOP on
  SELECT ('REFUSED: psql older than 13')::int;
\endif
\set eos_ok false
\if :{?ON_ERROR_STOP}
  SELECT (lower(:'ON_ERROR_STOP') IN ('1', 'on', 'true', 't', 'yes', 'y')) AS eos_ok \gset
\endif
\if :eos_ok
\else
  \echo 'REFUSED: run psql with -v ON_ERROR_STOP=1 (without it an error does not stop the script)'
  \set ON_ERROR_STOP on
  SELECT ('REFUSED: ON_ERROR_STOP is not set')::int;
\endif
\if :{?since}
\else
  \set since -infinity
\endif
\if :{?until}
\else
  \set until infinity
\endif
\if :{?classes}
\else
  \set classes all
\endif
SELECT (:'since' ~ '^(-infinity|[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01]))$') AS since_ok,
       (:'until' ~ '^(infinity|[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01]))$') AS until_ok \gset
\if :since_ok
\else
  \echo 'REFUSED: since must be a date YYYY-MM-DD (UTC, inclusive) or unset'
  SELECT ('REFUSED: since must be a date')::int;
\endif
\if :until_ok
\else
  \echo 'REFUSED: until must be a date YYYY-MM-DD (UTC, exclusive) or unset'
  SELECT ('REFUSED: until must be a date')::int;
\endif
-- GATE-END

BEGIN READ ONLY;
SET LOCAL statement_timeout = '5min';

\echo '== 1. TerminalCommand rows per day (UTC): all, without text, already carrying the VEZHA-205 marker (anywhere in the line), clusters, users (ALL = the whole window)'
SELECT COALESCE(t.day::text, 'ALL') AS day_utc,
       count(*) AS terminal_rows,
       count(*) FILTER (WHERE t.cmd IS NULL) AS rows_without_text,
       count(*) FILTER (WHERE t.cmd LIKE '%[input not recorded:%') AS marker_rows,
       count(DISTINCT t.cluster_id) AS clusters,
       count(DISTINCT t.actor_id) AS users
FROM (SELECT (a.created_at AT TIME ZONE 'UTC')::date AS day, a.cluster_id, a.actor_id,
             CASE WHEN jsonb_typeof(a.metadata->'command') = 'string' THEN a.metadata->>'command' END AS cmd
      FROM audit_log a
      WHERE a.action = 'TerminalCommand'
        AND a.created_at >= (:'since'::date)::timestamp AT TIME ZONE 'UTC'
        AND a.created_at < (:'until'::date)::timestamp AT TIME ZONE 'UTC') t
GROUP BY ROLLUP (t.day)
ORDER BY t.day NULLS LAST;

\echo '== 2. secret-shaped rows per pattern class and day (UTC): class ANY = DISTINCT rows matched by at least one class; ALL = every day; a row can match several classes'
-- CLASSIFY-BEGIN
-- (hint = lowercase LIKE patterns, one of which must be in lower(command) for the class to be able to match: a cheap test that
-- spares the regular expression on the rows that cannot match; the regular expression decides)
WITH pat(cls, re, hint) AS (VALUES
-- PATTERN-TABLE-BEGIN
  ('secret_assignment', '(?i)(^|[^[:alnum:]_/])(?![[:alnum:]_]*_(file|dir|path)=)([[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential)[[:alnum:]_]*|([[:alnum:]]+_)*pass(_[[:alnum:]]+)*)=(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]))[^[:space:]$=][^[:space:]]{5,}', ARRAY['%secret%', '%pass%', '%pwd%', '%apikey%', '%api_key%', '%token%', '%accesskey%', '%access_key%', '%privatekey%', '%private_key%', '%credential%']),
  ('spaced_assignment', '(?i)(^|[[:space:];&|(])((export|declare|typeset|readonly|local|env)[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*([[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential)[[:alnum:]_]*|([[:alnum:]]+_)*pass(_[[:alnum:]]+)*)([[:space:]]+=[[:space:]]*|[[:space:]]*=[[:space:]]+)|(set|setenv)[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*([[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential)[[:alnum:]_]*|([[:alnum:]]+_)*pass(_[[:alnum:]]+)*)[[:space:]]+)(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]))[^[:space:]$=-][^[:space:]=]{5,}', ARRAY['%secret%', '%pass%', '%pwd%', '%apikey%', '%api_key%', '%token%', '%accesskey%', '%access_key%', '%privatekey%', '%private_key%', '%credential%']),
  ('export_long_value', '(?i)(^|[[:space:];&|(])export[[:space:]]+[A-Za-z_][A-Za-z0-9_]*=(?![0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}([[:space:]]|$))(?![0-9a-f]{32,}([[:space:]]|$))[A-Za-z0-9][A-Za-z0-9+_=-]{31,}([[:space:]]|$)', ARRAY['%export%']),
  ('json_secret', '(?i)"[[:alnum:]_.-]*(password|passwd|pwd|passphrase|secret|token|api_?key|access_?key|private_?key|credential)[[:alnum:]_.-]*[^[:alnum:]_ :"]?"[[:space:]]*:[[:space:]]*[^[:alnum:]_ :,"]?"(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]))[^[:space:]"]{6,}', ARRAY['%secret%', '%pass%', '%pwd%', '%apikey%', '%api_key%', '%token%', '%accesskey%', '%access_key%', '%privatekey%', '%private_key%', '%credential%']),
  ('auth_header', '(?i)((proxy-)?authorization[[:space:]]*:[[:space:]]*(bearer|basic|token|apikey)[[:space:]]+[A-Za-z0-9._~+/=-]{12,}|(x-api-key|x-auth-token|x-access-token|private-token)[[:space:]]*:[[:space:]]*[A-Za-z0-9._~+/=-]{12,})', ARRAY['%authorization%', '%x-api-key%', '%x-auth-token%', '%x-access-token%', '%private-token%']),
  ('mysql_password', '(^|[[:space:];&|(])(mysql|mysqldump|mysqladmin|mysqlpump|mariadb|mariadb-dump)[[:space:]]([^|;&]*[[:space:]])?-p[^[:space:]$-][^[:space:]]*', ARRAY['%mysql%', '%mariadb%']),
  ('url_credentials', '[A-Za-z][A-Za-z0-9+.-]*://[^[:space:]/:@]*:[^[:space:]/@$]+@', ARRAY['%://%']),
  ('sshpass', '(^|[[:space:];&|(])sshpass[[:space:]]+-p[[:space:]]*[^[:space:]$-][^[:space:]]*', ARRAY['%sshpass%']),
  ('password_flag', '(?i)--(password|passwd|pass|passphrase|token|secret|client-secret|api-key|apikey|access-token|auth-token)([[:space:]]+|=)(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]))[^[:space:]$-][^[:space:]]*', ARRAY['%--%']),
  ('basic_auth_flag', '(^|[[:space:];&|(])(curl|wget|http|https)[[:space:]]([^|;&]*[[:space:]])?(-u|--user)[[:space:]]*[^[:space:]:]+:[^[:space:]$][^[:space:]]*', ARRAY['%curl%', '%wget%', '%http%']),
  ('login_password_flag', '(^|[[:space:];&|(])(docker|podman|nerdctl|buildah|az|oc|helm|cf)[[:space:]]+([[:alnum:]-]+[[:space:]]+)?login[[:space:]]([^|;&]*[[:space:]])?(-p|--password)[[:space:]]+(?!<)[^[:space:]$<-][^[:space:]]*', ARRAY['%login%']),
  ('redis_password', '(^|[[:space:];&|(])redis-cli[[:space:]]([^|;&]*[[:space:]])?(-a|--pass)[[:space:]]+(?!<)[^[:space:]$<-][^[:space:]]*', ARRAY['%redis-cli%']),
  ('htpasswd_batch', '(^|[[:space:];&|(])htpasswd[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*-[[:alpha:]]*b[[:alpha:]]*[[:space:]]+([^[:space:]]+[[:space:]]+)?[^[:space:]]+[[:space:]]+(?!<)[^[:space:]$<-][^[:space:]]*', ARRAY['%htpasswd%']),
  ('openssl_password', '(^|[[:space:];&|(])openssl[[:space:]]([^|;&]*[[:space:]])?(-k[[:space:]]+[^[:space:]$<-]|-pass(in|out)?[[:space:]]+"?pass:[^[:space:]$"])', ARRAY['%openssl%']),
  ('aws_configure_set', '(?i)(^|[[:space:];&|(])aws[[:space:]]+configure[[:space:]]+set[[:space:]]+([^|;&]*[[:space:]])?[[:alnum:]_.]*(secret|session_token|access_key)[[:alnum:]_.]*[[:space:]]+[^[:space:]$<-][^[:space:]]{5,}', ARRAY['%aws%']),
  ('sqlcmd_password', '(^|[[:space:];&|(])(sqlcmd|bcp|osql)[[:space:]]([^|;&]*[[:space:]])?-P[[:space:]]*(?!<)[^[:space:]$<-][^[:space:]]*', ARRAY['%sqlcmd%', '%bcp%', '%osql%']),
  ('vault_login', '(^|[[:space:];&|(])vault[[:space:]]+login[[:space:]]+(-[[:alnum:]-]+[[:space:]]+)*[^[:space:]$<=-][^[:space:]=]{7,}([[:space:]]|$)', ARRAY['%vault%']),
  ('sql_password', '(?i)(alter|create)[[:space:]]+(user|role)[[:space:]]+[^;]*(password|identified[[:space:]]+by)[[:space:]]+(with[[:space:]]+|by[[:space:]]+)?[^[:alnum:][:space:]]?(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]))[^[:space:]"]{6,}', ARRAY['%alter%', '%create%']),
  ('smb_password', '(^|[[:space:];&|(])(smbclient|rpcclient|smbget|smbmap)[[:space:]]([^|;&]*[[:space:]])?(-U|--user)[[:space:]=]*[^[:space:]%]+%[^[:space:]$<]', ARRAY['%smbclient%', '%rpcclient%', '%smbget%', '%smbmap%']),
  ('netrc_password', '(?i)((^|[^[:alnum:]_])machine[[:space:]]+[^[:space:]]+[[:space:]]+login[[:space:]]+[^[:space:]]+[[:space:]]+password[[:space:]]+(?!<)[^[:space:]$<-]|^[[:space:]]*password[[:space:]]+(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]))[^[:space:]$<-][^[:space:]]{5,}[[:space:]]*$)', ARRAY['%machine%', '%password%']),
  ('ssh_keygen_passphrase', '(^|[[:space:];&|(])ssh-keygen[[:space:]]([^|;&]*[[:space:]])?-[NP][[:space:]]*"?[^[:space:]"$<-][^[:space:]]{4,}', ARRAY['%ssh-keygen%']),
  ('token_shape', '(^|[^[:alnum:]_])(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{16,}|sk-[A-Za-z0-9_-]{32,}|eyJ[A-Za-z0-9_-]{10,}[.]eyJ[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,})', ARRAY['%akia%', '%asia%', '%ghp_%', '%gho_%', '%ghu_%', '%ghs_%', '%ghr_%', '%github_pat_%', '%glpat-%', '%xox%', '%aiza%', '%sk_live_%', '%sk-%', '%eyj%']),
  ('private_key', '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----', ARRAY['%private key%']),
  ('piped_password', '(^|[[:space:];&(])(echo|printf)[[:space:]]+(?!(-[[:alpha:]]+[[:space:]]+)*["]?[$])[^;&]+[|][[:space:]]*(su|sudo[[:space:]]+-[[:alnum:]]*S|chpasswd|passwd|kinit|(docker|podman)[[:space:]]+login|openssl[[:space:]]+passwd)([[:space:]]|$)', ARRAY['%|%'])
-- PATTERN-TABLE-END
), sel AS (
  SELECT p.cls, p.re, p.hint FROM pat p
  WHERE :'classes' = 'all' OR p.cls = ANY (string_to_array(:'classes', ','))
), cl AS (
  SELECT s.cls FROM sel s
  UNION ALL
  SELECT 'key_body_line' WHERE :'classes' = 'all' OR 'key_body_line' = ANY (string_to_array(:'classes', ','))
), t AS (
  SELECT a.id, (a.created_at AT TIME ZONE 'UTC')::date AS day, a.created_at, a.cluster_id, a.actor_id,
         a.metadata->>'command' AS cmd, lower(a.metadata->>'command') AS lc, length(a.metadata->>'command') AS len
  FROM audit_log a
  WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string'
    AND a.created_at >= (:'since'::date)::timestamp AT TIME ZONE 'UTC'
    AND a.created_at < (:'until'::date)::timestamp AT TIME ZONE 'UTC'
), hdr AS (
  SELECT t.cluster_id, t.actor_id, t.created_at FROM t JOIN pat p ON p.cls = 'private_key'
  AND CASE WHEN t.lc LIKE ANY (p.hint) THEN t.cmd ~ p.re ELSE false END
), m AS (
  SELECT t.id, t.day, t.cluster_id, t.actor_id, s.cls FROM t JOIN sel s ON CASE WHEN t.lc LIKE ANY (s.hint) THEN t.cmd ~ s.re ELSE false END
  UNION ALL
  SELECT t.id, t.day, t.cluster_id, t.actor_id, 'key_body_line' FROM t
  WHERE EXISTS (SELECT 1 FROM cl WHERE cl.cls = 'key_body_line')
    AND CASE WHEN t.len >= 40 AND t.lc NOT LIKE '% %' THEN t.cmd ~ '^[A-Za-z0-9+/]{40,}={0,2}$' ELSE false END
    AND EXISTS (SELECT 1 FROM hdr h WHERE h.cluster_id = t.cluster_id AND h.actor_id = t.actor_id
                AND t.created_at >= h.created_at AND t.created_at <= h.created_at + interval '10 minutes')
)
-- CLASSIFY-END
SELECT COALESCE(m.cls, 'ANY') AS class,
       COALESCE(m.day::text, 'ALL') AS day_utc,
       count(DISTINCT m.id) AS rows_matched,
       count(DISTINCT m.cluster_id) AS clusters,
       count(DISTINCT m.actor_id) AS users
FROM m
GROUP BY GROUPING SETS ((m.cls, m.day), (m.cls), (m.day), ())
ORDER BY 1, 2;

\echo '== 3. REPORT ONLY, the blind spot: single-token lines of 8 to 64 characters with a letter and a digit, per day (UTC): an UPPER BOUND of passwords typed at a prompt, NOT a finding and NOT redacted by the tool'
SELECT COALESCE(t.day::text, 'ALL') AS day_utc,
       count(*) AS single_token_candidates,
       count(DISTINCT t.cluster_id) AS clusters,
       count(DISTINCT t.actor_id) AS users
FROM (SELECT (a.created_at AT TIME ZONE 'UTC')::date AS day, a.cluster_id, a.actor_id, a.metadata->>'command' AS cmd
      FROM audit_log a
      WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string'
        AND a.created_at >= (:'since'::date)::timestamp AT TIME ZONE 'UTC'
        AND a.created_at < (:'until'::date)::timestamp AT TIME ZONE 'UTC') t
WHERE t.cmd ~ '^[^[:space:]]{8,64}$' AND t.cmd ~ '[0-9]' AND t.cmd ~ '[A-Za-z]' AND t.cmd !~ '^[./~-]'
GROUP BY ROLLUP (t.day)
ORDER BY t.day NULLS LAST;

ROLLBACK;
