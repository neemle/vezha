-- VEZHA-204 (R2): REDACTION of secret-SHAPED command text in the TerminalCommand audit rows.
-- DRY-RUN BY DEFAULT: with no variable given it only COUNTS (per pattern class, and the rows that WOULD change) in a
-- BEGIN READ ONLY transaction and changes nothing. It is run by the OWNER with psql 13 or newer, after the runbook's steps
-- (detect, rotate the credentials FIRST, back up): the section "VEZHA-204 terminal audit secrets" of
-- rust-backend/TESTING.md. NO agent runs it on production data; the agents only run it on a disposable database
-- (scripts/ops/test-terminal-audit-secrets.sh).
--
--   dry run (the default, read-only):
--     psql "$BUSINESS_DB" -X -v ON_ERROR_STOP=1 -A -F '|' -f scripts/ops/redact-terminal-audit-secrets.sql | tee dry.out
--   apply (OWNER ONLY; expected_rows is the number the dry run printed as rows_that_would_change):
--     psql "$BUSINESS_DB" -X -v ON_ERROR_STOP=1 -A -F '|' -v apply=1 -v expected_rows=<N> \
--          -f scripts/ops/redact-terminal-audit-secrets.sql | tee apply.out
--
-- The tool REFUSES (prints a line that starts with REFUSED, runs nothing else and ends with a non-zero exit status, 3) when
-- psql is older than 13, when ON_ERROR_STOP is not set to a true value (without it psql goes on after an error and the
-- output could otherwise say APPLIED when nothing was applied), or when a variable below is invalid. The last line of a
-- run that was not refused is the RECORD block, and its `outcome` column is DRY-RUN or APPLIED: the truth, never a
-- guess. A run that prints no RECORD block did not finish: read the first error.
--
-- Variables (all optional, all validated):
--   apply          0 (default) = dry run, 1 = apply. Anything else is refused.
--   expected_rows  the row count the operator reviewed in the dry run. REQUIRED for apply (default -1 never matches):
--                  the UPDATE runs in a REPEATABLE READ transaction and counts the rows it changed; when that number is
--                  not expected_rows the script stops with an error and the transaction is ROLLED BACK (nothing is kept).
--   max_rows       the largest set one run may change (default 10000, ONE run = ONE batch in ONE transaction): a wrong
--                  pattern cannot mass-edit evidence. Raise it on purpose, or narrow `classes` or the window.
--   classes        `all` (default) or a comma list of the class names of the pattern table plus key_body_line (an unknown
--                  name is refused, and a list that selects no class is refused): the operator can leave out a class the dry
--                  run shows as too noisy.
--   since / until  an optional window of created_at, dates YYYY-MM-DD in UTC (since inclusive, until exclusive; the defaults
--                  are unbounded). It is the BATCH mechanism for a large table: the table is read through the index on
--                  created_at, so a month per run bounds the time of each run and its transaction (run the dry run and the
--                  apply of one window with the same since / until, apply with expected_rows of THAT window, then the next
--                  window). The window applies to the counts and to the UPDATE alike.
--
-- WHAT IT CHANGES, exactly: for each audit_log row with action = 'TerminalCommand' whose metadata.command is a string
-- that one of the selected pattern classes matches (or that is a key_body_line, see detect-terminal-audit-secrets.sql), the
-- VALUE of the `command` key becomes the marker '[redacted: secret-shaped]'. Every other key of metadata (user_email,
-- input_mode, redacted, len_class, ...), every other column (id, cluster, actor, resource, ip, created_at) and every row of
-- any other action stay as they are. It is idempotent: the marker matches no pattern, so a second run changes 0 rows. It
-- never prints the command text, a row id, an actor id or an e-mail address: only counts.
--
-- TWO TIMEOUTS bound it: statement_timeout (the table is scanned once per statement; audit_log has no index on action) and
-- lock_timeout (a row lock held by something else ends the run instead of queueing behind it). If a count changed between the
-- dry run and the apply (new secrets arrived, a retention delete ran), or a serialization failure ended the run, nothing was
-- kept: run the dry run again and apply with the new number.
--
-- AUDIT OF THE EDIT: audit_log.action is a free TEXT column (no enum, no allow-list; the audit list has no action filter and the frontend
-- colours an unknown action with its default branch), so an APPLY writes, inside the same guarded transaction, ONE audit_log row
-- per affected cluster with action 'AuditRedaction' (actor_type 'System', the nil actor id, resource_type 'AuditLog', no ip) and
-- metadata {classes, rows_changed (of that cluster), tool_version, operator_role (current_user, the role NAME only)}: never a command
-- text and never a user id. The transaction is committed only when the number of those rows equals the number of affected clusters.
-- The edit is also visible in each row (the marker) and in the RECORD block printed at the end; the OPERATOR records that block
-- (counts, time, role, the SHA-256 of this file, the commit id) on VEZHA-204 (the runbook says how). audit_log is NOT immutable by
-- schema: it has no trigger, rule,
-- hash chain or privilege restriction (the retention worker of VEZHA-206 even DELETEs from it), so the UPDATE below is
-- permitted by the schema as it is. A trigger, publication or pgaudit on the PRODUCTION table would keep the old text (the
-- runbook says to look before applying).
--
-- The GATE block and the CLASSIFY block (the pattern table and the CTEs that read the rows) are the SAME text as in
-- scripts/ops/detect-terminal-audit-secrets.sql (the self-test compares them byte for byte; the CLASSIFY block is in this
-- file twice, once for the count and once for the UPDATE): what the detection counts is exactly what this tool changes. The
-- file holds no pg_* / lo_* call, no DDL, no DELETE; its only INSERT is the AuditRedaction one below (INTO audit_log ... SELECT from the
-- guarded set) and the only UPDATE is the one below (scripts/ops/test-terminal-audit-secrets.sh
-- checks that).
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
\set tx_ok false
SELECT (now() = statement_timestamp()) AS tx_ok \gset
\if :tx_ok
\else
  \echo 'REFUSED: psql is inside a transaction already (-1 / --single-transaction, or AUTOCOMMIT off): this file opens its own transaction and is not supported that way'
  SELECT ('REFUSED: not supported inside an outer transaction')::int;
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
\set changed 0
\set audited 0
\set outcome REFUSED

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

-- the two timeouts are the LEAST of the session's own limit and the documented bound (10 min, 10 s): a stricter limit of the operator
-- (a role or database setting) is kept, never raised; 0 (no limit) becomes the bound
SELECT CASE WHEN current_setting('statement_timeout')::interval > interval '0' AND current_setting('statement_timeout')::interval < interval '10 min' THEN current_setting('statement_timeout') ELSE '10min' END AS stmt_timeout,
       CASE WHEN current_setting('lock_timeout')::interval > interval '0' AND current_setting('lock_timeout')::interval < interval '10 sec' THEN current_setting('lock_timeout') ELSE '10s' END AS lock_tmo \gset
\if :do_apply
  \echo '== MODE: APPLY (REPEATABLE READ transaction, committed only when every guard holds)'
  BEGIN ISOLATION LEVEL REPEATABLE READ;
\else
  \echo '== MODE: DRY RUN (BEGIN READ ONLY: nothing is changed; apply=1 and expected_rows=N make it an apply)'
  BEGIN READ ONLY;
\endif
SET LOCAL statement_timeout = :'stmt_timeout';
SET LOCAL lock_timeout = :'lock_tmo';
\echo '== limits in force (the least of the session limit and the documented bound), statement_timeout:' :stmt_timeout 'lock_timeout:' :lock_tmo

\echo '== 1. what the selected pattern classes match (ONE scan; a row can match several classes; rows_that_would_change counts each row ONCE)'
-- CLASSIFY-BEGIN
-- (hint = lowercase LIKE patterns, one of which must be in lower(command) for the class to be able to match: a cheap test that
-- spares the regular expression on the rows that cannot match; the regular expression decides)
WITH pat(cls, re, hint) AS (VALUES
-- PATTERN-TABLE-BEGIN
  ('secret_assignment', '(?i)(^|[^[:alnum:]_/])(?![[:alnum:]_]*_(file|dir|path|url|uri|expiry|expires|expiration|ttl|policy|manager|enabled|disabled|endpoint|host|name|type|lifetime|timeout|length|provider|backend|strategy|mode|format|header|prefix|required|version)=)([[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential|account_?key|master_?key|signing_?key|encryption_?key|storage_?key)[[:alnum:]_]*|([[:alnum:]]+_)*pass(_[[:alnum:]]+)*|([[:alnum:]]+_)*pw(_[[:alnum:]]+)*)=(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$=][^[:space:]]{5,}', ARRAY['%secret%', '%pass%', '%pwd%', '%pw%', '%apikey%', '%api_key%', '%token%', '%accesskey%', '%access_key%', '%privatekey%', '%private_key%', '%credential%', '%account%', '%masterkey%', '%master_key%', '%signingkey%', '%signing_key%', '%encryptionkey%', '%encryption_key%', '%storagekey%', '%storage_key%']),
  ('spaced_assignment', '(?i)(^|[[:space:];&|(])((export|declare|typeset|readonly|local|env)[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*([[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential)[[:alnum:]_]*|([[:alnum:]]+_)*pass(_[[:alnum:]]+)*)([[:space:]]+=[[:space:]]*|[[:space:]]*=[[:space:]]+)|(set|setenv)[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*([[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential)[[:alnum:]_]*|([[:alnum:]]+_)*pass(_[[:alnum:]]+)*)[[:space:]]+)(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$=-][^[:space:]=]{5,}', ARRAY['%secret%', '%pass%', '%pwd%', '%apikey%', '%api_key%', '%token%', '%accesskey%', '%access_key%', '%privatekey%', '%private_key%', '%credential%']),
  ('export_long_value', '(?i)(^|[[:space:];&|(])export[[:space:]]+[A-Za-z_][A-Za-z0-9_]*=(?![0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}([[:space:]]|$))(?![0-9a-f]{32,}([[:space:]]|$))[A-Za-z0-9][A-Za-z0-9+_=-]{31,}([[:space:]]|$)', ARRAY['%export%']),
  ('json_secret', '(?i)"[[:alnum:]_.-]*(password|passwd|pwd|passphrase|secret|token|api_?key|access_?key|private_?key|credential)[[:alnum:]_.-]*[^[:alnum:]_ :"]?"[[:space:]]*:[[:space:]]*[^[:alnum:]_ :,"]?"(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]"]{6,}', ARRAY['%secret%', '%pass%', '%pwd%', '%apikey%', '%api_key%', '%token%', '%accesskey%', '%access_key%', '%privatekey%', '%private_key%', '%credential%']),
  ('auth_header', '(?i)((proxy-)?authorization[[:space:]]*:[[:space:]]*(bearer|basic|token|apikey)[[:space:]]+[A-Za-z0-9._~+/=-]{12,}|(^|[^[:alnum:]_])((x-)?(api[-_]?key|auth[-_]token|access[-_]token|token|secret|client[-_]secret|private[-_]token|vault[-_]token|api[-_]secret)|ocp-apim-subscription-key)[[:space:]]*:[[:space:]]*[A-Za-z0-9._~+/=-]{12,})', ARRAY['%authorization%', '%api%key%', '%auth%token%', '%access%token%', '%token%', '%secret%', '%subscription-key%']),
  ('mysql_password', '(^|[[:space:];&|(])(mysql|mysqldump|mysqladmin|mysqlpump|mariadb|mariadb-dump)[[:space:]]([^|;&]*[[:space:]])?-p[^[:space:]$-][^[:space:]]*', ARRAY['%mysql%', '%mariadb%']),
  ('url_credentials', '[A-Za-z][A-Za-z0-9+.-]*://[^[:space:]/:@]*:[^[:space:]/@$]+@', ARRAY['%://%']),
  ('sshpass', '(^|[[:space:];&|(])sshpass[[:space:]]+-p[[:space:]]*[^[:space:]$-][^[:space:]]*', ARRAY['%sshpass%']),
  ('password_flag', '(?i)--(?!no-)([a-z0-9]+-)*(password|passwd|pass|passphrase|pwd|token|secret|client-secret|api-key|apikey|access-token|auth-token|account-key|sas-token|secret-key|secret-access-key|signing-key|encryption-key|storage-key|shared-key)([[:space:]]+|=)(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$-][^[:space:]]*', ARRAY['%--%']),
  ('basic_auth_flag', '(^|[[:space:];&|(])(curl|wget|http|https)[[:space:]]([^|;&]*[[:space:]])?(-u|-U|--user|--proxy-user)[[:space:]]*[^[:space:]:]+:[^[:space:]$][^[:space:]]*', ARRAY['%curl%', '%wget%', '%http%']),
  ('login_password_flag', '(^|[[:space:];&|(])(docker|podman|nerdctl|buildah|az|oc|helm|cf)[[:space:]]+([[:alnum:]-]+[[:space:]]+)?login[[:space:]]([^|;&]*[[:space:]])?(-p|--password)[[:space:]]+(?!<)[^[:space:]$<-][^[:space:]]*', ARRAY['%login%']),
  ('redis_password', '(?i)(^|[[:space:];&|(])redis-cli[[:space:]]([^|;&]*[[:space:]])?((-a|--pass)[[:space:]]+(?!<)[^[:space:]$<-][^[:space:]]*|(config[[:space:]]+set[[:space:]]+(requirepass|masterauth)|auth)[[:space:]]+[^[:space:]$<-])', ARRAY['%redis-cli%']),
  ('htpasswd_batch', '(^|[[:space:];&|(])htpasswd[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*-[[:alpha:]]*b[[:alpha:]]*[[:space:]]+([^[:space:]]+[[:space:]]+)?[^[:space:]]+[[:space:]]+(?!<)[^[:space:]$<-][^[:space:]]*', ARRAY['%htpasswd%']),
  ('openssl_password', '(^|[[:space:];&|(])openssl[[:space:]]([^|;&]*[[:space:]])?(-k[[:space:]]+[^[:space:]$<-]|-pass(in|out)?[[:space:]]+"?pass:[^[:space:]$"])', ARRAY['%openssl%']),
  ('aws_configure_set', '(?i)(^|[[:space:];&|(])aws[[:space:]]+configure[[:space:]]+set[[:space:]]+([^|;&]*[[:space:]])?[[:alnum:]_.]*(secret|session_token|access_key)[[:alnum:]_.]*[[:space:]]+[^[:space:]$<-][^[:space:]]{5,}', ARRAY['%aws%']),
  ('sqlcmd_password', '(^|[[:space:];&|(])(sqlcmd|bcp|osql)[[:space:]]([^|;&]*[[:space:]])?-P[[:space:]]*(?!<)[^[:space:]$<-][^[:space:]]*', ARRAY['%sqlcmd%', '%bcp%', '%osql%']),
  ('vault_login', '(^|[[:space:];&|(])vault[[:space:]]+login[[:space:]]+(-[[:alnum:]-]+[[:space:]]+)*[^[:space:]$<=-][^[:space:]=]{7,}([[:space:]]|$)', ARRAY['%vault%']),
  ('sql_password', '(?i)(alter|create)[[:space:]]+(user|role)[[:space:]]+[^;]*(password|identified[[:space:]]+by)[[:space:]]+(with[[:space:]]+|by[[:space:]]+)?[^[:alnum:][:space:]]?(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]"]{6,}', ARRAY['%alter%', '%create%']),
  ('smb_password', '(^|[[:space:];&|(])(smbclient|rpcclient|smbget|smbmap)[[:space:]]([^|;&]*[[:space:]])?(-U|--user)[[:space:]=]*[^[:space:]%]+%[^[:space:]$<]', ARRAY['%smbclient%', '%rpcclient%', '%smbget%', '%smbmap%']),
  ('netrc_password', '(?i)((^|[^[:alnum:]_])machine[[:space:]]+[^[:space:]]+[[:space:]]+login[[:space:]]+[^[:space:]]+[[:space:]]+password[[:space:]]+(?!<)[^[:space:]$<-]|^[[:space:]]*password[[:space:]]+(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$<-][^[:space:]]{5,}[[:space:]]*$)', ARRAY['%machine%', '%password%']),
  ('ssh_keygen_passphrase', '(^|[[:space:];&|(])ssh-keygen[[:space:]]([^|;&]*[[:space:]])?-[NP][[:space:]]*"?[^[:space:]"$<-][^[:space:]]{4,}', ARRAY['%ssh-keygen%']),
  ('token_shape', '(^|[^[:alnum:]_])(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|(sk|rk)_live_[0-9A-Za-z]{16,}|sk-[A-Za-z0-9_-]{32,}|eyJ[A-Za-z0-9_-]{10,}[.]eyJ[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}|AGE-SECRET-KEY-1[A-Z0-9]{20,}|npm_[A-Za-z0-9]{36}|hv[sbr][.][A-Za-z0-9_-]{24,}|SG[.][A-Za-z0-9_-]{16,}[.][A-Za-z0-9_-]{16,}|shp(at|ca|pa|ss)_[a-f0-9]{32}|ya29[.][A-Za-z0-9_-]{30,}|dop_v1_[a-f0-9]{40,}|pypi-AgEI[A-Za-z0-9_-]{20,})', ARRAY['%akia%', '%asia%', '%ghp_%', '%gho_%', '%ghu_%', '%ghs_%', '%ghr_%', '%github_pat_%', '%glpat-%', '%xox%', '%xapp-%', '%aiza%', '%_live_%', '%sk-%', '%eyj%', '%age-secret-key-%', '%npm_%', '%hvs.%', '%hvb.%', '%hvr.%', '%sg.%', '%shp%', '%ya29.%', '%dop_v1_%', '%pypi-%']),
  ('private_key', '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----', ARRAY['%private key%']),
  ('short_flag_password', '(^|[[:space:];&|(])((mongo|mongosh|mongodump|mongorestore|mongoexport|mongoimport|mongostat|mongotop)[[:space:]]([^|;&]*[[:space:]])?-p[[:space:]]*[^[:space:]$<-]|(7z|7za|7zr|7zz|rar|unrar)[[:space:]]([^|;&]*[[:space:]])?-h?p[^[:space:]$<-]|(zip|unzip|zipcloak)[[:space:]]([^|;&]*[[:space:]])?-P[[:space:]]*[^[:space:]$<-]|(ldapsearch|ldapmodify|ldapadd|ldapdelete|ldapcompare|ldapwhoami|ldapmodrdn|ldappasswd)[[:space:]]([^|;&]*[[:space:]])?-w[[:space:]]*[^[:space:]$<-]|ldappasswd[[:space:]]([^|;&]*[[:space:]])?-[sa][[:space:]]+[^[:space:]$<-]|(plink|pscp|psftp|putty)[[:space:]]([^|;&]*[[:space:]])?-pw[[:space:]]+[^[:space:]$<-]|ipmitool[[:space:]]([^|;&]*[[:space:]])?-P[[:space:]]+[^[:space:]$<-]|(rdesktop|xfreerdp)[[:space:]]([^|;&]*[[:space:]])?(-p[[:space:]]+|[/]p:)[^[:space:]$<-])', ARRAY['%mongo%', '%7z%', '%rar%', '%zip%', '%ldap%', '%plink%', '%pscp%', '%psftp%', '%putty%', '%ipmitool%', '%rdesktop%', '%xfreerdp%']),
  ('positional_password', '(?i)(^|[[:space:];&|(])(mc[[:space:]]+(alias[[:space:]]+set|config[[:space:]]+host[[:space:]]+add)[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]<$-][^[:space:]]*[[:space:]]+[^[:space:]<$-][^[:space:]]{5,}|net[[:space:]]+use[[:space:]]+([^|;&]*[[:space:]])?[/]user:[^[:space:]]+[[:space:]]+[^[:space:]/*<$-][^[:space:]]*|net[[:space:]]+use[[:space:]]+([^|;&]*[[:space:]])?[[:punct:]]{2}[^[:space:]]+[[:space:]]+[^[:space:]/*<$-][^[:space:]]*[[:space:]]+[/]user:|net[[:space:]]+user[[:space:]]+[^[:space:]/]+[[:space:]]+[^[:space:]/*<$-][^[:space:]]*|rclone[[:space:]]+config[[:space:]]+(create|update|password)[[:space:]]+([^|;&]*[[:space:]])?(pass|password|secret|secret_access_key|client_secret|token)[[:space:]]+[^[:space:]<$-]|rclone[[:space:]]+obscure[[:space:]]+[^[:space:]<$-]|nmcli[[:space:]]+([^|;&]*[[:space:]])?(password|wifi-sec[.]psk|802-1x[.]password|wifi-sec[.]wep-key0|vpn[.]secrets)[[:space:]]+[^[:space:]<$-]|wpa_passphrase[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]<$-]|mysqladmin[[:space:]]+([^|;&]*[[:space:]])?password[[:space:]]+[^[:space:]<$-]|(sqlplus|sqlldr|expdp|impdp|rman|sqlcl)[[:space:]]+([^|;&]*[[:space:]])?[^[:alnum:][:space:]/@]?[[:alnum:]_$#]+[/][^[:space:]@$/<]{3,})', ARRAY['%mc%', '%net%', '%rclone%', '%nmcli%', '%wpa_passphrase%', '%mysqladmin%', '%sqlplus%', '%sqlldr%', '%expdp%', '%impdp%', '%rman%', '%sqlcl%']),
  ('session_cookie', '(?i)(^|[^[:alnum:]_])(session(_?id)?|sess(_?id)?|sid|phpsessid|jsessionid|connect[.]sid|[[:alnum:]_]*_session|[.]aspxauth|auth_?token|jwt|remember_?me|csrf_?token|xsrf-token)=(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[A-Za-z0-9%._~+/=-]{16,}', ARRAY['%sess%', '%sid=%', '%aspxauth%', '%auth%', '%jwt%', '%remember%', '%csrf%', '%xsrf%']),
  ('named_arg_value', '(?i)(^|[[:space:];&|(])(--(arg|argjson|rawfile|slurpfile|set-string)[[:space:]]+([[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential|account_?key|master_?key|signing_?key|encryption_?key|storage_?key)[[:alnum:]_]*|([[:alnum:]]+_)*pass(_[[:alnum:]]+)*|([[:alnum:]]+_)*pw(_[[:alnum:]]+)*)[[:space:]]+(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$-][^[:space:]]*|([^[:space:]]*:)?_(authtoken|auth|password)[[:space:]]+(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$-][^[:space:]]*)', ARRAY['%--arg%', '%--rawfile%', '%--slurpfile%', '%--set-string%', '%_auth%', '%_password%']),
  ('file_write_secret', '(?i)(^|[[:space:];&|(])(echo|printf)[[:space:]]+(-[[:alpha:]]+[[:space:]]+)*[^[:alnum:][:space:]]?(?=[[:alnum:]_!@#%^*+,:?-]*[0-9])(?=[[:alnum:]_!@#%^*+,:?-]*[A-Za-z])[[:alnum:]_!@#%^*+,:?-]{8,}[^[:space:]>|]{0,4}[[:space:]]*(>>?|[|][[:space:]]*(sudo[[:space:]]+)?tee[[:space:]]+(-[[:alpha:]]+[[:space:]]+)*)[[:space:]]*(/etc/|(~|/root|/home/[^/[:space:]]+)/[.]|[^[:space:]]*/[.][A-Za-z]|[.][A-Za-z]|[^[:space:]]*(pass|secret|token|cred|pwd|pw)[^[:space:]]*)', ARRAY['%echo%', '%printf%']),
  ('piped_password', '(^|[[:space:];&(])(echo|printf)[[:space:]]+(?!(-[[:alpha:]]+[[:space:]]+)*["]?[$])[^;&]+[|][[:space:]]*(su|sudo[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*-[[:alnum:]]*S|chpasswd|passwd|kinit|smbpasswd|ssh-add|cryptsetup|(docker|podman)[[:space:]]+login|openssl[[:space:]]+passwd|openssl[[:space:]]+[^|;&]*-pass(in|out)?[[:space:]]+(stdin|fd:[0-9]+)|gpg[[:space:]]+[^|;&]*--passphrase-fd|wg[[:space:]]+(set[[:space:]]+[^|;&]*private-key|pubkey)|[[:alnum:]_./-]+[[:space:]]+([^|;&]*[[:space:]])?--(password|passphrase|pass|token|secret)-stdin|[[:alnum:]_./-]+[[:space:]]+([^|;&]*[[:space:]])?--with-token)([[:space:]]|$)|(^|[[:space:];&(])(sudo[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*-[[:alnum:]]*S|su|chpasswd|passwd|kinit|smbpasswd|ssh-add|cryptsetup|gpg|wg|openssl|(docker|podman)[[:space:]]+login|gh[[:space:]]+auth[[:space:]]+login|vault[[:space:]]+login)([[:space:]][^|;&<]*)?<<<[[:space:]]*["]?[^[:space:]$"<-]', ARRAY['%|%', '%<<<%'])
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
  SELECT a.cluster_id, a.actor_id, a.created_at FROM audit_log a JOIN pat p ON p.cls = 'private_key'
  WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string'
    AND a.created_at >= ((:'since'::date)::timestamp AT TIME ZONE 'UTC') - interval '10 minutes'
    AND a.created_at < (:'until'::date)::timestamp AT TIME ZONE 'UTC'
    AND (a.metadata->>'command' = '[redacted: secret-shaped]'
         OR CASE WHEN lower(a.metadata->>'command') LIKE ANY (p.hint) THEN a.metadata->>'command' ~ p.re ELSE false END)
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
SELECT (SELECT count(DISTINCT m.id) FROM m) AS would_change,
       (SELECT count(*) FROM unnest(string_to_array(:'classes', ',')) c(x)
         WHERE :'classes' <> 'all' AND c.x NOT IN (SELECT p.cls FROM pat p) AND c.x <> 'key_body_line') AS unknown_classes,
       (SELECT count(*) FROM cl) AS selected_classes,
       (SELECT string_agg(rpad(r.cls, 22) || r.n::text, chr(10) ORDER BY r.cls)
        FROM (SELECT cl.cls, count(m.id) AS n FROM cl LEFT JOIN m ON m.cls = cl.cls GROUP BY cl.cls) r) AS report \gset
\echo :report
-- machine-readable (psql's \echo would print `name| N` with a space that breaks $N in a script): EXPECTED_ROWS=<N>, nothing else on the line
SELECT ('EXPECTED_ROWS=' || :'would_change') AS expected_line, (:'would_change'::bigint > :'max_rows'::bigint) AS over_cap \gset
\echo :expected_line
\if :over_cap
  \echo 'WARNING: the rows that would change exceed max_rows: an apply would be REFUSED (narrow classes or the window, or raise max_rows on purpose)'
\endif

SELECT (:'unknown_classes'::bigint = 0) AS classes_ok,
       (:'selected_classes'::bigint > 0) AS some_classes_ok,
       (:'expected_rows'::bigint = :'would_change'::bigint) AS guard_ok,
       (:'would_change'::bigint <= :'max_rows'::bigint) AS cap_ok \gset
\if :classes_ok
\else
  \echo 'REFUSED: classes names a class that is not in the pattern table'
  SELECT ('REFUSED: unknown class in classes')::int;
\endif
\if :some_classes_ok
\else
  \echo 'REFUSED: classes selects no class at all'
  SELECT ('REFUSED: classes selects nothing')::int;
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
-- CLASSIFY-BEGIN
-- (hint = lowercase LIKE patterns, one of which must be in lower(command) for the class to be able to match: a cheap test that
-- spares the regular expression on the rows that cannot match; the regular expression decides)
WITH pat(cls, re, hint) AS (VALUES
-- PATTERN-TABLE-BEGIN
  ('secret_assignment', '(?i)(^|[^[:alnum:]_/])(?![[:alnum:]_]*_(file|dir|path|url|uri|expiry|expires|expiration|ttl|policy|manager|enabled|disabled|endpoint|host|name|type|lifetime|timeout|length|provider|backend|strategy|mode|format|header|prefix|required|version)=)([[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential|account_?key|master_?key|signing_?key|encryption_?key|storage_?key)[[:alnum:]_]*|([[:alnum:]]+_)*pass(_[[:alnum:]]+)*|([[:alnum:]]+_)*pw(_[[:alnum:]]+)*)=(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$=][^[:space:]]{5,}', ARRAY['%secret%', '%pass%', '%pwd%', '%pw%', '%apikey%', '%api_key%', '%token%', '%accesskey%', '%access_key%', '%privatekey%', '%private_key%', '%credential%', '%account%', '%masterkey%', '%master_key%', '%signingkey%', '%signing_key%', '%encryptionkey%', '%encryption_key%', '%storagekey%', '%storage_key%']),
  ('spaced_assignment', '(?i)(^|[[:space:];&|(])((export|declare|typeset|readonly|local|env)[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*([[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential)[[:alnum:]_]*|([[:alnum:]]+_)*pass(_[[:alnum:]]+)*)([[:space:]]+=[[:space:]]*|[[:space:]]*=[[:space:]]+)|(set|setenv)[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*([[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential)[[:alnum:]_]*|([[:alnum:]]+_)*pass(_[[:alnum:]]+)*)[[:space:]]+)(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$=-][^[:space:]=]{5,}', ARRAY['%secret%', '%pass%', '%pwd%', '%apikey%', '%api_key%', '%token%', '%accesskey%', '%access_key%', '%privatekey%', '%private_key%', '%credential%']),
  ('export_long_value', '(?i)(^|[[:space:];&|(])export[[:space:]]+[A-Za-z_][A-Za-z0-9_]*=(?![0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}([[:space:]]|$))(?![0-9a-f]{32,}([[:space:]]|$))[A-Za-z0-9][A-Za-z0-9+_=-]{31,}([[:space:]]|$)', ARRAY['%export%']),
  ('json_secret', '(?i)"[[:alnum:]_.-]*(password|passwd|pwd|passphrase|secret|token|api_?key|access_?key|private_?key|credential)[[:alnum:]_.-]*[^[:alnum:]_ :"]?"[[:space:]]*:[[:space:]]*[^[:alnum:]_ :,"]?"(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]"]{6,}', ARRAY['%secret%', '%pass%', '%pwd%', '%apikey%', '%api_key%', '%token%', '%accesskey%', '%access_key%', '%privatekey%', '%private_key%', '%credential%']),
  ('auth_header', '(?i)((proxy-)?authorization[[:space:]]*:[[:space:]]*(bearer|basic|token|apikey)[[:space:]]+[A-Za-z0-9._~+/=-]{12,}|(^|[^[:alnum:]_])((x-)?(api[-_]?key|auth[-_]token|access[-_]token|token|secret|client[-_]secret|private[-_]token|vault[-_]token|api[-_]secret)|ocp-apim-subscription-key)[[:space:]]*:[[:space:]]*[A-Za-z0-9._~+/=-]{12,})', ARRAY['%authorization%', '%api%key%', '%auth%token%', '%access%token%', '%token%', '%secret%', '%subscription-key%']),
  ('mysql_password', '(^|[[:space:];&|(])(mysql|mysqldump|mysqladmin|mysqlpump|mariadb|mariadb-dump)[[:space:]]([^|;&]*[[:space:]])?-p[^[:space:]$-][^[:space:]]*', ARRAY['%mysql%', '%mariadb%']),
  ('url_credentials', '[A-Za-z][A-Za-z0-9+.-]*://[^[:space:]/:@]*:[^[:space:]/@$]+@', ARRAY['%://%']),
  ('sshpass', '(^|[[:space:];&|(])sshpass[[:space:]]+-p[[:space:]]*[^[:space:]$-][^[:space:]]*', ARRAY['%sshpass%']),
  ('password_flag', '(?i)--(?!no-)([a-z0-9]+-)*(password|passwd|pass|passphrase|pwd|token|secret|client-secret|api-key|apikey|access-token|auth-token|account-key|sas-token|secret-key|secret-access-key|signing-key|encryption-key|storage-key|shared-key)([[:space:]]+|=)(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$-][^[:space:]]*', ARRAY['%--%']),
  ('basic_auth_flag', '(^|[[:space:];&|(])(curl|wget|http|https)[[:space:]]([^|;&]*[[:space:]])?(-u|-U|--user|--proxy-user)[[:space:]]*[^[:space:]:]+:[^[:space:]$][^[:space:]]*', ARRAY['%curl%', '%wget%', '%http%']),
  ('login_password_flag', '(^|[[:space:];&|(])(docker|podman|nerdctl|buildah|az|oc|helm|cf)[[:space:]]+([[:alnum:]-]+[[:space:]]+)?login[[:space:]]([^|;&]*[[:space:]])?(-p|--password)[[:space:]]+(?!<)[^[:space:]$<-][^[:space:]]*', ARRAY['%login%']),
  ('redis_password', '(?i)(^|[[:space:];&|(])redis-cli[[:space:]]([^|;&]*[[:space:]])?((-a|--pass)[[:space:]]+(?!<)[^[:space:]$<-][^[:space:]]*|(config[[:space:]]+set[[:space:]]+(requirepass|masterauth)|auth)[[:space:]]+[^[:space:]$<-])', ARRAY['%redis-cli%']),
  ('htpasswd_batch', '(^|[[:space:];&|(])htpasswd[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*-[[:alpha:]]*b[[:alpha:]]*[[:space:]]+([^[:space:]]+[[:space:]]+)?[^[:space:]]+[[:space:]]+(?!<)[^[:space:]$<-][^[:space:]]*', ARRAY['%htpasswd%']),
  ('openssl_password', '(^|[[:space:];&|(])openssl[[:space:]]([^|;&]*[[:space:]])?(-k[[:space:]]+[^[:space:]$<-]|-pass(in|out)?[[:space:]]+"?pass:[^[:space:]$"])', ARRAY['%openssl%']),
  ('aws_configure_set', '(?i)(^|[[:space:];&|(])aws[[:space:]]+configure[[:space:]]+set[[:space:]]+([^|;&]*[[:space:]])?[[:alnum:]_.]*(secret|session_token|access_key)[[:alnum:]_.]*[[:space:]]+[^[:space:]$<-][^[:space:]]{5,}', ARRAY['%aws%']),
  ('sqlcmd_password', '(^|[[:space:];&|(])(sqlcmd|bcp|osql)[[:space:]]([^|;&]*[[:space:]])?-P[[:space:]]*(?!<)[^[:space:]$<-][^[:space:]]*', ARRAY['%sqlcmd%', '%bcp%', '%osql%']),
  ('vault_login', '(^|[[:space:];&|(])vault[[:space:]]+login[[:space:]]+(-[[:alnum:]-]+[[:space:]]+)*[^[:space:]$<=-][^[:space:]=]{7,}([[:space:]]|$)', ARRAY['%vault%']),
  ('sql_password', '(?i)(alter|create)[[:space:]]+(user|role)[[:space:]]+[^;]*(password|identified[[:space:]]+by)[[:space:]]+(with[[:space:]]+|by[[:space:]]+)?[^[:alnum:][:space:]]?(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]"]{6,}', ARRAY['%alter%', '%create%']),
  ('smb_password', '(^|[[:space:];&|(])(smbclient|rpcclient|smbget|smbmap)[[:space:]]([^|;&]*[[:space:]])?(-U|--user)[[:space:]=]*[^[:space:]%]+%[^[:space:]$<]', ARRAY['%smbclient%', '%rpcclient%', '%smbget%', '%smbmap%']),
  ('netrc_password', '(?i)((^|[^[:alnum:]_])machine[[:space:]]+[^[:space:]]+[[:space:]]+login[[:space:]]+[^[:space:]]+[[:space:]]+password[[:space:]]+(?!<)[^[:space:]$<-]|^[[:space:]]*password[[:space:]]+(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$<-][^[:space:]]{5,}[[:space:]]*$)', ARRAY['%machine%', '%password%']),
  ('ssh_keygen_passphrase', '(^|[[:space:];&|(])ssh-keygen[[:space:]]([^|;&]*[[:space:]])?-[NP][[:space:]]*"?[^[:space:]"$<-][^[:space:]]{4,}', ARRAY['%ssh-keygen%']),
  ('token_shape', '(^|[^[:alnum:]_])(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|(sk|rk)_live_[0-9A-Za-z]{16,}|sk-[A-Za-z0-9_-]{32,}|eyJ[A-Za-z0-9_-]{10,}[.]eyJ[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}|AGE-SECRET-KEY-1[A-Z0-9]{20,}|npm_[A-Za-z0-9]{36}|hv[sbr][.][A-Za-z0-9_-]{24,}|SG[.][A-Za-z0-9_-]{16,}[.][A-Za-z0-9_-]{16,}|shp(at|ca|pa|ss)_[a-f0-9]{32}|ya29[.][A-Za-z0-9_-]{30,}|dop_v1_[a-f0-9]{40,}|pypi-AgEI[A-Za-z0-9_-]{20,})', ARRAY['%akia%', '%asia%', '%ghp_%', '%gho_%', '%ghu_%', '%ghs_%', '%ghr_%', '%github_pat_%', '%glpat-%', '%xox%', '%xapp-%', '%aiza%', '%_live_%', '%sk-%', '%eyj%', '%age-secret-key-%', '%npm_%', '%hvs.%', '%hvb.%', '%hvr.%', '%sg.%', '%shp%', '%ya29.%', '%dop_v1_%', '%pypi-%']),
  ('private_key', '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----', ARRAY['%private key%']),
  ('short_flag_password', '(^|[[:space:];&|(])((mongo|mongosh|mongodump|mongorestore|mongoexport|mongoimport|mongostat|mongotop)[[:space:]]([^|;&]*[[:space:]])?-p[[:space:]]*[^[:space:]$<-]|(7z|7za|7zr|7zz|rar|unrar)[[:space:]]([^|;&]*[[:space:]])?-h?p[^[:space:]$<-]|(zip|unzip|zipcloak)[[:space:]]([^|;&]*[[:space:]])?-P[[:space:]]*[^[:space:]$<-]|(ldapsearch|ldapmodify|ldapadd|ldapdelete|ldapcompare|ldapwhoami|ldapmodrdn|ldappasswd)[[:space:]]([^|;&]*[[:space:]])?-w[[:space:]]*[^[:space:]$<-]|ldappasswd[[:space:]]([^|;&]*[[:space:]])?-[sa][[:space:]]+[^[:space:]$<-]|(plink|pscp|psftp|putty)[[:space:]]([^|;&]*[[:space:]])?-pw[[:space:]]+[^[:space:]$<-]|ipmitool[[:space:]]([^|;&]*[[:space:]])?-P[[:space:]]+[^[:space:]$<-]|(rdesktop|xfreerdp)[[:space:]]([^|;&]*[[:space:]])?(-p[[:space:]]+|[/]p:)[^[:space:]$<-])', ARRAY['%mongo%', '%7z%', '%rar%', '%zip%', '%ldap%', '%plink%', '%pscp%', '%psftp%', '%putty%', '%ipmitool%', '%rdesktop%', '%xfreerdp%']),
  ('positional_password', '(?i)(^|[[:space:];&|(])(mc[[:space:]]+(alias[[:space:]]+set|config[[:space:]]+host[[:space:]]+add)[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]<$-][^[:space:]]*[[:space:]]+[^[:space:]<$-][^[:space:]]{5,}|net[[:space:]]+use[[:space:]]+([^|;&]*[[:space:]])?[/]user:[^[:space:]]+[[:space:]]+[^[:space:]/*<$-][^[:space:]]*|net[[:space:]]+use[[:space:]]+([^|;&]*[[:space:]])?[[:punct:]]{2}[^[:space:]]+[[:space:]]+[^[:space:]/*<$-][^[:space:]]*[[:space:]]+[/]user:|net[[:space:]]+user[[:space:]]+[^[:space:]/]+[[:space:]]+[^[:space:]/*<$-][^[:space:]]*|rclone[[:space:]]+config[[:space:]]+(create|update|password)[[:space:]]+([^|;&]*[[:space:]])?(pass|password|secret|secret_access_key|client_secret|token)[[:space:]]+[^[:space:]<$-]|rclone[[:space:]]+obscure[[:space:]]+[^[:space:]<$-]|nmcli[[:space:]]+([^|;&]*[[:space:]])?(password|wifi-sec[.]psk|802-1x[.]password|wifi-sec[.]wep-key0|vpn[.]secrets)[[:space:]]+[^[:space:]<$-]|wpa_passphrase[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]<$-]|mysqladmin[[:space:]]+([^|;&]*[[:space:]])?password[[:space:]]+[^[:space:]<$-]|(sqlplus|sqlldr|expdp|impdp|rman|sqlcl)[[:space:]]+([^|;&]*[[:space:]])?[^[:alnum:][:space:]/@]?[[:alnum:]_$#]+[/][^[:space:]@$/<]{3,})', ARRAY['%mc%', '%net%', '%rclone%', '%nmcli%', '%wpa_passphrase%', '%mysqladmin%', '%sqlplus%', '%sqlldr%', '%expdp%', '%impdp%', '%rman%', '%sqlcl%']),
  ('session_cookie', '(?i)(^|[^[:alnum:]_])(session(_?id)?|sess(_?id)?|sid|phpsessid|jsessionid|connect[.]sid|[[:alnum:]_]*_session|[.]aspxauth|auth_?token|jwt|remember_?me|csrf_?token|xsrf-token)=(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[A-Za-z0-9%._~+/=-]{16,}', ARRAY['%sess%', '%sid=%', '%aspxauth%', '%auth%', '%jwt%', '%remember%', '%csrf%', '%xsrf%']),
  ('named_arg_value', '(?i)(^|[[:space:];&|(])(--(arg|argjson|rawfile|slurpfile|set-string)[[:space:]]+([[:alnum:]_]*(secret|passw(or)?d|passphrase|pwd|api_?key|token|access_?key|private_?key|credential|account_?key|master_?key|signing_?key|encryption_?key|storage_?key)[[:alnum:]_]*|([[:alnum:]]+_)*pass(_[[:alnum:]]+)*|([[:alnum:]]+_)*pw(_[[:alnum:]]+)*)[[:space:]]+(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$-][^[:space:]]*|([^[:space:]]*:)?_(authtoken|auth|password)[[:space:]]+(?!(<|[[]|changeme|example|xxx|[*][*][*]|your[_-]|placeholder|redacted|dummy|[.][.][.]|[.]{1,2}/|~/|/[a-z][a-z0-9._-]*(/|[[:space:]]|$)|(true|false|enabled|disabled|required|optional|none|null)([^[:alnum:]]|$)))[^[:space:]$-][^[:space:]]*)', ARRAY['%--arg%', '%--rawfile%', '%--slurpfile%', '%--set-string%', '%_auth%', '%_password%']),
  ('file_write_secret', '(?i)(^|[[:space:];&|(])(echo|printf)[[:space:]]+(-[[:alpha:]]+[[:space:]]+)*[^[:alnum:][:space:]]?(?=[[:alnum:]_!@#%^*+,:?-]*[0-9])(?=[[:alnum:]_!@#%^*+,:?-]*[A-Za-z])[[:alnum:]_!@#%^*+,:?-]{8,}[^[:space:]>|]{0,4}[[:space:]]*(>>?|[|][[:space:]]*(sudo[[:space:]]+)?tee[[:space:]]+(-[[:alpha:]]+[[:space:]]+)*)[[:space:]]*(/etc/|(~|/root|/home/[^/[:space:]]+)/[.]|[^[:space:]]*/[.][A-Za-z]|[.][A-Za-z]|[^[:space:]]*(pass|secret|token|cred|pwd|pw)[^[:space:]]*)', ARRAY['%echo%', '%printf%']),
  ('piped_password', '(^|[[:space:];&(])(echo|printf)[[:space:]]+(?!(-[[:alpha:]]+[[:space:]]+)*["]?[$])[^;&]+[|][[:space:]]*(su|sudo[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*-[[:alnum:]]*S|chpasswd|passwd|kinit|smbpasswd|ssh-add|cryptsetup|(docker|podman)[[:space:]]+login|openssl[[:space:]]+passwd|openssl[[:space:]]+[^|;&]*-pass(in|out)?[[:space:]]+(stdin|fd:[0-9]+)|gpg[[:space:]]+[^|;&]*--passphrase-fd|wg[[:space:]]+(set[[:space:]]+[^|;&]*private-key|pubkey)|[[:alnum:]_./-]+[[:space:]]+([^|;&]*[[:space:]])?--(password|passphrase|pass|token|secret)-stdin|[[:alnum:]_./-]+[[:space:]]+([^|;&]*[[:space:]])?--with-token)([[:space:]]|$)|(^|[[:space:];&(])(sudo[[:space:]]+(-[[:alnum:]]+[[:space:]]+)*-[[:alnum:]]*S|su|chpasswd|passwd|kinit|smbpasswd|ssh-add|cryptsetup|gpg|wg|openssl|(docker|podman)[[:space:]]+login|gh[[:space:]]+auth[[:space:]]+login|vault[[:space:]]+login)([[:space:]][^|;&<]*)?<<<[[:space:]]*["]?[^[:space:]$"<-]', ARRAY['%|%', '%<<<%'])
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
  SELECT a.cluster_id, a.actor_id, a.created_at FROM audit_log a JOIN pat p ON p.cls = 'private_key'
  WHERE a.action = 'TerminalCommand' AND jsonb_typeof(a.metadata->'command') = 'string'
    AND a.created_at >= ((:'since'::date)::timestamp AT TIME ZONE 'UTC') - interval '10 minutes'
    AND a.created_at < (:'until'::date)::timestamp AT TIME ZONE 'UTC'
    AND (a.metadata->>'command' = '[redacted: secret-shaped]'
         OR CASE WHEN lower(a.metadata->>'command') LIKE ANY (p.hint) THEN a.metadata->>'command' ~ p.re ELSE false END)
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
  , hit AS (
    SELECT DISTINCT m.id FROM m
  ), upd AS (
    UPDATE audit_log a
    SET metadata = jsonb_set(a.metadata, '{command}', to_jsonb('[redacted: secret-shaped]'::text), false)
    FROM hit
    WHERE a.id = hit.id AND a.action = 'TerminalCommand'
    RETURNING a.id, a.cluster_id
  ), ins AS (
    INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip)
    SELECT gen_random_uuid(), u.cluster_id, 'System', '00000000-0000-0000-0000-000000000000'::uuid, 'AuditRedaction', 'AuditLog', NULL,
           jsonb_build_object('classes', :'classes', 'rows_changed', u.n, 'tool_version', 'vezha-204-tl1', 'operator_role', current_user), NULL
    FROM (SELECT upd.cluster_id, count(*) AS n FROM upd GROUP BY upd.cluster_id) u
    RETURNING id
  )
  SELECT (SELECT count(*) FROM upd) AS changed, (SELECT count(*) FROM ins) AS audited, (SELECT count(DISTINCT upd.cluster_id) FROM upd) AS clusters_hit \gset
  SELECT (:'changed'::bigint = :'expected_rows'::bigint) AS post_ok, (:'audited'::bigint = :'clusters_hit'::bigint) AS audit_ok \gset
  \if :post_ok
  \else
    \echo 'REFUSED: the UPDATE changed a number of rows other than expected_rows: ROLLBACK'
    SELECT ('REFUSED: changed rows differ from expected_rows')::int;
  \endif
  \if :audit_ok
  \else
    \echo 'REFUSED: the AuditRedaction rows written are not one per affected cluster: ROLLBACK'
    SELECT ('REFUSED: audit rows differ from the affected clusters')::int;
  \endif
  COMMIT;
  \echo '== APPLIED: committed; AuditRedaction rows written (one per affected cluster):' :audited
  \set outcome APPLIED
\else
  ROLLBACK;
  \echo '== DRY RUN: rolled back, nothing was changed'
  \set outcome DRY-RUN
\endif

\echo '== RECORD (counts only: log it on VEZHA-204 together with the commit id and the SHA-256 of this file; an apply also wrote one AuditRedaction row per affected cluster)'
SELECT now() AS at_utc, session_user AS operator_role, :'outcome' AS outcome,
       :'classes' AS classes, :'since' AS window_since, :'until' AS window_until,
       :'would_change'::bigint AS rows_that_would_change,
       CASE WHEN :'outcome' = 'APPLIED' THEN :'changed' ELSE '0' END AS rows_changed,
       current_setting('server_version') AS server_version,
       current_setting('default_transaction_read_only') AS default_read_only,
       :'VERSION_NUM' AS psql_version_num;
