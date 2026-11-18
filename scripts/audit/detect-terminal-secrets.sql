-- VEZHA-138 part B: READ-ONLY detection of TerminalCommand audit rows that probably hold a secret.
-- Run against the BUSINESS database as a user that may read audit_log:
--     psql "$BUSINESS_DB" -X -f scripts/audit/detect-terminal-secrets.sql
-- It runs in a READ ONLY transaction (Postgres refuses any write, and the statement timeout below bounds
-- the scan) and prints no character of any stored command: a row is shown by id, cluster, time and length,
-- plus the program name (the first word, only when it is a plain word) of the line that prompted for the
-- secret or that carries it. Look the row up by id, with your own privileges, to see more. Candidates only:
-- expect false positives (a plain word typed after `sudo`) and false negatives (a password typed at a
-- prompt this list does not know, or inside a pasted block, which is stored as ONE merged line).
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5min';

\echo '== 1. TerminalCommand rows: how many, since when'
SELECT count(*) AS terminal_command_rows, min(created_at) AS oldest, max(created_at) AS newest
FROM audit_log WHERE action = 'TerminalCommand';

\echo '== 2. rows that probably ARE the secret: typed right after a command that prompts for one (echo off)'
-- same cluster + actor + server, within 3 minutes of the previous line, the previous line starts with a
-- program that asks for a secret, and this line is ONE token that is not a common word.
WITH c AS (
  SELECT id, cluster_id, created_at, metadata->>'command' AS cmd,
         lag(metadata->>'command') OVER w AS prev_cmd, lag(created_at) OVER w AS prev_at
  FROM audit_log
  WHERE action = 'TerminalCommand'
  WINDOW w AS (PARTITION BY cluster_id, actor_id, resource_id ORDER BY created_at, id)
)
SELECT id, cluster_id, created_at, length(cmd) AS len,
       CASE WHEN split_part(btrim(prev_cmd), ' ', 1) ~ '^[A-Za-z][A-Za-z0-9_./-]*$'
            THEN left(split_part(btrim(prev_cmd), ' ', 1), 20) ELSE '(not a plain word)' END AS prompting_program
FROM c
WHERE prev_cmd ~* '^\s*(sudo|su|ssh|scp|sftp|rsync|passwd|chpasswd|kinit|docker\s+login|podman\s+login|npm\s+login|gpg|openssl|mysql|mysqldump|psql|pg_dump|mongo|mongosh|redis-cli|ftp|telnet|vncpasswd|smbclient|htpasswd|cryptsetup|pass)(\s|$)'
  AND created_at - prev_at < interval '3 minutes'
  AND cmd !~ '\s'
  AND cmd !~* '^(y|n|yes|no|ls|ll|cd|pwd|exit|logout|clear|q|quit|ok|cat|top|htop|whoami|id|date|bash|sh|zsh)$'
  AND (length(cmd) >= 6 OR cmd ~ '[0-9]' OR cmd ~ '[^a-zA-Z]')
ORDER BY created_at DESC;

\echo '== 3. rows whose COMMAND LINE itself carries a secret'
SELECT a.id, a.cluster_id, a.created_at, length(a.metadata->>'command') AS len, m.why,
       CASE WHEN split_part(btrim(a.metadata->>'command'), ' ', 1) ~ '^[A-Za-z][A-Za-z0-9_./-]*$'
                 AND btrim(a.metadata->>'command') ~ '\s'
            THEN left(split_part(btrim(a.metadata->>'command'), ' ', 1), 20) ELSE '(not a plain word)' END AS program
FROM audit_log a
CROSS JOIN LATERAL (
  SELECT r.why FROM (VALUES
    ('cli password flag (mysql -pXXX, sshpass)', '(^|[\s;&|])(sshpass|mysql|mysqldump|mysqladmin)\s.*(\s-p\S|\s--password[= ])'),
    ('password/token flag',                       '\s--?(pass(word|wd)?|pwd|secret|token|api[_-]?key|auth(orization)?)[= ]\S'),
    ('secret-named variable assigned',           '(pass(word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|bearer)[A-Za-z0-9_]*\s*[=:]\s*\S'),
    ('credentials in a URL',                     '://[^/\s:@]+:[^/\s@]+@'),
    ('well-known credential format',             'AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY'),
    ('secret piped into passwd/su/login',        '\yecho\s+\S+\s*\|\s*(sudo\s+)?(passwd|chpasswd|su|docker\s+login)')
  ) AS r(why, re)
  WHERE a.metadata->>'command' ~* r.re
  LIMIT 1
) m
WHERE a.action = 'TerminalCommand'
ORDER BY a.created_at DESC;

\echo '== 4. very long lines (a paste, a key, several merged lines): longer than 200 characters'
SELECT id, cluster_id, created_at, length(metadata->>'command') AS len,
       CASE WHEN split_part(btrim(metadata->>'command'), ' ', 1) ~ '^[A-Za-z][A-Za-z0-9_./-]*$'
                 AND btrim(metadata->>'command') ~ '\s'
            THEN left(split_part(btrim(metadata->>'command'), ' ', 1), 20) ELSE '(not a plain word)' END AS program
FROM audit_log
WHERE action = 'TerminalCommand' AND length(metadata->>'command') > 200
ORDER BY len DESC LIMIT 100;

\echo '== 5. per cluster: distinct rows to review (sections 2 and 3 together)'
WITH c AS (
  SELECT id, cluster_id, created_at, metadata->>'command' AS cmd,
         lag(metadata->>'command') OVER w AS prev_cmd, lag(created_at) OVER w AS prev_at
  FROM audit_log
  WHERE action = 'TerminalCommand'
  WINDOW w AS (PARTITION BY cluster_id, actor_id, resource_id ORDER BY created_at, id)
), hit AS (
  SELECT id, cluster_id FROM c
  WHERE prev_cmd ~* '^\s*(sudo|su|ssh|scp|sftp|rsync|passwd|chpasswd|kinit|docker\s+login|podman\s+login|npm\s+login|gpg|openssl|mysql|mysqldump|psql|pg_dump|mongo|mongosh|redis-cli|ftp|telnet|vncpasswd|smbclient|htpasswd|cryptsetup|pass)(\s|$)'
    AND created_at - prev_at < interval '3 minutes'
    AND cmd !~ '\s'
    AND cmd !~* '^(y|n|yes|no|ls|ll|cd|pwd|exit|logout|clear|q|quit|ok|cat|top|htop|whoami|id|date|bash|sh|zsh)$'
    AND (length(cmd) >= 6 OR cmd ~ '[0-9]' OR cmd ~ '[^a-zA-Z]')
  UNION
  SELECT id, cluster_id FROM c
  WHERE cmd ~* '(^|[\s;&|])(sshpass|mysql|mysqldump|mysqladmin)\s.*(\s-p\S|\s--password[= ])'
     OR cmd ~* '\s--?(pass(word|wd)?|pwd|secret|token|api[_-]?key|auth(orization)?)[= ]\S'
     OR cmd ~* '(pass(word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|bearer)[A-Za-z0-9_]*\s*[=:]\s*\S'
     OR cmd ~* '://[^/\s:@]+:[^/\s@]+@'
     OR cmd ~* 'AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY'
     OR cmd ~* '\yecho\s+\S+\s*\|\s*(sudo\s+)?(passwd|chpasswd|su|docker\s+login)'
)
SELECT cluster_id, count(*) AS candidate_rows FROM hit GROUP BY cluster_id ORDER BY candidate_rows DESC;

ROLLBACK;
