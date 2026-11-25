-- VEZHA-195: READ-ONLY detection of FOREIGN licence attachments, i.e. a server_license_assignments row
-- that attaches a licence of one customer to a server of a cluster that ANOTHER customer owns
-- (licenses.customer_id <> clusters.owner_id). VEZHA-73 stops new ones; a row made before that fix is
-- still active and keeps granting entitlement, because the effective-licence readers do not re-check
-- ownership. The runbook (how to run, triage, remediate) is the section "VEZHA-28 / VEZHA-195 hygiene
-- and runbook" of rust-backend/TESTING.md.
--
-- Run it against the BUSINESS database, as the platform OWNER, on production:
--     PGOPTIONS='-c default_transaction_read_only=on' \
--       psql "$BUSINESS_DB" -X -v ON_ERROR_STOP=1 -f scripts/ops/detect-foreign-licence-attachments.sql
-- Two read-only guards apply. (1) PGOPTIONS reaches the SERVER and makes the session default read-only
-- (the psql form `--set default_transaction_read_only=on` does NOT: it only sets a psql variable, verified
-- on a disposable Postgres, where a CREATE TABLE still succeeded under it). (2) The BEGIN READ ONLY below is
-- the guard that does NOT depend on how psql is invoked: Postgres refuses any write inside it. The file
-- contains no statement but BEGIN / SET LOCAL statement_timeout / SELECT / ROLLBACK
-- (scripts/ops/test-detect-foreign-licence-attachments.sh checks that). No agent runs it
-- on production data: the owner does, and records the count and the triage on VEZHA-195.
--
-- Output: 1. the counts, 2. every foreign row (the exact query of the ticket), 3. the rows that are
-- not deactivated (the ticket's `AND sla.deactivated_at IS NULL` variant), 4. the rows that are IN FORCE
-- TODAY by the dates and flags (the predicate of licence_resolver::in_force WITHOUT its level parse, so it
-- can over-report a row the resolver would not grant, never hide one), 5. who
-- attached the not-deactivated rows (for the triage). Only ids, names, levels, dates and the actor's
-- platform-admin flag are printed; no secret column and no e-mail address is read. The output is
-- operator-only: post it as the runbook says (counts, redacted), never raw.
BEGIN READ ONLY;
SET LOCAL statement_timeout = '2min';

\echo '== 1. counts: foreign rows, not deactivated, in force today'
SELECT count(*) AS foreign_rows,
       count(*) FILTER (WHERE sla.deactivated_at IS NULL) AS not_deactivated,
       count(*) FILTER (WHERE sla.deactivated_at IS NULL
                          AND l.is_active AND l.paused_at IS NULL AND l.deleted_at IS NULL
                          AND sla.activates_at <= CURRENT_DATE
                          AND l.start_date <= CURRENT_DATE AND l.end_date >= CURRENT_DATE) AS in_force_today
FROM server_license_assignments sla
JOIN licenses l ON l.id = sla.license_id
JOIN servers s ON s.id = sla.server_id
JOIN clusters c ON c.id = s.cluster_id
WHERE l.customer_id <> c.owner_id;

\echo '== 2. every foreign row (deactivated ones included: history)'
SELECT sla.id, sla.server_id, s.name, c.id AS cluster_id, c.owner_id, l.id AS license_id, l.customer_id, l.level,
       l.end_date, sla.activates_at, sla.deactivated_at, l.is_active, l.deleted_at
FROM server_license_assignments sla
JOIN licenses l ON l.id = sla.license_id
JOIN servers s ON s.id = sla.server_id
JOIN clusters c ON c.id = s.cluster_id
WHERE l.customer_id <> c.owner_id
ORDER BY sla.created_at, sla.id;

\echo '== 3. foreign rows that are NOT deactivated (they still grant entitlement unless the licence itself is ended, paused, cancelled or deleted)'
SELECT sla.id, sla.server_id, s.name, c.id AS cluster_id, c.owner_id, l.id AS license_id, l.customer_id, l.level,
       l.end_date, sla.activates_at, sla.deactivated_at, l.is_active, l.deleted_at
FROM server_license_assignments sla
JOIN licenses l ON l.id = sla.license_id
JOIN servers s ON s.id = sla.server_id
JOIN clusters c ON c.id = s.cluster_id
WHERE l.customer_id <> c.owner_id AND sla.deactivated_at IS NULL
ORDER BY sla.created_at, sla.id;

\echo '== 4. foreign rows in force today by the dates and flags (the predicate of licence_resolver::in_force without its level parse: can over-report, never hides a row)'
SELECT sla.id, sla.server_id, s.name, c.id AS cluster_id, c.owner_id, l.id AS license_id, l.customer_id, l.level,
       l.end_date, sla.activates_at, sla.deactivated_at, l.is_active, l.deleted_at
FROM server_license_assignments sla
JOIN licenses l ON l.id = sla.license_id
JOIN servers s ON s.id = sla.server_id
JOIN clusters c ON c.id = s.cluster_id
WHERE l.customer_id <> c.owner_id
  AND sla.deactivated_at IS NULL
  AND l.is_active AND l.paused_at IS NULL AND l.deleted_at IS NULL
  AND sla.activates_at <= CURRENT_DATE
  AND l.start_date <= CURRENT_DATE AND l.end_date >= CURRENT_DATE
ORDER BY sla.created_at, sla.id;

\echo '== 5. who attached the not-deactivated foreign rows (audit_log LicenseAssign, written since VEZHA-82/194; an older attach, or one removed by the audit retention, has no row: attached_at is then empty; one row per assignment: the EARLIEST audit row)'
SELECT al.created_at AS attached_at, al.actor_id, u.is_admin AS actor_is_platform_admin,
       sla.id AS assignment_id, c.owner_id AS cluster_owner, l.customer_id AS licence_customer
FROM server_license_assignments sla
JOIN licenses l ON l.id = sla.license_id
JOIN servers s ON s.id = sla.server_id
JOIN clusters c ON c.id = s.cluster_id
LEFT JOIN LATERAL (SELECT a.created_at, a.actor_id FROM audit_log a
                   WHERE a.action = 'LicenseAssign' AND a.metadata->>'assignment_id' = sla.id::text
                   ORDER BY a.created_at, a.id LIMIT 1) al ON TRUE
LEFT JOIN app_users u ON u.id = al.actor_id
WHERE l.customer_id <> c.owner_id AND sla.deactivated_at IS NULL
ORDER BY al.created_at, sla.id;

ROLLBACK;
