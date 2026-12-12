-- VEZHA-208 E-INC: the DOWN migration of "one open incident per alert" (REVERSIBLE, rulebook 202.7). It takes back what
-- the start-up block of rust-backend/crates/vezha-backend/src/bootstrap/schema.rs (or the owner-run script
-- incident-one-open-up-concurrently.sql) did, in this order, in one transaction:
--   1. the unique partial index goes (whichever way it was built);
--   2. every incident the migration closed as a duplicate (it carries a `Superseded` event, which only the migration
--      writes) is OPEN again, and those events are removed: the table is as the previous release left it, duplicates
--      included (the previous release opens them itself, a rollback must not hide them);
--      (E-INC-2: the SURVIVOR of a group keeps what it carried from the duplicates, their highest severity, the title
--      of the newest incident that held it and the latest acknowledgement given to an incident of that severity: that
--      is the newer truth about the alert, and the duplicates it took them from are open again with their own values,
--      none of which the migration changed; the `SeverityRaised` event the collapse wrote is history and stays);
--   3. every OPEN offline-agent incident (`Connectivity`, key `agent-offline`; only this release writes them, and the
--      previous release would never close them) is closed with an `AutoResolved` event that says why;
--   4. the three columns go. The `repeat_count` and `last_notified_at` of an incident and the `AlertRepeated` and
--      `SeverityRaised` events and the closed `Connectivity` incidents this release wrote are history, not shape: they
--      stay (the previous release shows them like any other).
-- Run it with the release that carries the block STOPPED (a running one writes the columns, and would fail after
-- step 3):
--
--     psql -v ON_ERROR_STOP=1 -f \
--         rust-backend/crates/vezha-adapter-postgres/sql/incident-one-open-down.sql "$BUSINESS_DB_URL"
--
-- Idempotent: a second run, or a run on a database that never had the migration, changes nothing.
BEGIN;
DROP INDEX IF EXISTS idx_incidents_one_open_per_alert;
UPDATE incidents SET ended_at = NULL
WHERE id IN (SELECT incident_id FROM incident_events WHERE event_type = 'Superseded');
DELETE FROM incident_events WHERE event_type = 'Superseded';
DO $einc_down$
BEGIN
    -- only while the column is there: a second run (the column already dropped) must change nothing and fail nowhere
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = 'incidents' AND column_name = 'alert_key'
    ) THEN
        WITH gone AS (
            UPDATE incidents SET ended_at = NOW()
            WHERE type = 'Connectivity' AND alert_key = 'agent-offline' AND ended_at IS NULL
            RETURNING id
        )
        INSERT INTO incident_events (id, incident_id, event_type, message)
        SELECT gen_random_uuid(), id, 'AutoResolved',
               'Closed by the rollback of VEZHA-208 E-INC (offline-agent incidents)'
        FROM gone;
    END IF;
END
$einc_down$;
ALTER TABLE incidents DROP COLUMN IF EXISTS alert_key;
ALTER TABLE incidents DROP COLUMN IF EXISTS last_notified_at;
ALTER TABLE incidents DROP COLUMN IF EXISTS repeat_count;
COMMIT;
