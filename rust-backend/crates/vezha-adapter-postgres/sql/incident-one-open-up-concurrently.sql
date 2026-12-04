-- VEZHA-208 E-INC: the OWNER-RUN, non-blocking form of the "one open incident per alert" migration, which the start-up
-- schema (rust-backend/crates/vezha-backend/src/bootstrap/schema.rs, the block after `idx_incidents_cooldown_window`)
-- applies inside the one transaction every start runs behind the advisory lock. That form builds the unique index with
-- a plain `CREATE UNIQUE INDEX`, which takes a SHARE lock on `incidents` that no write passes while it scans the whole
-- table (and the ALTER TABLE statements before it hold the table until the script commits). For a table that already
-- holds many rows run THIS script instead, BEFORE the release that carries the block starts, outside any transaction
-- (`CREATE INDEX CONCURRENTLY` cannot run in one):
--
--     psql -v ON_ERROR_STOP=1 -f \
--         rust-backend/crates/vezha-adapter-postgres/sql/incident-one-open-up-concurrently.sql \
--         "$BUSINESS_DB_URL"
--
-- Each statement is the start-up block's, word for word (a test compares them), and does what it says there:
--   1. three additive columns (no table rewrite);
--   2. the key of every OPEN incident stored before the keys (rows lock one by one, no table lock);
--   3. every duplicate open incident of one key but the OLDEST is closed with a `Superseded` event (no row is deleted;
--      the survivor counts the closed ones as its repeats): re-running it changes nothing;
--   4. the unique partial index, built CONCURRENTLY (writes continue). The previous release keeps running while this
--      script runs: its incidents carry no key, so they are neither constrained nor touched.
-- The start-up block then finds the index and does nothing (it runs only while the index does not exist or is INVALID).
--
-- A build that was interrupted leaves an INVALID index under the same name, which `IF NOT EXISTS` takes for present
-- and which enforces nothing. Look for one, drop it and run this script again (the start-up block does the same
-- itself: it drops an INVALID index and builds again, inside its transaction):
--
--     SELECT indexrelid::regclass FROM pg_index
--         WHERE NOT indisvalid AND indrelid = 'incidents'::regclass;
--     DROP INDEX CONCURRENTLY idx_incidents_one_open_per_alert;
--
-- The down script (incident-one-open-down.sql) takes the whole migration back, the index however it was built.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS alert_key TEXT NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS last_notified_at TIMESTAMPTZ NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS repeat_count INTEGER NOT NULL DEFAULT 0;
UPDATE incidents i SET alert_key = CASE
    WHEN m.meta ->> 'group_id' ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        THEN 'group:' || lower(m.meta ->> 'group_id')
    WHEN m.meta ->> 'rule_id' ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        THEN 'rule:' || lower(m.meta ->> 'rule_id') || ':'
             || CASE WHEN jsonb_typeof(m.meta -> 'dim_hash') = 'string'
                     THEN m.meta ->> 'dim_hash' ELSE 'default' END
    END
FROM (SELECT id, CASE WHEN pg_input_is_valid(metadata_json, 'jsonb')
                      THEN metadata_json::jsonb END AS meta
      FROM incidents
      WHERE ended_at IS NULL AND alert_key IS NULL AND type = 'MetricAlert') m
WHERE i.id = m.id AND m.meta IS NOT NULL;
WITH ranked AS (
    SELECT id, COALESCE(started_at, created_at) AS t,
           row_number() OVER w AS rn, first_value(id) OVER w AS survivor
    FROM incidents
    WHERE ended_at IS NULL AND alert_key IS NOT NULL AND server_id IS NOT NULL
    WINDOW w AS (PARTITION BY cluster_id, server_id, alert_key
                 ORDER BY COALESCE(started_at, created_at), id)
), closed AS (
    UPDATE incidents i SET ended_at = NOW() FROM ranked r WHERE i.id = r.id AND r.rn > 1
    RETURNING i.id
), noted AS (
    INSERT INTO incident_events (id, incident_id, event_type, message)
    SELECT gen_random_uuid(), r.id, 'Superseded',
           'Closed as a duplicate of the open incident ' || r.survivor
           || ' (one open incident per alert, VEZHA-208 E-INC)'
    FROM ranked r WHERE r.rn > 1
)
UPDATE incidents s SET repeat_count = g.repeats, last_notified_at = g.last_t
FROM (SELECT survivor, count(*) - 1 AS repeats, max(t) AS last_t
      FROM ranked GROUP BY survivor HAVING count(*) > 1) g
WHERE s.id = g.survivor;
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_incidents_one_open_per_alert
    ON incidents (cluster_id, server_id, alert_key)
    WHERE ended_at IS NULL AND alert_key IS NOT NULL;
