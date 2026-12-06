-- VEZHA-208 E-INC: the OWNER-RUN, non-blocking form of the "one open incident per alert" migration, which the start-up
-- schema (rust-backend/crates/vezha-backend/src/bootstrap/schema.rs, the block after the `incident_events` table)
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
--      a closed one ends where it started, so it adds no duration; the survivor ADDS the repeats of the closed ones to
--      its own, each closed duplicate counting for its own `repeat_count` and at least one (the notice that opened
--      it), carries the highest severity of the group with the title and the metadata of the newest incident that
--      held it, and the latest acknowledgement given to an incident of that severity): re-running it changes nothing;
--   4. every open keyed incident that never notified gets a last notice of NOW (a migrated incident is not told again
--      at the first breach after the upgrade); only rows without a value, so a re-run changes nothing;
--   5. the unique partial index, built CONCURRENTLY (writes continue). The previous release keeps running while this
--      script runs: its incidents carry no key, so they are neither constrained nor touched.
-- The start-up block REFUSES to do this itself above 2000 open incidents (it warns and names this script; E-INC-3,
-- QF-3: the inline form blocks every read and write of `incidents` for 13 s at 2000 open incidents on a table of
-- 500000 rows, this script blocks nothing: its worst write wait was 0.9 s); on such a table this script is the only way
-- to build the index. RUN IT BEFORE THE RELEASE on every installation that has more than 2000 open incidents: the
-- evaluator then finds every open incident keyed. Without it the service still starts and ADOPTS the keyless open
-- incidents at their first evaluation (E-INC-3, QF-1: they are keyed, not announced again), but the index is absent
-- until this script has run.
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
         AND (jsonb_typeof(m.meta -> 'dim_hash') IS DISTINCT FROM 'string'
              OR char_length(m.meta ->> 'dim_hash') <= 64)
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
    SELECT id, severity, title, acknowledged_at, acknowledged_by, COALESCE(started_at, created_at) AS t,
           repeat_count, metadata_json, row_number() OVER w AS rn, first_value(id) OVER w AS survivor
    FROM incidents
    WHERE ended_at IS NULL AND alert_key IS NOT NULL AND server_id IS NOT NULL
    WINDOW w AS (PARTITION BY cluster_id, server_id, alert_key
                 ORDER BY COALESCE(started_at, created_at), id)
), dups AS (
    SELECT survivor, COALESCE(sum(GREATEST(repeat_count, 1)) FILTER (WHERE rn > 1), 0) AS repeats,
           bool_or(severity = 'Critical') AS crit,
           COALESCE(bool_or(severity = 'Critical') FILTER (WHERE rn = 1), false) AS was_crit
    FROM ranked GROUP BY survivor HAVING count(*) > 1
), closed AS (
    UPDATE incidents i SET ended_at = r.t FROM ranked r WHERE i.id = r.id AND r.rn > 1
    RETURNING i.id
), noted AS (
    INSERT INTO incident_events (id, incident_id, event_type, message)
    SELECT gen_random_uuid(), r.id, 'Superseded',
           'Closed as a duplicate of the open incident ' || r.survivor
           || ' (one open incident per alert, VEZHA-208 E-INC)'
    FROM ranked r WHERE r.rn > 1
), raised AS (
    INSERT INTO incident_events (id, incident_id, event_type, message)
    SELECT gen_random_uuid(), d.survivor, 'SeverityRaised',
           'Severity raised to Critical: a duplicate open incident, closed as Superseded, was Critical'
    FROM dups d WHERE d.crit AND NOT d.was_crit
)
UPDATE incidents s SET repeat_count = LEAST(s.repeat_count + d.repeats, 2147483647),
    severity = CASE WHEN d.crit THEN 'Critical' ELSE s.severity END,
    title = CASE WHEN d.crit AND NOT d.was_crit THEN COALESCE(c.title, s.title) ELSE s.title END,
    metadata_json = CASE WHEN d.crit AND NOT d.was_crit THEN COALESCE(c.metadata_json, s.metadata_json)
                         ELSE s.metadata_json END,
    acknowledged_at = a.acknowledged_at, acknowledged_by = a.acknowledged_by
FROM dups d
LEFT JOIN LATERAL (SELECT r.title, r.metadata_json FROM ranked r
                   WHERE r.survivor = d.survivor AND r.severity = 'Critical'
                   ORDER BY r.t DESC, r.id LIMIT 1) c ON true
LEFT JOIN LATERAL (SELECT r.acknowledged_at, r.acknowledged_by FROM ranked r
                   WHERE r.survivor = d.survivor AND r.acknowledged_at IS NOT NULL
                     AND (r.severity = 'Critical') = d.crit
                   ORDER BY r.acknowledged_at DESC, r.id LIMIT 1) a ON true
WHERE s.id = d.survivor;
UPDATE incidents SET last_notified_at = NOW()
WHERE ended_at IS NULL AND alert_key IS NOT NULL AND last_notified_at IS NULL;
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_incidents_one_open_per_alert
    ON incidents (cluster_id, server_id, alert_key)
    WHERE ended_at IS NULL AND alert_key IS NOT NULL;
