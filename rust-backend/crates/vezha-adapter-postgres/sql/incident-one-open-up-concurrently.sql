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
--   2. every duplicate open incident of one key (the key of a keyless one is read from its metadata, as step 3 does)
--      but ONE is closed with a `Superseded` event (no row is deleted; a closed one ends where it started, so it adds
--      no duration). The survivor is the incident that ALREADY HAS the key, if there is one (E-INC-5, F-2: a keyless
--      straggler an older release wrote after the index was built is folded into it), else the OLDEST. The survivor
--      ADDS the repeats of the closed ones to its own, each closed duplicate counting for its own `repeat_count` and at
--      least one (the notice that opened it), carries the highest severity of the group with the title and, when it was
--      keyless, the metadata of the newest incident that held it (a keyed survivor keeps its own metadata and takes
--      only that incident's `threshold`), and the latest acknowledgement given to an incident of that severity:
--      re-running it changes nothing, and it is the remedy when an older release has written keyless stragglers;
--   3. the key of every OPEN incident stored before the keys (rows lock one by one, no table lock; after step 2 no
--      key is held twice, so the unique index never stops this step);
--   4. every open keyed incident that never notified gets a last notice of NOW (a migrated incident is not told again
--      at the first breach after the upgrade); only rows without a value, so a re-run changes nothing;
--   5. the unique partial index, built CONCURRENTLY (writes continue). The previous release keeps running while this
--      script runs: its incidents carry no key, so they are neither constrained nor touched. A keyless incident it
--      opens between step 2 and step 3 that duplicates a key can still stop step 3 (`duplicate key value violates
--      unique constraint "idx_incidents_one_open_per_alert"`, nothing keyed by that statement): run the script again;
--   6. a check (E-INC-6, N-2): the last statement FAILS (psql with ON_ERROR_STOP=1 exits with 3) when the index is
--      INVALID, and says what the owner does, see the last paragraph; on a valid index it answers 1.
-- The start-up block REFUSES to do this itself above 2000 open incidents (it warns and names this script; E-INC-3,
-- QF-3: the inline form blocks every read and write of `incidents` for 13 s at 2000 open incidents on a table of
-- 500000 rows); on such a table this script is the only way to build the index. It blocks no read or write of the TABLE
-- (its worst write wait was 0.9 s), but the ROWS that a statement updates stay locked until that statement ends (a
-- statement is one transaction): the collapse (step 2) locks the duplicates it closes and the survivors it changes, the
-- keying (step 3) every open keyless incident it keys. An evaluator that touches such a row (a repeat, a raise) waits,
-- and past its `lock_timeout` of 5 s it logs a lock timeout and repeats the touch with the next message; nothing is
-- lost and nothing hangs. RUN IT IN A QUIET WINDOW: the evaluator may log lock timeouts during the run. Measured on a
-- 500000-row table (E-INC-6, a loaded host): with 28895 open duplicates the first run takes 7 to 13 s and the longest
-- wait of an update of a locked row was 1.7 to 2.8 s; with 57497 14 s and 2.8 s; with 114458 35 to 58 s and 5.6 s.
-- (The collapse reads its rows once now; the form of E-INC-5 took 30 to 37 s with waits of 16 to 25 s, 90 to 109 s, and
-- 6 to 11 minutes, growing with the square of the open duplicates.)
-- RUN IT BEFORE THE RELEASE on every installation that has more than 2000 open incidents: the evaluator then finds
-- every open incident keyed. Without it the service still starts and ADOPTS the keyless open incidents at their first
-- evaluation (E-INC-3, QF-1: they are keyed, not announced again), but the index is absent until this script has run.
-- The start-up block then finds the index and does nothing (it runs only while the index does not exist or is INVALID).
--
-- A build that was interrupted leaves an INVALID index under the same name, which `IF NOT EXISTS` takes for present
-- and which enforces nothing, so a run that ends here would otherwise look like a success (E-INC-6, N-2): the last
-- statement of this script FAILS then (psql exits with 3), with the message that the index is INVALID. The owner drops
-- the index (this script does not drop anything) and runs the script again; the start-up block does the same itself:
-- it drops an INVALID index and builds again, inside its transaction:
--
--     SELECT indexrelid::regclass FROM pg_index
--         WHERE NOT indisvalid AND indrelid = 'incidents'::regclass;
--     DROP INDEX CONCURRENTLY idx_incidents_one_open_per_alert;
--
-- The down script (incident-one-open-down.sql) takes the whole migration back, the index however it was built.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS alert_key TEXT NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS last_notified_at TIMESTAMPTZ NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS repeat_count INTEGER NOT NULL DEFAULT 0;
WITH parsed AS (
    SELECT i.id, i.cluster_id, i.alert_key, i.severity, i.title, i.acknowledged_at, i.acknowledged_by,
           i.server_id, COALESCE(i.started_at, i.created_at) AS t, i.repeat_count, i.metadata_json,
           COALESCE(i.alert_key, CASE
               WHEN m.meta ->> 'group_id' ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
                   THEN 'group:' || lower(m.meta ->> 'group_id')
               WHEN m.meta ->> 'rule_id' ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
                    AND (jsonb_typeof(m.meta -> 'dim_hash') IS DISTINCT FROM 'string'
                         OR char_length(m.meta ->> 'dim_hash') <= 64)
                   THEN 'rule:' || lower(m.meta ->> 'rule_id') || ':'
                        || CASE WHEN jsonb_typeof(m.meta -> 'dim_hash') = 'string'
                                THEN m.meta ->> 'dim_hash' ELSE 'default' END
               END) AS k
    FROM incidents i
    CROSS JOIN LATERAL (SELECT CASE WHEN i.alert_key IS NULL AND i.type = 'MetricAlert'
                                         AND pg_input_is_valid(i.metadata_json, 'jsonb')
                                    THEN i.metadata_json::jsonb END AS meta) m
    WHERE i.ended_at IS NULL AND i.server_id IS NOT NULL AND (i.alert_key IS NOT NULL OR i.type = 'MetricAlert')
), ranked AS (
    SELECT id, severity, title, acknowledged_at, acknowledged_by, t, repeat_count, metadata_json, k,
           alert_key IS NOT NULL AS keyed, row_number() OVER w AS rn, first_value(id) OVER w AS survivor
    FROM parsed WHERE k IS NOT NULL
    WINDOW w AS (PARTITION BY cluster_id, server_id, k ORDER BY alert_key IS NULL, t, id)
), dups AS (
    SELECT survivor, COALESCE(sum(GREATEST(repeat_count, 1)) FILTER (WHERE rn > 1), 0) AS repeats,
           bool_or(severity = 'Critical') AS crit,
           COALESCE(bool_or(severity = 'Critical') FILTER (WHERE rn = 1), false) AS was_crit,
           COALESCE(bool_or(keyed) FILTER (WHERE rn = 1), false) AS was_keyed
    FROM ranked GROUP BY survivor HAVING count(*) > 1
), closed AS (
    UPDATE incidents i SET ended_at = r.t, alert_key = r.k FROM ranked r WHERE i.id = r.id AND r.rn > 1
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
), newest AS (
    SELECT x.survivor, x.title, x.metadata_json,
           CASE WHEN jsonb_typeof(m.meta -> 'threshold') = 'number'
                THEN jsonb_build_object('threshold', m.meta -> 'threshold')
                ELSE '{}'::jsonb END AS thr
    FROM (SELECT DISTINCT ON (survivor) survivor, title, metadata_json
          FROM ranked WHERE severity = 'Critical' ORDER BY survivor, t DESC, id) x
    CROSS JOIN LATERAL (SELECT CASE WHEN pg_input_is_valid(x.metadata_json, 'jsonb')
                                    THEN x.metadata_json::jsonb END AS meta) m
), acks AS (
    SELECT DISTINCT ON (survivor, severity = 'Critical') survivor, severity = 'Critical' AS crit,
           acknowledged_at, acknowledged_by
    FROM ranked WHERE acknowledged_at IS NOT NULL
    ORDER BY survivor, severity = 'Critical', acknowledged_at DESC, id
)
UPDATE incidents s SET repeat_count = LEAST(s.repeat_count + d.repeats, 2147483647),
    severity = CASE WHEN d.crit THEN 'Critical' ELSE s.severity END,
    title = CASE WHEN d.crit AND NOT d.was_crit THEN COALESCE(c.title, s.title) ELSE s.title END,
    metadata_json = CASE WHEN d.crit AND NOT d.was_crit
                         THEN CASE WHEN d.was_keyed AND jsonb_typeof(o.meta) = 'object'
                                   THEN (o.meta || c.thr)::text
                                   ELSE COALESCE(c.metadata_json, s.metadata_json) END
                         ELSE s.metadata_json END,
    acknowledged_at = a.acknowledged_at, acknowledged_by = a.acknowledged_by
FROM dups d
LEFT JOIN newest c ON c.survivor = d.survivor
LEFT JOIN (SELECT r.id, CASE WHEN pg_input_is_valid(r.metadata_json, 'jsonb')
                             THEN r.metadata_json::jsonb END AS meta
           FROM ranked r WHERE r.rn = 1) o ON o.id = d.survivor
LEFT JOIN acks a ON a.survivor = d.survivor AND a.crit = d.crit
WHERE s.id = d.survivor;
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
UPDATE incidents SET last_notified_at = NOW()
WHERE ended_at IS NULL AND alert_key IS NOT NULL AND last_notified_at IS NULL;
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_incidents_one_open_per_alert
    ON incidents (cluster_id, server_id, alert_key)
    WHERE ended_at IS NULL AND alert_key IS NOT NULL;
SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid
                         WHERE c.relname = 'idx_incidents_one_open_per_alert'
                           AND c.relnamespace = current_schema()::regnamespace AND x.indisvalid)
            THEN 1
            ELSE (SELECT 'the index idx_incidents_one_open_per_alert is INVALID (an earlier CREATE INDEX CONCURRENTLY was interrupted) and enforces nothing: the owner must drop it (the header of this script has the statement) and run this script again')::int
       END AS the_one_open_index_is_valid;
