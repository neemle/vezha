-- VEZHA-208 S7d-1 QA (F-4): the OWNER-RUN, non-blocking form of the two indexes of the S7d-1 block of the start-up schema
-- (rust-backend/crates/vezha-backend/src/bootstrap/schema.rs). The start-up script builds them with a plain `CREATE INDEX` inside the
-- one transaction every start applies behind the advisory lock: a plain build takes a SHARE lock on `notification_deliveries` that no
-- INSERT passes, so on a large log (31 s for both indexes at 5.15 million rows, measured on the QA tip) every delivery attempt the
-- services write meanwhile waits for it, and the append's own `lock_timeout` (5 s) turns the wait into a lost log row. The log of a
-- deployment whose worker is not wired yet (S7d-2) is small and the plain build takes no time: this script is for the day the log is big.
--
-- Run it BEFORE the release that carries the S7d-1 block starts, outside any transaction (`CREATE INDEX CONCURRENTLY` cannot run in one):
--
--     psql -v ON_ERROR_STOP=1 -f rust-backend/crates/vezha-adapter-postgres/sql/notification-deliveries-s7d1-up-concurrently.sql "$BUSINESS_DB_URL"
--
-- The same build took 31 s here too, with the inserts of a concurrent load delayed by 1.4 s at most (the plain build blocked them for the
-- whole 31 s). The start-up script's `CREATE INDEX IF NOT EXISTS` then finds both names and builds nothing. The definitions below are the
-- start-up script's, word for word (a test of the adapter compares them).
--
-- A build that was interrupted leaves an INVALID index under the same name, which `IF NOT EXISTS` (here and at start-up) takes for
-- present and the planner ignores. Look for one, drop it and run the script again:
--
--     SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid AND indrelid = 'notification_deliveries'::regclass;
--     DROP INDEX CONCURRENTLY idx_notification_deliveries_cluster_id;      -- or idx_notification_deliveries_channel_cluster
--
-- The down script (notification-deliveries-s7d1-down.sql) removes both indexes, whichever way they were built.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_notification_deliveries_cluster_id
    ON notification_deliveries (cluster_id, id DESC) WHERE cluster_id IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_notification_deliveries_channel_cluster
    ON notification_deliveries (channel_id, cluster_id, id DESC) WHERE cluster_id IS NOT NULL;
