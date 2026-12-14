-- VEZHA-208 S7b-1: the DOWN migration of the channel storage (rust-backend/crates/vezha-backend/src/bootstrap/schema.rs, the block
-- "VEZHA-208 S7b-1"). The up migration is additive and idempotent (it runs at every start); this script puts the database back in
-- the shape it had before it. It is NOT run by any start-up path: an operator runs it by hand, with the services that read the new
-- columns stopped, e.g.
--
--     psql -v ON_ERROR_STOP=1 -f rust-backend/crates/vezha-adapter-postgres/migrations/business/00000000000002_notification_channels_s7b/down.sql "$BUSINESS_DB_URL"
--
-- What it removes, and what it keeps:
--   * the delivery log table (`notification_deliveries`) and its three indexes: the log of the attempts is DELETED with it;
--   * the CLUSTER channels (the rows of `notification_channels` with `kind` set, the new kinds) are DELETED: they exist only in
--     the new shape (their secrets are sealed in a column that goes away), so no row of the old shape can hold them;
--   * the eleven columns, the three CHECK constraints (they go with their columns), the shape constraint and the index;
--   * KEPT, untouched: every LEGACY row (`kind` IS NULL: the Email and Telegram channels), with every column it had, byte for byte.
-- Running it twice is harmless (every statement is IF EXISTS). Running the up migration again afterwards recreates the new shape
-- (empty). One transaction: it either puts the old shape back whole or changes nothing. The transaction is the file's own (BEGIN .. COMMIT
-- below: `psql -v ON_ERROR_STOP=1 -f` stops at the first error and the open transaction ends with the session, so nothing is kept), and the
-- facility runs this file OUTSIDE its own transaction (`metadata.toml`: `run_in_transaction = false`), so that the file's COMMIT is the only one.
BEGIN;

-- VEZHA-29 S-RAW-1: the baseline migration (00000000000001) is what builds the shape this script takes away, and its own up is a no-op
-- here (00000000000002/up.sql). Forgetting the baseline's record makes the facility apply it again, idempotently, at the next `up`, so a revert
-- followed by a deploy puts the block back exactly as a restart did before the facility existed. (Every down of a block that lives in the baseline
-- does the same; the index-only downs do not need it.)
DO $vezha29down$ BEGIN IF to_regclass('__diesel_schema_migrations') IS NOT NULL THEN DELETE FROM __diesel_schema_migrations WHERE version = '00000000000001'; END IF; END $vezha29down$;

DROP TABLE IF EXISTS notification_deliveries;

-- the cluster channels go first: the shape constraint and the dropped columns would otherwise leave rows that mean nothing
DO $vezha208bdown$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'public' AND table_name = 'notification_channels' AND column_name = 'kind') THEN
        DELETE FROM notification_channels WHERE kind IS NOT NULL;
    END IF;
END
$vezha208bdown$;

-- S7b-2: a cluster channel has no user (`user_id` is NULLable since then); the cluster channels are gone, so the column is NOT NULL again
-- (a no-op on a database that never had the S7b-2 migration). The owner constraint and the two foreign keys of S7b-2 go with their
-- columns below (`cluster_id`, `created_by`, `updated_by`); the log's per-cluster index goes with its table.
ALTER TABLE notification_channels ALTER COLUMN user_id SET NOT NULL;

DROP INDEX IF EXISTS idx_notification_channels_cluster;
ALTER TABLE notification_channels DROP CONSTRAINT IF EXISTS notification_channels_cluster_shape_chk;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS version;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS updated_at;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS updated_by;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS created_by;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS retry_backoff_seconds;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS retry_max_attempts;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS min_severity;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS enabled;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS secrets_sealed;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS kind;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS cluster_id;

COMMIT;

