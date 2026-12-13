-- VEZHA-208 S7b-2: the DOWN migration of the cluster-owned channels (rust-backend/crates/vezha-backend/src/bootstrap/schema.rs, the block
-- "VEZHA-208 S7b-2"). The up migration is additive and idempotent (it runs at every start); this script puts the database back in the
-- shape the S7b-1 release had it: a cluster channel belongs to a USER again (`user_id` NOT NULL, `ON DELETE CASCADE`), `created_by` and
-- `updated_by` have no foreign key. It is NOT run by any start-up path: an operator runs it by hand, with the services that read the new
-- shape stopped, e.g.
--
--     psql -v ON_ERROR_STOP=1 -f rust-backend/crates/vezha-adapter-postgres/migrations/business/00000000000003_notification_channels_s7b2/down.sql "$BUSINESS_DB_URL"
--
-- What it does, and what it keeps:
--   * every cluster channel that has no user (all of them, after the up migration) gets one: its creator, or, when the creator's account
--     is gone, the OWNER of its cluster. NO channel is deleted by this script;
--   * the owner constraint, the two foreign keys and the index of the per-cluster count are dropped, `user_id` is NOT NULL again;
--   * KEPT, untouched: every LEGACY row, byte for byte; every delivery row; the S7b-1 columns and table.
-- Running it twice is harmless. One transaction: it puts the old shape back whole or changes nothing. NOTE: after it, deleting the
-- account of a channel's user deletes the channel again (the hazard the up migration closed). The transaction is the file's own
-- (BEGIN .. COMMIT below; `psql -v ON_ERROR_STOP=1 -f` stops at the first error and the open transaction ends with the session), and the
-- facility runs this file OUTSIDE its own transaction (`metadata.toml`: `run_in_transaction = false`), so that the file's COMMIT is the only one.
BEGIN;

-- VEZHA-29 S-RAW-1: forget the baseline's record so that the next `up` applies it again (see 00000000000002/down.sql).
DO $vezha29down$ BEGIN IF to_regclass('__diesel_schema_migrations') IS NOT NULL THEN DELETE FROM __diesel_schema_migrations WHERE version = '00000000000001'; END IF; END $vezha29down$;

DROP INDEX IF EXISTS idx_notification_deliveries_cluster_origin_time;

ALTER TABLE notification_channels DROP CONSTRAINT IF EXISTS notification_channels_owner_chk;
ALTER TABLE notification_channels DROP CONSTRAINT IF EXISTS notification_channels_created_by_fkey;
ALTER TABLE notification_channels DROP CONSTRAINT IF EXISTS notification_channels_updated_by_fkey;

DO $vezha208b2down$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'public' AND table_name = 'notification_channels' AND column_name = 'cluster_id') THEN
        UPDATE notification_channels c
           SET user_id = COALESCE(c.created_by, (SELECT k.owner_id FROM clusters k WHERE k.id = c.cluster_id))
         WHERE c.user_id IS NULL AND c.cluster_id IS NOT NULL;
    END IF;
END
$vezha208b2down$;

ALTER TABLE notification_channels ALTER COLUMN user_id SET NOT NULL;

COMMIT;

