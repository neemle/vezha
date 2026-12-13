-- VEZHA-208 S9b: the DOWN migration of the notification policy store (rust-backend/crates/vezha-backend/src/bootstrap/
-- schema.rs, the block "VEZHA-208 S9b"). The up migration is additive and idempotent (it runs at every start); this
-- script drops what it made: the four tables `notification_policy_clusters`, `notification_policy_rows`,
-- `notification_policy_outbox` and `notification_policy_log`, with their indexes. It is NOT run by any start-up path: an
-- operator runs it by hand, with the services that read the tables stopped, e.g.
--
--     psql -v ON_ERROR_STOP=1 -f \
--         rust-backend/crates/vezha-adapter-postgres/migrations/business/00000000000006_notification_policy_s9b/down.sql "$BUSINESS_DB_URL"
--
-- What it loses: the stored policies, the engine's state and the notices of the outbox that were not delivered yet.
-- Nothing writes these tables before the evaluator is wired (a later slice), so on a deployment that never wired it
-- nothing is lost. KEPT, untouched: every other table. Running it twice is harmless. One transaction: it drops all four
-- or none. The transaction is the file's own (BEGIN .. COMMIT below; `psql -v ON_ERROR_STOP=1 -f` stops at the first error and the open
-- transaction ends with the session), and the facility runs this file OUTSIDE its own transaction (`metadata.toml`:
-- `run_in_transaction = false`), so that the file's COMMIT is the only one.
BEGIN;

-- VEZHA-29 S-RAW-1: forget the baseline's record so that the next `up` applies it again (see 00000000000002/down.sql).
DO $vezha29down$ BEGIN IF to_regclass('__diesel_schema_migrations') IS NOT NULL THEN DELETE FROM __diesel_schema_migrations WHERE version = '00000000000001'; END IF; END $vezha29down$;

DROP TABLE IF EXISTS notification_policy_log;
DROP TABLE IF EXISTS notification_policy_outbox;
DROP TABLE IF EXISTS notification_policy_rows;
DROP TABLE IF EXISTS notification_policy_clusters;

COMMIT;

