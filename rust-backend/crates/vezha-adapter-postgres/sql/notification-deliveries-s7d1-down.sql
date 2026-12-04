-- VEZHA-208 S7d-1: the DOWN migration of the index of the cluster-wide delivery history (rust-backend/crates/vezha-backend/src/bootstrap/schema.rs,
-- the block "VEZHA-208 S7d-1"). The up migration is additive and idempotent (it runs at every start); this script puts the database back in
-- the shape the S7b-2 release had it. It is NOT run by any start-up path: an operator runs it by hand, with the services that read the
-- cluster-wide history stopped (the route still answers without the index, but a page then walks the primary key), e.g.
--
--     psql -v ON_ERROR_STOP=1 -f rust-backend/crates/vezha-adapter-postgres/sql/notification-deliveries-s7d1-down.sql "$BUSINESS_DB_URL"
--
-- It drops indexes and nothing else: no row, column, table or constraint is touched. Running it twice is harmless. One transaction.
BEGIN;

DROP INDEX IF EXISTS idx_notification_deliveries_channel_cluster;
DROP INDEX IF EXISTS idx_notification_deliveries_cluster_id;

COMMIT;
