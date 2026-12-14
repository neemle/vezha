-- VEZHA-208 S7d-1: the DOWN migration of the per-channel index of the cluster-wide delivery history (see 00000000000004/down.sql: together the
-- two are the old script `notification-deliveries-s7d1-down.sql`). Drops an index and nothing else; running it twice is harmless.
--
-- NOT IN A TRANSACTION, ON PURPOSE (VEZHA-29 S-RAW-1b, QF-2 and QF-3): `DROP INDEX CONCURRENTLY` takes no lock that stops a writer and cannot
-- run in a transaction block. ONE statement, atomic by itself. Run it with `psql -v ON_ERROR_STOP=1 -f <this file> "$BUSINESS_DB_URL"`, NEVER
-- with `-1` / `--single-transaction`. The facility runs it outside a transaction too (`metadata.toml`), and also to drop a half-built INVALID
-- copy of this index before it builds it again.
DROP INDEX CONCURRENTLY IF EXISTS idx_notification_deliveries_channel_cluster;
