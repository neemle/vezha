-- VEZHA-29 S-RAW-9b: the DOWN migration of the index `idx_alert_rules_cluster_id`. Drops an index and nothing else: no row, column, table or
-- constraint is touched. Running it twice is harmless.
--
-- NOT IN A TRANSACTION, ON PURPOSE (VEZHA-29 S-RAW-1b, QF-2 and QF-3): `DROP INDEX CONCURRENTLY` takes no lock that stops a writer and cannot
-- run in a transaction block. ONE statement, atomic by itself. Run it with `psql -v ON_ERROR_STOP=1 -f <this file> "$BUSINESS_DB_URL"`, NEVER
-- with `-1` / `--single-transaction`. The facility runs it outside a transaction too (`metadata.toml`), and also to drop a half-built INVALID
-- copy of this index before it builds it again. After a run BY HAND the version stays recorded: see the remedy in the module header of
-- `migrator.rs` (S-RAW-1c, QB-7).
DROP INDEX CONCURRENTLY IF EXISTS idx_alert_rules_cluster_id;
