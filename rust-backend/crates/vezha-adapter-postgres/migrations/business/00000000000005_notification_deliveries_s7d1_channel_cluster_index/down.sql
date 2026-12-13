-- VEZHA-208 S7d-1: the DOWN migration of the per-channel index of the cluster-wide delivery history (see 00000000000004/down.sql: together the
-- two are the old script `notification-deliveries-s7d1-down.sql`). Drops an index and nothing else; running it twice is harmless.
DROP INDEX IF EXISTS idx_notification_deliveries_channel_cluster;
