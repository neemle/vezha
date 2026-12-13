-- VEZHA-208 S7d-1: the DOWN migration of the index of the cluster-wide delivery history (the block "VEZHA-208 S7d-1" of the baseline). With
-- the next migration (00000000000005) it is the old script `notification-deliveries-s7d1-down.sql`, which dropped both indexes: the facility
-- reverts newest first, so `00000000000005` drops `idx_notification_deliveries_channel_cluster`, this one drops the other. It is run by an
-- operator (`migrate revert`, never by a start-up path), with the services that read the cluster-wide history stopped (the route still answers
-- without the index, but a page then walks the primary key). It drops an index and nothing else: no row, column, table or constraint is
-- touched. Running it twice is harmless.
DROP INDEX IF EXISTS idx_notification_deliveries_cluster_id;
