-- VEZHA-208 S7d-1 (QA F-4), the second index of the block, as a numbered migration of the facility (VEZHA-29 S-RAW-1). See
-- 00000000000004 for why it is a `CREATE INDEX CONCURRENTLY` of its own (`run_in_transaction = false`, one statement per migration) and what to
-- do with an INTERRUPTED build (an INVALID index under the same name). The definition below is the baseline's, word for word (a test of the
-- adapter compares them).
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_notification_deliveries_channel_cluster
    ON notification_deliveries (channel_id, cluster_id, id DESC) WHERE cluster_id IS NOT NULL;
