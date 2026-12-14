-- VEZHA-29 S-RAW-9b (F-2 and F-4 of the S-RAW-9 QA), the last of four indexes of the foreign-key columns the baseline never indexed:
-- `alert_rules(cluster_id)`, the alert rules of a cluster (`alert_count` of every cluster of the admin list was a sequential scan of the
-- table per cluster: after the other three indexes it is what is left). See 00000000000011 for why the four exist, what they were measured to
-- save, when a migration of this kind runs, what bounds it and how to build it by hand first (the same statement, outside a transaction, then
-- the facility's `IF NOT EXISTS` builds nothing). An interrupted build leaves an INVALID index of the same name: look for one with
--
--     SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid AND indrelid = 'alert_rules'::regclass;
--
-- and drop it (`DROP INDEX CONCURRENTLY idx_alert_rules_cluster_id;`) before you run the statement again; the facility does that itself for a
-- leftover of its own name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alert_rules_cluster_id
    ON alert_rules (cluster_id);
