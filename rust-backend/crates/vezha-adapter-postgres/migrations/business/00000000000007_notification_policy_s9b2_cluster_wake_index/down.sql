-- VEZHA-208 S9b-2: the DOWN migration of the index `idx_notification_policy_rows_cluster_wake` (new with the facility: the old script
-- `notification-policy-s9b-down.sql` dropped the whole table, index included, and is now the down of 00000000000006, which the facility reverts
-- after this one). Drops an index and nothing else; running it twice is harmless.
DROP INDEX IF EXISTS idx_notification_policy_rows_cluster_wake;
