-- VEZHA-29 S-RAW-9b (F-2 and F-4 of the S-RAW-9 QA), the third of four indexes of the foreign-key columns the baseline never indexed:
-- `licenses(customer_id)`, the licences of an account (the baseline has a PARTIAL unique index on the same column for trial licences only,
-- which no other read can use). See 00000000000011 for why the four exist, what they were measured to save, when a migration of this kind runs,
-- what bounds it and how to build it by hand first (the same statement, outside a transaction, then the facility's `IF NOT EXISTS` builds
-- nothing). An interrupted build leaves an INVALID index of the same name: look for one with
--
--     SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid AND indrelid = 'licenses'::regclass;
--
-- and drop it (`DROP INDEX CONCURRENTLY idx_licenses_customer_id;`) before you run the statement again; the facility does that itself for a
-- leftover of its own name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_licenses_customer_id
    ON licenses (customer_id);
