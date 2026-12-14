-- VEZHA-29 S-RAW-9b (F-2 of the S-RAW-9 QA): the three views the platform administrator's customers list ranks by. They are the typed twin
-- of what the old statement joined as derived tables, `(SELECT owner_id, COUNT(*) FROM clusters GROUP BY owner_id)` and its two siblings,
-- which diesel cannot write in a `FROM` (the raw-SQL removal plan, section 3: "a migration-defined VIEW selected like a table"). The child
-- rows are aggregated BEFORE the join to the accounts, so the join sees one row per owner that has children and not one per child; the
-- planner flattens a view like this into exactly the old statement's plan, and it can leave out the two it does not read.
--
-- One view per count, not one of three: a ranking reads ONE count, and a view joining the three aggregates would compute all three for it.
-- A row exists only for an account that has at least one child (a GROUP BY has no row for an empty group): a reader LEFT JOINs the account
-- and reads `coalesce(cnt, 0)`. `account_id` is the grouping column, so a filter on it (`account_id = ANY(..)`, the counts of the accounts of
-- one page) is pushed below the aggregate and probes `clusters(owner_id)`, `servers(cluster_id)` and `licenses(customer_id)` (the indexes
-- of the migrations 11 to 13).
--
-- `vezha_license_counts` counts the licences that are not deleted (a paused or a cancelled one counts), as the old derived table did.
-- A view is a plain `CREATE OR REPLACE VIEW`: nothing is read or locked beyond the catalogue, so it is instantaneous and runs in the
-- facility's transaction. It holds no data and no ORDER BY. It is IDEMPOTENT like the baseline it follows (`OR REPLACE`, the same columns):
-- a database whose bookkeeping table was lost, or whose views were made by hand, applies it again without an error.
CREATE OR REPLACE VIEW vezha_cluster_counts AS
    SELECT owner_id AS account_id, COUNT(*)::BIGINT AS cnt FROM clusters GROUP BY owner_id;

CREATE OR REPLACE VIEW vezha_server_counts AS
    SELECT cl.owner_id AS account_id, COUNT(*)::BIGINT AS cnt
        FROM servers sv JOIN clusters cl ON cl.id = sv.cluster_id
        GROUP BY cl.owner_id;

CREATE OR REPLACE VIEW vezha_license_counts AS
    SELECT customer_id AS account_id, COUNT(*)::BIGINT AS cnt FROM licenses WHERE deleted_at IS NULL GROUP BY customer_id;
