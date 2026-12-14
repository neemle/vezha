//! The views the migrations define (VEZHA-29 S-RAW-9b), declared as tables, which is what diesel makes of a view: a read-only relation
//! with named columns. Each is created by a numbered migration of the business set (`migrations/business/00000000000010_account_count_views`,
//! the only place its SQL lives); nothing here writes, and no statement in this crate names the SQL of a view.
//!
//! **What they are for.** The customers list of the platform administrator ranks the accounts by how many clusters, servers or licences each
//! owns. The old statement joined three derived tables (`SELECT owner_id, COUNT(*) .. GROUP BY owner_id`) to the accounts: the child rows are
//! aggregated FIRST, so the join sees one row per owner that has children (12,500 on the S-RAW-9 QA's lab of 150,000 accounts) and not one per
//! child. diesel has no derived table in `FROM`, and every typed twin of it that was measured loses on the lab of the record: the
//! correlated subselect reads the child table once per account, the left join with `GROUP BY account` groups all 150,000 accounts after the
//! join (`## VEZHA-29 S-RAW-9b`, section 3). A view of the aggregate selected like a table is the shape the program's plan (section 3, the
//! derived-table row) names for it, and the planner flattens it back into the old statement's plan.
//!
//! One view per count, not one view of three: a ranking reads ONE count, and a view that joined the three aggregates would compute all three
//! for it (as the old statement always did). The rows are the owners that have at least one child; an owner without any has no row, so a
//! reader joins with a LEFT JOIN and reads `coalesce(count, 0)`.

diesel::table! {
    /// The clusters each account owns: one row per account that owns at least one.
    vezha_cluster_counts (account_id) {
        /// The owner.
        account_id -> Uuid,
        /// How many clusters it owns.
        cnt -> BigInt,
    }
}

diesel::table! {
    /// The servers in the clusters each account owns: one row per account with at least one server.
    vezha_server_counts (account_id) {
        /// The owner of the cluster the servers are in.
        account_id -> Uuid,
        /// How many servers.
        cnt -> BigInt,
    }
}

diesel::table! {
    /// The licences each account holds that are not deleted (a paused or cancelled one counts): one row per account with at least one.
    vezha_license_counts (account_id) {
        /// The licensee.
        account_id -> Uuid,
        /// How many licences.
        cnt -> BigInt,
    }
}

use crate::schema::app_users;

diesel::allow_tables_to_appear_in_same_query!(
    vezha_cluster_counts,
    vezha_server_counts,
    vezha_license_counts,
    app_users,
);
