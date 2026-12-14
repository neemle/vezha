//! VEZHA-29 S-RAW-2: the five query shapes that the later slices of the raw-SQL removal would otherwise meet for the first time,
//! written once as macros (a query type cannot be named, and a boxed query cannot carry a lock, so each shape is the TEXT of an
//! expression) and used twice: `tests/functions_types.rs` builds them (compile proof, the generated SQL text), and
//! `tests/functions_db.rs` runs them against a real server. Included by those two with
//! `#[macro_use] #[path = "common/shapes.rs"] mod shapes;`.
//!
//! | macro | the shape | the statement that needs it |
//! |---|---|---|
//! | [`filtered_aggregate!`] | `count(..) FILTER (WHERE ..)`, `min(..) FILTER (WHERE ..)` | the admin counts, the evaluator's presence facts |
//! | [`distinct_on_query!`] | `SELECT DISTINCT ON (..) .. ORDER BY ..` | the admin list of one row per cluster |
//! | [`doomed_batch!`] | `DELETE .. WHERE id IN (SELECT id FROM <same table> .. LIMIT n FOR UPDATE SKIP LOCKED)` | the audit retention batch (S-RAW-13) |
//! | [`record_read!`] | `SELECT f(..)` of a set-returning function that answers a composite, read as `Record<(..)>` | `vezha_metrics_coarse` (S-RAW-14) |
//! | [`nested_lock_query!`] | `FOR UPDATE SKIP LOCKED` over one table with scalar sub-selects that lock too (`FOR KEY SHARE SKIP LOCKED`, and a `FOR UPDATE` without `OF`) | the identity-rotation sweeper (S-RAW-8) |

#![allow(dead_code, unused_macros, unused_imports)]

use diesel::pg::sql_types::Record;
use diesel::sql_types::{Jsonb, Text};

// The audit table a second time, for the sub-select of the batch (the delete is on `audit_log` itself: a sub-select on the same
// table needs an alias).
use vezha_adapter_postgres::schema::audit_log;
diesel::alias!(audit_log as doomed_log: DoomedLog);

diesel::define_sql_function! {
    /// `jsonb_each(value)`: a set-returning function that answers a composite; in a select list it is one `record` per row,
    /// which is what a migration-defined `RETURNS TABLE (..)` function looks like to the client.
    fn jsonb_each(value: Jsonb) -> Record<(Text, Jsonb)>;
}

/// `SELECT cluster_id, count(id) FILTER (WHERE ended_at IS NULL), min(started_at) FILTER (WHERE ended_at IS NULL)
/// FROM incidents GROUP BY cluster_id`.
macro_rules! filtered_aggregate {
    () => {{
        use diesel::dsl::{count, min};
        use diesel::expression_methods::AggregateExpressionMethods;
        use diesel::prelude::*;
        use vezha_adapter_postgres::schema::incidents;
        incidents::table.group_by(incidents::cluster_id).select((
            incidents::cluster_id,
            count(incidents::id).aggregate_filter(incidents::ended_at.is_null()),
            min(incidents::started_at).aggregate_filter(incidents::ended_at.is_null()),
        ))
    }};
}

/// `SELECT DISTINCT ON (cluster_id) cluster_id, id FROM servers ORDER BY cluster_id, created_at DESC`.
macro_rules! distinct_on_query {
    () => {{
        use vezha_adapter_postgres::schema::servers;
        servers::table
            .distinct_on(servers::cluster_id)
            .order((servers::cluster_id, servers::created_at.desc()))
            .select((servers::cluster_id, servers::id))
    }};
}

/// The sub-select of the audit retention batch: the oldest `$limit` rows that are not MCP rows, locked and skipped when
/// another transaction holds them.
macro_rules! doomed_batch {
    ($limit:expr) => {{
        use diesel::prelude::*;
        use vezha_adapter_postgres::functions::left;
        use vezha_adapter_postgres::schema::audit_log;
        crate::shapes::doomed_log
            .select(crate::shapes::doomed_log.field(audit_log::id))
            .filter(left(crate::shapes::doomed_log.field(audit_log::action), 3).ne("Mcp"))
            .order(crate::shapes::doomed_log.field(audit_log::created_at))
            .limit($limit)
            .for_update()
            .skip_locked()
    }};
}

/// `DELETE FROM audit_log WHERE id IN (<doomed_batch>)`.
macro_rules! skip_locked_delete {
    ($limit:expr) => {{
        use diesel::prelude::*;
        use vezha_adapter_postgres::schema::audit_log;
        diesel::delete(audit_log::table.filter(audit_log::id.eq_any(doomed_batch!($limit))))
    }};
}

/// `SELECT jsonb_each($1)`: one `record (text, jsonb)` per key of the object.
macro_rules! record_read {
    ($json:expr) => {{
        use diesel::prelude::*;
        use diesel::sql_types::Jsonb;
        diesel::select(crate::shapes::jsonb_each($json.into_sql::<Jsonb>()))
    }};
}

/// The sweeper's shape: `FOR UPDATE SKIP LOCKED` over `servers` (one table, so no `OF`), the cluster row key-share-locked and
/// skipped in a scalar sub-select, the owner row read `FOR UPDATE` (no `OF`) in another.
macro_rules! nested_lock_query {
    () => {{
        use diesel::prelude::*;
        use vezha_adapter_postgres::schema::{clusters, servers};
        let cluster_of = clusters::table
            .filter(clusters::id.eq(servers::cluster_id))
            .select(clusters::id)
            .for_key_share()
            .skip_locked()
            .single_value();
        let owner_of = clusters::table
            .filter(clusters::id.eq(servers::cluster_id))
            .select(clusters::owner_id)
            .for_update()
            .single_value();
        servers::table
            .filter(cluster_of.is_not_null())
            .filter(owner_of.is_not_null())
            .select(servers::id)
            .order(servers::created_at)
            .limit(10)
            .for_update()
            .skip_locked()
    }};
}
