//! VEZHA-29 S-RAW-2 QA: what the 40 `table!` declarations and the 6 catalogue relations say, read from the TYPES diesel built from
//! them (the column's `Column::NAME`, the `Expression::SqlType` of each column in `all_columns()` order, the primary key of the
//! table), NOT from the text of `src/schema.rs`: an independent reader of the declarations, so a defect in the developer's parser of
//! the text (`tests/schema_reflection.rs`) cannot hide a drift here. Plain tier (no server).
//!
//! The test prints one line per column to the file named by `QASRAW2_DUMP` (when set) as
//! `table|ordinal|column|diesel sql type|is-key|table's key`, which `qasraw2-compare.py` (outside the repository) compares with a
//! dump of `pg_catalog` of a database the application's own start-up constants built. Without the variable it only checks the
//! shape of the dump (40 + 6 relations, the expected column counts) so that it stays a cheap plain test.
use std::fmt::Write as _;

use diesel::{Column, Expression, Table};
use vezha_adapter_postgres::{catalog, schema};

trait Describe {
    fn describe() -> Vec<(&'static str, &'static str)>;
}

macro_rules! tuple_describe {
    ($($t:ident),+) => {
        impl<$($t: Column + Expression),+> Describe for ($($t,)+) {
            fn describe() -> Vec<(&'static str, &'static str)> {
                vec![$((<$t as Column>::NAME, std::any::type_name::<<$t as Expression>::SqlType>())),+]
            }
        }
    };
}
tuple_describe!(A);
tuple_describe!(A, B);
tuple_describe!(A, B, C);
tuple_describe!(A, B, C, D);
tuple_describe!(A, B, C, D, E);
tuple_describe!(A, B, C, D, E, F);
tuple_describe!(A, B, C, D, E, F, G);
tuple_describe!(A, B, C, D, E, F, G, H);
tuple_describe!(A, B, C, D, E, F, G, H, I);
tuple_describe!(A, B, C, D, E, F, G, H, I, J);
tuple_describe!(A, B, C, D, E, F, G, H, I, J, K);
tuple_describe!(A, B, C, D, E, F, G, H, I, J, K, L);
tuple_describe!(A, B, C, D, E, F, G, H, I, J, K, L, M);
tuple_describe!(A, B, C, D, E, F, G, H, I, J, K, L, M, N);
tuple_describe!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O);
tuple_describe!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P);
tuple_describe!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q);
tuple_describe!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R);
tuple_describe!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S);
tuple_describe!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T);

fn lines<T>(name: &str, table: T, out: &mut String) -> usize
where
    T: Table,
    T::AllColumns: Describe,
    T::PrimaryKey: std::fmt::Debug,
{
    // the key as diesel Debug-prints it: `id` or `(a, b)`; the Rust names, which equal the SQL names except `type_`
    let key = format!("{:?}", table.primary_key())
        .replace(['(', ')', ' '], "")
        .replace("type_", "type");
    let keys: Vec<&str> = key.split(',').collect();
    let columns = <T::AllColumns as Describe>::describe();
    for (i, (column, ty)) in columns.iter().enumerate() {
        let short = ty
            .replace("diesel::sql_types::", "")
            .replace("diesel::pg::sql_types::", "")
            .replace("diesel::pg::types::sql_types::", "");
        let _ = writeln!(
            out,
            "{name}|{}|{column}|{short}|{}|{key}",
            i + 1,
            keys.contains(column)
        );
    }
    columns.len()
}

macro_rules! dump_all {
    ($out:ident, $module:ident: $($t:ident),+ $(,)?) => {{
        let mut counts = Vec::new();
        $(counts.push((stringify!($t), lines(stringify!($t), $module::$t::table, &mut $out)));)+
        counts
    }};
}

fn dump() -> (String, Vec<(&'static str, usize)>) {
    let mut out = String::new();
    let mut counts = dump_all!(out, schema:
        alert_rule_groups, alert_rules, app_users, audit_log, bootstrap_tokens, ca_credentials, cluster_invitations,
        cluster_join_otps, cluster_members, clusters, email_verification_daily_total, email_verification_sends,
        email_verification_user_sends, geo_blocks, global_geo_blocks, incident_events, incident_metric_snapshots, incidents,
        licenses, mcp_token_grants, mcp_tokens, metric_maintenance_state, metric_samples, metric_samples_1m,
        notification_channels, notification_dead_letters, notification_deliveries, notification_policy_clusters,
        notification_policy_log, notification_policy_outbox, notification_policy_rows, otps, process_favorites,
        refresh_tokens, revoked_agent_certs, server_license_assignments, server_mcp_settings, server_reconnect_otps, servers,
        telegram_link_tokens,
    );
    counts
        .extend(dump_all!(out, catalog: pg_class, pg_index, pg_indexes, pg_inherits, pg_extension));
    // `information_schema.columns` is the module `columns` of the catalogue
    counts.push((
        "information_schema.columns",
        lines(
            "information_schema.columns",
            catalog::columns::table,
            &mut out,
        ),
    ));
    (out, counts)
}

#[test]
fn the_declarations_are_dumped_from_their_types() {
    let (out, counts) = dump();
    assert_eq!(counts.len(), 46, "40 tables and 6 catalogue relations");
    let rows = out.lines().count();
    assert_eq!(rows, counts.iter().map(|(_, n)| n).sum::<usize>());
    if let Ok(path) = std::env::var("QASRAW2_DUMP") {
        std::fs::write(path, &out).expect("the dump file");
    }
    // spot checks that the reader reads what diesel knows (not a substitute for the comparison with the database)
    assert!(
        out.contains("incidents|6|type|Text|false|id\n"),
        "the keyword column is read under its SQL name"
    );
    assert!(out.contains("servers|20|agent_capabilities|Array<Text>|false|id\n"));
    assert!(out.contains("otps|1|otp_type|Text|true|otp_type,subject_id\n"));
    assert!(out.contains(
        "metric_samples|1|server_id|Text|true|server_id,metric_key,recorded_at,labels_json\n"
    ));
}

/// `diesel.toml` is what `diesel print-schema` reads: its `only_tables` must name exactly the business tables the crate declares
/// (every declared table except the three metrics tables, which the generator cannot write). Nothing else reads the file, so a
/// table added to `schema.rs` and not to the list (or the reverse) is caught here.
#[test]
fn only_tables_of_diesel_toml_names_exactly_the_declared_business_tables() {
    const TOML: &str = include_str!("../diesel.toml");
    let list = TOML
        .split_once("only_tables = [")
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(names, _)| names)
        .expect("the only_tables list");
    let mut listed: Vec<&str> = list.split('"').skip(1).step_by(2).collect();
    listed.sort_unstable();
    let (_, counts) = dump();
    let mut declared: Vec<&str> = counts
        .iter()
        .take(40)
        .map(|(name, _)| *name)
        .filter(|name| !name.starts_with("metric_"))
        .collect();
    declared.sort_unstable();
    assert_eq!(declared.len(), 37);
    assert_eq!(listed, declared);
}

/// The keys of the catalogue relations (`find` and the join conditions use them; nothing else compares them with the server).
#[test]
fn the_catalogue_relations_declare_the_keys_the_server_has() {
    let (out, _) = dump();
    for expected in [
        "pg_class|1|oid|Oid|true|oid\n",
        "pg_index|1|indexrelid|Oid|true|indexrelid\n",
        "pg_indexes|1|schemaname|Text|true|schemaname,tablename,indexname\n",
        "pg_inherits|1|inhrelid|Oid|true|inhrelid,inhparent\n",
        "pg_extension|1|oid|Oid|true|oid\n",
        "information_schema.columns|1|table_catalog|Text|false|table_schema,table_name,column_name\n",
    ] {
        assert!(out.contains(expected), "{expected:?} is not in the dump");
    }
}
