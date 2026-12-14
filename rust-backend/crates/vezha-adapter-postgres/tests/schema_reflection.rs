//! VEZHA-35 PG1, extended by VEZHA-29 S-RAW-2: the `table!` declarations of `src/schema.rs` (40 tables: the 37 of the business
//! baseline and the 3 of the metrics database) and of `src/catalog.rs` (the catalogue relations) against a real server.
//!
//! `schema.rs` is written by hand from `BUSINESS_SCHEMA_SQL` (no `diesel print-schema` in the build), so this is what keeps it
//! honest: the database test applies the baseline the backend applies at start, and the partitioned metrics schema of VEZHA-31
//! (the live TimescaleDB form needs the extension, which the disposable server lacks), to a database of its own, reads
//! `information_schema.columns` for every table the file declares, and compares it with the declarations PARSED FROM THE TEXT of
//! the file (name, order, SQL type, nullability, and for an array the element type). A column the database has and the file
//! lacks, a type that drifted, a nullable column declared NOT NULL: all red. The declared primary keys are compared with the
//! database's too, and the two cases a `table!` cannot say are pinned by name: the key-less `metric_samples` and the partitioned
//! `metric_samples` / `metric_samples_1m`. The catalogue relations are compared column by column on name and type. The plain
//! tests pin the reader of the declarations.
//!
//! No statement here is written as SQL text except the two older tests at the end (the index and the foreign keys), which read
//! `pg_constraint`, a relation `src/catalog.rs` does not declare.
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use vezha_adapter_postgres::catalog::{columns, pg_class, pg_index};
use vezha_adapter_postgres::functions::to_regclass;

const SCHEMA_SOURCE: &str = include_str!("../src/schema.rs");
const CATALOG_SOURCE: &str = include_str!("../src/catalog.rs");
const PARTITIONED_SOURCE: &str = include_str!("../src/schema_partitioned.rs");
/// The text of `METRICS_SCHEMA_SQL`: since VEZHA-29 S-RAW-1 the baseline migration of the metrics set (byte for byte).
const BACKEND_SCHEMA_SOURCE: &str =
    include_str!("../migrations/metrics/00000000000001_timescale_baseline/up.sql");

/// A column as `src/schema.rs` declares it: (name, `information_schema` data type, nullable).
type Column3 = (String, String, bool);
/// A table: (name, its columns in order).
type Table = (String, Vec<Column3>);

/// A table as a `table!` block declares it: its name (`schema.name` for a table of another schema), its primary key columns
/// (the key diesel needs: the database may have none) and its columns in order.
#[derive(Debug)]
struct Declared {
    name: String,
    key: Vec<String>,
    columns: Vec<Column3>,
}

/// Every table of a source file, parsed from its text; `sql_type` names the type of each column the way the database says it.
fn parse(source: &str, sql_type: fn(&str) -> String) -> Vec<Declared> {
    let mut tables = Vec::new();
    let mut current: Option<Declared> = None;
    let mut inside = false;
    // `#[sql_name = "type"]` on the line before a column: the column's name in the database (a Rust keyword cannot be one)
    let mut sql_name: Option<String> = None;
    for line in source.lines() {
        let t = line.trim();
        if t.starts_with("diesel::table!") {
            inside = true;
            continue;
        }
        if !inside
            || t.starts_with("///")
            || t.starts_with("//")
            || t.starts_with("use ")
            || t.is_empty()
        {
            continue;
        }
        if let Some(attribute) = t
            .strip_prefix("#[sql_name = \"")
            .and_then(|r| r.strip_suffix("\"]"))
        {
            sql_name = Some(attribute.to_string());
            continue;
        }
        if line == "}" {
            inside = false;
        } else if current.is_none() {
            // `name (id, other) {`
            let name = t.split_whitespace().next().expect("a table name");
            assert!(t.ends_with('{'), "a table header: {t}");
            let key = t
                .split_once('(')
                .and_then(|(_, rest)| rest.split_once(')'))
                .map(|(keys, _)| keys.split(',').map(|k| k.trim().to_string()).collect())
                .expect("a primary key in the header");
            current = Some(Declared {
                name: name.to_string(),
                key,
                columns: Vec::new(),
            });
        } else if line == "    }" {
            tables.push(current.take().expect("an open table"));
        } else if let Some((column, ty)) = t.trim_end_matches(',').split_once(" -> ") {
            let (ty, nullable) = match ty
                .strip_prefix("Nullable<")
                .and_then(|r| r.strip_suffix('>'))
            {
                Some(inner) => (inner, true),
                None => (ty, false),
            };
            current
                .as_mut()
                .expect("a column inside a table")
                .columns
                .push((
                    sql_name.take().unwrap_or_else(|| column.to_string()),
                    sql_type(ty),
                    nullable,
                ));
        }
    }
    tables
}

/// The `information_schema` name of a column type of `src/schema.rs`; an array is `ARRAY<udt_name>` (the element's type is
/// the `udt_name` of the column: `_text` for `text[]`).
fn business_sql_type(ty: &str) -> String {
    match ty {
        "Uuid" => "uuid",
        "Text" => "text",
        "Int4" => "integer",
        "Int8" => "bigint",
        "Int2" => "smallint",
        "Bool" => "boolean",
        "Timestamptz" => "timestamp with time zone",
        "Jsonb" => "jsonb",
        "Bytea" => "bytea",
        "Date" => "date",
        "Float8" => "double precision",
        "Array<Text>" => "ARRAY<_text>",
        "Array<Timestamptz>" => "ARRAY<_timestamptz>",
        other => panic!(
            "schema.rs uses the type `{other}`: teach this reader its information_schema name"
        ),
    }
    .to_string()
}

/// The type of a catalogue column of `src/catalog.rs` as its `udt_name`, in the one spelling the database side maps to
/// ([`catalog_database_type`]).
fn catalog_sql_type(ty: &str) -> String {
    match ty {
        "Oid" => "oid",
        "Text" => "text",
        "CChar" => "char",
        "Int2" => "int2",
        "Int4" => "int4",
        "Bool" => "bool",
        "Array<Int2>" => "int2[]",
        other => panic!("catalog.rs uses the type `{other}`: teach this reader its udt_name"),
    }
    .to_string()
}

/// What a catalogue column of the given `udt_name` is declared as: `name`, `varchar` and `pg_node_tree` are all read as `Text`,
/// `int2vector` as an array of `int2`.
fn catalog_database_type(udt_name: &str) -> String {
    match udt_name {
        "name" | "varchar" | "pg_node_tree" | "text" | "bpchar" => "text",
        "int2vector" | "_int2" => "int2[]",
        other => other,
    }
    .to_string()
}

/// Every table of `src/schema.rs`, parsed from its text.
fn declared() -> Vec<Table> {
    declared_full()
        .into_iter()
        .map(|d| (d.name, d.columns))
        .collect()
}

fn declared_full() -> Vec<Declared> {
    parse(SCHEMA_SOURCE, business_sql_type)
}

/// The tables of `src/schema_partitioned.rs` (the nine-column `metric_samples_1m`), parsed from its text.
fn declared_partitioned() -> Vec<Declared> {
    parse(PARTITIONED_SOURCE, business_sql_type)
}

/// The declarations of `schema.rs` that read only a PREFIX of what the partitioned form has and whose key is the natural key, not the
/// database's (VEZHA-29 S-RAW-2b): the read table of the one-minute aggregate has the eight columns every form has.
const READ_FORM: [&str; 1] = ["metric_samples_1m"];

/// The tables that have no primary key in the database: diesel's `table!` needs one, so the declaration carries a key that is
/// not a constraint (its doc comment says so). Only the raw metrics samples (a TimescaleDB hypertable on `recorded_at`).
const KEYLESS: [&str; 1] = ["metric_samples"];
/// The tables of the metrics database that are partitioned in the plain-Postgres form (VEZHA-31).
const PARTITIONED: [&str; 2] = ["metric_samples", "metric_samples_1m"];
/// The catalogue relations that are views: their columns carry no NOT NULL, so their nullability is not compared.
const CATALOG_VIEWS: [&str; 2] = ["pg_indexes", "information_schema.columns"];

const BUSINESS_AND_METRICS: [&str; 40] = [
    "app_users",
    "audit_log",
    "cluster_members",
    "clusters",
    "notification_channels",
    "notification_deliveries",
    "notification_policy_clusters",
    "notification_policy_rows",
    "notification_policy_outbox",
    "notification_policy_log",
    "process_favorites",
    "alert_rule_groups",
    "alert_rules",
    "bootstrap_tokens",
    "ca_credentials",
    "cluster_invitations",
    "cluster_join_otps",
    "email_verification_daily_total",
    "email_verification_sends",
    "email_verification_user_sends",
    "geo_blocks",
    "global_geo_blocks",
    "incident_events",
    "incident_metric_snapshots",
    "incidents",
    "licenses",
    "mcp_token_grants",
    "mcp_tokens",
    "notification_dead_letters",
    "otps",
    "refresh_tokens",
    "revoked_agent_certs",
    "server_license_assignments",
    "server_mcp_settings",
    "server_reconnect_otps",
    "servers",
    "telegram_link_tokens",
    "metric_maintenance_state",
    "metric_samples",
    "metric_samples_1m",
];

#[test]
fn the_reader_of_the_declarations_finds_every_table_and_column() {
    let tables = declared();
    let names: Vec<&str> = tables.iter().map(|(n, _)| n.as_str()).collect();
    // PG2b added `app_users` and `cluster_members` (the access repository); S-RAW-2 the other 26 business tables and the 3
    // metrics tables (the business ones in the alphabetical order of the generator, then the metrics ones)
    assert_eq!(names, BUSINESS_AND_METRICS);
    assert_eq!(names.len(), 40, "37 business tables and 3 metrics tables");
    let table = |t: &str| &tables.iter().find(|(n, _)| n == t).unwrap().1;
    assert_eq!(
        (
            table("app_users").len(),
            table("audit_log").len(),
            table("cluster_members").len(),
            table("clusters").len(),
            table("notification_channels").len(),
            table("notification_deliveries").len(),
            table("notification_policy_clusters").len(),
            table("notification_policy_rows").len(),
            table("notification_policy_outbox").len(),
            table("notification_policy_log").len(),
            table("process_favorites").len()
        ),
        (12, 10, 3, 8, 20, 16, 7, 5, 8, 6, 6)
    );
    let policy_clusters = table("notification_policy_clusters");
    assert!(
        policy_clusters.contains(&("retention_failures".into(), "integer".into(), false)),
        "S9b-3: the retention failure streak column is declared, an integer that is not null"
    );
    // VEZHA-208 S7b-1: the keyword column is read under its SQL name, and the two new integer widths are read
    let channels = table("notification_channels");
    assert!(channels.contains(&("type".into(), "text".into(), false)));
    assert!(!channels.iter().any(|(name, _, _)| name == "type_"));
    assert!(channels.contains(&("version".into(), "bigint".into(), false)));
    assert!(channels.contains(&("kind".into(), "text".into(), true)));
    assert!(channels.contains(&("cluster_id".into(), "uuid".into(), true)));
    let deliveries = table("notification_deliveries");
    assert!(deliveries.contains(&("id".into(), "bigint".into(), false)));
    assert!(deliveries.contains(&("http_status_class".into(), "smallint".into(), true)));
    assert!(deliveries.contains(&("retry_after_seconds".into(), "integer".into(), true)));
    // the types and the nullability are read, not assumed
    let audit = table("audit_log");
    assert!(audit.contains(&("resource_id".into(), "uuid".into(), true)));
    assert!(audit.contains(&("metadata".into(), "jsonb".into(), true)));
    assert!(audit.contains(&(
        "created_at".into(),
        "timestamp with time zone".into(),
        false
    )));
    assert!(table("clusters").contains(&(
        "offline_threshold_seconds".into(),
        "integer".into(),
        false
    )));
    let users = table("app_users");
    assert!(users.contains(&("platform_paused".into(), "boolean".into(), false)));
    assert!(users.contains(&("deleted_at".into(), "timestamp with time zone".into(), true)));
    assert!(users.contains(&("blocked_at".into(), "timestamp with time zone".into(), true)));
    assert!(table("cluster_members").contains(&("role".into(), "text".into(), false)));
}

#[test]
fn the_reader_reads_the_types_the_new_tables_use() {
    let tables = declared();
    let table = |t: &str| &tables.iter().find(|(n, _)| n == t).unwrap().1;
    // the three array columns, with the element type of each
    assert!(table("servers").contains(&(
        "agent_capabilities".into(),
        "ARRAY<_text>".into(),
        false
    )));
    assert!(table("email_verification_sends").contains(&(
        "sent_at".into(),
        "ARRAY<_timestamptz>".into(),
        false
    )));
    assert!(table("email_verification_user_sends").contains(&(
        "sent_at".into(),
        "ARRAY<_timestamptz>".into(),
        false
    )));
    // bytes, dates, floats, the keyword column under its SQL name
    assert!(table("servers").contains(&("identity_secret".into(), "bytea".into(), true)));
    assert!(table("bootstrap_tokens").contains(&("token_hash".into(), "bytea".into(), false)));
    assert!(table("licenses").contains(&("start_date".into(), "date".into(), false)));
    assert!(table("incident_metric_snapshots").contains(&(
        "metric_value".into(),
        "double precision".into(),
        false
    )));
    assert!(table("incidents").contains(&("type".into(), "text".into(), false)));
    assert!(!table("incidents").iter().any(|(n, _, _)| n == "type_"));
    assert!(table("server_mcp_settings").contains(&("roots".into(), "jsonb".into(), false)));
    // the widest tables of the schema
    assert_eq!(table("servers").len(), 20);
    assert_eq!(table("incidents").len(), 16);
    assert_eq!(table("licenses").len(), 16);
    assert_eq!(table("alert_rules").len(), 15);
    assert_eq!(table("mcp_tokens").len(), 13);
    // the three metrics tables
    assert_eq!(table("metric_samples").len(), 5);
    // (eight since S-RAW-2b: the read table has the columns of the live aggregate; the ninth is `schema_partitioned`'s)
    assert_eq!(table("metric_samples_1m").len(), 8);
    assert_eq!(table("metric_maintenance_state").len(), 3);
}

#[test]
fn the_reader_reads_the_primary_key_of_each_header_and_the_catalogue_file() {
    let tables = declared_full();
    let key = |t: &str| &tables.iter().find(|d| d.name == t).unwrap().key;
    assert_eq!(key("app_users"), &["id"]);
    assert_eq!(key("cluster_members"), &["cluster_id", "user_id"]);
    assert_eq!(
        key("notification_policy_rows"),
        &["cluster_id", "family", "row_key"]
    );
    assert_eq!(key("otps"), &["otp_type", "subject_id"]);
    assert_eq!(key("mcp_token_grants"), &["token_id", "server_id"]);
    assert_eq!(key("bootstrap_tokens"), &["token_hash"]);
    // the READ table's key is the natural key (a filter, see READ_FORM); the partitioned declaration carries the real one
    assert_eq!(
        key("metric_samples_1m"),
        &["server_id", "bucket", "metric_key", "labels_json"]
    );
    let partitioned = declared_partitioned();
    assert_eq!(partitioned.len(), 1);
    assert_eq!(partitioned[0].name, "metric_samples_1m");
    assert_eq!(
        partitioned[0].key,
        &["server_id", "bucket", "metric_key", "labels_key"]
    );
    // the key diesel needs for the key-less table is a declaration (see KEYLESS)
    assert_eq!(key("metric_samples").len(), 4);
    // every declared key column is a declared column
    for d in &tables {
        for k in &d.key {
            assert!(
                d.columns.iter().any(|(c, _, _)| c == k),
                "`{}`: key column `{k}`",
                d.name
            );
        }
    }
    let catalogue = parse(CATALOG_SOURCE, catalog_sql_type);
    let names: Vec<&str> = catalogue.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "pg_class",
            "pg_index",
            "pg_indexes",
            "pg_inherits",
            "pg_extension",
            "information_schema.columns"
        ]
    );
    let widths: Vec<usize> = catalogue.iter().map(|d| d.columns.len()).collect();
    assert_eq!(widths, [8, 9, 5, 4, 6, 9]);
}

/// The live aggregate of production is a TimescaleDB continuous aggregate with eight columns; the declaration is the partitioned
/// form with a ninth (`labels_key`, a generated column). The eight must stay the aggregate's, in its order: a statement that
/// names them reads either.
#[test]
fn the_first_eight_columns_of_metric_samples_1m_are_the_live_aggregates() {
    let at = BACKEND_SCHEMA_SOURCE
        .find("timescaledb.continuous")
        .expect("the continuous aggregate of METRICS_SCHEMA_SQL");
    let rest = &BACKEND_SCHEMA_SOURCE[at..];
    let from = rest.find("time_bucket(").expect("its select list");
    let to = from
        + rest[from..]
            .find("FROM")
            .expect("the end of the select list");
    let list = &rest[from..to];
    // split at the commas outside parentheses; the output name is the word after `AS`, or the item itself
    let (mut items, mut depth, mut start) = (Vec::new(), 0_i32, 0_usize);
    for (i, ch) in list.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                items.push(&list[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    items.push(&list[start..]);
    let names: Vec<String> = items
        .iter()
        .map(|item| {
            let item = item.trim();
            match item.rsplit_once(" AS ") {
                Some((_, name)) => name.trim().to_string(),
                None => item.to_string(),
            }
        })
        .collect();
    assert_eq!(
        names,
        [
            "bucket",
            "server_id",
            "metric_key",
            "labels_json",
            "avg_val",
            "min_val",
            "max_val",
            "sample_count"
        ]
    );
    let tables = declared();
    let declared_1m = &tables
        .iter()
        .find(|(n, _)| n == "metric_samples_1m")
        .unwrap()
        .1;
    let first_eight: Vec<&str> = declared_1m
        .iter()
        .take(8)
        .map(|(n, _, _)| n.as_str())
        .collect();
    assert_eq!(
        first_eight,
        names.iter().map(String::as_str).collect::<Vec<_>>()
    );
    // the partitioned declaration is these eight and the generated ninth, in that order
    let partitioned = declared_partitioned();
    let nine = &partitioned[0].columns;
    assert_eq!(nine.len(), 9);
    assert_eq!(
        &nine[..8],
        &declared_1m[..],
        "the first eight are the read table's"
    );
    assert_eq!(
        nine[8].0, "labels_key",
        "the ninth is the partitioned form's generated column"
    );
}

#[test]
fn the_baseline_schema_is_the_one_text_the_backend_runs() {
    let sql = common::favorites_db::baseline_schema_sql();
    assert!(sql.contains("CREATE TABLE IF NOT EXISTS process_favorites"));
    assert!(sql.contains("CREATE TABLE IF NOT EXISTS audit_log"));
    assert!(sql.contains("CREATE TABLE IF NOT EXISTS clusters"));
    assert!(
        sql.len() > 10_000,
        "the whole script, not a fragment: {} bytes",
        sql.len()
    );
    let metrics = common::favorites_db::partitioned_metrics_schema_sql();
    assert!(metrics.contains("PARTITION BY RANGE (recorded_at)"));
    assert!(metrics.contains("PARTITION BY RANGE (bucket)"));
}

/// The columns of a table of the database, in order, as the reader of the declarations spells them.
async fn database_columns(conn: &mut AsyncPgConnection, table: &str) -> Vec<(i32, Column3)> {
    let rows: Vec<(i32, String, String, String, String)> = columns::table
        .filter(columns::table_schema.eq("public"))
        .filter(columns::table_name.eq(table))
        .order(columns::ordinal_position)
        .select((
            columns::ordinal_position,
            columns::column_name,
            columns::data_type,
            columns::udt_name,
            columns::is_nullable,
        ))
        .load(conn)
        .await
        .unwrap();
    rows.into_iter()
        .map(|(position, name, data_type, udt, nullable)| {
            let ty = if data_type == "ARRAY" {
                format!("ARRAY<{udt}>")
            } else {
                data_type
            };
            (position, (name, ty, nullable == "YES"))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_declared_table_matches_the_baseline_schema_column_for_column() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_with_metrics().await;
    let mut conn = db.connection().await;
    for (table, expected) in declared() {
        let actual: Vec<Column3> = database_columns(&mut conn, &table)
            .await
            .into_iter()
            .map(|(_, column)| column)
            .collect();
        assert!(!actual.is_empty(), "the baseline has no table `{table}`");
        // the read table of the one-minute aggregate has the eight columns every form has: a PREFIX of the partitioned form's nine
        let actual = if READ_FORM.contains(&table.as_str()) {
            actual[..expected.len()].to_vec()
        } else {
            actual
        };
        assert_eq!(
            actual, expected,
            "`{table}` of the baseline schema against the `table!` declaration of src/schema.rs"
        );
    }
    // the nine-column declaration is the whole relation, column for column
    for partitioned in declared_partitioned() {
        let actual: Vec<Column3> = database_columns(&mut conn, &partitioned.name)
            .await
            .into_iter()
            .map(|(_, column)| column)
            .collect();
        assert_eq!(
            actual, partitioned.columns,
            "`{}` of the partitioned metrics schema against src/schema_partitioned.rs",
            partitioned.name
        );
    }
}

/// A table of the database the declaration does not name is a table whose statements have no typed form yet: the baseline's 37
/// business tables and the 3 metrics tables are ALL declared, and this says so by counting the database's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_table_of_the_baseline_or_the_metrics_schema_is_left_undeclared() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_with_metrics().await;
    let mut conn = db.connection().await;
    // the tables of the schema `public`: every relation with a column in it that is not an index or a sequence has a
    // `table_name`; the relation kinds are read from `pg_class` by name
    let names: Vec<String> = columns::table
        .filter(columns::table_schema.eq("public"))
        .select(columns::table_name)
        .distinct()
        .order(columns::table_name)
        .load(&mut conn)
        .await
        .unwrap();
    let mut declared_names: Vec<String> = declared().into_iter().map(|(n, _)| n).collect();
    declared_names.sort();
    assert_eq!(
        names, declared_names,
        "the tables of the database against the tables src/schema.rs declares"
    );
    assert_eq!(names.len(), 40);
}

/// The declared primary keys against the database's. The one the database does not have is `metric_samples` (KEYLESS).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_declared_key_is_the_primary_key_of_the_database_and_the_keyless_table_is_the_one_named()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_with_metrics().await;
    let mut conn = db.connection().await;
    // the partitioned declaration carries the real key of `metric_samples_1m`; the read table's is the natural key (READ_FORM)
    let mut every = declared_full();
    every.extend(declared_partitioned());
    for table in every {
        if READ_FORM.contains(&table.name.as_str())
            && table.key.last().map(String::as_str) == Some("labels_json")
        {
            continue;
        }
        let database = database_columns(&mut conn, &table.name).await;
        let attnums: Option<Vec<i16>> = pg_index::table
            .filter(
                pg_index::indrelid
                    .nullable()
                    .eq(to_regclass(format!("public.{}", table.name))),
            )
            .filter(pg_index::indisprimary)
            .select(pg_index::indkey)
            .first(&mut conn)
            .await
            .optional()
            .unwrap();
        // a column number is its `ordinal_position` in a table that never dropped a column
        let named: Option<Vec<String>> = attnums.map(|numbers| {
            numbers
                .into_iter()
                .map(|n| {
                    database
                        .iter()
                        .find(|(position, _)| *position == i32::from(n))
                        .unwrap_or_else(|| panic!("`{}`: no column {n}", table.name))
                        .1
                        .0
                        .clone()
                })
                .collect()
        });
        if KEYLESS.contains(&table.name.as_str()) {
            assert_eq!(
                named, None,
                "`{}` is declared with a key diesel needs, and the database has none",
                table.name
            );
        } else {
            let mut database_key =
                named.unwrap_or_else(|| panic!("`{}` has no primary key", table.name));
            let mut declared_key = table.key.clone();
            database_key.sort();
            declared_key.sort();
            assert_eq!(declared_key, database_key, "the key of `{}`", table.name);
        }
    }
}

/// The partitioned and the ordinary tables, by the kind of the relation: the metrics tables of the plain form are the partitioned
/// ones, nothing else is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_partitioned_tables_are_the_ones_named_and_every_other_table_is_ordinary() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_with_metrics().await;
    let mut conn = db.connection().await;
    for (table, _) in declared() {
        let kind: u8 = pg_class::table
            .filter(
                pg_class::oid
                    .nullable()
                    .eq(to_regclass(format!("public.{table}"))),
            )
            .select(pg_class::relkind)
            .get_result(&mut conn)
            .await
            .unwrap();
        let expected = if PARTITIONED.contains(&table.as_str()) {
            b'p'
        } else {
            b'r'
        };
        assert_eq!(
            char::from(kind),
            char::from(expected),
            "the kind of `{table}`"
        );
    }
}

/// Every column of every catalogue relation that `src/catalog.rs` declares exists, with the type that is declared (the
/// nullability too, for the relations that are tables). The declaration is a subset: a column the catalogue has and the file
/// lacks is not an error, a column the file has and the catalogue lacks is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_declared_catalogue_column_exists_with_the_declared_type() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let catalogue = parse(CATALOG_SOURCE, catalog_sql_type);
    for relation in catalogue {
        let (schema, name) = match relation.name.split_once('.') {
            Some((schema, name)) => (schema.to_string(), name.to_string()),
            None => ("pg_catalog".to_string(), relation.name.clone()),
        };
        let actual: Vec<(String, String, String)> = columns::table
            .filter(columns::table_schema.eq(&schema))
            .filter(columns::table_name.eq(&name))
            .select((
                columns::column_name,
                columns::udt_name,
                columns::is_nullable,
            ))
            .load(&mut conn)
            .await
            .unwrap();
        assert!(
            !actual.is_empty(),
            "the server has no relation `{}`",
            relation.name
        );
        for (column, declared_type, nullable) in &relation.columns {
            let found = actual
                .iter()
                .find(|(c, _, _)| c == column)
                .unwrap_or_else(|| panic!("`{}` has no column `{column}`", relation.name));
            assert_eq!(
                &catalog_database_type(&found.1),
                declared_type,
                "the type of `{}.{column}`",
                relation.name
            );
            if !CATALOG_VIEWS.contains(&relation.name.as_str()) {
                assert_eq!(
                    found.2 == "YES",
                    *nullable,
                    "the nullability of `{}.{column}`",
                    relation.name
                );
            }
        }
        // a relation's key columns are declared columns of it (diesel needs them; the server has no key on a view)
        for key in &relation.key {
            assert!(
                relation.columns.iter().any(|(c, _, _)| c == key),
                "{}: {key}",
                relation.name
            );
        }
    }
}

/// What the repository relies on and a `table!` cannot say: the unique index on `(cluster_id, md5(cmdline_pattern))`
/// (VEZHA-135) and the foreign keys with `ON DELETE CASCADE` of the favourites and the audit rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_index_and_the_foreign_keys_the_repository_relies_on_exist() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    #[derive(QueryableByName)]
    struct One {
        #[diesel(sql_type = Text)]
        definition: String,
    }
    let index: Vec<One> = diesel::sql_query(
        "SELECT indexdef::text AS definition FROM pg_indexes \
         WHERE tablename = 'process_favorites' AND indexname = 'idx_process_favorites_cluster_pattern'",
    )
    .load(&mut conn)
    .await
    .unwrap();
    assert_eq!(index.len(), 1, "the unique index of VEZHA-135");
    assert!(
        index[0].definition.contains("UNIQUE") && index[0].definition.contains("md5"),
        "{}",
        index[0].definition
    );
    let cascades: Vec<One> = diesel::sql_query(
        "SELECT (conrelid::regclass::text || ' -> ' || confrelid::regclass::text || ' ' || confdeltype::text) AS definition \
         FROM pg_constraint \
         WHERE contype = 'f' AND conrelid::regclass::text IN ('process_favorites', 'audit_log') \
         ORDER BY 1",
    )
    .load(&mut conn)
    .await
    .unwrap();
    let defs: Vec<&str> = cascades.iter().map(|c| c.definition.as_str()).collect();
    assert_eq!(
        defs,
        [
            "audit_log -> clusters c",
            "process_favorites -> app_users c",
            "process_favorites -> clusters c"
        ],
        "foreign keys, all ON DELETE CASCADE ('c')"
    );
}
