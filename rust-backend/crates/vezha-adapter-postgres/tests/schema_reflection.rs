//! VEZHA-35 PG1: the `table!` declarations of `src/schema.rs` against the real baseline schema.
//!
//! `schema.rs` is written by hand from `BUSINESS_SCHEMA_SQL` (no `diesel print-schema` in the build), so this is what keeps it
//! honest: the database test applies the baseline the backend applies at start to a database of its own, reads
//! `information_schema.columns` for every table the file declares, and compares it with the declarations PARSED FROM THE TEXT of
//! the file (name, order, SQL type, nullability). A column the database has and the file lacks, a type that drifted, a nullable
//! column declared NOT NULL: all red. The plain tests pin the reader of the declarations.
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::sql_types::{Bool, Text};
use diesel_async::RunQueryDsl;

const SCHEMA_SOURCE: &str = include_str!("../src/schema.rs");

/// A column as `src/schema.rs` declares it: (name, `information_schema` data type, nullable).
type Column3 = (String, String, bool);
/// A table: (name, its columns in order).
type Table = (String, Vec<Column3>);

/// Every table of `src/schema.rs`, parsed from its text.
fn declared() -> Vec<Table> {
    let mut tables = Vec::new();
    let mut current: Option<Table> = None;
    let mut inside = false;
    // `#[sql_name = "type"]` on the line before a column: the column's name in the database (a Rust keyword cannot be one)
    let mut sql_name: Option<String> = None;
    for line in SCHEMA_SOURCE.lines() {
        let t = line.trim();
        if t.starts_with("diesel::table!") {
            inside = true;
            continue;
        }
        if !inside || t.starts_with("///") || t.is_empty() {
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
            // `name (id) {`
            let name = t.split_whitespace().next().expect("a table name");
            assert!(t.ends_with('{'), "a table header: {t}");
            current = Some((name.to_string(), Vec::new()));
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
            let sql = match ty {
                "Uuid" => "uuid",
                "Text" => "text",
                "Int4" => "integer",
                "Int8" => "bigint",
                "Int2" => "smallint",
                "Bool" => "boolean",
                "Timestamptz" => "timestamp with time zone",
                "Jsonb" => "jsonb",
                other => panic!(
                    "schema.rs uses the type `{other}`: teach this reader its information_schema name"
                ),
            };
            current.as_mut().expect("a column inside a table").1.push((
                sql_name.take().unwrap_or_else(|| column.to_string()),
                sql.to_string(),
                nullable,
            ));
        }
    }
    tables
}

#[test]
fn the_reader_of_the_declarations_finds_every_table_and_column() {
    let tables = declared();
    let names: Vec<&str> = tables.iter().map(|(n, _)| n.as_str()).collect();
    // PG2b added `app_users` and `cluster_members` (the access repository); E-INC-8 added `incidents` (the evaluator's typed reads)
    assert_eq!(
        names,
        [
            "app_users",
            "audit_log",
            "cluster_members",
            "clusters",
            "incidents",
            "notification_channels",
            "notification_deliveries",
            "notification_policy_clusters",
            "notification_policy_rows",
            "notification_policy_outbox",
            "notification_policy_log",
            "process_favorites"
        ]
    );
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
}

#[derive(QueryableByName)]
struct Column {
    #[diesel(sql_type = Text)]
    column_name: String,
    #[diesel(sql_type = Text)]
    data_type: String,
    #[diesel(sql_type = Bool)]
    nullable: bool,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_declared_table_matches_the_baseline_schema_column_for_column() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    for (table, expected) in declared() {
        let actual: Vec<Column3> = diesel::sql_query(
            "SELECT column_name::text AS column_name, data_type::text AS data_type, \
                    (is_nullable = 'YES') AS nullable \
             FROM information_schema.columns \
             WHERE table_schema = 'public' AND table_name = $1 ORDER BY ordinal_position",
        )
        .bind::<Text, _>(&table)
        .load::<Column>(&mut conn)
        .await
        .unwrap()
        .into_iter()
        .map(|c| (c.column_name, c.data_type, c.nullable))
        .collect();
        assert!(!actual.is_empty(), "the baseline has no table `{table}`");
        assert_eq!(
            actual, expected,
            "`{table}` of the baseline schema against the `table!` declaration of src/schema.rs"
        );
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
