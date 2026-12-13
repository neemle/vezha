//! VEZHA-208 S9b: the MIGRATION of the notification policy store, on a real database. It is additive and idempotent
//! (it runs at every start of every service, inside `BUSINESS_SCHEMA_SQL`) and REVERSIBLE
//! (`migrations/business/00000000000006_notification_policy_s9b/down.sql`). The test builds the database the way a deployment has it before this
//! release (the baseline text WITHOUT the S9b block), applies the whole baseline twice, proves no other table changed,
//! takes the migration down twice and up again, and attacks the constraints, the foreign keys and the cascade of the
//! new tables. Database tier (`#[ignore]`d).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::{FavoritesDb, baseline_schema_sql, url_for_database};
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;

const DOWN_SQL: &str =
    include_str!("../migrations/business/00000000000006_notification_policy_s9b/down.sql");

const BLOCK_START: &str = "-- VEZHA-208 S9b: the NOTIFICATION POLICY STORE";
const BLOCK_END: &str = "ON notification_policy_log (cluster_id, logged_at, id);\n";

const TABLES: [&str; 4] = [
    "notification_policy_clusters",
    "notification_policy_rows",
    "notification_policy_outbox",
    "notification_policy_log",
];

/// The baseline of the release BEFORE S9b: the baseline text with the S9b block cut out.
fn baseline_before() -> String {
    let sql = baseline_schema_sql();
    let start = sql.find(BLOCK_START).expect("the S9b block starts");
    let end = sql.rfind(BLOCK_END).expect("the S9b block ends") + BLOCK_END.len();
    format!("{}{}", &sql[..start], &sql[end..])
}

const RUNBOOK_SQL: &str = include_str!(
    "../migrations/business/00000000000007_notification_policy_s9b2_cluster_wake_index/up.sql"
);

/// The `CREATE INDEX` statements of a script, each on one line with its whitespace collapsed, the comment lines gone
/// and `CONCURRENTLY` left out (the one word the owner-run form adds).
fn index_statements(script: &str) -> Vec<String> {
    let code: Vec<&str> = script
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect();
    code.join(" ")
        .split(';')
        .map(|statement| statement.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|statement| statement.starts_with("CREATE INDEX"))
        .map(|statement| statement.replace(" CONCURRENTLY", ""))
        .collect()
}

#[test]
fn the_owner_run_script_builds_the_index_the_start_up_script_does_word_for_word() {
    let sql = baseline_schema_sql();
    let start = sql.find(BLOCK_START).expect("the S9b block starts");
    let end = sql.rfind(BLOCK_END).expect("the S9b block ends") + BLOCK_END.len();
    let in_block = index_statements(&sql[start..end]);
    let runbook = index_statements(RUNBOOK_SQL);
    assert_eq!(runbook.len(), 1, "{runbook:?}");
    assert!(RUNBOOK_SQL.contains("CREATE INDEX CONCURRENTLY IF NOT EXISTS"));
    assert!(
        in_block.contains(&runbook[0]),
        "{runbook:?} is not in {in_block:?}"
    );
    assert_eq!(
        runbook[0],
        "CREATE INDEX IF NOT EXISTS idx_notification_policy_rows_cluster_wake \
         ON notification_policy_rows (cluster_id, wake_at) WHERE wake_at IS NOT NULL"
    );
}

#[test]
fn the_owner_run_script_runs_outside_a_transaction_and_says_how_to_find_a_broken_build() {
    let code: Vec<&str> = RUNBOOK_SQL
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect();
    let code = code.join("\n");
    for forbidden in ["BEGIN", "COMMIT", "DROP", "ALTER", "INSERT"] {
        assert!(
            !code.contains(forbidden),
            "{forbidden}: CONCURRENTLY cannot run in a transaction"
        );
    }
    assert!(
        RUNBOOK_SQL.contains("indisvalid"),
        "the INVALID index recipe"
    );
    assert!(
        RUNBOOK_SQL.contains("DROP INDEX CONCURRENTLY idx_notification_policy_rows_cluster_wake")
    );
}

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    text: String,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<One> = diesel::sql_query(sql).load(conn).await.expect(sql);
    rows.into_iter().next().map(|r| r.text).unwrap_or_default()
}

const OTHER_TABLES: &str = "table_name NOT LIKE 'notification_policy_%'";

/// A fingerprint of the catalogue of every table that is NOT one of the four: columns, indexes, constraints.
async fn shape_of_the_rest(conn: &mut AsyncPgConnection) -> String {
    let columns = format!(
        "SELECT 'col ' || table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable \
         || ' ' || coalesce(column_default, '-') AS x FROM information_schema.columns \
         WHERE table_schema = 'public' AND {OTHER_TABLES}"
    );
    let indexes = "SELECT 'idx ' || indexdef FROM pg_indexes \
         WHERE schemaname = 'public' AND tablename NOT LIKE 'notification_policy_%'";
    let constraints = "SELECT 'con ' || conrelid::regclass::text || ' ' || conname || ' ' \
         || pg_get_constraintdef(oid) FROM pg_constraint WHERE connamespace = 'public'::regnamespace \
         AND conrelid::regclass::text NOT LIKE 'notification_policy_%'";
    let all = format!(
        "SELECT coalesce(string_agg(x, E'\\n' ORDER BY x), '') AS text \
         FROM ({columns} UNION ALL {indexes} UNION ALL {constraints}) s"
    );
    text(conn, &all).await
}

async fn the_tables_that_exist(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT coalesce(string_agg(tablename, ',' ORDER BY tablename), '') AS text FROM pg_tables \
         WHERE schemaname = 'public' AND tablename LIKE 'notification_policy_%'",
    )
    .await
}

async fn exec(conn: &mut AsyncPgConnection, sql: &str) {
    conn.batch_execute(sql)
        .await
        .unwrap_or_else(|e| panic!("`{}`: {e}", &sql[..sql.len().min(80)]));
}

async fn refused(conn: &mut AsyncPgConnection, sql: &str, expect: &str) {
    let error = conn
        .batch_execute(sql)
        .await
        .expect_err(&format!("must be refused: {sql}"));
    let text = format!("{error:?}{error}");
    assert!(
        text.contains(expect),
        "`{sql}`: expected {expect}, got {text}"
    );
}

async fn empty_database() -> (String, String, String) {
    let admin_url = common::database_url();
    let name = format!("vezha_s9b_{}", Uuid::new_v4().simple());
    let mut admin = AsyncPgConnection::establish(&admin_url).await.unwrap();
    exec(&mut admin, &format!("CREATE DATABASE {name}")).await;
    (url_for_database(&admin_url, &name), name, admin_url)
}

async fn drop_database(name: &str, admin_url: &str) {
    let mut admin = AsyncPgConnection::establish(admin_url).await.unwrap();
    let drop = format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)");
    exec(&mut admin, &drop).await;
}

const CLUSTER_A: &str = "00000000-0000-0000-0000-0000000000c1";
const USER_A: &str = "00000000-0000-0000-0000-0000000000a1";
const CLUSTER_MISSING: &str = "00000000-0000-0000-0000-0000000000c9";

fn world() -> String {
    format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{USER_A}', 'a@s9b.test', 'x', 'a'); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
         VALUES ('{CLUSTER_A}', '{USER_A}', 'c', 60);"
    )
}

fn insert_cluster_row(cluster: &str) -> String {
    format!(
        "INSERT INTO notification_policy_clusters (cluster_id, full_tick_at) VALUES ('{cluster}', 5)"
    )
}

fn insert_row(cluster: &str, family: &str, key: &str) -> String {
    format!(
        "INSERT INTO notification_policy_rows (cluster_id, family, row_key, body) \
         VALUES ('{cluster}', '{family}', '{key}', '{{}}')"
    )
}

fn insert_outbox(cluster: &str, version: i32, ordinal: i32, identity: &str) -> String {
    format!(
        "INSERT INTO notification_policy_outbox \
         (cluster_id, state_version, ordinal, identity, notice, created_at) \
         VALUES ('{cluster}', {version}, {ordinal}, '{identity}', '{{}}', 5)"
    )
}

fn insert_log(cluster: &str, word: &str, alert: &str) -> String {
    format!(
        "INSERT INTO notification_policy_log (cluster_id, logged_at, word, alert, decision) \
         VALUES ('{cluster}', 5, '{word}', '{alert}', '{{}}')"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_migration_is_additive_idempotent_and_reversible_and_touches_no_other_table() {
    let _ = NEEDS_DATABASE;
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, &baseline_before()).await;
    exec(&mut conn, &world()).await;
    assert_eq!(the_tables_that_exist(&mut conn).await, "");
    let before = shape_of_the_rest(&mut conn).await;
    assert!(
        before.contains("col clusters.id"),
        "the fingerprint reads the catalogue"
    );
    migrate_up_twice(&mut conn, &before).await;
    migrate_down_twice_and_up(&mut conn, &before).await;
    drop_database(&name, &admin_url).await;
}

async fn migrate_up_twice(conn: &mut AsyncPgConnection, before: &str) {
    exec(conn, baseline_schema_sql()).await;
    let mut names = TABLES.to_vec();
    names.sort_unstable();
    assert_eq!(the_tables_that_exist(conn).await, names.join(","));
    assert_eq!(
        shape_of_the_rest(conn).await,
        before,
        "no other table changed"
    );
    exec(conn, baseline_schema_sql()).await;
    assert_eq!(
        shape_of_the_rest(conn).await,
        before,
        "a second start changes nothing"
    );
}

async fn migrate_down_twice_and_up(conn: &mut AsyncPgConnection, before: &str) {
    exec(conn, DOWN_SQL).await;
    assert_eq!(
        the_tables_that_exist(conn).await,
        "",
        "the down script drops the four tables"
    );
    assert_eq!(shape_of_the_rest(conn).await, before, "and nothing else");
    exec(conn, DOWN_SQL).await;
    let clusters = text(conn, "SELECT count(*)::text AS text FROM clusters").await;
    assert_eq!(clusters, "1", "the data of other tables is intact");
    exec(conn, baseline_schema_sql()).await;
    assert_eq!(the_tables_that_exist(conn).await.split(',').count(), 4);
}

#[test]
fn the_down_script_is_one_transaction_and_names_what_it_drops() {
    // VEZHA-29 S-RAW-1b (QF-3): ONE transaction of the file's own again (BEGIN .. COMMIT; the migration says `run_in_transaction = false`)
    assert!(DOWN_SQL.contains("\nBEGIN;\n") && DOWN_SQL.contains("\nCOMMIT;\n"));
    for table in TABLES {
        let statement = format!("DROP TABLE IF EXISTS {table};");
        assert!(DOWN_SQL.contains(&statement), "{table}");
    }
    assert_eq!(
        DOWN_SQL.matches("DROP TABLE").count(),
        4,
        "it drops the four and nothing else"
    );
    assert!(
        !DOWN_SQL.contains("CASCADE"),
        "no cascade reaches another table"
    );
}

async fn rows_are_there(conn: &mut AsyncPgConnection) {
    let c = CLUSTER_A;
    exec(conn, &insert_cluster_row(c)).await;
    exec(conn, &insert_row(c, "alert", "k")).await;
    exec(conn, &insert_outbox(c, 1, 0, "i")).await;
    exec(conn, &insert_log(c, "opened", "a")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_foreign_keys_and_the_cascade_of_the_new_tables() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    exec(&mut conn, &world()).await;
    rows_are_there(&mut conn).await;
    let m = CLUSTER_MISSING;
    refused(&mut conn, &insert_cluster_row(m), "foreign key").await;
    refused(&mut conn, &insert_row(m, "alert", "k"), "foreign key").await;
    refused(&mut conn, &insert_outbox(m, 1, 0, "i"), "foreign key").await;
    refused(&mut conn, &insert_log(m, "opened", "a"), "foreign key").await;
    exec(
        &mut conn,
        &format!("DELETE FROM clusters WHERE id = '{CLUSTER_A}'"),
    )
    .await;
    for table in TABLES {
        let count = format!("SELECT count(*)::text AS text FROM {table}");
        assert_eq!(
            text(&mut conn, &count).await,
            "0",
            "{table}: a cluster takes its rows with it"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_constraints_refuse_what_the_store_never_writes() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    exec(&mut conn, &world()).await;
    rows_are_there(&mut conn).await;
    exec(
        &mut conn,
        &insert_row(CLUSTER_A, "alert", &"x".repeat(2_000)),
    )
    .await;
    let cases = row_cases(CLUSTER_A)
        .into_iter()
        .chain(outbox_and_log_cases(CLUSTER_A))
        .chain(cluster_cases(CLUSTER_A));
    for (sql, expect) in cases {
        refused(&mut conn, &sql, &expect).await;
    }
}

/// What the rows table refuses: a family it does not know, a key over 2 000 bytes, a repeated key, a missing body.
fn row_cases(c: &str) -> Vec<(String, String)> {
    let table = "notification_policy_rows";
    let no_body =
        format!("INSERT INTO {table} (cluster_id, family, row_key) VALUES ('{c}', 'alert', 'n')");
    vec![
        (insert_row(c, "nope", "k"), format!("{table}_family_check")),
        (
            insert_row(c, "alert", &"x".repeat(2_001)),
            format!("{table}_row_key_check"),
        ),
        (insert_row(c, "alert", "k"), format!("{table}_pkey")),
        (no_body, "null value".to_string()),
    ]
}

/// What the outbox and the log refuse.
fn outbox_and_log_cases(c: &str) -> Vec<(String, String)> {
    let outbox = "notification_policy_outbox";
    let log = "notification_policy_log";
    vec![
        (
            insert_outbox(c, 1, 0, "j"),
            format!("{outbox}_cluster_id_state_version_ordinal_key"),
        ),
        (
            insert_outbox(c, 2, -1, "j"),
            format!("{outbox}_ordinal_check"),
        ),
        (
            insert_outbox(c, 2, 0, &"i".repeat(129)),
            format!("{outbox}_identity_check"),
        ),
        (
            insert_log(c, "Not A Word", "a"),
            format!("{log}_word_check"),
        ),
        (
            insert_log(c, "opened", &"x".repeat(2_001)),
            format!("{log}_alert_check"),
        ),
    ]
}

/// What the cluster table refuses: a negative version.
fn cluster_cases(c: &str) -> Vec<(String, String)> {
    let table = "notification_policy_clusters";
    ["state_version", "policy_version"]
        .iter()
        .map(|column| {
            let update = format!("UPDATE {table} SET {column} = -1 WHERE cluster_id = '{c}'");
            (update, format!("{table}_{column}_check"))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_indexes_the_queries_rely_on_exist() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    for index in [
        "idx_notification_policy_clusters_wakeup",
        "idx_notification_policy_clusters_full_tick",
        "idx_notification_policy_rows_wake",
        "idx_notification_policy_rows_cluster_wake",
        "idx_notification_policy_outbox_pending",
        "idx_notification_policy_outbox_sent",
        "idx_notification_policy_log_cluster",
        "idx_notification_policy_log_age",
    ] {
        let count = format!(
            "SELECT count(*)::text AS text FROM pg_indexes \
             WHERE schemaname = 'public' AND indexname = '{index}'"
        );
        assert_eq!(text(&mut conn, &count).await, "1", "{index}");
    }
}
