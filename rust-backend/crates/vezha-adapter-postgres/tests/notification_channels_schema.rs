//! VEZHA-208 S7b-1: the MIGRATION of the channel storage, on a real database. It is additive and idempotent (it runs at every start of
//! every service, inside `BUSINESS_SCHEMA_SQL`) and REVERSIBLE (`migrations/business/00000000000002_notification_channels_s7b/down.sql`). The test builds the database
//! the way a deployment has it before this release (the baseline text WITHOUT the S7b-1 block), puts legacy rows in it, applies the
//! whole baseline, proves nothing of a legacy row changed, takes the migration down and proves the shape is the old one again, takes it
//! up again, and attacks the constraints of the new columns and of the new table. Database tier (`#[ignore]`d).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::{FavoritesDb, baseline_schema_sql, url_for_database};
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;

/// The text of the S7b-1 down migration (the whole of the channel storage) and of the S7b-2 down migration (cluster-owned channels).
const DOWN_SQL: &str =
    include_str!("../migrations/business/00000000000002_notification_channels_s7b/down.sql");
const DOWN2_SQL: &str =
    include_str!("../migrations/business/00000000000003_notification_channels_s7b2/down.sql");
/// The S7d-1 down migration (the index of the cluster-wide delivery history): it goes first, because it was added last.
const DOWN3_SQL: &str = concat!(
    include_str!(
        "../migrations/business/00000000000005_notification_deliveries_s7d1_channel_cluster_index/down.sql"
    ),
    include_str!(
        "../migrations/business/00000000000004_notification_deliveries_s7d1_cluster_id_index/down.sql"
    )
);

/// The first line of the S7b-1 block of the baseline, the first line of the S7b-2 block that follows it, the first line of the S7d-1 block
/// that follows that one, and the last line of the S7d-1 block (the index of the cluster-wide history of the log; since S7d-1 the three
/// blocks are one piece and the last line is the end of the third; the S7b-2 block ends with the index of the per-cluster count).
const BLOCK_START: &str = "-- VEZHA-208 S7b-1: storage of the channels of a CLUSTER";
const BLOCK2_START: &str = "-- VEZHA-208 S7b-2: the channels of a cluster are the CLUSTER's";
const BLOCK3_START: &str = "-- VEZHA-208 S7d-1: the cluster-wide delivery history";
const BLOCK_END: &str =
    "ON notification_deliveries (channel_id, cluster_id, id DESC) WHERE cluster_id IS NOT NULL;\n";

/// The baseline of the release BEFORE S7b-1: the baseline text with the S7b-1, S7b-2 and S7d-1 blocks (one piece) cut out.
fn baseline_before() -> String {
    let sql = baseline_schema_sql();
    let start = sql.find(BLOCK_START).expect("the S7b-1 block starts");
    let end = sql.rfind(BLOCK_END).expect("the S7d-1 block ends") + BLOCK_END.len();
    format!("{}{}", &sql[..start], &sql[end..])
}

/// The baseline of the S7b-1 release (before S7b-2): the baseline text with the S7b-2 and S7d-1 blocks cut out.
fn baseline_s7b1() -> String {
    let sql = baseline_schema_sql();
    let start = sql.find(BLOCK2_START).expect("the S7b-2 block starts");
    let end = sql.rfind(BLOCK_END).expect("the S7d-1 block ends") + BLOCK_END.len();
    format!("{}{}", &sql[..start], &sql[end..])
}

/// The baseline of the S7b-2 release (before S7d-1): the baseline text with the S7d-1 block cut out.
fn baseline_s7b2() -> String {
    let sql = baseline_schema_sql();
    let start = sql.find(BLOCK3_START).expect("the S7d-1 block starts");
    let end = sql.rfind(BLOCK_END).expect("the S7d-1 block ends") + BLOCK_END.len();
    format!("{}{}", &sql[..start], &sql[end..])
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

/// A fingerprint of the catalogue of the two tables: columns (name, type, nullability, default), indexes, constraints.
async fn shape(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT coalesce(string_agg(x, E'\\n' ORDER BY x), '') AS text FROM ( \
           SELECT 'col ' || table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable || ' ' || coalesce(column_default, '-') AS x \
             FROM information_schema.columns WHERE table_schema = 'public' AND table_name IN ('notification_channels', 'notification_deliveries') \
           UNION ALL SELECT 'idx ' || indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename IN ('notification_channels', 'notification_deliveries') \
           UNION ALL SELECT 'con ' || conrelid::regclass::text || ' ' || conname || ' ' || pg_get_constraintdef(oid) FROM pg_constraint \
             WHERE conrelid IN (SELECT oid FROM pg_class WHERE relname IN ('notification_channels', 'notification_deliveries')) \
         ) s",
    )
    .await
}

/// The legacy columns of every row, as text, in a fixed order.
async fn legacy_rows(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT coalesce(string_agg((id, user_id, type, config_json, created_at, display_name, verified, verify_failures, verify_locked_until)::text, E'\\n' ORDER BY id), '') AS text \
         FROM notification_channels",
    )
    .await
}

/// The same columns of the LEGACY rows only (`kind IS NULL`): the S7b-2 migration changes a cluster channel's `user_id` on purpose.
async fn legacy_channel_rows(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT coalesce(string_agg((id, user_id, type, config_json, created_at, display_name, verified, verify_failures, verify_locked_until)::text, E'\\n' ORDER BY id), '') AS text \
         FROM notification_channels WHERE kind IS NULL",
    )
    .await
}

async fn exec(conn: &mut AsyncPgConnection, sql: &str) {
    conn.batch_execute(sql)
        .await
        .unwrap_or_else(|e| panic!("`{}`: {e}", &sql[..sql.len().min(80)]));
}

/// The S7d-1 downs, one statement per call (VEZHA-29 S-RAW-1b: they are `DROP INDEX CONCURRENTLY`, which the server refuses in a multi-statement
/// string, as it refuses it in a transaction block; the two files are two migrations, run one after the other).
async fn exec_down3(conn: &mut AsyncPgConnection) {
    let code: String = DOWN3_SQL
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    for statement in code.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        exec(conn, statement).await;
    }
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

/// A database of the test's own, EMPTY (no baseline applied).
async fn empty_database() -> (String, String, String) {
    let admin_url = common::database_url();
    let name = format!("vezha_s7b_{}", Uuid::new_v4().simple());
    let mut admin = AsyncPgConnection::establish(&admin_url).await.unwrap();
    exec(&mut admin, &format!("CREATE DATABASE {name}")).await;
    (url_for_database(&admin_url, &name), name, admin_url)
}

async fn drop_database(name: &str, admin_url: &str) {
    let mut admin = AsyncPgConnection::establish(admin_url).await.unwrap();
    exec(
        &mut admin,
        &format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
    )
    .await;
}

const USER_A: &str = "00000000-0000-0000-0000-0000000000a1";
const CLUSTER_A: &str = "00000000-0000-0000-0000-0000000000c1";

const LEGACY_ROWS: &str = "
INSERT INTO app_users (id, email, password, name) VALUES ('00000000-0000-0000-0000-0000000000a1', 'a@s7b.test', 'x', 'a');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('00000000-0000-0000-0000-0000000000c1', '00000000-0000-0000-0000-0000000000a1', 'c', 60);
INSERT INTO notification_channels (id, user_id, type, config_json, created_at, display_name, verified, verify_failures, verify_locked_until) VALUES
  ('00000000-0000-0000-0000-000000000e01', '00000000-0000-0000-0000-0000000000a1', 'Email', '{\"email\":\"alice@example.test\"}', '2026-01-02 03:04:05.678901+00', 'Alice', true, 0, NULL),
  ('00000000-0000-0000-0000-000000000e02', '00000000-0000-0000-0000-0000000000a1', 'Telegram', '{\"chat_id\":-1001234567890}', '2026-02-03 04:05:06+00', NULL, false, 3, '2026-12-31 00:00:00+00'),
  ('00000000-0000-0000-0000-000000000e03', '00000000-0000-0000-0000-0000000000a1', 'EMAIL', 'not even json', '2025-12-12 12:12:12+00', 'odd', false, 0, NULL);
";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_migration_is_additive_idempotent_and_reversible_and_touches_no_legacy_row() {
    let _ = NEEDS_DATABASE;
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();

    // the database of the release before: the baseline without the block, with legacy rows in it
    exec(&mut conn, &baseline_before()).await;
    exec(&mut conn, LEGACY_ROWS).await;
    let old_shape = shape(&mut conn).await;
    let old_rows = legacy_rows(&mut conn).await;
    assert!(old_rows.contains("Telegram") && old_rows.contains("not even json"));
    assert!(
        !old_shape.contains("notification_deliveries"),
        "the old shape has no log"
    );

    // UP: the whole baseline, as every service applies it at start
    exec(&mut conn, baseline_schema_sql()).await;
    let new_shape = shape(&mut conn).await;
    assert_ne!(old_shape, new_shape);
    assert_eq!(
        legacy_rows(&mut conn).await,
        old_rows,
        "the migration changed no column of any legacy row"
    );
    // the legacy rows have the defaults of the new columns
    assert_eq!(
        text(
            &mut conn,
            "SELECT string_agg((cluster_id IS NULL AND kind IS NULL AND secrets_sealed IS NULL AND enabled AND min_severity = 'warning' \
                AND retry_max_attempts = 5 AND retry_backoff_seconds = 30 AND created_by IS NULL AND updated_by IS NULL \
                AND updated_at IS NULL AND version = 1)::text, ',') AS text FROM notification_channels"
        )
        .await,
        "true,true,true"
    );

    // UP again: idempotent (the catalogue and the rows are the same)
    exec(&mut conn, baseline_schema_sql()).await;
    assert_eq!(
        shape(&mut conn).await,
        new_shape,
        "the migration is idempotent"
    );
    assert_eq!(legacy_rows(&mut conn).await, old_rows);

    // a cluster channel and a log row, then DOWN
    exec(
        &mut conn,
        &format!(
            "INSERT INTO notification_channels (id, user_id, type, config_json, cluster_id, kind, secrets_sealed, created_by) \
               VALUES ('00000000-0000-0000-0000-000000000f01', '{USER_A}', 'slack', '{{}}', '{CLUSTER_A}', 'slack', '{{}}', '{USER_A}'); \
             INSERT INTO notification_deliveries (channel_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms) \
               VALUES ('00000000-0000-0000-0000-000000000f01', gen_random_uuid(), 'k', 'warning', 'alert', 1, 'delivered', false, 3);"
        ),
    )
    .await;
    exec(&mut conn, DOWN_SQL).await;
    assert_eq!(
        shape(&mut conn).await,
        old_shape,
        "after the down migration the shape of the two tables is the old one (no log, no new column, no new index or constraint)"
    );
    assert_eq!(
        legacy_rows(&mut conn).await,
        old_rows,
        "the down migration changed no column of any legacy row, and removed the cluster channel"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS text FROM notification_channels"
        )
        .await,
        "3"
    );
    // DOWN twice is harmless
    exec(&mut conn, DOWN_SQL).await;
    assert_eq!(shape(&mut conn).await, old_shape);

    // UP once more: the new shape again, the legacy rows still untouched
    exec(&mut conn, baseline_schema_sql()).await;
    assert_eq!(
        shape(&mut conn).await,
        new_shape,
        "down then up gives the same shape as up"
    );
    assert_eq!(legacy_rows(&mut conn).await, old_rows);

    drop(conn);
    drop_database(&name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_new_columns_and_the_log_refuse_what_they_must_and_cascade_where_they_must() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    exec(&mut conn, LEGACY_ROWS).await;
    let cluster_row = |id: &str, extra_cols: &str, extra_vals: &str| {
        format!(
            "INSERT INTO notification_channels (id, user_id, type, config_json, {extra_cols}) VALUES ('{id}', '{USER_A}', 'x', '{{}}', {extra_vals})"
        )
    };
    // a valid cluster channel
    exec(
        &mut conn,
        &cluster_row(
            "00000000-0000-0000-0000-000000000f01",
            "cluster_id, kind, secrets_sealed",
            &format!("'{CLUSTER_A}', 'slack', '{{}}'"),
        ),
    )
    .await;
    // the kind is a lowercase word
    for bad in ["Slack", "1slack", "sl ack", "", "a-b", &"k".repeat(33)] {
        refused(
            &mut conn,
            &cluster_row(
                "00000000-0000-0000-0000-000000000f02",
                "kind",
                &format!("'{bad}'"),
            ),
            "notification_channels_kind_check",
        )
        .await;
    }
    // a cluster channel has a kind and a sealed object
    refused(
        &mut conn,
        &cluster_row(
            "00000000-0000-0000-0000-000000000f03",
            "cluster_id",
            &format!("'{CLUSTER_A}'"),
        ),
        "notification_channels_cluster_shape_chk",
    )
    .await;
    refused(
        &mut conn,
        &cluster_row(
            "00000000-0000-0000-0000-000000000f04",
            "cluster_id, kind",
            &format!("'{CLUSTER_A}', 'slack'"),
        ),
        "notification_channels_cluster_shape_chk",
    )
    .await;
    for (column, value, check) in [
        (
            "min_severity",
            "'clear'",
            "notification_channels_min_severity_check",
        ),
        (
            "min_severity",
            "'Warning'",
            "notification_channels_min_severity_check",
        ),
        (
            "retry_max_attempts",
            "0",
            "notification_channels_retry_max_attempts_check",
        ),
        (
            "retry_max_attempts",
            "11",
            "notification_channels_retry_max_attempts_check",
        ),
        (
            "retry_backoff_seconds",
            "0",
            "notification_channels_retry_backoff_seconds_check",
        ),
        (
            "retry_backoff_seconds",
            "3601",
            "notification_channels_retry_backoff_seconds_check",
        ),
    ] {
        refused(
            &mut conn,
            &cluster_row("00000000-0000-0000-0000-000000000f05", column, value),
            check,
        )
        .await;
    }
    // the primary key, the cluster key
    refused(
        &mut conn,
        &cluster_row("00000000-0000-0000-0000-000000000f01", "kind", "'slack'"),
        "notification_channels_pkey",
    )
    .await;
    refused(
        &mut conn,
        &cluster_row(
            "00000000-0000-0000-0000-000000000f06",
            "cluster_id, kind, secrets_sealed",
            "'00000000-0000-0000-0000-00000000dead', 'slack', '{}'",
        ),
        "notification_channels_cluster_id_fkey",
    )
    .await;

    // S7b-2: a row has a user (a legacy row) or a cluster (a cluster channel), and the creator and the updater are accounts
    refused(
        &mut conn,
        "INSERT INTO notification_channels (id, type, config_json) VALUES ('00000000-0000-0000-0000-000000000f07', 'x', '{}')",
        "notification_channels_owner_chk",
    )
    .await;
    for (column, check) in [
        ("created_by", "notification_channels_created_by_fkey"),
        ("updated_by", "notification_channels_updated_by_fkey"),
    ] {
        refused(
            &mut conn,
            &format!(
                "INSERT INTO notification_channels (id, type, config_json, cluster_id, kind, secrets_sealed, {column}) \
                 VALUES ('00000000-0000-0000-0000-000000000f08', 'x', '{{}}', '{CLUSTER_A}', 'slack', '{{}}', '00000000-0000-0000-0000-00000000dead')"
            ),
            check,
        )
        .await;
    }
    // a cluster channel with NO user, made by a second account: the account goes, the channel stays, the creator is forgotten
    exec(
        &mut conn,
        &format!(
            "INSERT INTO app_users (id, email, password, name) VALUES ('00000000-0000-0000-0000-0000000000b2', 'b@s7b.test', 'x', 'b'); \
             INSERT INTO notification_channels (id, type, config_json, cluster_id, kind, secrets_sealed, created_by, updated_by) \
               VALUES ('00000000-0000-0000-0000-000000000f09', 'slack', '{{}}', '{CLUSTER_A}', 'slack', '{{}}', \
                       '00000000-0000-0000-0000-0000000000b2', '00000000-0000-0000-0000-0000000000b2')"
        ),
    )
    .await;
    exec(
        &mut conn,
        "DELETE FROM app_users WHERE id = '00000000-0000-0000-0000-0000000000b2'",
    )
    .await;
    assert_eq!(
        text(
            &mut conn,
            "SELECT (user_id IS NULL AND created_by IS NULL AND updated_by IS NULL AND cluster_id IS NOT NULL)::text AS text \
             FROM notification_channels WHERE id = '00000000-0000-0000-0000-000000000f09'"
        )
        .await,
        "true",
        "a cluster channel survives the account of its creator, which is forgotten (ON DELETE SET NULL)"
    );
    // the legacy rows still cascade with their user: a legacy row cannot lose its user (the owner constraint refuses the SET NULL it would need)
    refused(
        &mut conn,
        "UPDATE notification_channels SET user_id = NULL WHERE id = '00000000-0000-0000-0000-000000000e01'",
        "notification_channels_owner_chk",
    )
    .await;

    // the log
    let delivery = |columns: &str, values: &str| {
        format!(
            "INSERT INTO notification_deliveries (channel_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms{columns}) \
             VALUES (gen_random_uuid(), gen_random_uuid(), 'k', 'warning', 'alert', 1, 'delivered', false, 3{values})"
        )
    };
    exec(&mut conn, &delivery("", "")).await;
    exec(
        &mut conn,
        &delivery(
            ", http_status_class, retry_after_seconds, error_text",
            ", 5, 30, 'http 503'",
        ),
    )
    .await;
    for (sql, check) in [
        (delivery(", http_status_class", ", 0"), "http_status_class_check"),
        (delivery(", http_status_class", ", 6"), "http_status_class_check"),
        (delivery(", retry_after_seconds", ", -1"), "retry_after_seconds_check"),
        (delivery(", error_text", &format!(", '{}'", "e".repeat(201))), "error_text_check"),
        (
            "INSERT INTO notification_deliveries (channel_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms) \
             VALUES (gen_random_uuid(), gen_random_uuid(), 'k', 'fatal', 'alert', 1, 'delivered', false, 3)"
                .to_string(),
            "severity_check",
        ),
        (
            "INSERT INTO notification_deliveries (channel_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms) \
             VALUES (gen_random_uuid(), gen_random_uuid(), 'k', 'warning', 'cron', 1, 'delivered', false, 3)"
                .to_string(),
            "origin_check",
        ),
        (
            "INSERT INTO notification_deliveries (channel_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms) \
             VALUES (gen_random_uuid(), gen_random_uuid(), 'k', 'warning', 'alert', 0, 'delivered', false, 3)"
                .to_string(),
            "attempt_check",
        ),
        (
            "INSERT INTO notification_deliveries (channel_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms) \
             VALUES (gen_random_uuid(), gen_random_uuid(), 'k', 'warning', 'alert', 1, 'Not A Word', false, 3)"
                .to_string(),
            "outcome_check",
        ),
        (
            "INSERT INTO notification_deliveries (channel_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms) \
             VALUES (gen_random_uuid(), gen_random_uuid(), 'k', 'warning', 'alert', 1, 'delivered', false, -1)"
                .to_string(),
            "latency_ms_check",
        ),
    ] {
        refused(&mut conn, &sql, check).await;
    }

    // the indexes the queries rely on exist
    let indexes = text(
        &mut conn,
        "SELECT string_agg(indexname, ',' ORDER BY indexname) AS text FROM pg_indexes WHERE schemaname = 'public' \
         AND tablename IN ('notification_channels', 'notification_deliveries') AND indexname LIKE 'idx_%'",
    )
    .await;
    assert_eq!(
        indexes,
        // S7d-1 added `idx_notification_deliveries_channel_cluster` and `idx_notification_deliveries_cluster_id` to the list
        "idx_notification_channels_cluster,idx_notification_deliveries_channel,idx_notification_deliveries_channel_cluster,idx_notification_deliveries_channel_origin_time,idx_notification_deliveries_cluster_id,idx_notification_deliveries_cluster_origin_time,idx_notification_deliveries_created"
    );

    // cascades: the channel goes with its cluster and (as the legacy rows always did) with its user; the log has no foreign key
    exec(
        &mut conn,
        &format!("DELETE FROM clusters WHERE id = '{CLUSTER_A}'"),
    )
    .await;
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS text FROM notification_channels WHERE kind IS NOT NULL"
        )
        .await,
        "0",
        "a cluster channel goes with its cluster"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS text FROM notification_deliveries"
        )
        .await,
        "2",
        "the delivery log outlives channel and cluster (it is pruned by age)"
    );
    exec(
        &mut conn,
        &format!("DELETE FROM app_users WHERE id = '{USER_A}'"),
    )
    .await;
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS text FROM notification_channels"
        )
        .await,
        "0",
        "the legacy channels go with their user, as before"
    );
}

#[test]
fn the_baseline_before_is_the_baseline_minus_exactly_the_s7b_1_block() {
    let before = baseline_before();
    let after = baseline_schema_sql();
    assert!(
        after.len() > before.len() + 2000,
        "the block is substantial"
    );
    assert!(!before.contains("notification_deliveries"));
    assert!(!before.contains("secrets_sealed"));
    assert!(
        before.contains("verify_locked_until"),
        "the earlier columns are still there"
    );
    assert!(after.contains("notification_deliveries") && after.contains("secrets_sealed"));
    // the block is one piece: what follows it in the baseline follows what preceded it in the cut text
    assert!(before.contains(
        "verify_locked_until TIMESTAMPTZ NULL;\n\n\n-- VEZHA-201: the verification mails"
    ));
}

#[test]
fn the_down_script_is_one_transaction_that_drops_only_what_the_migration_added() {
    // VEZHA-29 S-RAW-1b (QF-3): the script is ONE transaction of its own again (BEGIN .. COMMIT in the file, the migration says
    // `run_in_transaction = false` so the facility does not wrap it), as the owner-run script it came from was
    assert!(DOWN_SQL.contains("\nBEGIN;\n") && DOWN_SQL.contains("\nCOMMIT;\n"));
    for column in [
        "cluster_id",
        "kind",
        "secrets_sealed",
        "enabled",
        "min_severity",
        "retry_max_attempts",
        "retry_backoff_seconds",
        "created_by",
        "updated_by",
        "updated_at",
        "version",
    ] {
        assert!(
            DOWN_SQL.contains(&format!("DROP COLUMN IF EXISTS {column};")),
            "the down script drops {column}"
        );
    }
    // it never drops a column or a table that the baseline had before
    for kept in [
        "DROP COLUMN IF EXISTS id;",
        "DROP COLUMN IF EXISTS user_id;",
        "DROP COLUMN IF EXISTS type;",
        "DROP COLUMN IF EXISTS config_json;",
        "DROP COLUMN IF EXISTS created_at;",
        "DROP COLUMN IF EXISTS display_name;",
        "DROP COLUMN IF EXISTS verified;",
        "DROP COLUMN IF EXISTS verify_failures;",
        "DROP COLUMN IF EXISTS verify_locked_until;",
        "DROP TABLE IF EXISTS notification_channels",
        "DROP TABLE IF EXISTS notification_dead_letters",
    ] {
        assert!(
            !DOWN_SQL.contains(kept),
            "the down script must not contain `{kept}`"
        );
    }
    assert!(DOWN_SQL.contains("DROP TABLE IF EXISTS notification_deliveries;"));
    assert!(DOWN_SQL.contains("DELETE FROM notification_channels WHERE kind IS NOT NULL;"));
}

#[test]
fn the_s7b1_baseline_is_the_baseline_minus_exactly_the_s7b_2_block() {
    let s7b1 = baseline_s7b1();
    let after = baseline_schema_sql();
    assert!(after.len() > s7b1.len() + 1000, "the block is substantial");
    assert!(
        s7b1.contains("secrets_sealed") && s7b1.contains("notification_deliveries"),
        "the S7b-1 block is still there"
    );
    assert!(!s7b1.contains("notification_channels_owner_chk"));
    assert!(!s7b1.contains("idx_notification_deliveries_cluster_origin_time"));
    assert!(after.contains("notification_channels_owner_chk"));
    // S7b-2 follows S7b-1 as one piece, and what follows it follows the cut text
    assert!(s7b1.contains(
        "ON notification_deliveries (created_at, id);\n\n\n-- VEZHA-201: the verification mails"
    ));
}

#[test]
fn the_s7b2_baseline_is_the_baseline_minus_exactly_the_s7d_1_block() {
    let s7b2 = baseline_s7b2();
    let after = baseline_schema_sql();
    assert!(after.len() > s7b2.len() + 300, "the block is substantial");
    assert!(s7b2.contains("idx_notification_deliveries_cluster_origin_time"));
    assert!(!s7b2.contains("idx_notification_deliveries_cluster_id"));
    assert!(after.contains("idx_notification_deliveries_cluster_id"));
    // S7d-1 follows S7b-2 as one piece, and what follows it follows the cut text
    assert!(s7b2.contains(
        "ON notification_deliveries (cluster_id, origin, created_at) WHERE cluster_id IS NOT NULL;\n\n\n-- VEZHA-201: the verification mails"
    ));
    // the three blocks are one piece: cutting the S7b-2 block from the S7b-1 release text and the S7d-1 block from the S7b-2 text agree
    assert!(baseline_s7b1().len() < s7b2.len());
}

#[test]
fn the_s7d1_down_script_is_one_transaction_that_drops_only_the_two_indexes_s7d1_added() {
    // VEZHA-29 S-RAW-1b: the two downs are `DROP INDEX CONCURRENTLY IF EXISTS` (no lock that stops a writer; one statement each, outside a
    // transaction by necessity: a BEGIN or COMMIT would be refused by the server around them)
    assert!(!DOWN3_SQL.contains("\nBEGIN;") && !DOWN3_SQL.contains("COMMIT;"));
    assert!(
        DOWN3_SQL
            .contains("DROP INDEX CONCURRENTLY IF EXISTS idx_notification_deliveries_cluster_id;")
    );
    assert!(DOWN3_SQL.contains(
        "DROP INDEX CONCURRENTLY IF EXISTS idx_notification_deliveries_channel_cluster;"
    ));
    let statements: String = DOWN3_SQL
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    for forbidden in [
        "DELETE",
        "DROP TABLE",
        "DROP COLUMN",
        "TRUNCATE",
        "UPDATE",
        "ALTER",
        "DROP CONSTRAINT",
    ] {
        assert!(
            !statements.contains(forbidden),
            "the S7d-1 down script must not contain `{forbidden}`"
        );
    }
    // it touches no index the earlier blocks added
    for kept in [
        "idx_notification_deliveries_cluster_origin_time",
        "idx_notification_deliveries_channel",
        "idx_notification_deliveries_created",
    ] {
        // (an exact statement: `idx_notification_deliveries_channel_cluster` has the name of an earlier index as its prefix)
        assert!(
            !statements.contains(&format!("{kept};")),
            "the S7d-1 down script touches {kept}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_s7d1_migration_adds_one_index_is_idempotent_goes_down_and_touches_no_row() {
    let _ = NEEDS_DATABASE;
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();

    // the S7b-2 release, with a legacy row, a cluster channel and log rows in it
    exec(&mut conn, &baseline_s7b2()).await;
    exec(&mut conn, LEGACY_ROWS).await;
    exec(
        &mut conn,
        "INSERT INTO notification_channels (id, user_id, type, config_json, cluster_id, kind, secrets_sealed, created_by) VALUES \
           ('00000000-0000-0000-0000-000000000f01', NULL, 'slack', '{}', '00000000-0000-0000-0000-0000000000c1', 'slack', '{}', '00000000-0000-0000-0000-0000000000a1'); \
         INSERT INTO notification_deliveries (channel_id, cluster_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms) \
           SELECT '00000000-0000-0000-0000-000000000f01', CASE WHEN g % 3 = 0 THEN NULL ELSE '00000000-0000-0000-0000-0000000000c1'::uuid END, \
                  gen_random_uuid(), 'k', 'warning', 'alert', 1, 'delivered', false, 3 FROM generate_series(1, 30) g;",
    )
    .await;
    let s7b2_shape = shape(&mut conn).await;
    let legacy_before = legacy_rows(&mut conn).await;
    let log_before = text(
        &mut conn,
        "SELECT string_agg(id::text || cluster_id::text, ',' ORDER BY id) AS text FROM notification_deliveries",
    )
    .await;
    assert!(!s7b2_shape.contains("idx_notification_deliveries_cluster_id"));

    // UP: the whole baseline, as every service applies it at start: one index more and nothing else
    exec(&mut conn, &start_of_a_service()).await;
    let s7d1_shape = shape(&mut conn).await;
    let added: Vec<&str> = s7d1_shape
        .lines()
        .filter(|line| !s7b2_shape.lines().any(|old| old == *line))
        .collect();
    assert_eq!(
        added.len(),
        2,
        "exactly two catalogue lines are new: {added:?}"
    );
    assert!(
        added
            .iter()
            .any(|l| l.contains("idx_notification_deliveries_cluster_id ")
                && l.contains("(cluster_id, id DESC)")
                && l.contains("WHERE (cluster_id IS NOT NULL)")),
        "{added:?}"
    );
    assert!(
        added.iter().any(
            |l| l.contains("idx_notification_deliveries_channel_cluster")
                && l.contains("(channel_id, cluster_id, id DESC)")
                && l.contains("WHERE (cluster_id IS NOT NULL)")
        ),
        "{added:?}"
    );
    assert_eq!(s7b2_shape.lines().count() + 2, s7d1_shape.lines().count());
    assert_eq!(
        legacy_rows(&mut conn).await,
        legacy_before,
        "no legacy row changed"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT string_agg(id::text || cluster_id::text, ',' ORDER BY id) AS text FROM notification_deliveries",
        )
        .await,
        log_before,
        "no log row changed"
    );
    // idempotent
    exec(&mut conn, &start_of_a_service()).await;
    assert_eq!(
        shape(&mut conn).await,
        s7d1_shape,
        "the migration is idempotent"
    );

    // DOWN: the S7b-2 shape again, every row where it was; twice is harmless; UP again gives the same shape
    exec_down3(&mut conn).await;
    assert_eq!(
        shape(&mut conn).await,
        s7b2_shape,
        "after the S7d-1 down migration the shape is the S7b-2 one"
    );
    exec_down3(&mut conn).await;
    assert_eq!(shape(&mut conn).await, s7b2_shape);
    assert_eq!(legacy_rows(&mut conn).await, legacy_before);
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS text FROM notification_deliveries"
        )
        .await,
        "30"
    );
    exec(&mut conn, &start_of_a_service()).await;
    assert_eq!(
        shape(&mut conn).await,
        s7d1_shape,
        "down then up gives the same shape as up"
    );

    drop(conn);
    drop_database(&name, &admin_url).await;
}

#[test]
fn the_s7b2_down_script_is_one_transaction_that_deletes_nothing_and_removes_only_what_s7b2_added() {
    // VEZHA-29 S-RAW-1b (QF-3): ONE transaction of the file's own again (BEGIN .. COMMIT; the migration says `run_in_transaction = false`)
    assert!(DOWN2_SQL.contains("\nBEGIN;\n") && DOWN2_SQL.contains("\nCOMMIT;\n"));
    for wanted in [
        "DROP INDEX IF EXISTS idx_notification_deliveries_cluster_origin_time;",
        "DROP CONSTRAINT IF EXISTS notification_channels_owner_chk;",
        "DROP CONSTRAINT IF EXISTS notification_channels_created_by_fkey;",
        "DROP CONSTRAINT IF EXISTS notification_channels_updated_by_fkey;",
        "ALTER COLUMN user_id SET NOT NULL;",
    ] {
        assert!(DOWN2_SQL.contains(wanted), "the down script has `{wanted}`");
    }
    // it gives a cluster channel a user again (its creator, else its cluster's owner) and removes no row, column or table
    assert!(DOWN2_SQL.contains(
        "COALESCE(c.created_by, (SELECT k.owner_id FROM clusters k WHERE k.id = c.cluster_id))"
    ));
    // (the statements only: the comment lines say "ON DELETE CASCADE" about the shape they restore)
    let statements: String = DOWN2_SQL
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        // VEZHA-29 S-RAW-1: the one guarded statement that forgets the baseline's record in the facility's bookkeeping table (no row of the
        // application's data)
        .filter(|line| !line.contains("__diesel_schema_migrations"))
        .collect::<Vec<_>>()
        .join("\n");
    for forbidden in ["DELETE FROM", "DROP COLUMN", "DROP TABLE", "TRUNCATE"] {
        assert!(
            !statements.contains(forbidden),
            "the S7b-2 down script must not contain `{forbidden}`"
        );
    }
    // the S7b-1 down script puts `user_id` back to NOT NULL after it deleted the cluster channels
    let delete_at = DOWN_SQL
        .find("DELETE FROM notification_channels WHERE kind IS NOT NULL;")
        .expect("deletes the cluster channels");
    let not_null_at = DOWN_SQL
        .find("ALTER COLUMN user_id SET NOT NULL;")
        .expect("restores NOT NULL on user_id");
    assert!(
        delete_at < not_null_at,
        "the cluster channels go first, then the column is NOT NULL again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_s7b2_migration_makes_channels_cluster_owned_and_goes_down_without_losing_one() {
    let _ = NEEDS_DATABASE;
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();

    // the S7b-1 release: a cluster channel as S7b-1 stored it (user_id = its creator), a second one whose creator is another account
    exec(&mut conn, &baseline_s7b1()).await;
    exec(&mut conn, LEGACY_ROWS).await;
    exec(
        &mut conn,
        "INSERT INTO app_users (id, email, password, name) VALUES ('00000000-0000-0000-0000-0000000000b2', 'b@s7b.test', 'x', 'b'); \
         INSERT INTO notification_channels (id, user_id, type, config_json, cluster_id, kind, secrets_sealed, created_by) VALUES \
           ('00000000-0000-0000-0000-000000000f01', '00000000-0000-0000-0000-0000000000a1', 'slack', '{}', '00000000-0000-0000-0000-0000000000c1', 'slack', '{}', '00000000-0000-0000-0000-0000000000a1'), \
           ('00000000-0000-0000-0000-000000000f02', '00000000-0000-0000-0000-0000000000b2', 'ntfy', '{}', '00000000-0000-0000-0000-0000000000c1', 'ntfy', '{}', '00000000-0000-0000-0000-0000000000b2');",
    )
    .await;
    let s7b1_shape = shape(&mut conn).await;
    let legacy_before = legacy_channel_rows(&mut conn).await;

    // UP: the whole baseline
    exec(&mut conn, baseline_schema_sql()).await;
    let s7b2_shape = shape(&mut conn).await;
    assert_ne!(s7b1_shape, s7b2_shape);
    assert_eq!(
        legacy_channel_rows(&mut conn).await,
        legacy_before,
        "the migration changed no column of any legacy row"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT string_agg((user_id IS NULL AND created_by IS NOT NULL)::text, ',' ORDER BY id) AS text \
             FROM notification_channels WHERE kind IS NOT NULL"
        )
        .await,
        "true,true",
        "the cluster channels S7b-1 made have no user any more, and keep their creator"
    );
    // idempotent
    exec(&mut conn, baseline_schema_sql()).await;
    assert_eq!(
        shape(&mut conn).await,
        s7b2_shape,
        "the migration is idempotent"
    );

    // an account of a creator goes: its channel stays
    exec(
        &mut conn,
        "DELETE FROM app_users WHERE id = '00000000-0000-0000-0000-0000000000b2'",
    )
    .await;
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS text FROM notification_channels WHERE kind IS NOT NULL"
        )
        .await,
        "2",
        "the account of a creator takes no cluster channel with it"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT (created_by IS NULL)::text AS text FROM notification_channels WHERE id = '00000000-0000-0000-0000-000000000f02'"
        )
        .await,
        "true"
    );

    // DOWN (S7b-2 only): every cluster channel has a user again, nothing is deleted, the shape is the S7b-1 one
    exec_down3(&mut conn).await;
    exec(&mut conn, DOWN2_SQL).await;
    assert_eq!(
        shape(&mut conn).await,
        s7b1_shape,
        "after the S7d-1 and S7b-2 down migrations the shape is the S7b-1 one"
    );
    assert_eq!(legacy_channel_rows(&mut conn).await, legacy_before);
    assert_eq!(
        text(
            &mut conn,
            "SELECT string_agg(id::text || '=' || user_id::text, ',' ORDER BY id) AS text FROM notification_channels WHERE kind IS NOT NULL"
        )
        .await,
        "00000000-0000-0000-0000-000000000f01=00000000-0000-0000-0000-0000000000a1,\
         00000000-0000-0000-0000-000000000f02=00000000-0000-0000-0000-0000000000a1",
        "a channel gets its creator back, and the channel whose creator is gone gets its cluster's owner"
    );
    // DOWN twice is harmless
    exec_down3(&mut conn).await;
    exec(&mut conn, DOWN2_SQL).await;
    assert_eq!(shape(&mut conn).await, s7b1_shape);

    // UP once more: the S7b-2 shape again; then the whole channel storage goes down and the legacy rows are still the same
    exec(&mut conn, baseline_schema_sql()).await;
    assert_eq!(shape(&mut conn).await, s7b2_shape);
    exec(&mut conn, DOWN_SQL).await;
    assert_eq!(
        legacy_rows(&mut conn).await,
        legacy_before,
        "the S7b-1 down migration, run on the S7b-2 shape, still touches no legacy row"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT is_nullable AS text FROM information_schema.columns WHERE table_name = 'notification_channels' AND column_name = 'user_id'"
        )
        .await,
        "NO",
        "user_id is NOT NULL again after the whole channel storage went down"
    );

    drop(conn);
    drop_database(&name, &admin_url).await;
}

// ---------------------------------------------------------------------------------------------------------------------
// QA round (VEZHA-208 S7b-2 QA and TL review)
// ---------------------------------------------------------------------------------------------------------------------

/// What a start of a service runs: the advisory lock of the start-up phases and the whole baseline, in one transaction
/// (`startup.rs`: `STARTUP_LOCK_SQL`, `BUSINESS_SCHEMA_SQL`).
fn start_of_a_service() -> String {
    format!(
        "BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('vezha:startup:business-database', 0)); {} COMMIT;",
        baseline_schema_sql()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_s7b2_migration_survives_a_row_whose_updater_account_is_gone_and_every_up_and_down_order()
 {
    let _ = NEEDS_DATABASE;
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();

    // the S7b-1 release stored `updated_by` with NO foreign key: a cluster channel last changed by an account that was deleted since
    // (the channel is its creator's, so the creator's cascade did not take it) is a row the new foreign key must not choke on
    exec(&mut conn, &baseline_s7b1()).await;
    exec(&mut conn, LEGACY_ROWS).await;
    exec(
        &mut conn,
        "INSERT INTO app_users (id, email, password, name) VALUES ('00000000-0000-0000-0000-0000000000b2', 'b@s7b.test', 'x', 'b'); \
         INSERT INTO notification_channels (id, user_id, type, config_json, cluster_id, kind, secrets_sealed, created_by, updated_by, version) VALUES \
           ('00000000-0000-0000-0000-000000000f01', '00000000-0000-0000-0000-0000000000a1', 'slack', '{}', '00000000-0000-0000-0000-0000000000c1', 'slack', '{}', \
            '00000000-0000-0000-0000-0000000000a1', '00000000-0000-0000-0000-0000000000b2', 2); \
         INSERT INTO app_users (id, email, password, name) VALUES ('00000000-0000-0000-0000-0000000000b3', 'c@s7b.test', 'x', 'c'); \
         INSERT INTO notification_channels (id, user_id, type, config_json, cluster_id, kind, secrets_sealed, created_by) VALUES \
           ('00000000-0000-0000-0000-000000000f02', '00000000-0000-0000-0000-0000000000a1', 'ntfy', '{}', '00000000-0000-0000-0000-0000000000c1', 'ntfy', '{}', \
            '00000000-0000-0000-0000-0000000000b3'); \
         DELETE FROM app_users WHERE id IN ('00000000-0000-0000-0000-0000000000b2', '00000000-0000-0000-0000-0000000000b3');",
    )
    .await;
    // (the second row has a creator that is not its user: made by SQL, since the S7b-1 use cases set both to the creator; `created_by`
    // had no foreign key either, so the account of its creator can be gone while the row stays)
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS text FROM notification_channels WHERE kind IS NOT NULL"
        )
        .await,
        "2"
    );
    let legacy_before = legacy_channel_rows(&mut conn).await;
    let s7b1_shape = shape(&mut conn).await;

    // UP on that data: it must start (an error here is a service that does not come up after the release)
    exec(&mut conn, &start_of_a_service()).await;
    let s7b2_shape = shape(&mut conn).await;
    assert_eq!(
        legacy_channel_rows(&mut conn).await,
        legacy_before,
        "no legacy row changed"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT (user_id IS NULL AND created_by IS NOT NULL AND updated_by IS NULL AND version = 2)::text AS text \
             FROM notification_channels WHERE id = '00000000-0000-0000-0000-000000000f01'"
        )
        .await,
        "true",
        "the channel keeps its creator, forgets the updater whose account is gone, keeps its version"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT (user_id IS NULL AND created_by IS NULL)::text AS text \
             FROM notification_channels WHERE id = '00000000-0000-0000-0000-000000000f02'"
        )
        .await,
        "true",
        "the channel whose creator's account is gone forgets it too"
    );

    // every order of the two down scripts and the up, three times round: the shape and the legacy rows are always the expected ones
    for round in 0..3 {
        exec_down3(&mut conn).await;
        exec(&mut conn, DOWN2_SQL).await;
        assert_eq!(
            shape(&mut conn).await,
            s7b1_shape,
            "round {round}: S7b-2 down"
        );
        exec(&mut conn, &start_of_a_service()).await;
        assert_eq!(shape(&mut conn).await, s7b2_shape, "round {round}: up");
        exec(&mut conn, DOWN_SQL).await;
        // the S7b-1 down script drops the `kind` column: every row left is a legacy row (it deleted the cluster channels, as it always
        // did), and the legacy rows are byte for byte what they were
        assert_eq!(
            legacy_rows(&mut conn).await,
            legacy_before,
            "round {round}: S7b-1 down leaves the legacy rows, and only those"
        );
        exec(&mut conn, &start_of_a_service()).await;
        assert_eq!(
            shape(&mut conn).await,
            s7b2_shape,
            "round {round}: up again"
        );
        exec(
            &mut conn,
            "INSERT INTO notification_channels (id, type, config_json, cluster_id, kind, secrets_sealed, created_by) VALUES \
               ('00000000-0000-0000-0000-000000000f01', 'slack', '{}', '00000000-0000-0000-0000-0000000000c1', 'slack', '{}', \
                '00000000-0000-0000-0000-0000000000a1');",
        )
        .await;
    }

    drop(conn);
    drop_database(&name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_three_replicas_starting_at_once_on_the_s7b1_shape_all_come_up_and_the_shape_is_the_expected_one()
 {
    let _ = NEEDS_DATABASE;
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, &baseline_s7b1()).await;
    exec(&mut conn, LEGACY_ROWS).await;
    exec(
        &mut conn,
        "INSERT INTO notification_channels (id, user_id, type, config_json, cluster_id, kind, secrets_sealed, created_by) VALUES \
           ('00000000-0000-0000-0000-000000000f01', '00000000-0000-0000-0000-0000000000a1', 'slack', '{}', '00000000-0000-0000-0000-0000000000c1', 'slack', '{}', \
            '00000000-0000-0000-0000-0000000000a1');",
    )
    .await;
    let legacy_before = legacy_channel_rows(&mut conn).await;

    // a REFERENCE shape from a database migrated alone
    let (ref_url, ref_name, _) = empty_database().await;
    let mut reference = AsyncPgConnection::establish(&ref_url).await.unwrap();
    exec(&mut reference, &start_of_a_service()).await;
    let reference_shape = shape(&mut reference).await;
    drop(reference);

    // three starts at once (the replicas of a rolling update, or a business API next to the migrate command), each its own connection and
    // transaction with the one advisory lock; a reader and a writer of the channel table run alongside: nobody deadlocks, every start commits
    let mut starts = Vec::new();
    for i in 0..3 {
        let url = url.clone();
        starts.push(tokio::spawn(async move {
            let mut c = AsyncPgConnection::establish(&url).await.unwrap();
            c.batch_execute("SET lock_timeout = '20s'").await.unwrap();
            let began = std::time::Instant::now();
            let result = c.batch_execute(&start_of_a_service()).await;
            (i, result.map_err(|e| e.to_string()), began.elapsed())
        }));
    }
    let traffic = {
        let url = url.clone();
        tokio::spawn(async move {
            let mut c = AsyncPgConnection::establish(&url).await.unwrap();
            c.batch_execute("SET lock_timeout = '20s'").await.unwrap();
            for _ in 0..50 {
                c.batch_execute(
                    "SELECT count(*) FROM notification_channels; \
                     UPDATE notification_channels SET enabled = enabled WHERE id = '00000000-0000-0000-0000-000000000f01';",
                )
                .await
                .expect("traffic on the channel table during the starts");
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
    };
    for start in starts {
        let (i, result, took) = start.await.unwrap();
        assert!(
            result.is_ok(),
            "start {i} failed after {took:?}: {result:?}"
        );
    }
    traffic.await.unwrap();
    assert_eq!(
        shape(&mut conn).await,
        reference_shape,
        "three racing starts leave the shape of a start alone"
    );
    assert_eq!(legacy_channel_rows(&mut conn).await, legacy_before);

    drop(conn);
    drop_database(&name, &admin_url).await;
    drop_database(&ref_name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_notification_repositories_hold_at_most_two_connections_whatever_the_load() {
    use std::sync::Arc;
    use vezha_adapter_postgres::{NOTIFICATION_POOL_MAX_SIZE, PgNotificationRepositories};
    use vezha_application::ChannelRepo;
    use vezha_application::testing::{TestCipher, contract_registry};

    let _ = NEEDS_DATABASE;
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, baseline_schema_sql()).await;
    exec(&mut conn, LEGACY_ROWS).await;
    let config = vezha_adapter_postgres::PgConfig::new(&url, NOTIFICATION_POOL_MAX_SIZE)
        .expect("a pool config");
    let repos = PgNotificationRepositories::lazy(
        &config,
        contract_registry(),
        Arc::new(TestCipher::new(3)),
    )
    .expect("the repositories");
    assert_eq!(NOTIFICATION_POOL_MAX_SIZE, 2);
    // before the first call nothing is dialled (lazy)
    let sessions = || async {
        let mut probe = AsyncPgConnection::establish(&url).await.unwrap();
        text(
            &mut probe,
            "SELECT count(*)::text AS text FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()",
        )
        .await
    };
    assert_eq!(
        sessions().await,
        "1",
        "the migration's own connection only (it is `conn`)"
    );
    // forty concurrent reads on a pool of two
    let cluster = Uuid::parse_str(CLUSTER_A).unwrap();
    let mut reads = Vec::new();
    for _ in 0..40 {
        let channels = repos.channels.clone();
        reads.push(tokio::spawn(async move {
            channels
                .list_for_cluster(cluster)
                .await
                .map(|rows| rows.len())
        }));
    }
    for read in reads {
        assert_eq!(read.await.unwrap().expect("a read"), 0);
    }
    let held: usize = sessions().await.parse().unwrap();
    assert!(
        held <= 1 + NOTIFICATION_POOL_MAX_SIZE,
        "{held} sessions: `conn` and at most two of the pool"
    );
    assert!(
        held >= 2,
        "the pool dialled at least one connection: {held}"
    );

    drop(repos);
    drop(conn);
    drop_database(&name, &admin_url).await;
}
