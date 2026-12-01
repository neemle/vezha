//! VEZHA-208 S7b-1: the MIGRATION of the channel storage, on a real database. It is additive and idempotent (it runs at every start of
//! every service, inside `BUSINESS_SCHEMA_SQL`) and REVERSIBLE (`sql/notification-channels-s7b-down.sql`). The test builds the database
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

/// The text of the down migration.
const DOWN_SQL: &str = include_str!("../sql/notification-channels-s7b-down.sql");

/// The first and the last line of the S7b-1 block of the baseline (up to and including the last index of the log).
const BLOCK_START: &str = "-- VEZHA-208 S7b-1: storage of the channels of a CLUSTER";
const BLOCK_END: &str = "ON notification_deliveries (created_at, id);\n";

/// The baseline of the release BEFORE S7b-1: the baseline text with the S7b-1 block cut out.
fn baseline_before() -> String {
    let sql = baseline_schema_sql();
    let start = sql.find(BLOCK_START).expect("the S7b-1 block starts");
    let end = sql.rfind(BLOCK_END).expect("the S7b-1 block ends") + BLOCK_END.len();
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
        "idx_notification_channels_cluster,idx_notification_deliveries_channel,idx_notification_deliveries_channel_origin_time,idx_notification_deliveries_created"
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
    assert!(DOWN_SQL.contains("\nBEGIN;") && DOWN_SQL.trim_end().ends_with("COMMIT;"));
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
