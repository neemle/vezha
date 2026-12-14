//! VEZHA-208 S9b-2 QA (F-8): which statements of the policy store scan a table sequentially at 150 000 rows, the
//! owner-run `CONCURRENTLY` script against the start-up definition, and the lock the start-up block takes on the rows
//! table. Database tier; every database is the test's own, and the statistics read are those of that database only.
mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::NEEDS_DATABASE;
use common::favorites_db::{FavoritesDb, baseline_schema_sql};
use common::policy_db::{full_change, key, policy_store, request, text_of, world};
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::PgNotificationPolicy;
use vezha_application::NotificationPolicyRepo;
use vezha_application::testing::POLICY_T0;
use vezha_domain::notification_policy::PolicySet;

const RUNBOOK_SQL: &str = include_str!(
    "../migrations/business/00000000000007_notification_policy_s9b2_cluster_wake_index/up.sql"
);
const INDEX: &str = "idx_notification_policy_rows_cluster_wake";
const OLD: i64 = POLICY_T0 - 40 * 86_400;
const PER_CLUSTER: i64 = 7_500;

/// The state version of the real cluster after the seeding (the compare-and-set of a commit expects it).
const SEEDED_VERSION: i64 = PER_CLUSTER + 100;

/// 150 000 rows of each of the three big tables over 20 clusters (the real cluster is one of them): the real cluster
/// gets one commit through the store, whose stored values are copied into every bulk row so that they all decode.
async fn seed_big(db: &FavoritesDb, real: Uuid) {
    policy_store(db, 2)
        .commit(real, full_change(real, 0))
        .await
        .unwrap();
    let mut conn = db.connection().await;
    conn.batch_execute(&seed_clusters_sql(real)).await.unwrap();
    conn.batch_execute(&seed_tables_sql()).await.unwrap();
}

/// The twenty clusters (and fifty thousand idle ones) the bulk rows belong to, and the stored values to copy.
fn seed_clusters_sql(real: Uuid) -> String {
    let t0 = POLICY_T0;
    format!(
        "SET session_replication_role = replica; \
         CREATE TEMP TABLE qa_c AS SELECT CASE WHEN n = 1 THEN '{real}'::uuid ELSE gen_random_uuid() END AS id, n \
           FROM generate_series(1, 20) n; \
         CREATE TEMP TABLE qa_j AS SELECT \
           (SELECT body FROM notification_policy_rows WHERE cluster_id = '{real}' LIMIT 1) AS body, \
           (SELECT notice FROM notification_policy_outbox WHERE cluster_id = '{real}' LIMIT 1) AS notice, \
           (SELECT decision FROM notification_policy_log WHERE cluster_id = '{real}' LIMIT 1) AS decision; \
         INSERT INTO notification_policy_clusters (cluster_id, full_tick_at, state_version, next_wakeup) \
           SELECT id, {t0} + 86400, {SEEDED_VERSION}, {t0} FROM qa_c WHERE n > 1; \
         INSERT INTO notification_policy_clusters (cluster_id, full_tick_at, state_version, next_wakeup) \
           SELECT gen_random_uuid(), {t0} + 315360000, 0, NULL FROM generate_series(1, 50000); \
         UPDATE notification_policy_clusters SET state_version = {SEEDED_VERSION}, full_tick_at = {t0} + 86400 \
           WHERE cluster_id = '{real}';"
    )
}

/// The bulk rows of the three big tables, one set per cluster, and the statistics the planner reads.
fn seed_tables_sql() -> String {
    let t0 = POLICY_T0;
    format!(
        "INSERT INTO notification_policy_rows (cluster_id, family, row_key, body, wake_at) \
           SELECT id, 'alert', 'k' || g, body, CASE WHEN g % 2 = 0 THEN {t0} + g END \
           FROM qa_c, qa_j, generate_series(1, {PER_CLUSTER}) g; \
         INSERT INTO notification_policy_outbox \
           (cluster_id, state_version, ordinal, identity, notice, created_at, sent_at) \
           SELECT id, 10 + g, 0, n || '-' || g, notice, {t0}, CASE WHEN g % 2 = 0 THEN {OLD} + g END \
           FROM qa_c, qa_j, generate_series(1, {PER_CLUSTER}) g; \
         INSERT INTO notification_policy_log (cluster_id, logged_at, word, alert, decision) \
           SELECT id, {OLD} + g, 'opened', 'x', decision FROM qa_c, qa_j, generate_series(1, {PER_CLUSTER}) g; \
         ANALYZE notification_policy_clusters; ANALYZE notification_policy_rows; \
         ANALYZE notification_policy_outbox; ANALYZE notification_policy_log;"
    )
}

/// The sequential scans of each policy table so far, once every session of the pool has ended (a session flushes
/// its statistics when it ends).
async fn seq_scans(db: &FavoritesDb) -> BTreeMap<String, i64> {
    let end = "SELECT count(pg_terminate_backend(pid))::text AS text FROM pg_stat_activity \
               WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'";
    text_of(db, end).await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let read = "SELECT string_agg(relname || '=' || seq_scan, ',') AS text FROM pg_stat_user_tables \
                WHERE relname LIKE 'notification_policy_%'";
    text_of(db, read)
        .await
        .split(',')
        .filter_map(|pair| pair.split_once('='))
        .map(|(table, n)| (table.to_string(), n.parse().unwrap_or(-1)))
        .collect()
}

async fn op_slice(store: &Arc<PgNotificationPolicy>, cluster: Uuid) {
    let keys = vec![key(cluster, 1), key(cluster, 2), key(cluster, 3)];
    let mut asked = request(keys, POLICY_T0 + 100, true);
    asked.policy = true;
    store.load_slice(cluster, &asked).await.unwrap();
}

async fn op_full_slice(store: &Arc<PgNotificationPolicy>, cluster: Uuid) {
    let mut asked = request(Vec::new(), POLICY_T0 + 2 * 86_400, true);
    (asked.allow_full, asked.policy) = (true, true);
    let slice = store.load_slice(cluster, &asked).await.unwrap();
    assert!(slice.full, "the full tick was due");
}

async fn op_commit(store: &Arc<PgNotificationPolicy>, cluster: Uuid) {
    let change = full_change(cluster, SEEDED_VERSION);
    store.commit(cluster, change).await.unwrap();
}

async fn op_prune(store: &Arc<PgNotificationPolicy>, cluster: Uuid) {
    store
        .prune(cluster, POLICY_T0, POLICY_T0, 5_000)
        .await
        .unwrap();
}

async fn op_outbox(store: &Arc<PgNotificationPolicy>, cluster: Uuid) {
    let pending = store.pending_outbox(cluster, 100).await.unwrap();
    let ids: Vec<i64> = pending.iter().map(|entry| entry.id).collect();
    store
        .mark_outbox_sent(cluster, &ids, POLICY_T0)
        .await
        .unwrap();
    store.decision_log(cluster, 50).await.unwrap();
}

async fn op_clusters(store: &Arc<PgNotificationPolicy>, cluster: Uuid) {
    store
        .due_clusters(POLICY_T0 + 2 * 86_400, 10)
        .await
        .unwrap();
    store
        .save_policy(cluster, &PolicySet::routed(Vec::new()), 0, POLICY_T0)
        .await
        .unwrap();
}

async fn control(db: &FavoritesDb) {
    let mut conn = db.connection().await;
    conn.batch_execute(
        "SELECT count(*) FROM notification_policy_rows WHERE body::text = 'no such body'",
    )
    .await
    .unwrap();
}

async fn run(db: &FavoritesDb, cluster: Uuid, op: &str) {
    let store = policy_store(db, 2);
    match op {
        "slice" => op_slice(&store, cluster).await,
        "full slice" => op_full_slice(&store, cluster).await,
        "commit" => op_commit(&store, cluster).await,
        "prune" => op_prune(&store, cluster).await,
        "outbox and log reads" => op_outbox(&store, cluster).await,
        "clusters" => op_clusters(&store, cluster).await,
        _ => control(db).await,
    }
}

const TABLES: [&str; 4] = [
    "notification_policy_rows",
    "notification_policy_outbox",
    "notification_policy_log",
    "notification_policy_clusters",
];

const OPS: [&str; 7] = [
    "slice",
    "full slice",
    "commit",
    "prune",
    "outbox and log reads",
    "clusters",
    "control",
];

/// Runs every operation in turn and returns the (operation, table) pairs that scanned a table sequentially.
async fn audit(db: &FavoritesDb, cluster: Uuid) -> Vec<(&'static str, &'static str)> {
    let mut before = seq_scans(db).await;
    let mut scanned = Vec::new();
    for op in OPS {
        run(db, cluster, op).await;
        let after = seq_scans(db).await;
        for table in TABLES {
            let moved = after.get(table).unwrap_or(&0) - before.get(table).unwrap_or(&0);
            eprintln!("SEQ SCANS {op:>22} {table:>28}: {moved}");
            if moved > 0 {
                scanned.push((op, table));
            }
        }
        before = after;
    }
    scanned
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_statement_of_the_store_scans_the_rows_the_outbox_or_the_log_sequentially_at_150000_rows()
 {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    seed_big(&db, cluster).await;
    let size = "SELECT pg_size_pretty(pg_database_size(current_database())) AS text";
    eprintln!(
        "DATABASE SIZE with 450 000 rows and 50 000 clusters: {}",
        text_of(&db, size).await
    );
    let mut scanned = audit(&db, cluster).await;
    let control_row = ("control", "notification_policy_rows");
    let shown = "the instrument sees a scan it is shown";
    assert!(scanned.contains(&control_row), "{shown}: {scanned:?}");
    scanned.retain(|found| found.0 != "control");
    assert!(
        scanned.is_empty(),
        "sequential scans at 150 000 rows: {scanned:?}"
    );
}

/// The definition the server keeps of the index named `INDEX` in `db`.
async fn index_definition(db: &FavoritesDb) -> String {
    let sql = format!(
        "SELECT indexdef || ' valid=' || indisvalid::text AS text FROM pg_indexes \
                       JOIN pg_index ON indexrelid = '{INDEX}'::regclass WHERE indexname = '{INDEX}'"
    );
    text_of(db, &sql).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_owner_run_script_builds_the_index_the_start_up_block_builds_down_to_the_server_definition()
 {
    let _ = NEEDS_DATABASE;
    let by_start_up = FavoritesDb::create().await;
    let by_script = FavoritesDb::create().await;
    let mut conn = by_script.connection().await;
    conn.batch_execute(&format!("DROP INDEX {INDEX}"))
        .await
        .unwrap();
    conn.batch_execute(RUNBOOK_SQL).await.unwrap();
    conn.batch_execute(RUNBOOK_SQL).await.unwrap();
    let (a, b) = (
        index_definition(&by_start_up).await,
        index_definition(&by_script).await,
    );
    eprintln!("INDEX BY START-UP {a}\nINDEX BY SCRIPT   {b}");
    assert!(
        a.contains("WHERE (wake_at IS NOT NULL)") && a.ends_with("valid=true"),
        "{a}"
    );
    assert_eq!(
        a, b,
        "the owner-run script and the start-up block define one index"
    );
}

/// The part of the baseline text that is the S9b block (what every start runs again).
fn the_block() -> String {
    let sql = baseline_schema_sql();
    let start = sql
        .find("-- VEZHA-208 S9b: the NOTIFICATION POLICY STORE")
        .expect("block");
    let marker = "ON notification_policy_log (cluster_id, logged_at, id);\n";
    let end = sql.rfind(marker).expect("end") + marker.len();
    sql[start..end].to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_start_up_block_run_again_queues_behind_an_open_write_to_the_rows_table() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let mut writer = db.connection().await;
    writer
        .batch_execute(&format!(
            "INSERT INTO notification_policy_clusters (cluster_id, full_tick_at) VALUES ('{cluster}', 0); BEGIN; \
             INSERT INTO notification_policy_rows (cluster_id, family, row_key, body) \
             VALUES ('{cluster}', 'alert', 'k', '{{}}'::jsonb)"
        ))
        .await
        .unwrap();
    let mut start_up = db.connection().await;
    start_up
        .batch_execute("BEGIN; SET LOCAL lock_timeout = '1500ms'")
        .await
        .unwrap();
    let rerun = start_up.batch_execute(&the_block()).await;
    eprintln!("THE BLOCK AGAINST AN OPEN WRITE: {rerun:?}");
    start_up.batch_execute("ROLLBACK").await.unwrap();
    writer.batch_execute("ROLLBACK").await.unwrap();
    assert!(
        rerun.is_err(),
        "an idempotent re-run that took no lock would not have waited"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_start_up_block_run_again_holds_a_share_lock_on_the_rows_table_to_the_end_of_its_transaction()
 {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, _cluster) = world().await;
    let mut conn = db.connection().await;
    conn.batch_execute("BEGIN").await.unwrap();
    conn.batch_execute(&the_block()).await.unwrap();
    let modes = "SELECT string_agg(mode, ',' ORDER BY mode) AS text FROM pg_locks \
                 WHERE relation = 'notification_policy_rows'::regclass AND pid = pg_backend_pid() AND granted";
    let held = text_of_on(&mut conn, modes).await;
    conn.batch_execute("ROLLBACK").await.unwrap();
    eprintln!("LOCKS OF THE BLOCK ON THE ROWS TABLE: {held}");
    assert!(held.contains("ShareLock"), "{held}");
    assert!(!held.contains("Exclusive"), "{held}");
}

#[derive(diesel::QueryableByName)]
struct Text1 {
    #[diesel(sql_type = diesel::sql_types::Text)]
    text: String,
}

/// The first column (`AS text`) of the first row of `sql`, on the connection the transaction is open on.
async fn text_of_on(conn: &mut diesel_async::AsyncPgConnection, sql: &str) -> String {
    use diesel_async::RunQueryDsl;
    let rows: Vec<Text1> = diesel::sql_query(sql).load(conn).await.expect(sql);
    rows.into_iter()
        .next()
        .map(|row| row.text)
        .unwrap_or_default()
}

/// S9b-3 (S9b-2 QA F-17): the retention failure streak is one more column of `notification_policy_clusters`, added by
/// the start-up block to a table that has none (a deployment of S9b or S9b-2), with the rows kept and a default of 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_start_up_block_adds_the_retention_streak_column_to_an_older_table_and_keeps_its_rows()
{
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let mut conn = db.connection().await;
    conn.batch_execute(&format!(
        "INSERT INTO notification_policy_clusters (cluster_id, full_tick_at, state_version) \
         VALUES ('{cluster}', 7, 3); \
         ALTER TABLE notification_policy_clusters DROP COLUMN retention_failures"
    ))
    .await
    .unwrap();
    for pass in ["the first run", "the second run"] {
        conn.batch_execute(&the_block())
            .await
            .unwrap_or_else(|e| panic!("{pass}: {e}"));
    }
    the_older_table_has_the_column_and_its_row(&mut conn, cluster).await;
}

async fn the_older_table_has_the_column_and_its_row(
    conn: &mut diesel_async::AsyncPgConnection,
    cluster: Uuid,
) {
    let shape = "SELECT data_type || ' ' || is_nullable || ' ' || column_default AS text \
                 FROM information_schema.columns \
                 WHERE table_name = 'notification_policy_clusters' AND column_name = 'retention_failures'";
    assert_eq!(text_of_on(conn, shape).await, "integer NO 0");
    let row = format!(
        "SELECT full_tick_at || ' ' || state_version || ' ' || retention_failures AS text \
         FROM notification_policy_clusters WHERE cluster_id = '{cluster}'"
    );
    assert_eq!(text_of_on(conn, &row).await, "7 3 0", "the row is kept");
    let negative = conn
        .batch_execute(&format!(
            "UPDATE notification_policy_clusters SET retention_failures = -1 WHERE cluster_id = '{cluster}'"
        ))
        .await;
    assert!(negative.is_err(), "a streak is never negative");
}

/// S9b-3: a re-run of the block takes no lock stronger than the SHARE lock of its `CREATE INDEX IF NOT EXISTS` on the
/// clusters table: the column is added by a block that reads the catalogue first, so a restart does not take the
/// ACCESS EXCLUSIVE lock that `ALTER TABLE .. ADD COLUMN IF NOT EXISTS` takes even when the column is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_start_up_block_run_again_takes_no_exclusive_lock_on_the_clusters_table() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, _cluster) = world().await;
    let mut conn = db.connection().await;
    conn.batch_execute("BEGIN").await.unwrap();
    conn.batch_execute(&the_block()).await.unwrap();
    let modes = "SELECT string_agg(mode, ',' ORDER BY mode) AS text FROM pg_locks \
                 WHERE relation = 'notification_policy_clusters'::regclass AND pid = pg_backend_pid() AND granted";
    let held = text_of_on(&mut conn, modes).await;
    conn.batch_execute("ROLLBACK").await.unwrap();
    assert!(held.contains("ShareLock"), "{held}");
    assert!(!held.contains("Exclusive"), "{held}");
}
