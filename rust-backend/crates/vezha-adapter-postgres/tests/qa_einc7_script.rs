//! VEZHA-208 E-INC-7, QA attack tests (rulebook 701.4) on the owner-run script's retry passes and its check of the index,
//! on a real database. Database tier (`#[ignore]`d). The script is run the way `qa_einc5_collapse.rs` and
//! `qa_einc6_collapse.rs` run it: its statements one by one (`common::psql_script_code`, the retry passes skipped), so
//! that a writer can be put exactly BETWEEN two statements. Nothing here sleeps or reads a duration.
//!
//! * the check-before-build window: a KEYED writer (the new release's evaluator, a hand) that commits a second open row of a
//!   held key after the last check and before the build is what the retry passes cannot see; the build fails, an INVALID
//!   index is left, the check at the end says so and the owner's remedy ends clean;
//! * two schemas that both hold `incidents`: every statement of the script, the check of the index included, resolves the
//!   table through the search path, so the index is built where the first schema of the path has the table;
//! * the first statements of the script need an ACCESS EXCLUSIVE lock even when the three columns are there, so an open
//!   transaction that has read `incidents` stops the script at its first statement (pinned as it is, E-INC-7 QA F-QA7-2).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::{baseline_schema_sql, url_for_database};
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;

const UP_SCRIPT: &str = include_str!(
    "../migrations/business/00000000000008_incident_one_open/runbook-up-concurrently.sql"
);
const CLUSTER: &str = "00000000-0000-0000-0000-0000000000c1";
const OWNER: &str = "00000000-0000-0000-0000-0000000000a1";
const SERVER: &str = "00000000-0000-0000-0000-e7e700000001";
const RULE: &str = "e7000000-0000-4000-8000-0000000000a1";
const KEY: &str = "rule:e7000000-0000-4000-8000-0000000000a1:default";

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    text: String,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<One> = diesel::sql_query(sql).load(conn).await.expect(sql);
    rows.into_iter().next().map(|r| r.text).unwrap_or_default()
}

async fn exec(conn: &mut AsyncPgConnection, sql: &str) {
    conn.batch_execute(sql)
        .await
        .unwrap_or_else(|e| panic!("`{}`: {e}", &sql[..sql.len().min(100)]));
}

/// The statements of the owner-run script when no open key is held twice: the comment lines gone, the retry passes
/// skipped, a `\gset` line turned into the `;` that ends the statement before it, split at `;`.
fn statements(script: &str) -> Vec<String> {
    common::psql_script_code(script)
        .split(';')
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .collect()
}

/// A new database with the business schema, the one-open index dropped (the state before the release), and `rows`
/// keyless open incidents of ONE condition (the previous release's duplicates).
async fn database_with_keyless(rows: usize) -> (AsyncPgConnection, String, String) {
    let _ = NEEDS_DATABASE;
    let admin_url = common::database_url();
    let name = format!("vezha_qa7_{}", Uuid::new_v4().simple());
    let mut admin = AsyncPgConnection::establish(&admin_url).await.unwrap();
    exec(&mut admin, &format!("CREATE DATABASE {name}")).await;
    let mut conn = AsyncPgConnection::establish(&url_for_database(&admin_url, &name))
        .await
        .unwrap();
    exec(&mut conn, baseline_schema_sql()).await;
    exec(&mut conn, "DROP INDEX idx_incidents_one_open_per_alert").await;
    exec(
        &mut conn,
        &format!(
            "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'a@qa7.test', 'x', 'a'); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{CLUSTER}', '{OWNER}', 'c', 120);"
        ),
    )
    .await;
    for n in 0..rows {
        exec(&mut conn, &keyless_row(n)).await;
    }
    (conn, name, admin_url)
}

/// One keyless open duplicate of the condition (`RULE`, default dimension), started `n` minutes after 2026-03-01.
fn keyless_row(n: usize) -> String {
    format!(
        "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, metadata_json) \
         VALUES (gen_random_uuid(), '{CLUSTER}', '{SERVER}', 'dup {n}', 'MetricAlert', 'Warning', false, \
         TIMESTAMPTZ '2026-03-01 00:00:00+00' + interval '{n} minutes', \
         '{{\"rule_id\":\"{RULE}\",\"dim_hash\":\"default\",\"threshold\":70}}')"
    )
}

async fn drop_database(name: &str, admin_url: &str) {
    let mut admin = AsyncPgConnection::establish(admin_url).await.unwrap();
    exec(
        &mut admin,
        &format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
    )
    .await;
}

const INDEX_STATE: &str = "SELECT coalesce(string_agg(n.nspname || ':' || x.indisvalid::text, ','), 'none') AS text \
     FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
     WHERE c.relname = 'idx_incidents_one_open_per_alert'";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa7_a_keyed_row_committed_after_the_last_check_and_before_the_build_fails_the_build_and_the_remedy_ends_clean()
 {
    // The retry passes see what the previous release writes (keyless rows, which the keying keys): after the LAST check no
    // statement keys anything, so a keyless row opened later is no collision (the index is partial on `alert_key IS NOT
    // NULL`). A row that ALREADY holds the key (a keyed writer: the new release's evaluator started too early, or a hand)
    // is what the check cannot foresee: the build fails and leaves an INVALID index, as the header says only of an
    // interrupted build. The check that ends the script names it and the owner's remedy ends clean.
    let (mut conn, name, admin_url) = database_with_keyless(3).await;
    let all = statements(UP_SCRIPT);
    assert_eq!(
        all.len(),
        10,
        "the check of the columns, three columns, collapse, keying, check, notice, build, check"
    );
    for statement in &all[..7] {
        exec(&mut conn, statement).await; // through the last check of the keys
    }
    assert_eq!(
        text(
            &mut conn,
            &format!(
                "SELECT count(*)::text AS text FROM incidents WHERE ended_at IS NULL AND alert_key = '{KEY}'"
            )
        )
        .await,
        "1",
        "the collapse and the keying left ONE open incident of the key, so the check let the script go on"
    );
    // a keyless row opened now is no collision for the build ...
    exec(&mut conn, &keyless_row(10)).await;
    // ... a KEYED row of the held key is
    exec(
        &mut conn,
        &format!(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
             metadata_json, alert_key) VALUES (gen_random_uuid(), '{CLUSTER}', '{SERVER}', 'keyed writer', 'MetricAlert', \
             'Warning', false, TIMESTAMPTZ '2026-03-02 00:00:00+00', '{{}}', '{KEY}')"
        ),
    )
    .await;
    exec(&mut conn, &all[7]).await; // the notice
    let build = conn
        .batch_execute(&all[8])
        .await
        .expect_err("two open rows of one key: the unique index cannot be built")
        .to_string();
    assert!(
        build.contains("could not create unique index"),
        "the build says why: {build}"
    );
    assert_eq!(text(&mut conn, INDEX_STATE).await, "public:false");
    let check = conn
        .batch_execute(&all[9])
        .await
        .expect_err("the check of the index fails")
        .to_string();
    assert!(
        check.contains("INVALID") && check.contains("the owner must drop it"),
        "the check names the index and the remedy: {check}"
    );
    // the owner's remedy, then the script again (every statement, the retry passes skipped as the emulation does)
    exec(
        &mut conn,
        "DROP INDEX CONCURRENTLY idx_incidents_one_open_per_alert",
    )
    .await;
    for statement in &all {
        exec(&mut conn, statement).await;
    }
    assert_eq!(text(&mut conn, INDEX_STATE).await, "public:true");
    assert_eq!(
        text(
            &mut conn,
            &format!(
                "SELECT count(*)::text AS text FROM incidents WHERE ended_at IS NULL AND alert_key = '{KEY}'"
            )
        )
        .await,
        "1",
        "one open incident of the key after the remedy"
    );
    drop(conn);
    drop_database(&name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa7_with_two_schemas_holding_incidents_the_script_builds_and_checks_in_the_first_of_the_search_path()
 {
    let (mut conn, name, admin_url) = database_with_keyless(2).await;
    exec(
        &mut conn,
        "CREATE SCHEMA qa_a; \
         CREATE TABLE qa_a.incidents (LIKE public.incidents INCLUDING ALL); \
         CREATE TABLE qa_a.incident_events (LIKE public.incident_events INCLUDING ALL);",
    )
    .await;
    // qa_a holds three keyless duplicates of ITS OWN; public keeps its two
    for n in 0..3 {
        exec(
            &mut conn,
            &keyless_row(n).replace("INTO incidents", "INTO qa_a.incidents"),
        )
        .await;
    }
    exec(&mut conn, "SET search_path TO qa_a, public").await;
    for statement in statements(UP_SCRIPT) {
        exec(&mut conn, &statement).await; // the last one is the check of the index: it must not fail
    }
    assert_eq!(text(&mut conn, INDEX_STATE).await, "qa_a:true");
    let open_keyed = |schema: &'static str| {
        format!(
            "SELECT count(*)::text AS text FROM {schema}.incidents WHERE ended_at IS NULL AND alert_key IS NOT NULL"
        )
    };
    assert_eq!(text(&mut conn, &open_keyed("qa_a")).await, "1");
    assert_eq!(
        text(&mut conn, &open_keyed("public")).await,
        "0",
        "the table of the second schema is not touched by the script"
    );
    drop(conn);
    drop_database(&name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa7_the_alter_table_needs_an_access_exclusive_lock_even_when_the_columns_exist_and_the_script_no_longer_sends_it()
 {
    // FLIPPED (E-INC-8, F-QA7-2, 701.1; the QA's PIN of the E-INC-7 script said the FIRST statement needed the lock):
    // `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` queues for ACCESS EXCLUSIVE before it finds the column, so an open
    // transaction that has read the table stops it (and, while the request is queued, every other read of `incidents`
    // waits behind it). That is still true of the ALTER (the first half below pins it: it is why the script guards it).
    // The script now asks the catalogue first (a read that takes no lock on the table) and sends the three ALTERs only when
    // a column is missing, so a re-run is not stopped by the open reader (the second half). The lock timeout is only the
    // way to see that a request does not get the lock; nothing depends on its length.
    let (mut conn, name, admin_url) = database_with_keyless(1).await;
    let all = statements(UP_SCRIPT);
    for statement in &all[1..4] {
        exec(&mut conn, statement).await; // the columns exist from now on (the baseline schema has them as well)
    }
    let mut reader = AsyncPgConnection::establish(&url_for_database(&admin_url, &name))
        .await
        .unwrap();
    exec(&mut reader, "BEGIN").await;
    exec(&mut reader, "SELECT count(*) FROM incidents").await;
    exec(&mut conn, "SET lock_timeout = '300ms'").await;
    let refused = conn
        .batch_execute(&all[1])
        .await
        .expect_err("an ALTER TABLE of a re-run waits for the open reader")
        .to_string();
    assert!(refused.contains("lock timeout"), "{refused}");
    // the check of the columns (the first statement) takes no lock of the table and says: not missing
    assert!(all[0].starts_with("SELECT count(*) < 3 AS the_columns_are_missing"));
    let missing = text(
        &mut conn,
        &format!(
            "SELECT the_columns_are_missing::text AS text FROM ({}) q",
            all[0]
        ),
    )
    .await;
    assert_eq!(
        missing, "false",
        "the three columns are there: the ALTERs are not sent"
    );
    exec(&mut reader, "ROLLBACK").await;
    exec(&mut conn, &all[1]).await; // with the reader gone the statement is a no-op
    drop(reader);
    drop(conn);
    drop_database(&name, &admin_url).await;
}
