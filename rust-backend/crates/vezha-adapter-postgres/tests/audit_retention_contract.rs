//! VEZHA-29 S-RAW-13: the contract suite of the audit retention port (`vezha_application::testing::port_contract_audit_retention`), the same
//! text that runs against the in-memory double in the application crate, run against the REAL adapter (`PgAuditRetention`) on a database
//! of its own. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! Then the adapter's own facts, the ones a DESTRUCTIVE statement owes:
//!
//! * two sessions deleting at once (two replicas) delete every due row exactly once between them, and never a row that is not due;
//! * the batch is ONE unit: a delete that fails after the selection took its locks rolls the selection back (nothing deleted, nothing
//!   left locked), and a statement the server cancels (`statement_timeout` of the run) leaves the rows;
//! * the count equals the old statement's (`DUE_SQL`) on a table that is under the limit, text of the oldest instant included, and above
//!   the limit it says "over" without reading more than the limit;
//! * the run's bounds are the server's (`statement_timeout`, `lock_timeout`), set before anything else is sent.
//!
//! (The text and the plans of the statements are `audit_retention_plans.rs`.)
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::audit_db::{RealRetentionFixture, SwitchableRetention};
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Nullable, Text};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use vezha_application::audit_retention::{AuditRetention, DUE_COUNT_LIMIT, RowClass, RunBounds};
use vezha_application::testing::{
    RetentionFixture, contract_bounds, port_contract_audit_retention,
};

const DAY: i64 = 86_400;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_audit_retention_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, unreachable) = SwitchableRetention::new(db.url());
    let fixture = RealRetentionFixture::connect(db.url(), unreachable).await;
    port_contract_audit_retention(&store, &fixture).await;
}

#[derive(QueryableByName)]
struct Due {
    #[diesel(sql_type = BigInt)]
    rows: i64,
    #[diesel(sql_type = Nullable<Text>)]
    oldest: Option<String>,
}

/// The statement of `audit_retention.rs` before this slice, verbatim, as test code (`$1` the days).
const OLD_DUE_SQL: &str = "\
SELECT count(*)::BIGINT AS rows, min(created_at)::TEXT AS oldest FROM ( \
  (SELECT created_at FROM audit_log \
   WHERE created_at < NOW() - make_interval(days => $1::INT) \
     AND left(action, 3) <> 'Mcp' \
   ORDER BY created_at \
   LIMIT 1000001) \
  UNION ALL \
  (SELECT created_at FROM audit_log \
   WHERE created_at < NOW() - make_interval(days => GREATEST($1::INT, 180)) \
     AND left(action, 3) = 'Mcp' \
   ORDER BY created_at \
   LIMIT 1000001) \
) due";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_count_is_the_old_statements_count_text_of_the_oldest_included() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, unreachable) = SwitchableRetention::new(db.url());
    let fixture = RealRetentionFixture::connect(db.url(), unreachable).await;
    // a mix of ages and classes around every boundary
    for (n, age_days) in [0, 1, 6, 8, 29, 31, 100, 179, 181, 364, 366, 700]
        .into_iter()
        .enumerate()
    {
        fixture
            .add("TerminalOpen", age_days * DAY + 3_600 + n as i64)
            .await;
        fixture
            .add("McpCall", age_days * DAY + 7_200 + n as i64)
            .await;
        fixture.add("Mcp", age_days * DAY + 10_800 + n as i64).await;
    }
    let mut probe: AsyncPgConnection = db.connection().await;
    let mut run = store.open_run(contract_bounds()).await.expect("open");
    for days in [1, 7, 30, 180, 181, 365, 700, 36_500] {
        let old: Vec<Due> = diesel::sql_query(OLD_DUE_SQL)
            .bind::<diesel::sql_types::Integer, _>(days)
            .load(&mut probe)
            .await
            .expect("the old statement");
        let new = run.count_due(days).await.expect("the typed count");
        assert_eq!(new.rows, old[0].rows, "rows at {days} days");
        assert_eq!(
            new.oldest, old[0].oldest,
            "the oldest instant, as text, at {days} days"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_class_over_the_limit_is_counted_as_over_it_and_names_its_oldest_row() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, unreachable) = SwitchableRetention::new(db.url());
    let fixture = RealRetentionFixture::connect(db.url(), unreachable).await;
    // one more than the limit of ordinary rows that are due, and a few Mcp rows
    fixture
        .add_many("TerminalOpen", DUE_COUNT_LIMIT + 5, 40 * DAY)
        .await;
    fixture.add("TerminalOpen", 1_000 * DAY).await;
    fixture.add("McpCall", 500 * DAY).await;
    let mut probe: AsyncPgConnection = db.connection().await;
    probe
        .batch_execute("ANALYZE audit_log")
        .await
        .expect("analyze");
    let mut run = store.open_run(contract_bounds()).await.expect("open");
    let due = run.count_due(30).await.expect("count");
    assert_eq!(
        due.rows,
        DUE_COUNT_LIMIT + 1 + 1,
        "the ordinary class counts the limit plus one, the Mcp class its one row"
    );
    let old: Vec<Due> = diesel::sql_query(OLD_DUE_SQL)
        .bind::<diesel::sql_types::Integer, _>(30)
        .load(&mut probe)
        .await
        .expect("old");
    assert_eq!(due.rows, old[0].rows, "the old statement counted the same");
    assert_eq!(due.oldest, old[0].oldest, "and named the same oldest row");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_sessions_delete_every_due_row_exactly_once_between_them() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, unreachable) = SwitchableRetention::new(db.url());
    let store = Arc::new(store);
    let fixture = RealRetentionFixture::connect(db.url(), unreachable).await;
    fixture.add_many("TerminalOpen", 1_200, 40 * DAY).await;
    fixture.add_many("McpCall", 300, 400 * DAY).await;
    let keep_a = fixture.add("TerminalOpen", DAY).await;
    let keep_b = fixture.add("McpCall", 100 * DAY).await;
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            let mut run = store.open_run(contract_bounds()).await.expect("open");
            let mut deleted = 0_u64;
            for class in [RowClass::Ordinary, RowClass::Mcp] {
                loop {
                    let n = run.delete_batch(class, 30, 37).await.expect("batch");
                    deleted += n;
                    if n < 37 {
                        break;
                    }
                }
            }
            deleted
        }));
    }
    let mut total = 0;
    for task in tasks {
        total += task.await.expect("a session");
    }
    assert_eq!(
        total, 1_500,
        "every due row is deleted once, by one session"
    );
    let mut left = fixture.remaining().await;
    left.sort();
    let mut want = vec![keep_a, keep_b];
    want.sort();
    assert_eq!(left, want, "and nothing else went");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_delete_that_fails_after_the_selection_rolls_the_whole_batch_back_and_leaves_nothing_locked()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, unreachable) = SwitchableRetention::new(db.url());
    let fixture = RealRetentionFixture::connect(db.url(), unreachable).await;
    fixture.add_many("TerminalOpen", 50, 40 * DAY).await;
    // the 10th row of the delete fails: the first nine deletions must not survive
    let mut conn: AsyncPgConnection = db.connection().await;
    conn.batch_execute(
        "CREATE FUNCTION sraw13_fail_tenth() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN IF (SELECT count(*) FROM audit_log) = 41 THEN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END IF; RETURN OLD; END $$; \
         CREATE TRIGGER sraw13_fail_tenth BEFORE DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION sraw13_fail_tenth();",
    )
    .await
    .expect("plant");
    let mut run = store.open_run(contract_bounds()).await.expect("open");
    run.delete_batch(RowClass::Ordinary, 30, 100)
        .await
        .expect_err("the batch fails whole");
    assert_eq!(fixture.remaining().await.len(), 50, "nothing was deleted");
    // nothing is left locked: another session takes every row for update at once
    let mut other: AsyncPgConnection = db.connection().await;
    other
        .batch_execute("SET lock_timeout = '500ms'")
        .await
        .expect("set");
    let locked: Vec<uuid::Uuid> = vezha_adapter_postgres::schema::audit_log::table
        .select(vezha_adapter_postgres::schema::audit_log::id)
        .for_update()
        .no_wait()
        .load(&mut other)
        .await
        .expect("every row can be locked: the failed batch released its locks");
    assert_eq!(locked.len(), 50);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_server_cancels_a_statement_that_outlives_the_bound_of_the_run_and_the_rows_stay() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, unreachable) = SwitchableRetention::new(db.url());
    let fixture = RealRetentionFixture::connect(db.url(), unreachable).await;
    fixture.add_many("TerminalOpen", 5, 40 * DAY).await;
    let mut conn: AsyncPgConnection = db.connection().await;
    conn.batch_execute(
        "CREATE FUNCTION sraw13_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(2); RETURN OLD; END $$; \
         CREATE TRIGGER sraw13_slow BEFORE DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION sraw13_slow();",
    )
    .await
    .expect("plant");
    let bounds = RunBounds {
        statement_timeout: Duration::from_millis(300),
        ..contract_bounds()
    };
    let mut run = store.open_run(bounds).await.expect("open");
    let error = run
        .delete_batch(RowClass::Ordinary, 30, 100)
        .await
        .expect_err("the statement outlived the bound");
    assert!(
        error.to_lowercase().contains("timeout") || error.contains("statement"),
        "{error}"
    );
    assert_eq!(
        fixture.remaining().await.len(),
        5,
        "the cancelled batch deleted nothing"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_bounds_of_a_run_are_the_servers_and_a_zero_is_one_millisecond() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (store, unreachable) = SwitchableRetention::new(db.url());
    let fixture = RealRetentionFixture::connect(db.url(), unreachable).await;
    fixture.add_many("TerminalOpen", 2_000, 40 * DAY).await;
    // a zero would mean "no bound" to the server: the store sends one millisecond, which a delete of 2000 rows cannot meet
    let bounds = RunBounds {
        statement_timeout: Duration::ZERO,
        ..contract_bounds()
    };
    let mut run = store.open_run(bounds).await.expect("open");
    let result = run.delete_batch(RowClass::Ordinary, 30, 2_000).await;
    assert!(
        result.is_err(),
        "a zero statement_timeout must not be sent as 0 (no bound): {result:?}"
    );
    assert_eq!(fixture.remaining().await.len(), 2_000);
}
