//! VEZHA-29 S-RAW-1b: the migration facility after the QA findings QF-1 and QF-2, against a real server (database tier, `#[ignore]`d).
//!
//! * QF-1: a start that waits for the start-up lock holds no transaction and no snapshot while it waits (it polls `pg_try_advisory_lock`), so a
//!   `CREATE INDEX CONCURRENTLY` migration cannot deadlock with it: two and four starts at once, an old replica that holds the lock in a
//!   transaction, an old replica that WAITS for it (against which the server's deadlock detector can still pick the build: the outcome must be
//!   safe), a waiting start that is killed.
//! * QF-2: a `CREATE INDEX CONCURRENTLY` that fails leaves an INVALID index: the facility drops it with the migration's own down, does not
//!   record the migration, drops the leftover of an earlier run before it builds again, and a killed migrator does not keep the lock for as
//!   long as its statement runs.
//!
//! The flipped QA characterisations (`qf1_`, `qf2_`, `qf3_`) are in `qa_sraw1_migrator.rs`.
mod common;

use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::migrator_db::{
    EmptyDb, TestMigration, TestSource, exec, limits, recorded_versions, text,
};
use vezha_adapter_postgres::{MigrationLimits, migrate_up_with};

const LOCK_NAME: &str = "vezha:startup:business-database";
const KEY: &str = "hashtextextended('vezha:startup:business-database', 0)";

/// A table with 20 000 rows (and a pause, so that the starts behind the first one queue on the lock), then ONE CONCURRENTLY migration.
fn table_then_index(pause: &str) -> TestSource {
    TestSource(vec![
        TestMigration::new(
            "00000000000001_table",
            &format!(
                "CREATE TABLE qa_t (a int, b int); INSERT INTO qa_t SELECT g, g % 7 FROM generate_series(1, 20000) g; SELECT pg_sleep({pause});"
            ),
            "DROP TABLE qa_t;",
            true,
        ),
        index_migration(),
    ])
}

fn index_migration() -> TestMigration {
    // the down is what every CONCURRENTLY migration's down is: ONE `DROP INDEX CONCURRENTLY IF EXISTS` of its own index
    TestMigration::new(
        "00000000000002_index",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS qa_t_a_idx ON qa_t (a)",
        "DROP INDEX CONCURRENTLY IF EXISTS qa_t_a_idx",
        false,
    )
}

fn table_only() -> TestSource {
    TestSource(vec![table_then_index("0").0[0].clone()])
}

async fn index_state(conn: &mut diesel_async::AsyncPgConnection, name: &str) -> String {
    text(
        conn,
        &format!(
            "SELECT coalesce((SELECT indisvalid::text FROM pg_index WHERE indexrelid = to_regclass('{name}')), 'absent') AS line"
        ),
    )
    .await
}

async fn advisory_locks(conn: &mut diesel_async::AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT count(*)::text AS line FROM pg_locks WHERE locktype = 'advisory' \
         AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .await
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-8: the fixture option of the database tier
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_migrated_fixture_is_what_a_start_builds_and_the_baseline_fixture_is_the_baseline_only()
{
    use diesel_async::{AsyncConnection, AsyncPgConnection};
    let _ = NEEDS_DATABASE;
    let baseline = common::favorites_db::FavoritesDb::create().await;
    let migrated = common::favorites_db::FavoritesDb::create_migrated().await;
    let mut b = AsyncPgConnection::establish(baseline.url())
        .await
        .expect("baseline");
    let mut m = AsyncPgConnection::establish(migrated.url())
        .await
        .expect("migrated");
    let helper = "SELECT (to_regprocedure('vezha_interval_secs(double precision)') IS NOT NULL)::text AS line";
    assert_eq!(
        text(&mut b, helper).await,
        "false",
        "the baseline fixture has no later migration"
    );
    assert_eq!(
        text(&mut m, helper).await,
        "true",
        "the migrated fixture has every migration"
    );
    assert_eq!(recorded_versions(&mut m).await.len(), 14);
    assert_eq!(
        text(
            &mut b,
            "SELECT (to_regclass('__diesel_schema_migrations') IS NULL)::text AS line"
        )
        .await,
        "true"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-1
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_and_four_starts_at_once_with_a_concurrently_migration_pending_all_succeed_and_one_applies_it()
 {
    let _ = NEEDS_DATABASE;
    for starts in [2_usize, 4] {
        let db = EmptyDb::create().await;
        let source = table_then_index("1.5");
        let mut tasks = Vec::new();
        for i in 0..starts {
            let (url, source) = (db.url().to_string(), source.clone());
            tasks.push(tokio::spawn(async move {
                // the first start is inside its first migration (the pause) when the others come
                tokio::time::sleep(Duration::from_millis(300 * i as u64)).await;
                migrate_up_with(&url, source, LOCK_NAME, &limits()).await
            }));
        }
        let mut applied_by = Vec::new();
        for task in tasks {
            let outcome = task.await.expect("joined").unwrap_or_else(|e| {
                panic!("{starts} starts: every start succeeds (no deadlock): {e}")
            });
            applied_by.push(outcome.applied.len());
        }
        applied_by.sort_unstable();
        let mut expected = vec![0; starts - 1];
        expected.push(2);
        assert_eq!(
            applied_by, expected,
            "{starts} starts: exactly one applies the two migrations, the others found them applied after the lock"
        );
        let mut conn = db.connect().await;
        assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
        assert_eq!(recorded_versions(&mut conn).await.len(), 2);
        assert_eq!(
            advisory_locks(&mut conn).await,
            "0",
            "no lock is left behind"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_old_replica_holding_the_lock_in_a_transaction_is_waited_for_and_the_build_then_runs() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), table_only(), LOCK_NAME, &limits())
        .await
        .expect("the table");
    // the start-up of every release before the facility: a transaction that takes the lock on the same key and holds it to its commit
    let holder_url = db.url().to_string();
    let holder = tokio::spawn(async move {
        use diesel_async::{AsyncConnection, AsyncPgConnection, SimpleAsyncConnection};
        let mut conn = AsyncPgConnection::establish(&holder_url)
            .await
            .expect("holder");
        conn.batch_execute(&format!(
            "BEGIN; SELECT pg_advisory_xact_lock({KEY}); SELECT pg_sleep(1.5); COMMIT;"
        ))
        .await
        .expect("the old start-up's transaction");
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    let outcome = migrate_up_with(db.url(), table_then_index("0"), LOCK_NAME, &limits())
        .await
        .expect("the start waits for the old start-up and then applies the build");
    holder.await.expect("the holder ended");
    assert_eq!(outcome.applied, ["00000000000002_index"]);
    let mut conn = db.connect().await;
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
    assert_eq!(recorded_versions(&mut conn).await.len(), 2);
}

/// What an OLD replica does while the migrator holds the lock: its transaction WAITS inside `pg_advisory_xact_lock`, a statement with a snapshot,
/// and the build waits for that snapshot. No change of ours reaches that code; the server's deadlock detector ends one of the two. Whichever it
/// is, the facility's state must be safe: a migration is recorded only over a VALID index, and the next start converges.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_old_replica_that_waits_for_the_lock_in_its_statement_never_leaves_an_invalid_index_recorded()
 {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let source = table_then_index("2.5");
    let (url, first_source) = (db.url().to_string(), source.clone());
    let migrator =
        tokio::spawn(
            async move { migrate_up_with(&url, first_source, LOCK_NAME, &limits()).await },
        );
    tokio::time::sleep(Duration::from_millis(700)).await;
    let old_url = db.url().to_string();
    let old = tokio::spawn(async move {
        use diesel_async::{AsyncConnection, AsyncPgConnection, SimpleAsyncConnection};
        let mut conn = AsyncPgConnection::establish(&old_url).await.expect("old");
        conn.batch_execute(&format!(
            "BEGIN; SELECT pg_advisory_xact_lock({KEY}); COMMIT;"
        ))
        .await
        .map_err(|e| e.to_string())
    });
    let migrated = migrator.await.expect("joined");
    let old = old.await.expect("joined");
    let mut conn = db.connect().await;
    let state = index_state(&mut conn, "qa_t_a_idx").await;
    let recorded = recorded_versions(&mut conn).await.len();
    match &migrated {
        Ok(outcome) => {
            // the old replica was the victim (or the build finished before it queued): the build is valid and recorded
            assert_eq!(outcome.applied.len(), 2, "{outcome:?}");
            assert_eq!((state.as_str(), recorded), ("true", 2), "{old:?}");
        }
        Err(error) => {
            // the BUILD was the victim: nothing is recorded for it, and its INVALID index is dropped by the migration's down or, when the
            // old replica that still waits for the lock makes that drop wait for its snapshot too (the same deadlock), it is left for the
            // next start, which drops it before it builds (the error says which)
            let text = error.to_string();
            assert!(text.contains("deadlock detected"), "{text}");
            assert!(
                text.contains("INVALID") && text.contains("not recorded"),
                "{text}"
            );
            assert_eq!(recorded, 1, "{text}");
            assert!(state == "absent" || state == "false", "{state}: {text}");
        }
    }
    assert_ne!(
        (state.as_str(), recorded),
        ("false", 2),
        "never an INVALID index with its migration recorded"
    );
    // whatever happened, the next start converges
    migrate_up_with(db.url(), source, LOCK_NAME, &limits())
        .await
        .expect("the next start");
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
    assert_eq!(recorded_versions(&mut conn).await.len(), 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_waiting_start_that_is_killed_leaves_the_one_that_holds_the_lock_and_the_database_alone()
{
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let source = table_then_index("3");
    let (url_a, source_a) = (db.url().to_string(), source.clone());
    let first =
        tokio::spawn(async move { migrate_up_with(&url_a, source_a, LOCK_NAME, &limits()).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (url_b, source_b) = (db.url().to_string(), source.clone());
    let second =
        tokio::spawn(async move { migrate_up_with(&url_b, source_b, LOCK_NAME, &limits()).await });
    // the waiter is the session whose last statement is the poll and which does not hold the lock
    let mut admin = db.connect().await;
    let (waiter_pid, _) = wait_for_text(
        &mut admin,
        "SELECT coalesce((SELECT a.pid::text FROM pg_stat_activity a WHERE a.datname = current_database() AND a.pid <> pg_backend_pid() \
          AND a.query LIKE 'SELECT pg_try_advisory_lock(%' \
          AND NOT EXISTS (SELECT 1 FROM pg_locks l WHERE l.pid = a.pid AND l.locktype = 'advisory' AND l.granted) LIMIT 1), '') AS line",
        |v| !v.is_empty(),
        Duration::from_secs(20),
    )
    .await
    .expect("a waiting start shows up polling");
    exec(
        &mut admin,
        &format!("SELECT pg_terminate_backend({waiter_pid})"),
    )
    .await;
    let killed = second.await.expect("joined");
    assert!(
        killed.is_err(),
        "the waiter's session was killed: {killed:?}"
    );
    // the holder is untouched, finishes, and its build is valid
    let outcome = first
        .await
        .expect("joined")
        .expect("the start that holds the lock is not disturbed");
    assert_eq!(outcome.applied.len(), 2);
    let mut conn = db.connect().await;
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
    assert_eq!(recorded_versions(&mut conn).await.len(), 2);
    assert_eq!(advisory_locks(&mut conn).await, "0");
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS line FROM pg_stat_activity WHERE datname = current_database() AND state = 'idle in transaction'"
        )
        .await,
        "0"
    );
}

/// The proof of QF-1 itself, without a deadlock to find: while another session holds the lock, the waiting start is NEVER inside a lock wait and
/// NEVER in a transaction (`idle in transaction`), and between two polls it is idle with no snapshot (`backend_xmin` null).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_waiting_start_holds_no_transaction_and_no_snapshot_and_is_never_inside_a_lock_wait() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let mut holder = db.connect().await;
    exec(&mut holder, &format!("SELECT pg_advisory_lock({KEY})")).await;
    let waiting = MigrationLimits {
        lock_timeout: Duration::from_secs(4),
        ..limits()
    };
    let (url, source) = (db.url().to_string(), table_then_index("0"));
    let waiter =
        tokio::spawn(async move { migrate_up_with(&url, source, LOCK_NAME, &waiting).await });
    let mut admin = db.connect().await;
    let (mut idle_without_snapshot, mut bad, mut seen) = (0, Vec::new(), 0);
    let until = Instant::now() + Duration::from_millis(2500);
    while Instant::now() < until {
        let row = text(
            &mut admin,
            "SELECT coalesce((SELECT concat_ws('|', a.state, coalesce(a.wait_event_type, '-'), (a.xact_start IS NOT NULL)::text, \
              (a.backend_xmin IS NOT NULL)::text) FROM pg_stat_activity a WHERE a.datname = current_database() AND a.pid <> pg_backend_pid() \
              AND a.query LIKE '%pg_try_advisory_lock%' LIMIT 1), '') AS line",
        )
        .await;
        if !row.is_empty() {
            seen += 1;
            let f: Vec<&str> = row.split('|').collect();
            if f[1] == "Lock" || f[0] == "idle in transaction" {
                bad.push(row.clone());
            }
            if f[0] == "idle" && f[2] == "false" && f[3] == "false" {
                idle_without_snapshot += 1;
            }
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(seen >= 10, "the waiting start was sampled: {seen}");
    assert!(
        bad.is_empty(),
        "a waiting start inside a lock wait or a transaction: {bad:?}"
    );
    assert!(
        idle_without_snapshot >= 3,
        "between two polls the waiter is idle with no transaction and no snapshot: {idle_without_snapshot} of {seen}"
    );
    let ended = waiter.await.expect("joined");
    assert!(ended.is_err(), "the lock was never released: lock timeout");
    drop(holder);
}

/// Asks `sql` (one text column) every 50 ms until `accept` takes the answer, at most `within`: the answer and the time it took.
async fn wait_for_text(
    conn: &mut diesel_async::AsyncPgConnection,
    sql: &str,
    accept: fn(&str) -> bool,
    within: Duration,
) -> Option<(String, Duration)> {
    let started = Instant::now();
    loop {
        let answer = text(conn, sql).await;
        if accept(&answer) {
            return Some((answer, started.elapsed()));
        }
        if started.elapsed() >= within {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-2
// ---------------------------------------------------------------------------------------------------------------------------------

/// A source whose CONCURRENTLY migration fails by itself: a UNIQUE index over a column with duplicates leaves an INVALID index.
fn unique_over_duplicates() -> TestSource {
    TestSource(vec![
        TestMigration::new(
            "00000000000001_table",
            "CREATE TABLE qa_t (a int, b int); INSERT INTO qa_t SELECT g, g % 7 FROM generate_series(1, 2000) g;",
            "DROP TABLE qa_t;",
            true,
        ),
        TestMigration::new(
            "00000000000002_unique_index",
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS qa_t_b_uidx ON qa_t (b)",
            "DROP INDEX CONCURRENTLY IF EXISTS qa_t_b_uidx",
            false,
        ),
    ])
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_concurrently_build_is_dropped_by_the_migrations_down_at_once_and_is_not_recorded()
{
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let err = migrate_up_with(db.url(), unique_over_duplicates(), LOCK_NAME, &limits())
        .await
        .expect_err("the duplicates make the unique build fail");
    let message = err.to_string();
    assert!(
        message.contains("could not create unique index"),
        "the server's words: {message}"
    );
    assert!(
        message.contains("qa_t_b_uidx is INVALID")
            && message.contains("dropped by the migration's down script"),
        "{message}"
    );
    let mut conn = db.connect().await;
    assert_eq!(index_state(&mut conn, "qa_t_b_uidx").await, "absent");
    assert_eq!(recorded_versions(&mut conn).await, ["00000000000001"]);
    assert_eq!(advisory_locks(&mut conn).await, "0");
    // the data is fixed; the next start builds and records it
    exec(&mut conn, "DELETE FROM qa_t WHERE a > 7").await;
    let again = migrate_up_with(db.url(), unique_over_duplicates(), LOCK_NAME, &limits())
        .await
        .expect("the next start");
    assert_eq!(again.applied, ["00000000000002_unique_index"]);
    assert_eq!(index_state(&mut conn, "qa_t_b_uidx").await, "true");
    assert_eq!(recorded_versions(&mut conn).await.len(), 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_invalid_leftover_of_an_earlier_run_is_dropped_by_the_down_before_the_build_and_an_unrelated_one_is_left()
 {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), table_only(), LOCK_NAME, &limits())
        .await
        .expect("the table");
    let mut conn = db.connect().await;
    // what a killed run leaves: an INVALID index under the migration's own name (here with ANOTHER definition, so that "the name is there" and
    // "the index is the migration's" can be told apart), and an INVALID index that belongs to nobody here
    for statement in [
        "CREATE UNIQUE INDEX CONCURRENTLY qa_t_a_idx ON qa_t (b)",
        "CREATE UNIQUE INDEX CONCURRENTLY qa_other_idx ON qa_t (b)",
    ] {
        use diesel_async::SimpleAsyncConnection;
        assert!(
            conn.batch_execute(statement).await.is_err(),
            "{statement}: the duplicates fail the build"
        );
    }
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "false");
    assert_eq!(index_state(&mut conn, "qa_other_idx").await, "false");
    let outcome = migrate_up_with(db.url(), table_then_index("0"), LOCK_NAME, &limits())
        .await
        .expect("the start drops its own leftover and builds");
    assert_eq!(outcome.applied, ["00000000000002_index"]);
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
    let definition = text(
        &mut conn,
        "SELECT pg_get_indexdef(to_regclass('qa_t_a_idx')) AS line",
    )
    .await;
    assert!(
        definition.ends_with("(a)") && !definition.contains("UNIQUE"),
        "the index is the migration's, not the leftover: {definition}"
    );
    assert_eq!(
        index_state(&mut conn, "qa_other_idx").await,
        "false",
        "an INVALID index of nobody here is left alone (and a start is not stopped by it)"
    );
}

/// A migration that runs outside a transaction but is NOT an index migration (the block migrations 02, 03, 06, 08: their down is its own
/// `BEGIN .. COMMIT` and DROPS TABLES) is never "cleaned up" by the check, whatever the database holds: with an INVALID index of nobody's in
/// the database, the check would run the down of such a migration before its up, and a table would be gone. (Found in the first draft of the
/// fix, before any run: `Checked` was applied to every migration with `run_in_transaction = false`.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_migration_outside_a_transaction_that_is_not_an_index_is_never_reverted_by_the_check() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let source = TestSource(vec![
        TestMigration::new(
            "00000000000001_table",
            "CREATE TABLE qa_t (a int, b int); INSERT INTO qa_t SELECT g, g % 7 FROM generate_series(1, 2000) g; CREATE TABLE qa_keep (x int); INSERT INTO qa_keep VALUES (1);",
            "DROP TABLE qa_t; DROP TABLE qa_keep;",
            true,
        ),
        // like 02, 03, 06, 08: outside the facility's transaction, a comment for an up, a destructive down of its own transaction
        TestMigration::new(
            "00000000000002_block",
            "SELECT 1",
            "BEGIN; DROP TABLE qa_keep; COMMIT;",
            false,
        ),
    ]);
    let tables = TestSource(vec![source.0[0].clone()]);
    migrate_up_with(db.url(), tables, LOCK_NAME, &limits())
        .await
        .expect("the tables");
    let mut conn = db.connect().await;
    {
        use diesel_async::SimpleAsyncConnection;
        assert!(
            conn.batch_execute("CREATE UNIQUE INDEX CONCURRENTLY qa_other_idx ON qa_t (b)")
                .await
                .is_err(),
            "the duplicates leave an INVALID index of nobody's"
        );
    }
    assert_eq!(index_state(&mut conn, "qa_other_idx").await, "false");
    let outcome = migrate_up_with(db.url(), source, LOCK_NAME, &limits())
        .await
        .expect("the block migration is applied as it is");
    assert_eq!(outcome.applied, ["00000000000002_block"]);
    assert_eq!(
        text(&mut conn, "SELECT count(*)::text AS line FROM qa_keep").await,
        "1",
        "the table the block's down would drop is still there: the down was not run"
    );
}

/// The old behaviour of the QA's lab (`kill9`): a `kill -9` of the migrator closed the socket, and the server kept the session, and with it the
/// start-up lock, until the statement it was in ended. The run now sets `client_connection_check_interval`, so the server looks at the socket of
/// a running statement. The connection is cut (the fault endpoint closes both halves, as the kernel does for a dead process) while the migration
/// is inside a 120 s `pg_sleep`; the lock and the session must be gone long before that statement could end. The measured time is printed.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_killed_migrator_loses_the_lock_and_its_session_while_its_statement_still_runs() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let endpoint = common::fault::FaultyPostgres::forwarding(db.url()).await;
    let sleeping = TestSource(vec![TestMigration::new(
        "00000000000001_sleep",
        "SELECT pg_sleep(120)",
        "SELECT 1",
        true,
    )]);
    let url = endpoint.url().to_string();
    let run = tokio::spawn(async move {
        let bounds = MigrationLimits {
            statement_timeout: Duration::from_secs(300),
            ..limits()
        };
        migrate_up_with(&url, sleeping, LOCK_NAME, &bounds).await
    });
    let mut admin = db.connect().await;
    wait_for_text(
        &mut admin,
        "SELECT count(*)::text AS line FROM pg_stat_activity WHERE datname = current_database() AND query LIKE 'SELECT pg_sleep(120)%' AND state = 'active'",
        |n| n == "1",
        Duration::from_secs(20),
    )
    .await
    .expect("the migration is inside its sleep");
    assert_eq!(
        advisory_locks(&mut admin).await,
        "1",
        "the migrator holds the lock"
    );
    endpoint.cut();
    let (_, gone) = wait_for_text(
        &mut admin,
        "SELECT ((SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND query LIKE 'SELECT pg_sleep(120)%') = 0 \
          AND (SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())) = 0)::text AS line",
        |v| v == "true",
        Duration::from_secs(40),
    )
    .await
    .expect("the server noticed the dead client inside the running statement (it would take 120 s without client_connection_check_interval)");
    eprintln!(
        "a_killed_migrator_loses_the_lock...: the lock and the session were gone {gone:?} after the connection was cut (a statement of 120 s)"
    );
    let ended = tokio::time::timeout(Duration::from_secs(60), run).await;
    assert!(
        matches!(ended, Ok(Ok(Err(_)))),
        "the migrator's own run ended with an error: {ended:?}"
    );
}

/// The CHILD of the test below: a migrator process with one migration that sleeps 120 s. It does nothing unless the parent test hands it a URL
/// (so that a normal run of the database tier passes it at once).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw1b_child_a_migrator_process_that_sleeps_until_it_is_killed() {
    let Ok(url) = std::env::var("SRAW1B_CHILD_URL") else {
        return;
    };
    let sleeping = TestSource(vec![TestMigration::new(
        "00000000000001_sleep",
        "SELECT pg_sleep(120)",
        "SELECT 1",
        true,
    )]);
    let _ = migrate_up_with(&url, sleeping, LOCK_NAME, &limits()).await;
}

/// The same as above with the real thing, `kill -9`: the test binary starts itself as the migrator (the child above), waits until the child is
/// inside its `pg_sleep(120)` holding the lock, kills it with SIGKILL, and measures how long the server keeps the session and the lock. The QA
/// measured 30 s in a build wait before the fix (the session lived until its statement ended); the measured time is printed.
#[cfg(unix)]
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_migrator_process_killed_with_sigkill_loses_the_lock_and_its_session_while_its_statement_still_runs()
 {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let mut child = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "--exact",
            "sraw1b_child_a_migrator_process_that_sleeps_until_it_is_killed",
            "--ignored",
            "--test-threads",
            "1",
        ])
        .env("SRAW1B_CHILD_URL", db.url())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the child migrator process");
    let mut admin = db.connect().await;
    let inside = wait_for_text(
        &mut admin,
        "SELECT count(*)::text AS line FROM pg_stat_activity WHERE datname = current_database() AND query LIKE 'SELECT pg_sleep(120)%' AND state = 'active'",
        |n| n == "1",
        Duration::from_secs(60),
    )
    .await;
    assert!(inside.is_some(), "the child migrator is inside its sleep");
    assert_eq!(advisory_locks(&mut admin).await, "1");
    child.kill().expect("SIGKILL");
    child.wait().expect("the child is dead");
    let (_, gone) = wait_for_text(
        &mut admin,
        "SELECT ((SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND query LIKE 'SELECT pg_sleep(120)%') = 0 \
          AND (SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())) = 0)::text AS line",
        |v| v == "true",
        Duration::from_secs(40),
    )
    .await
    .expect("the server noticed the dead process inside the running statement (without client_connection_check_interval it would be 120 s)");
    eprintln!(
        "a_migrator_process_killed_with_sigkill...: the lock and the session were gone {gone:?} after SIGKILL (statement of 120 s, check interval {:?})",
        vezha_adapter_postgres::CLIENT_CHECK_INTERVAL
    );
}
