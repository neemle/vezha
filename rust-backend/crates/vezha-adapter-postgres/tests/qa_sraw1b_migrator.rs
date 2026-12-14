//! VEZHA-29 S-RAW-1b QA: independent attacks on the migrator after the fixes of QF-1 and QF-2, against a real server (database tier,
//! `#[ignore]`d). The dev's own tests are `sraw1b_migrator.rs`; these are the cases they do not reach:
//!
//! * `qb1`: an unrelated INVALID index in the database makes a CONCURRENTLY migration drop and rebuild its OWN, VALID index (the one an
//!   owner-run script built before the first start with the facility).
//! * `qb2`: the connection of a CONCURRENTLY build is lost: what the operator reads.
//! * `qb3`: eight starts at once (the rolling deploy of eight replicas) with a CONCURRENTLY migration pending: all succeed, one applies; the
//!   timings are printed, never asserted.
//! * `qb4`: bounds set on the ROLE of the database (`statement_timeout`, `lock_timeout`, `idle_session_timeout`, ...): the facility's session
//!   settings win and four concurrent starts all succeed.
//! * `qb5`: an old replica's start-up transaction (`pg_advisory_xact_lock` inside `BEGIN`) racing a CONCURRENTLY migration at ten different
//!   offsets: every outcome keeps the invariants and the next start converges; the outcome tally is printed.
//! * `qb6`: a CONCURRENTLY build that waits behind a snapshot for several seconds while its client is connected and silent is NOT cancelled by
//!   `client_connection_check_interval` (the length is `QA_SILENT_SECS`, 6 by default; the QA ran it with 60).
//! * `qb7`: the convention that decides what the check may run is the NAME alone: a migration called `..._index` that is a block with a
//!   destructive down is cleaned up with it (the on-disk test `the_names_that_end_in_index_are_exactly_the_concurrently_migrations` is the
//!   only thing that stops a future migration from being named so).
//! * `qb8`: a run cancelled at its phase bound leaves the migration running in its blocking thread (documented by the dev; measured).
//! * `qb9`: `QA_MIGRATE_URL`: runs the real business set against an existing database (a tool for the lab scripts: it does nothing without it).
mod common;

use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::migrator_db::{
    EmptyDb, TestMigration, TestSource, exec, limits, recorded_versions, text,
};
use diesel_async::{AsyncConnection, AsyncPgConnection, SimpleAsyncConnection};
use vezha_adapter_postgres::{MigrationLimits, MigrationSet, migrate_up, migrate_up_with};

const LOCK_NAME: &str = "vezha:startup:business-database";
const KEY: &str = "hashtextextended('vezha:startup:business-database', 0)";

fn table_migration(pause: &str) -> TestMigration {
    TestMigration::new(
        "00000000000001_table",
        &format!(
            "CREATE TABLE qa_t (a int, b int); INSERT INTO qa_t SELECT g, g % 7 FROM generate_series(1, 20000) g; SELECT pg_sleep({pause});"
        ),
        "DROP TABLE qa_t;",
        true,
    )
}

fn index_migration() -> TestMigration {
    TestMigration::new(
        "00000000000002_index",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS qa_t_a_idx ON qa_t (a)",
        "DROP INDEX CONCURRENTLY IF EXISTS qa_t_a_idx",
        false,
    )
}

fn table_then_index(pause: &str) -> TestSource {
    TestSource(vec![table_migration(pause), index_migration()])
}

fn table_only() -> TestSource {
    TestSource(vec![table_migration("0")])
}

async fn index_state(conn: &mut AsyncPgConnection, name: &str) -> String {
    text(
        conn,
        &format!(
            "SELECT coalesce((SELECT indisvalid::text FROM pg_index WHERE indexrelid = to_regclass('{name}')), 'absent') AS line"
        ),
    )
    .await
}

async fn oid_of(conn: &mut AsyncPgConnection, name: &str) -> String {
    text(
        conn,
        &format!("SELECT coalesce(to_regclass('{name}')::oid::text, 'absent') AS line"),
    )
    .await
}

async fn advisory_locks(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT count(*)::text AS line FROM pg_locks WHERE locktype = 'advisory' \
         AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .await
}

/// A session that keeps an old snapshot (REPEATABLE READ, one read) until the returned connection is dropped.
async fn snapshot_holder(url: &str) -> AsyncPgConnection {
    let mut holder = AsyncPgConnection::establish(url).await.expect("holder");
    holder
        .batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM qa_t;")
        .await
        .expect("the holder's snapshot");
    holder
}

async fn wait_for(conn: &mut AsyncPgConnection, sql: &str, within: Duration) -> Option<String> {
    let until = Instant::now() + within;
    loop {
        let answer = text(conn, sql).await;
        if !answer.is_empty() {
            return Some(answer);
        }
        if Instant::now() >= until {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// qb1
// ---------------------------------------------------------------------------------------------------------------------------------

/// FLIPPED by S-RAW-1c (QB-1 fixed; it was the characterisation of QA S-RAW-1b F-B1): the check cleans up only an INVALID index of the
/// migration's OWN name, so the VALID index below keeps its object id. The finding was: the production database the first start with the facility meets has the indexes of
/// migrations 04, 05, 07 already (the owner-run scripts built them, VALID). When ANY other INVALID index is in the database (the owner-run
/// `CONCURRENTLY` runbook of the one-open index that failed on duplicates leaves exactly that), the check takes it for a leftover of the
/// migration it is about to run and runs that migration's `down.sql` first: it drops the VALID production index and builds it again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb1_an_unrelated_invalid_index_makes_the_check_drop_and_rebuild_a_valid_index_of_its_own()
{
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), table_only(), LOCK_NAME, &limits())
        .await
        .expect("the table");
    let mut conn = db.connect().await;
    // the owner-run script built the migration's index; an unrelated build failed on duplicates and left its INVALID index
    exec(
        &mut conn,
        "CREATE INDEX CONCURRENTLY qa_t_a_idx ON qa_t (a)",
    )
    .await;
    assert!(
        conn.batch_execute("CREATE UNIQUE INDEX CONCURRENTLY qa_other_idx ON qa_t (b)")
            .await
            .is_err()
    );
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
    assert_eq!(index_state(&mut conn, "qa_other_idx").await, "false");
    let before = oid_of(&mut conn, "qa_t_a_idx").await;
    let outcome = migrate_up_with(db.url(), table_then_index("0"), LOCK_NAME, &limits())
        .await
        .expect("the start");
    assert_eq!(outcome.applied, ["00000000000002_index"]);
    let after = oid_of(&mut conn, "qa_t_a_idx").await;
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
    // QB-1 fixed: the VALID index keeps its object id (before S-RAW-1c it was dropped and built again, because of an index that is not the
    // migration's)
    assert_eq!(
        before, after,
        "QB-1: the valid index of the migration is left alone when only an unrelated index is INVALID"
    );
    assert_eq!(index_state(&mut conn, "qa_other_idx").await, "false");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// qb2
// ---------------------------------------------------------------------------------------------------------------------------------

/// The connection of the migrator is terminated while its CONCURRENTLY build waits behind an old snapshot. What the operator reads is printed;
/// the invariants: nothing recorded, no lock left, the next start converges.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb2_the_connection_of_a_concurrently_build_is_terminated_what_the_operator_reads() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), table_only(), LOCK_NAME, &limits())
        .await
        .expect("the table");
    let holder = snapshot_holder(db.url()).await;
    let (url, source) = (db.url().to_string(), table_then_index("0"));
    let run =
        tokio::spawn(async move { migrate_up_with(&url, source, LOCK_NAME, &limits()).await });
    let mut admin = db.connect().await;
    let pid = wait_for(
        &mut admin,
        "SELECT coalesce((SELECT pid::text FROM pg_stat_activity WHERE datname = current_database() AND query LIKE 'CREATE INDEX CONCURRENTLY%' AND state = 'active' LIMIT 1), '') AS line",
        Duration::from_secs(20),
    )
    .await
    .expect("the build is running (waiting behind the snapshot)");
    exec(&mut admin, &format!("SELECT pg_terminate_backend({pid})")).await;
    let ended = tokio::time::timeout(Duration::from_secs(60), run)
        .await
        .expect("the run ends")
        .expect("joined");
    let message = ended
        .expect_err("the connection was terminated")
        .to_string();
    eprintln!(
        "qb2: what the operator reads after the connection of the build was terminated: {message}"
    );
    drop(holder);
    assert_eq!(recorded_versions(&mut admin).await, ["00000000000001"]);
    assert_eq!(advisory_locks(&mut admin).await, "0");
    // the INVALID index the terminated build left (if any) is cleaned by the next start
    let state = index_state(&mut admin, "qa_t_a_idx").await;
    eprintln!("qb2: the index after the termination: {state}");
    let again = migrate_up_with(db.url(), table_then_index("0"), LOCK_NAME, &limits())
        .await
        .expect("the next start converges");
    assert_eq!(again.applied, ["00000000000002_index"]);
    assert_eq!(index_state(&mut admin, "qa_t_a_idx").await, "true");
    assert!(
        message.contains("terminat")
            || message.contains("closed")
            || message.contains("INVALID")
            || message.contains("connection"),
        "the operator sees the cause: {message}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// qb3
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb3_eight_starts_at_once_with_a_concurrently_migration_pending_converge_and_one_applies() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let source = table_then_index("1.0");
    let began = Instant::now();
    let mut tasks = Vec::new();
    for i in 0..8 {
        let (url, source) = (db.url().to_string(), source.clone());
        tasks.push(tokio::spawn(async move {
            let started = Instant::now();
            let out = migrate_up_with(&url, source, LOCK_NAME, &limits()).await;
            (i, started.elapsed(), out)
        }));
    }
    let mut applied = Vec::new();
    let mut finished = Vec::new();
    for task in tasks {
        let (i, took, out) = task.await.expect("joined");
        let out = out.unwrap_or_else(|e| panic!("start {i}: {e}"));
        applied.push(out.applied.len());
        finished.push((took, i));
    }
    finished.sort();
    eprintln!(
        "qb3: eight starts converged in {:?}; per start (sorted): {:?}",
        began.elapsed(),
        finished
            .iter()
            .map(|(d, i)| format!("#{i} {d:.2?}"))
            .collect::<Vec<_>>()
    );
    applied.sort_unstable();
    assert_eq!(applied, [0, 0, 0, 0, 0, 0, 0, 2]);
    let mut conn = db.connect().await;
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
    assert_eq!(recorded_versions(&mut conn).await.len(), 2);
    assert_eq!(advisory_locks(&mut conn).await, "0");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// qb4
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb4_bounds_set_on_the_role_of_the_database_do_not_break_concurrent_starts() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let mut admin = db.connect().await;
    let database = text(&mut admin, "SELECT current_database() AS line").await;
    let role = text(&mut admin, "SELECT current_user AS line").await;
    for setting in [
        "statement_timeout = '300ms'",
        "lock_timeout = '100ms'",
        "idle_in_transaction_session_timeout = '500ms'",
        "idle_session_timeout = '1s'",
        "deadlock_timeout = '200ms'",
    ] {
        exec(
            &mut admin,
            &format!("ALTER ROLE \"{role}\" IN DATABASE \"{database}\" SET {setting}"),
        )
        .await;
    }
    let source = table_then_index("1.5");
    for starts in [2_usize, 4] {
        let db2 = EmptyDb::create().await;
        let mut a2 = db2.connect().await;
        let database2 = text(&mut a2, "SELECT current_database() AS line").await;
        for setting in [
            "statement_timeout = '300ms'",
            "lock_timeout = '100ms'",
            "idle_in_transaction_session_timeout = '500ms'",
            "idle_session_timeout = '1s'",
        ] {
            exec(
                &mut a2,
                &format!("ALTER ROLE \"{role}\" IN DATABASE \"{database2}\" SET {setting}"),
            )
            .await;
        }
        drop(a2);
        let mut tasks = Vec::new();
        for i in 0..starts {
            let (url, source) = (db2.url().to_string(), source.clone());
            tasks.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(250 * i as u64)).await;
                migrate_up_with(&url, source, LOCK_NAME, &limits()).await
            }));
        }
        for task in tasks {
            task.await
                .expect("joined")
                .unwrap_or_else(|e| panic!("{starts} starts under role-level bounds: {e}"));
        }
        let mut conn = db2.connect().await;
        assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
    }
    drop(admin);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// qb5
// ---------------------------------------------------------------------------------------------------------------------------------

/// The old start-up's lock wait, with the shape every release before the facility (and `sync_legacy_users` of this one) has: a transaction, a
/// statement `pg_advisory_xact_lock` that WAITS (so it holds a snapshot) and a commit.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb5_an_old_replicas_start_up_transaction_racing_a_concurrently_migration_at_ten_offsets() {
    let _ = NEEDS_DATABASE;
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    let mut shown = std::collections::BTreeSet::<String>::new();
    for offset_ms in [100_u64, 400, 700, 1000, 1300, 1600, 1900, 2200, 2400, 2700] {
        let db = EmptyDb::create().await;
        let source = table_then_index("2.5");
        let (url, first) = (db.url().to_string(), source.clone());
        let began = Instant::now();
        let migrator =
            tokio::spawn(async move { migrate_up_with(&url, first, LOCK_NAME, &limits()).await });
        tokio::time::sleep(Duration::from_millis(offset_ms)).await;
        let old_url = db.url().to_string();
        let old = tokio::spawn(async move {
            let mut conn = AsyncPgConnection::establish(&old_url).await.expect("old");
            let started = Instant::now();
            let r = conn
                .batch_execute(&format!(
                    "BEGIN; SET LOCAL lock_timeout = '120s'; SELECT pg_advisory_xact_lock({KEY}); COMMIT;"
                ))
                .await
                .map_err(|e| e.to_string());
            (r, started.elapsed())
        });
        let migrated = tokio::time::timeout(Duration::from_secs(90), migrator)
            .await
            .expect("the migrator is never stuck")
            .expect("joined");
        let (old, old_took) = tokio::time::timeout(Duration::from_secs(90), old)
            .await
            .expect("the old replica is never stuck")
            .expect("joined");
        let mut conn = db.connect().await;
        let state = index_state(&mut conn, "qa_t_a_idx").await;
        let recorded = recorded_versions(&mut conn).await.len();
        assert_ne!(
            (state.as_str(), recorded),
            ("false", 2),
            "offset {offset_ms}: never an INVALID index with its migration recorded"
        );
        let kind = match (&migrated, &old) {
            (Ok(_), Ok(_)) => {
                "both succeeded (the old replica queued after the build or waited for it)"
            }
            (Ok(_), Err(_)) => {
                "the OLD replica was the deadlock victim (its start fails, the supervisor restarts it)"
            }
            (Err(_), Ok(_)) => {
                "the BUILD was the victim (the new start fails with the message, the old replica goes on)"
            }
            (Err(_), Err(_)) => "both failed",
        };
        *tally.entry(kind.to_string()).or_default() += 1;
        let mut note = format!(
            "offset {offset_ms} ms: {kind}; migrator after {:?}; old replica waited {old_took:?}; index {state}; recorded {recorded}",
            began.elapsed()
        );
        if let Err(e) = &migrated {
            note.push_str(&format!("\n    new start says: {e}"));
        }
        if let Err(e) = &old {
            note.push_str(&format!("\n    old replica says: {e}"));
        }
        eprintln!("qb5: {note}");
        shown.insert(kind.to_string());
        // whatever happened, the next start converges
        migrate_up_with(db.url(), source, LOCK_NAME, &limits())
            .await
            .expect("the next start");
        assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
        assert_eq!(recorded_versions(&mut conn).await.len(), 2);
        assert_eq!(advisory_locks(&mut conn).await, "0");
    }
    eprintln!("qb5: tally {tally:?}");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// qb6
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb6_a_long_concurrently_build_behind_a_snapshot_is_not_cancelled_while_its_client_is_connected_and_silent()
 {
    let _ = NEEDS_DATABASE;
    let silent: u64 = std::env::var("QA_SILENT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6);
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), table_only(), LOCK_NAME, &limits())
        .await
        .expect("the table");
    let holder = snapshot_holder(db.url()).await;
    // `lock_timeout` too: a CONCURRENTLY build waits for older snapshots through LOCK waits on their transaction ids, so the server's
    // `lock_timeout` ends the wait (QA S-RAW-1b F-B7); the default here keeps it above the silence so that THIS test is about the connection check.
    let lock_secs: u64 = std::env::var("QA_LOCK_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(silent + 120);
    let bounds = MigrationLimits {
        statement_timeout: Duration::from_secs(silent + 120),
        lock_timeout: Duration::from_secs(lock_secs),
        phase: Duration::from_secs(silent + 600),
        ..limits()
    };
    let (url, source) = (db.url().to_string(), table_then_index("0"));
    let began = Instant::now();
    let run = tokio::spawn(async move { migrate_up_with(&url, source, LOCK_NAME, &bounds).await });
    let mut admin = db.connect().await;
    wait_for(
        &mut admin,
        "SELECT coalesce((SELECT pid::text FROM pg_stat_activity WHERE datname = current_database() AND query LIKE 'CREATE INDEX CONCURRENTLY%' AND state = 'active' LIMIT 1), '') AS line",
        Duration::from_secs(20),
    )
    .await
    .expect("the build waits behind the snapshot");
    tokio::time::sleep(Duration::from_secs(silent)).await;
    // still running, still waiting, the session is alive after `silent` seconds of silence on a connected socket
    if run.is_finished() {
        let ended = run.await.expect("joined");
        panic!(
            "the migrator left its build after {silent} s (lock_timeout {lock_secs} s): {ended:?}"
        );
    }
    let still = text(
        &mut admin,
        "SELECT count(*)::text AS line FROM pg_stat_activity WHERE datname = current_database() AND query LIKE 'CREATE INDEX CONCURRENTLY%' AND state = 'active'",
    )
    .await;
    assert_eq!(still, "1", "the build was not cancelled after {silent} s");
    drop(holder);
    let outcome = run
        .await
        .expect("joined")
        .expect("the build finishes once the snapshot is gone");
    eprintln!(
        "qb6: a build that waited {silent} s behind a snapshot with a connected, silent client finished and applied {:?} ({:?} in all)",
        outcome.applied,
        began.elapsed()
    );
    assert_eq!(index_state(&mut admin, "qa_t_a_idx").await, "true");
}

/// CHARACTERISATION (QA S-RAW-1b F-B7). A `CREATE INDEX CONCURRENTLY` waits for older snapshots through LOCK waits on their transaction ids, so
/// the run's `lock_timeout` (120 s in production), not its `statement_timeout` (300 s), is what ends a wait behind a long transaction. The
/// clean-up of the INVALID index waits behind the same holder and is ended by the same bound.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb11_a_concurrently_build_behind_an_old_snapshot_is_ended_by_the_lock_timeout_not_the_statement_timeout()
 {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), table_only(), LOCK_NAME, &limits())
        .await
        .expect("the table");
    let holder = snapshot_holder(db.url()).await;
    let bounds = MigrationLimits {
        lock_timeout: Duration::from_secs(3),
        statement_timeout: Duration::from_secs(120),
        ..limits()
    };
    let message = migrate_up_with(db.url(), table_then_index("0"), LOCK_NAME, &bounds)
        .await
        .expect_err("the build is ended behind the holder")
        .to_string();
    eprintln!("qb11: {message}");
    assert!(message.contains("lock timeout"), "{message}");
    assert!(!message.contains("statement timeout"), "{message}");
    let mut conn = db.connect().await;
    assert_eq!(recorded_versions(&mut conn).await, ["00000000000001"]);
    drop(holder);
    let again = migrate_up_with(db.url(), table_then_index("0"), LOCK_NAME, &limits())
        .await
        .expect("the next start converges");
    assert_eq!(again.applied, ["00000000000002_index"]);
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
}

/// A leftover INVALID index of the migration's own name, and the clean-up that must drop it FAILS (it waits behind an old snapshot until the
/// run's `lock_timeout`): the start must fail and record nothing. If the failure were ignored, the build below it (`IF NOT EXISTS`) would take
/// the leftover for the index and the facility would record the migration over an INVALID index: the QF-2 bug again, by another way in
/// (plant M5 of this QA survived the dev's tests).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb12_a_failed_clean_up_of_a_leftover_stops_the_start_and_nothing_is_recorded_over_the_invalid_index()
 {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), table_only(), LOCK_NAME, &limits())
        .await
        .expect("the table");
    let mut conn = db.connect().await;
    assert!(
        conn.batch_execute("CREATE UNIQUE INDEX CONCURRENTLY qa_t_a_idx ON qa_t (b)")
            .await
            .is_err(),
        "the duplicates leave an INVALID index under the migration's own name"
    );
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "false");
    // the clean-up (DROP INDEX CONCURRENTLY) waits for this snapshot and is ended by the lock timeout
    let holder = snapshot_holder(db.url()).await;
    let bounds = MigrationLimits {
        lock_timeout: Duration::from_secs(2),
        ..limits()
    };
    let error = migrate_up_with(db.url(), table_then_index("0"), LOCK_NAME, &bounds)
        .await
        .expect_err("the clean-up failed: the start fails");
    eprintln!("qb12: {error}");
    assert_eq!(
        recorded_versions(&mut conn).await,
        ["00000000000001"],
        "nothing is recorded for the index migration"
    );
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "false");
    drop(holder);
    let again = migrate_up_with(db.url(), table_then_index("0"), LOCK_NAME, &limits())
        .await
        .expect("the next start converges");
    assert_eq!(again.applied, ["00000000000002_index"]);
    assert_eq!(index_state(&mut conn, "qa_t_a_idx").await, "true");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// qb7
// ---------------------------------------------------------------------------------------------------------------------------------

/// FLIPPED by S-RAW-1c (QB-1 and QB-8 fixed): the check decides by what the `up` script DOES (it builds an index with `CREATE INDEX
/// CONCURRENTLY`), not by the name. A migration that ends in `_index` but is a destructive block (a future dev's mistake) is NEVER cleaned up
/// with its down; before S-RAW-1c it was, when an unrelated INVALID index was there.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb7_a_migration_named_index_that_is_a_destructive_block_is_reverted_by_the_check() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let base = TestMigration::new(
        "00000000000001_table",
        "CREATE TABLE qa_t (a int, b int); INSERT INTO qa_t SELECT g, g % 7 FROM generate_series(1, 2000) g; CREATE TABLE qa_keep (x int); INSERT INTO qa_keep VALUES (1);",
        "DROP TABLE qa_t; DROP TABLE qa_keep;",
        true,
    );
    migrate_up_with(
        db.url(),
        TestSource(vec![base.clone()]),
        LOCK_NAME,
        &limits(),
    )
    .await
    .expect("the tables");
    let mut conn = db.connect().await;
    assert!(
        conn.batch_execute("CREATE UNIQUE INDEX CONCURRENTLY qa_other_idx ON qa_t (b)")
            .await
            .is_err()
    );
    let mistaken = TestMigration::new(
        "00000000000002_block_index",
        "SELECT 1",
        "BEGIN; DROP TABLE qa_keep; COMMIT;",
        false,
    );
    let outcome = migrate_up_with(
        db.url(),
        TestSource(vec![base, mistaken]),
        LOCK_NAME,
        &limits(),
    )
    .await
    .expect("applied");
    assert_eq!(outcome.applied, ["00000000000002_block_index"]);
    assert_eq!(
        text(
            &mut conn,
            "SELECT (to_regclass('qa_keep') IS NULL)::text AS line"
        )
        .await,
        "false",
        "the table is kept: the check did not run the down of a migration whose only fault is its name (QB-8)"
    );
}

/// The other half of the convention: only the SUFFIX `_index` makes a migration a checked index migration. A name that merely CONTAINS
/// `index` (a block migration `..._notindexed_block`) is outside a transaction and its destructive down must never be run by the check.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb7b_only_the_suffix_index_makes_a_migration_a_checked_one_a_name_that_contains_index_is_not()
 {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let base = TestMigration::new(
        "00000000000001_table",
        "CREATE TABLE qa_t (a int, b int); INSERT INTO qa_t SELECT g, g % 7 FROM generate_series(1, 2000) g; CREATE TABLE qa_keep (x int); INSERT INTO qa_keep VALUES (1);",
        "DROP TABLE qa_t; DROP TABLE qa_keep;",
        true,
    );
    migrate_up_with(
        db.url(),
        TestSource(vec![base.clone()]),
        LOCK_NAME,
        &limits(),
    )
    .await
    .expect("the tables");
    let mut conn = db.connect().await;
    assert!(
        conn.batch_execute("CREATE UNIQUE INDEX CONCURRENTLY qa_other_idx ON qa_t (b)")
            .await
            .is_err()
    );
    for name in [
        "00000000000002_notindexed_block",
        "00000000000002_index_block",
        "00000000000002_reindex",
    ] {
        let block = TestMigration::new(
            name,
            "SELECT 1",
            "BEGIN; DROP TABLE qa_keep; COMMIT;",
            false,
        );
        let outcome = migrate_up_with(
            db.url(),
            TestSource(vec![base.clone(), block]),
            LOCK_NAME,
            &limits(),
        )
        .await
        .expect("applied");
        assert_eq!(outcome.applied, [name.to_string()]);
        assert_eq!(
            text(&mut conn, "SELECT count(*)::text AS line FROM qa_keep").await,
            "1",
            "{name}: the down of a migration whose name does not END in `_index` was not run"
        );
        exec(
            &mut conn,
            "DELETE FROM __diesel_schema_migrations WHERE version = '00000000000002'",
        )
        .await;
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// qb8
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb8_a_run_cancelled_at_its_phase_bound_leaves_its_migration_running_in_the_blocking_thread()
 {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let bounds = MigrationLimits {
        phase: Duration::from_secs(2),
        ..limits()
    };
    let slow = TestSource(vec![TestMigration::new(
        "00000000000001_slow",
        "SELECT pg_sleep(5); CREATE TABLE qa_after_phase (x int);",
        "DROP TABLE qa_after_phase;",
        true,
    )]);
    let ended = migrate_up_with(db.url(), slow, LOCK_NAME, &bounds).await;
    assert!(
        matches!(
            ended,
            Err(vezha_adapter_postgres::MigrateError::PhaseTimeout(_))
        ),
        "{ended:?}"
    );
    let mut conn = db.connect().await;
    // the caller got its error at 2 s; the migration is still running in the abandoned thread and holds the lock
    let during = advisory_locks(&mut conn).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let table = text(
        &mut conn,
        "SELECT (to_regclass('qa_after_phase') IS NOT NULL)::text AS line",
    )
    .await;
    eprintln!(
        "qb8: after PhaseTimeout the lock was {during}; 5 s later the migration {} (the process is meant to end)",
        if table == "true" {
            "FINISHED and was recorded in the abandoned thread"
        } else {
            "did not finish"
        }
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// qb9: a lab tool
// ---------------------------------------------------------------------------------------------------------------------------------

/// Runs the real business set against the database `QA_MIGRATE_URL` names (a lab script creates it) and prints what it applied.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb9_lab_tool_migrate_the_database_named_by_qa_migrate_url() {
    let Ok(url) = std::env::var("QA_MIGRATE_URL") else {
        return;
    };
    let bounds = limits();
    let began = Instant::now();
    let out = migrate_up(&url, MigrationSet::Business, &bounds).await;
    match out {
        Ok(o) => println!(
            "QA_MIGRATE applied {} of {}: {:?} in {:?}",
            o.applied.len(),
            o.total,
            o.applied,
            began.elapsed()
        ),
        Err(e) => {
            println!("QA_MIGRATE FAILED: {e}");
            panic!("{e}");
        }
    }
}
