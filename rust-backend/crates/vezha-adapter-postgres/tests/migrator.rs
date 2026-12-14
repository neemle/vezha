//! VEZHA-29 S-RAW-1: the migration facility against a real server (database tier, `#[ignore]`d) and the plain checks of the migration
//! directories. Every test runs the REAL migrator (`vezha_adapter_postgres::migrate_up` / `migrate_up_with`) on a database of its own.
//!
//! * the proof of `run_in_transaction = false` under the async harness, first (a `CREATE INDEX CONCURRENTLY` migration applies, and the
//!   same statement in a migration that runs in a transaction is refused by the server);
//! * the baseline is the old start-up constant (byte for byte), a second `up` applies nothing, the migrator's database is the old
//!   start-up's database (column for column, index for index, constraint for constraint);
//! * the failure paths: a migration that fails half way, two starts at once, a killed migrator, the statement bound, the lock bound,
//!   a refused and a silent server.
mod common;

use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::favorites_db::baseline_schema_sql;
use common::migrator_db::{
    EmptyDb, TestMigration, TestSource, added_by_a_migration, exec, fingerprint, limits,
    recorded_versions, relations_named, text,
};
use vezha_adapter_postgres::{MigrateError, MigrationSet, migrate_up, migrate_up_with};

/// The name the start-up lock has always had (the old start-up took it as a TRANSACTION lock).
const LOCK_NAME: &str = "vezha:startup:business-database";
const OLD_LOCK_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended('vezha:startup:business-database', 0))";

fn business_names() -> Vec<String> {
    MigrationSet::Business.names()
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the proof of `run_in_transaction = false`
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_concurrently_migration_runs_outside_a_transaction_under_the_async_harness() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let first = migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("the first up");
    assert_eq!(first.applied, business_names());
    let mut conn = db.connect().await;
    // the state a deployment is in when the baseline did NOT build the index: the index gone, the migration not recorded
    exec(
        &mut conn,
        "DROP INDEX idx_notification_policy_rows_cluster_wake",
    )
    .await;
    exec(
        &mut conn,
        "DELETE FROM __diesel_schema_migrations WHERE version = '00000000000007'",
    )
    .await;
    let again = migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("the CONCURRENTLY migration applies");
    assert_eq!(
        again.applied,
        ["00000000000007_notification_policy_s9b2_cluster_wake_index"]
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT indisvalid::text AS line FROM pg_index WHERE indexrelid = 'idx_notification_policy_rows_cluster_wake'::regclass"
        )
        .await,
        "true",
        "built, and valid"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_same_statement_in_a_migration_that_runs_in_a_transaction_is_refused() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let statement = "CREATE TABLE t (a int); CREATE INDEX CONCURRENTLY ix ON t (a);";
    let table = "CREATE TABLE t (a int);";
    let index = "CREATE INDEX CONCURRENTLY ix ON t (a);";
    // a plant: the flag flipped to `true` (the diesel default) on the migration that must not run in a transaction
    let flipped = TestSource(vec![
        TestMigration::new("00000000000001_t", table, "DROP TABLE t;", true),
        TestMigration::new("00000000000002_ix", index, "DROP INDEX ix;", true),
    ]);
    let err = migrate_up_with(db.url(), flipped, LOCK_NAME, &limits())
        .await
        .expect_err("CONCURRENTLY cannot run in a transaction block");
    let MigrateError::Migration { name, cause } = &err else {
        panic!("{err}")
    };
    assert_eq!(name, "00000000000002_ix");
    assert!(
        cause.contains("cannot run inside a transaction block"),
        "{cause}"
    );
    // the honest flag, on the same database (the first migration was recorded, the second was not)
    let honest = TestSource(vec![
        TestMigration::new("00000000000001_t", table, "DROP TABLE t;", true),
        TestMigration::new("00000000000002_ix", index, "DROP INDEX ix;", false),
    ]);
    let ok = migrate_up_with(db.url(), honest, LOCK_NAME, &limits())
        .await
        .expect("outside a transaction it builds");
    assert_eq!(ok.applied, ["00000000000002_ix"]);
    // and several statements in ONE migration are one implicit transaction to the server even with the flag off: the reason the three
    // CONCURRENTLY migrations of the facility are one statement each
    let db2 = EmptyDb::create().await;
    let several = TestSource(vec![TestMigration::new(
        "00000000000001_t",
        statement,
        "SELECT 1;",
        false,
    )]);
    let err = migrate_up_with(db2.url(), several, LOCK_NAME, &limits())
        .await
        .expect_err("a multi-statement string is one transaction");
    assert!(
        err.to_string()
            .contains("cannot run inside a transaction block"),
        "{err}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the baseline, idempotence, equality with the old start-up
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn up_applies_every_migration_once_records_them_and_a_second_up_applies_nothing() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let first = migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("up");
    assert_eq!(first.applied, business_names());
    assert_eq!(first.total, business_names().len());
    let mut conn = db.connect().await;
    let recorded = recorded_versions(&mut conn).await;
    let want: Vec<String> = business_names()
        .iter()
        .map(|n| n.split('_').next().unwrap().to_string())
        .collect();
    assert_eq!(recorded, want, "every version is recorded, nothing else");
    let second = migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("up again");
    assert!(
        second.applied.is_empty(),
        "a second up applies 0: {:?}",
        second.applied
    );
    assert_eq!(
        recorded_versions(&mut conn).await,
        want,
        "and records nothing more"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_database_the_migrator_builds_is_the_one_the_old_start_up_builds() {
    let _ = NEEDS_DATABASE;
    let old = EmptyDb::create().await;
    let mut old_conn = old.connect().await;
    exec(&mut old_conn, baseline_schema_sql()).await;
    let new = EmptyDb::create().await;
    migrate_up(new.url(), MigrationSet::Business, &limits())
        .await
        .expect("up");
    let mut new_conn = new.connect().await;
    let old_fp = fingerprint(&mut old_conn).await;
    let new_fp = fingerprint(&mut new_conn).await;
    assert!(
        old_fp.len() > 500,
        "the fingerprint reads the whole schema ({} lines)",
        old_fp.len()
    );
    // the ONLY differences: what the migrations after the baseline add: the helper function of the facility's own migration 9 (1 line), the
    // three views of migration 10 (2 columns each) and the four indexes of 11 to 14 (S-RAW-9b)
    let only_new: Vec<&String> = new_fp.iter().filter(|l| !old_fp.contains(l)).collect();
    let only_old: Vec<&String> = old_fp.iter().filter(|l| !new_fp.contains(l)).collect();
    assert!(
        only_old.is_empty(),
        "the old start-up has what the migrator lacks: {only_old:?}"
    );
    assert_eq!(only_new.len(), 1 + 6 + 4, "{only_new:?}");
    assert!(
        only_new.iter().all(|l| added_by_a_migration(l)),
        "{only_new:?}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the rolling start: old start-up (the constant, under the transaction lock) next to the migrator
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_old_start_up_before_the_migrator_and_after_it_are_both_safe() {
    let _ = NEEDS_DATABASE;
    // old script first, then the migrator: the baseline is a no-op on what the old start-up built and is recorded
    let a = EmptyDb::create().await;
    let mut conn = a.connect().await;
    exec(&mut conn, baseline_schema_sql()).await;
    let before = fingerprint(&mut conn).await;
    let up = migrate_up(a.url(), MigrationSet::Business, &limits())
        .await
        .expect("the migrator on a database the old start-up built");
    assert_eq!(up.applied, business_names());
    let after = fingerprint(&mut conn).await;
    let added: Vec<&String> = after.iter().filter(|l| !before.contains(l)).collect();
    assert!(
        added.len() == 1 + 6 + 4 && added.iter().all(|l| added_by_a_migration(l)),
        "the baseline changed nothing the old start-up had built; the migrations after it add the function, the three views and the four indexes: {added:?}"
    );
    // migrator first, then the old script (an OLD replica starting next to a migrated one): nothing changes, nothing fails
    let b = EmptyDb::create().await;
    migrate_up(b.url(), MigrationSet::Business, &limits())
        .await
        .expect("up");
    let mut conn_b = b.connect().await;
    let built = fingerprint(&mut conn_b).await;
    for _ in 0..2 {
        exec(&mut conn_b, baseline_schema_sql()).await;
    }
    assert_eq!(fingerprint(&mut conn_b).await, built);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_migrator_waits_for_an_old_start_up_that_holds_the_lock_and_then_goes() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let mut old = db.connect().await;
    // what the old start-up did: ONE transaction, the transaction lock first
    exec(&mut old, "BEGIN").await;
    exec(&mut old, OLD_LOCK_SQL).await;
    let url = db.url().to_string();
    let migrator =
        tokio::spawn(async move { migrate_up(&url, MigrationSet::Business, &limits()).await });
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !migrator.is_finished(),
        "the migrator waits for the old start-up's lock"
    );
    let mut probe = db.connect().await;
    assert_eq!(
        text(
            &mut probe,
            "SELECT count(*)::text AS line FROM pg_tables WHERE tablename = 'app_users'"
        )
        .await,
        "0",
        "and has built nothing meanwhile"
    );
    exec(&mut old, baseline_schema_sql()).await;
    exec(&mut old, "COMMIT").await;
    let outcome = migrator
        .await
        .expect("joined")
        .expect("the migrator ran after it");
    assert_eq!(
        outcome.applied,
        business_names(),
        "the baseline is applied (a no-op on the old start-up's work) and recorded"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_old_start_up_waits_for_the_migrator_that_holds_the_lock() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    // a migration that holds the migrator inside its run for a while
    let slow = TestSource(vec![TestMigration::new(
        "00000000000001_slow",
        "SELECT pg_sleep(2); CREATE TABLE slow_done (a int);",
        "DROP TABLE slow_done;",
        true,
    )]);
    let url = db.url().to_string();
    let migrator =
        tokio::spawn(async move { migrate_up_with(&url, slow, LOCK_NAME, &limits()).await });
    tokio::time::sleep(Duration::from_millis(700)).await;
    let mut old = db.connect().await;
    exec(&mut old, "SET lock_timeout = '300ms'").await;
    exec(&mut old, "BEGIN").await;
    let err = old
        .batch_execute_for_test(OLD_LOCK_SQL)
        .await
        .expect_err("the old start-up cannot take the lock while the migrator holds it");
    assert!(err.contains("lock timeout"), "{err}");
    exec(&mut old, "ROLLBACK").await;
    migrator
        .await
        .expect("joined")
        .expect("the migrator finished");
    // afterwards the lock is free: the old start-up takes it at once
    exec(&mut old, "BEGIN").await;
    exec(&mut old, OLD_LOCK_SQL).await;
    exec(&mut old, "COMMIT").await;
}

trait BatchForTest {
    async fn batch_execute_for_test(&mut self, sql: &str) -> Result<(), String>;
}

impl BatchForTest for diesel_async::AsyncPgConnection {
    async fn batch_execute_for_test(&mut self, sql: &str) -> Result<(), String> {
        use diesel_async::SimpleAsyncConnection;
        self.batch_execute(sql).await.map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// failure paths
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_migration_that_fails_half_way_leaves_nothing_of_itself_and_stops_the_run() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let broken = TestSource(vec![
        TestMigration::new(
            "00000000000001_a",
            "CREATE TABLE a (x int);",
            "DROP TABLE a;",
            true,
        ),
        TestMigration::new(
            "00000000000002_b",
            "CREATE TABLE b (x int); INSERT INTO a VALUES (1); SELECT 1 / 0;",
            "DROP TABLE b;",
            true,
        ),
        TestMigration::new(
            "00000000000003_c",
            "CREATE TABLE c (x int);",
            "DROP TABLE c;",
            true,
        ),
    ]);
    let err = migrate_up_with(db.url(), broken, LOCK_NAME, &limits())
        .await
        .expect_err("division by zero");
    let MigrateError::Migration { name, cause } = &err else {
        panic!("{err}")
    };
    assert_eq!(name, "00000000000002_b");
    assert!(cause.contains("division by zero"), "{cause}");
    let mut conn = db.connect().await;
    assert_eq!(
        recorded_versions(&mut conn).await,
        ["00000000000001"],
        "only the first is recorded"
    );
    for table in ["b", "c"] {
        assert_eq!(
            text(
                &mut conn,
                &format!(
                    "SELECT count(*)::text AS line FROM pg_tables WHERE tablename = '{table}'"
                )
            )
            .await,
            "0",
            "{table} is not there: the failed migration rolled back whole, the next one never ran"
        );
    }
    assert_eq!(
        text(&mut conn, "SELECT count(*)::text AS line FROM a").await,
        "0",
        "its insert rolled back too"
    );
    // the lock was released: a corrected set goes at once and applies exactly what is left
    let fixed = TestSource(vec![
        TestMigration::new(
            "00000000000001_a",
            "CREATE TABLE a (x int);",
            "DROP TABLE a;",
            true,
        ),
        TestMigration::new(
            "00000000000002_b",
            "CREATE TABLE b (x int);",
            "DROP TABLE b;",
            true,
        ),
        TestMigration::new(
            "00000000000003_c",
            "CREATE TABLE c (x int);",
            "DROP TABLE c;",
            true,
        ),
    ]);
    let ok = migrate_up_with(db.url(), fixed, LOCK_NAME, &limits())
        .await
        .expect("fixed");
    assert_eq!(ok.applied, ["00000000000002_b", "00000000000003_c"]);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn starts_at_once_apply_each_migration_exactly_once() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    // `CREATE TABLE` without IF NOT EXISTS: a migration applied twice fails; the sleep makes the starts overlap
    let source = TestSource(vec![
        TestMigration::new(
            "00000000000001_once",
            "SELECT pg_sleep(1); CREATE TABLE once (x int);",
            "DROP TABLE once;",
            true,
        ),
        TestMigration::new(
            "00000000000002_twice",
            "CREATE TABLE twice (x int);",
            "DROP TABLE twice;",
            true,
        ),
    ]);
    let mut handles = Vec::new();
    for _ in 0..4 {
        let (url, source) = (db.url().to_string(), source.clone());
        handles.push(tokio::spawn(async move {
            migrate_up_with(&url, source, LOCK_NAME, &limits()).await
        }));
    }
    let mut applied = 0;
    for h in handles {
        applied += h
            .await
            .expect("joined")
            .expect("every start succeeds")
            .applied
            .len();
    }
    assert_eq!(
        applied, 2,
        "the two migrations were applied once in all, by whoever got the lock first"
    );
    let mut conn = db.connect().await;
    assert_eq!(recorded_versions(&mut conn).await.len(), 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_killed_migrator_leaves_no_half_migration_and_no_lock() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let slow = TestSource(vec![TestMigration::new(
        "00000000000001_half",
        "CREATE TABLE half (x int); SELECT pg_sleep(60);",
        "DROP TABLE half;",
        true,
    )]);
    let url = db.url().to_string();
    let migrator =
        tokio::spawn(async move { migrate_up_with(&url, slow, LOCK_NAME, &limits()).await });
    let mut probe = db.connect().await;
    let mut pid = String::new();
    for _ in 0..100 {
        pid = text(
            &mut probe,
            "SELECT coalesce((SELECT pid::text FROM pg_stat_activity WHERE query LIKE '%pg_sleep(60)%' AND pid <> pg_backend_pid() LIMIT 1), '') AS line",
        )
        .await;
        if !pid.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!pid.is_empty(), "the migration is running");
    exec(&mut probe, &format!("SELECT pg_terminate_backend({pid})")).await;
    let started = Instant::now();
    let err = migrator
        .await
        .expect("joined")
        .expect_err("the connection was killed");
    assert!(matches!(err, MigrateError::Migration { .. }), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "it ended at once, not at the sleep"
    );
    let mut conn = db.connect().await;
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS line FROM pg_tables WHERE tablename = 'half'"
        )
        .await,
        "0",
        "the transaction rolled back with the connection"
    );
    // and the lock went with the session: the next start does not wait
    let again = TestSource(vec![TestMigration::new(
        "00000000000001_half",
        "CREATE TABLE half (x int);",
        "DROP TABLE half;",
        true,
    )]);
    let started = Instant::now();
    let ok = migrate_up_with(db.url(), again, LOCK_NAME, &limits())
        .await
        .expect("the next start");
    assert_eq!(ok.applied, ["00000000000001_half"]);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_statement_bound_ends_a_statement_and_the_server_says_so() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let slow = TestSource(vec![TestMigration::new(
        "00000000000001_slow",
        "SELECT pg_sleep(20);",
        "SELECT 1;",
        true,
    )]);
    let tight = vezha_adapter_postgres::MigrationLimits {
        statement_timeout: Duration::from_secs(1),
        ..limits()
    };
    let started = Instant::now();
    let err = migrate_up_with(db.url(), slow, LOCK_NAME, &tight)
        .await
        .expect_err("bounded");
    assert!(err.to_string().contains("statement timeout"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    let mut conn = db.connect().await;
    assert!(recorded_versions(&mut conn).await.is_empty());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_limits_are_on_the_connection_the_migrations_run_on() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let probe = TestSource(vec![TestMigration::new(
        "00000000000001_probe",
        "CREATE TABLE seen AS SELECT current_setting('lock_timeout') AS l, current_setting('statement_timeout') AS s, \
         current_setting('idle_in_transaction_session_timeout') AS i;",
        "DROP TABLE seen;",
        true,
    )]);
    migrate_up_with(db.url(), probe, LOCK_NAME, &limits())
        .await
        .expect("up");
    let mut conn = db.connect().await;
    // 30 s, 60 s, 60 s as the server spells them
    assert_eq!(
        text(
            &mut conn,
            "SELECT l || ' ' || s || ' ' || i AS line FROM seen"
        )
        .await,
        "30s 1min 1min"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_lock_bound_ends_the_wait_for_a_start_that_holds_the_lock() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let mut holder = db.connect().await;
    exec(
        &mut holder,
        "SELECT pg_advisory_lock(hashtextextended('vezha:startup:business-database', 0))",
    )
    .await;
    let tight = vezha_adapter_postgres::MigrationLimits {
        lock_timeout: Duration::from_millis(500),
        ..limits()
    };
    let started = Instant::now();
    let err = migrate_up(db.url(), MigrationSet::Business, &tight)
        .await
        .expect_err("the lock is held");
    assert!(matches!(err, MigrateError::Lock(_)), "{err}");
    assert!(err.to_string().contains("lock timeout"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(8));
    let mut conn = db.connect().await;
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS line FROM pg_tables WHERE tablename = 'app_users'"
        )
        .await,
        "0",
        "nothing was built while the lock was held by another"
    );
    drop(holder);
    migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("free again");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_connection_is_a_connect_error_that_does_not_name_the_string() {
    let _ = NEEDS_DATABASE;
    let err = migrate_up(
        "postgres://secretuser:secretpass@127.0.0.1:1/nothing",
        MigrationSet::Business,
        &limits(),
    )
    .await
    .expect_err("nothing listens there");
    assert!(matches!(err, MigrateError::Connect(_)), "{err}");
    assert!(!err.to_string().contains("secretpass"), "{err}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_that_never_answers_ends_at_the_connect_bound_and_at_the_phase_bound() {
    let _ = NEEDS_DATABASE;
    // never answers the start-up packet: the connect bound
    let fake = common::fault::FaultyPostgres::forwarding(&common::database_url()).await;
    fake.blackhole();
    let tight = vezha_adapter_postgres::MigrationLimits {
        connect: Duration::from_millis(700),
        ..limits()
    };
    let started = Instant::now();
    let err = migrate_up(fake.url(), MigrationSet::Business, &tight)
        .await
        .expect_err("silent");
    assert!(matches!(err, MigrateError::ConnectTimeout(_)), "{err}");
    assert!(started.elapsed() < Duration::from_secs(5));
    // connects and then swallows every statement: the phase bound
    let silent = common::fault::FaultyPostgres::never_answering_a_query().await;
    let tight = vezha_adapter_postgres::MigrationLimits {
        phase: Duration::from_millis(1500),
        ..limits()
    };
    let started = Instant::now();
    let err = migrate_up(silent.url(), MigrationSet::Business, &tight)
        .await
        .expect_err("silent");
    assert!(matches!(err, MigrateError::PhaseTimeout(_)), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// down: the whole chain reverts newest first, and an `up` afterwards builds the concurrent indexes again
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_down_migration_reverts_in_reverse_order_and_up_builds_the_indexes_again() {
    use diesel_async::AsyncConnection;
    use diesel_async::async_connection_wrapper::AsyncConnectionWrapper;
    use diesel_migrations::MigrationHarness;
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("up");
    let url = db.url().to_string();
    let reverted = tokio::task::spawn_blocking(move || {
        let conn = tokio::runtime::Handle::current()
            .block_on(diesel_async::AsyncPgConnection::establish(&url))
            .expect("a connection");
        let mut wrapper = AsyncConnectionWrapper::<diesel_async::AsyncPgConnection>::from(conn);
        let source = MigrationSet::Business.embedded();
        let mut names = Vec::new();
        // the baseline (00000000000001) has no down: the thirteen after it revert, the fourteenth call refuses
        for _ in 0..13 {
            let v = wrapper
                .revert_last_migration(MigrationSet::Business.embedded())
                .expect("a down migration reverts");
            names.push(v.to_string());
        }
        let refused = wrapper.revert_last_migration(source);
        (names, refused.is_err())
    })
    .await
    .expect("joined");
    assert_eq!(
        reverted.0,
        [
            "00000000000014",
            "00000000000013",
            "00000000000012",
            "00000000000011",
            "00000000000010",
            "00000000000009",
            "00000000000008",
            "00000000000007",
            "00000000000006",
            "00000000000005",
            "00000000000004",
            "00000000000003",
            "00000000000002"
        ]
    );
    assert!(
        reverted.1,
        "nothing is left to revert (and the baseline has no down: the facility never drops the schema)"
    );
    let mut conn = db.connect().await;
    for gone in [
        "notification_policy_rows",
        "notification_policy_clusters",
        "notification_deliveries",
    ] {
        assert_eq!(
            text(
                &mut conn,
                &format!("SELECT count(*)::text AS line FROM pg_tables WHERE tablename = '{gone}'")
            )
            .await,
            "0",
            "{gone} went with its down"
        );
    }
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS line FROM pg_proc WHERE proname = 'vezha_interval_secs'"
        )
        .await,
        "0"
    );
    // S-RAW-9b: the three views and the four indexes of the customers list went with their downs
    let count_objects = [
        "vezha_cluster_counts",
        "vezha_server_counts",
        "vezha_license_counts",
        "idx_clusters_owner_id",
        "idx_servers_cluster_id",
        "idx_licenses_customer_id",
        "idx_alert_rules_cluster_id",
    ];
    assert_eq!(relations_named(&mut conn, &count_objects).await, 0);
    assert!(
        recorded_versions(&mut conn).await.is_empty(),
        "the downs of the blocks forgot the baseline's record too: the next up applies it again"
    );
    // `up` again: the thirteen apply as no-ops or as real concurrent builds where their down dropped something
    let again = migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("up again");
    assert_eq!(
        again.applied,
        business_names(),
        "the baseline again, then the thirteen"
    );
    assert_eq!(
        relations_named(&mut conn, &count_objects).await,
        7,
        "three views and four indexes are built again"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the metrics sets
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_partitioned_metrics_baseline_applies_to_a_plain_database_once_and_is_a_set_of_its_own()
{
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let first = migrate_up(db.url(), MigrationSet::MetricsPartitioned, &limits())
        .await
        .expect("the plain-PostgreSQL baseline applies");
    assert_eq!(first.applied, ["00000000000001_partitioned_baseline"]);
    let mut conn = db.connect().await;
    assert_eq!(
        text(
            &mut conn,
            "SELECT relkind::text AS line FROM pg_class WHERE relname = 'metric_samples'"
        )
        .await,
        "p",
        "metric_samples is RANGE partitioned"
    );
    assert_eq!(
        text(&mut conn, "SELECT count(*)::text AS line FROM pg_class WHERE relname IN ('metric_samples_1m', 'metric_maintenance_state')").await,
        "2"
    );
    let second = migrate_up(db.url(), MigrationSet::MetricsPartitioned, &limits())
        .await
        .expect("again");
    assert!(second.applied.is_empty());
    // a set of its own: the live set's names are not in it and the two never share a version list
    assert_eq!(
        MigrationSet::MetricsTimescale.names(),
        ["00000000000001_timescale_baseline"]
    );
    assert_ne!(
        MigrationSet::MetricsTimescale.names(),
        MigrationSet::MetricsPartitioned.names()
    );
    assert_eq!(
        recorded_versions(&mut conn).await,
        ["00000000000001"],
        "the Timescale baseline was never recorded here"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_timescale_baseline_on_a_plain_database_fails_by_name_and_leaves_no_table() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let err = migrate_up(db.url(), MigrationSet::MetricsTimescale, &limits())
        .await
        .expect_err("a plain server has no hypertables");
    let MigrateError::Migration { name, cause } = &err else {
        panic!("{err}")
    };
    assert_eq!(name, "00000000000001_timescale_baseline");
    assert!(cause.contains("create_hypertable"), "{cause}");
    let mut conn = db.connect().await;
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS line FROM pg_tables WHERE tablename = 'metric_samples'"
        )
        .await,
        "0",
        "the baseline ran in a transaction: nothing of it is left"
    );
}
