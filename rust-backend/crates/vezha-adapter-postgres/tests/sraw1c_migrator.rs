//! VEZHA-29 S-RAW-1c: the fixes of the S-RAW-1b QA's findings in the migrator, against a real server (database tier, `#[ignore]`d).
//!
//! * QB-1: the check of a `CREATE INDEX CONCURRENTLY` migration cleans up only an INVALID index of the migration's OWN name (read from the
//!   migration's `up` script, not from its directory name), and never an index that is VALID: an unrelated INVALID index (the owner-run
//!   one-open runbook that found duplicates, a CONCURRENTLY build of another session that is still running) neither makes the migration
//!   drop a VALID index of its own nor is touched itself.
//! * QB-6: a connection lost inside a CONCURRENTLY build keeps the statement's own words in the error.
//! * QB-2 (a): the second connection of the direct-connection probe is closed before the migrations run.
//! * QB-10: what a role that may not change the schema reads (printed; asserted only as the server's own words).
//!
//! The pooler half of QB-2 is the unit tests of the probe (`src/migrator.rs`) and, against a real PgBouncer, `sraw1c_pooler_lab.rs`.
mod common;

use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::migrator_db::{
    EmptyDb, TestMigration, TestSource, exec, limits, recorded_versions, text,
};
use diesel_async::{AsyncConnection, AsyncPgConnection, SimpleAsyncConnection};
use vezha_adapter_postgres::{MigrateError, MigrationSet, migrate_up, migrate_up_with};

const LOCK_NAME: &str = "vezha:startup:business-database";

fn table() -> TestMigration {
    TestMigration::new(
        "00000000000001_table",
        "CREATE TABLE qa_t (a int, b int); INSERT INTO qa_t SELECT g, g % 7 FROM generate_series(1, 20000) g;",
        "DROP TABLE qa_t;",
        true,
    )
}

/// A migration that builds `index` on `column` of `qa_t` with `CREATE INDEX CONCURRENTLY IF NOT EXISTS`. Its NAME says nothing about
/// an index: what makes it a checked one is what its script does.
fn builds(version: &str, label: &str, index: &str, column: &str) -> TestMigration {
    TestMigration::new(
        &format!("{version}_{label}"),
        &format!("CREATE INDEX CONCURRENTLY IF NOT EXISTS {index} ON qa_t ({column})"),
        &format!("DROP INDEX CONCURRENTLY IF EXISTS {index}"),
        false,
    )
}

fn source(migrations: Vec<TestMigration>) -> TestSource {
    let mut all = vec![table()];
    all.extend(migrations);
    TestSource(all)
}

async fn state(conn: &mut AsyncPgConnection, name: &str) -> String {
    text(
        conn,
        &format!(
            "SELECT coalesce((SELECT indisvalid::text FROM pg_index WHERE indexrelid = to_regclass('{name}')), 'absent') AS line"
        ),
    )
    .await
}

async fn oid(conn: &mut AsyncPgConnection, name: &str) -> String {
    text(
        conn,
        &format!("SELECT coalesce(to_regclass('{name}')::oid::text, 'absent') AS line"),
    )
    .await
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

/// A unique build that fails on duplicates (`b` has 7 values over 20 000 rows) and leaves an INVALID index under `name`.
async fn leave_invalid(conn: &mut AsyncPgConnection, name: &str) {
    assert!(
        conn.batch_execute(&format!(
            "CREATE UNIQUE INDEX CONCURRENTLY {name} ON qa_t (b)"
        ))
        .await
        .is_err(),
        "the unique build over duplicates fails"
    );
    assert_eq!(state(conn, name).await, "false", "{name} is left INVALID");
}

/// QB-1, the production shape: the indexes of 04, 05 and 07 were built (VALID) by the owner-run scripts before the first start with the
/// facility, and ONE unrelated INVALID index is in the database. Nothing VALID is dropped, the unrelated one is left as it is, and every
/// migration is recorded. The names of the migrations carry no `_index`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb1_valid_indexes_of_the_migrations_are_never_dropped_whatever_else_is_invalid() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), source(vec![]), LOCK_NAME, &limits())
        .await
        .expect("the table");
    let mut conn = db.connect().await;
    // (one statement per call: a string of several is ONE implicit transaction to the server, which CONCURRENTLY refuses)
    exec(
        &mut conn,
        "CREATE INDEX CONCURRENTLY qa_t_a_idx ON qa_t (a)",
    )
    .await;
    exec(
        &mut conn,
        "CREATE INDEX CONCURRENTLY qa_t_c_idx ON qa_t (a, b)",
    )
    .await;
    leave_invalid(&mut conn, "qa_other_idx").await;
    let (a, c, other) = (
        oid(&mut conn, "qa_t_a_idx").await,
        oid(&mut conn, "qa_t_c_idx").await,
        oid(&mut conn, "qa_other_idx").await,
    );
    let outcome = migrate_up_with(
        db.url(),
        source(vec![
            builds("00000000000002", "add_a", "qa_t_a_idx", "a"),
            builds("00000000000003", "add_c", "qa_t_c_idx", "a, b"),
        ]),
        LOCK_NAME,
        &limits(),
    )
    .await
    .expect("the start");
    assert_eq!(
        outcome.applied,
        ["00000000000002_add_a", "00000000000003_add_c"]
    );
    assert_eq!(
        oid(&mut conn, "qa_t_a_idx").await,
        a,
        "a VALID index of the migration is not dropped"
    );
    assert_eq!(oid(&mut conn, "qa_t_c_idx").await, c);
    assert_eq!(oid(&mut conn, "qa_other_idx").await, other);
    assert_eq!(state(&mut conn, "qa_t_a_idx").await, "true");
    assert_eq!(state(&mut conn, "qa_t_c_idx").await, "true");
    assert_eq!(
        state(&mut conn, "qa_other_idx").await,
        "false",
        "an INVALID index that is not the migration's is left as it is"
    );
    assert_eq!(
        recorded_versions(&mut conn).await,
        ["00000000000001", "00000000000002", "00000000000003"],
        "the migrations whose index was there VALID are recorded"
    );
}

/// QB-1: an INVALID index under the migration's OWN name (a killed earlier build of it) is dropped and built again, and an unrelated
/// INVALID index next to it is still left alone.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb1_an_invalid_index_of_the_migrations_own_name_is_dropped_and_built_again_and_a_foreign_one_is_left()
 {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), source(vec![]), LOCK_NAME, &limits())
        .await
        .expect("the table");
    let mut conn = db.connect().await;
    leave_invalid(&mut conn, "qa_t_a_idx").await;
    leave_invalid(&mut conn, "qa_other_idx").await;
    let (own_before, other_before) = (
        oid(&mut conn, "qa_t_a_idx").await,
        oid(&mut conn, "qa_other_idx").await,
    );
    let outcome = migrate_up_with(
        db.url(),
        source(vec![builds("00000000000002", "add_a", "qa_t_a_idx", "a")]),
        LOCK_NAME,
        &limits(),
    )
    .await
    .expect("the start");
    assert_eq!(outcome.applied, ["00000000000002_add_a"]);
    assert_eq!(state(&mut conn, "qa_t_a_idx").await, "true", "built again");
    assert_ne!(
        oid(&mut conn, "qa_t_a_idx").await,
        own_before,
        "the leftover of the migration's own name was dropped (a new object id)"
    );
    assert_eq!(oid(&mut conn, "qa_other_idx").await, other_before);
    assert_eq!(state(&mut conn, "qa_other_idx").await, "false");
}

/// QB-1, the other thing that looks the same: a CONCURRENTLY build of ANOTHER session that is still running has an INVALID index too (it is
/// built in phases). The migration neither drops it nor waits for it, and when that build finishes it is VALID.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb1_a_concurrently_build_of_another_session_that_is_still_running_is_not_touched() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), source(vec![]), LOCK_NAME, &limits())
        .await
        .expect("the table");
    let mut conn = db.connect().await;
    exec(
        &mut conn,
        "CREATE INDEX CONCURRENTLY qa_t_a_idx ON qa_t (a)",
    )
    .await;
    // the foreign build is on ANOTHER table: two CONCURRENTLY builds on one table exclude each other at the table lock, which is the
    // server's own rule and has nothing to do with the check
    exec(
        &mut conn,
        "CREATE TABLE qa_u AS SELECT g AS a FROM generate_series(1, 20000) g",
    )
    .await;
    let own = oid(&mut conn, "qa_t_a_idx").await;
    // an old snapshot, and a foreign build that waits behind it
    let mut holder = AsyncPgConnection::establish(db.url())
        .await
        .expect("holder");
    holder
        .batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM qa_t;")
        .await
        .expect("the snapshot");
    let url = db.url().to_string();
    let foreign = tokio::spawn(async move {
        let mut build = AsyncPgConnection::establish(&url).await.expect("build");
        build
            .batch_execute("CREATE INDEX CONCURRENTLY qa_foreign_idx ON qa_u (a)")
            .await
    });
    wait_for(
        &mut conn,
        "SELECT coalesce((SELECT 'x' FROM pg_stat_activity a WHERE a.datname = current_database() AND a.query LIKE 'CREATE INDEX CONCURRENTLY qa_foreign_idx%' AND a.state = 'active' AND EXISTS (SELECT 1 FROM pg_index WHERE indexrelid = to_regclass('qa_foreign_idx')) LIMIT 1), '') AS line",
        Duration::from_secs(20),
    )
    .await
    .expect("the foreign build is running and its INVALID index is there");
    assert_eq!(
        state(&mut conn, "qa_foreign_idx").await,
        "false",
        "a build in progress is INVALID"
    );
    let outcome = tokio::time::timeout(
        Duration::from_secs(60),
        migrate_up_with(
            db.url(),
            source(vec![builds("00000000000002", "add_a", "qa_t_a_idx", "a")]),
            LOCK_NAME,
            &limits(),
        ),
    )
    .await
    .expect("the start does not wait for the foreign build")
    .expect("the start");
    assert_eq!(outcome.applied, ["00000000000002_add_a"]);
    assert_eq!(oid(&mut conn, "qa_t_a_idx").await, own, "not dropped");
    assert_eq!(
        state(&mut conn, "qa_foreign_idx").await,
        "false",
        "the foreign build is still running and is still there"
    );
    drop(holder);
    foreign
        .await
        .expect("joined")
        .expect("the foreign build finishes once the snapshot is gone");
    assert_eq!(state(&mut conn, "qa_foreign_idx").await, "true");
}

/// QB-6: the connection of a CONCURRENTLY build is terminated; the second read (the check after the build) fails too, and the error still
/// carries the STATEMENT's words first (it used to be only "could not read the INVALID indexes ..: error communicating with the server").
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb6_a_connection_lost_inside_a_concurrently_build_keeps_the_cause() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), source(vec![]), LOCK_NAME, &limits())
        .await
        .expect("the table");
    let mut admin = db.connect().await;
    let mut holder = AsyncPgConnection::establish(db.url())
        .await
        .expect("holder");
    holder
        .batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM qa_t;")
        .await
        .expect("the snapshot");
    let (url, src) = (
        db.url().to_string(),
        source(vec![builds("00000000000002", "add_a", "qa_t_a_idx", "a")]),
    );
    let run = tokio::spawn(async move { migrate_up_with(&url, src, LOCK_NAME, &limits()).await });
    let pid = wait_for(
        &mut admin,
        "SELECT coalesce((SELECT pid::text FROM pg_stat_activity WHERE datname = current_database() AND query LIKE 'CREATE INDEX CONCURRENTLY%' AND state = 'active' LIMIT 1), '') AS line",
        Duration::from_secs(20),
    )
    .await
    .expect("the build is running behind the snapshot");
    exec(&mut admin, &format!("SELECT pg_terminate_backend({pid})")).await;
    let message = tokio::time::timeout(Duration::from_secs(60), run)
        .await
        .expect("the run ends")
        .expect("joined")
        .expect_err("the connection was terminated")
        .to_string();
    drop(holder);
    eprintln!("qb6: {message}");
    let cause = message
        .find("terminating connection due to administrator command")
        .expect("the server's own words are in the error");
    let note = message
        .find("could not be read afterwards")
        .expect("and so is the fact that the check could not run");
    assert!(cause < note, "the statement's words come first: {message}");
    assert!(
        message.contains("next start drops an INVALID index of this migration's own name"),
        "{message}"
    );
    // the leftover is its own and the next start clears it
    let again = migrate_up_with(
        db.url(),
        source(vec![builds("00000000000002", "add_a", "qa_t_a_idx", "a")]),
        LOCK_NAME,
        &limits(),
    )
    .await
    .expect("the next start converges");
    assert_eq!(again.applied, ["00000000000002_add_a"]);
    assert_eq!(state(&mut admin, "qa_t_a_idx").await, "true");
}

/// QB-2 (a): the SECOND connection of the probe is closed before the migrations run: while a migration sleeps, the migrator holds ONE
/// connection to the database.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb2_the_probe_connection_is_gone_when_the_migrations_run() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let sleeper = TestMigration::new(
        "00000000000001_sleeps",
        "SELECT pg_sleep(4)",
        "SELECT 1",
        true,
    );
    let (url, src) = (db.url().to_string(), TestSource(vec![sleeper]));
    let run = tokio::spawn(async move { migrate_up_with(&url, src, LOCK_NAME, &limits()).await });
    let mut admin = db.connect().await;
    wait_for(
        &mut admin,
        "SELECT coalesce((SELECT 'x' FROM pg_stat_activity WHERE datname = current_database() AND query LIKE 'SELECT pg_sleep(4)%' AND state = 'active' LIMIT 1), '') AS line",
        Duration::from_secs(20),
    )
    .await
    .expect("the migration is running");
    // the close of the probe's connection is seen by the server a moment after the client drops it: poll for the count to be 1
    let until = Instant::now() + Duration::from_secs(3);
    let mut seen;
    loop {
        seen = text(
            &mut admin,
            "SELECT count(*)::text AS line FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'",
        )
        .await;
        if seen == "1" || Instant::now() >= until {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        seen, "1",
        "one connection of the migrator while a migration runs (the probe's second connection is closed)"
    );
    run.await.expect("joined").expect("the run");
}

async fn conn_of(db: &EmptyDb) -> AsyncPgConnection {
    db.connect().await
}

/// QB-10: what a role that may not change the schema reads. The business API runs the schema step at start (S-RAW-1); the role of the
/// stack's services is the owner (unverified here: `stack/` is owner-only), so this is what an operator would see if a role were NOT.
/// Printed for the notes; asserted as the server's own words.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb10_a_role_that_may_not_change_the_schema_reads_the_servers_words() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let role = format!("sraw1c_role_{}", uuid::Uuid::new_v4().simple());
    let mut admin = AsyncPgConnection::establish(db.admin_url())
        .await
        .expect("admin");
    exec(&mut admin, &format!("CREATE ROLE {role} LOGIN")).await;
    let as_role = db.url().replacen("//postgres@", &format!("//{role}@"), 1);
    assert_ne!(as_role, db.url(), "the url names the role");

    // (1) a new database: the role may not create the bookkeeping table
    let fresh = migrate_up(&as_role, MigrationSet::Business, &limits())
        .await
        .expect_err("a role that cannot create in the schema");
    eprintln!("qb10 (1) an empty database, a role without CREATE: {fresh}");
    assert!(
        matches!(&fresh, MigrateError::Harness(text) if text.contains("permission denied")),
        "{fresh}"
    );

    // (2) a migrated database (the owner ran it): the role is refused at the same statement
    migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("the owner migrates");
    let migrated = migrate_up(&as_role, MigrationSet::Business, &limits())
        .await
        .expect_err("a role that cannot read the bookkeeping table");
    eprintln!("qb10 (2) a migrated database, a role without rights on its tables: {migrated}");
    assert!(
        matches!(&migrated, MigrateError::Harness(text) if text.contains("permission denied")),
        "{migrated}"
    );

    // (the same words in (2): `CREATE TABLE IF NOT EXISTS __diesel_schema_migrations` asks for the right to create in the schema BEFORE it
    // looks whether the table is there, so a role without CREATE on the schema is refused at every start, up to date or not)

    // (3) the role may create in the schema and use every table, but is not their OWNER, and a migration is pending (the first of the three
    // index migrations): the server's own words about the owner
    exec(
        &mut conn_of(&db).await,
        "DELETE FROM __diesel_schema_migrations WHERE version >= '00000000000004'",
    )
    .await;
    exec(
        &mut conn_of(&db).await,
        &format!(
            "GRANT CREATE ON SCHEMA public TO {role}; GRANT ALL ON ALL TABLES IN SCHEMA public TO {role}"
        ),
    )
    .await;
    let pending = migrate_up(&as_role, MigrationSet::Business, &limits())
        .await
        .expect_err("a role that does not own the tables cannot build their index");
    eprintln!("qb10 (3) a pending migration, a role that is not the owner of the table: {pending}");
    assert!(
        matches!(&pending, MigrateError::Migration { name, cause }
            if name.starts_with("00000000000004_") && cause.contains("must be owner of table")),
        "{pending}"
    );
    // the grants of the role live in the test database: take them away THERE, then the role (a cluster object) goes
    exec(&mut conn_of(&db).await, &format!("DROP OWNED BY {role}")).await;
    exec(&mut admin, &format!("DROP ROLE {role}")).await;
}
