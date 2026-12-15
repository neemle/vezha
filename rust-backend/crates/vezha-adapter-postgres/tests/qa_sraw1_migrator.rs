//! VEZHA-29 S-RAW-1 QA: tests of the migration facility written by the QA role, against a real server (database tier, `#[ignore]`d).
//!
//! The findings they pin (rust-backend/TESTING.md, `## VEZHA-29 S-RAW-1 QA`):
//!
//! * QF-1: a second start that WAITS for the start-up lock deadlocks with a `CREATE INDEX CONCURRENTLY` migration that holds it (the waiter's
//!   `pg_advisory_lock` statement has a snapshot the build waits for; the build holds the lock the waiter waits for). The server aborts one of
//!   them, the build's victim leaves an INVALID index, and the next start records the migration as applied.
//!   Written as a CHARACTERISATION, FLIPPED by S-RAW-1b: the wait is a `pg_try_advisory_lock` poll that holds no snapshot, so both starts succeed.
//! * QF-2: a statement bound that fires inside the CONCURRENTLY build leaves an INVALID index which the next start used to record as applied
//!   (`IF NOT EXISTS` takes the name for present). FLIPPED by S-RAW-1b: the facility reads `indisvalid`, the leftover is dropped by the
//!   migration's own down before the build, and the index that is recorded is valid.
//! * QF-3: the downs lost their own transaction (the facility wraps a down, but there is no command that runs one): the documented
//!   `psql -v ON_ERROR_STOP=1 -f down.sql` is a run of autocommit statements, and a failure half way left half of a revert. FLIPPED by
//!   S-RAW-1b: the block downs carry their own `BEGIN .. COMMIT` (`run_in_transaction = false`), so a failure keeps nothing.
//! * the upgrade path from the schema of OLDER releases (three constants of the history, as fixtures): the migrator brings each to the
//!   database the old start-up would have produced, once; a second `up` applies nothing; a restart never repairs what was dropped by hand.
//! * `vezha_interval_secs` against `make_interval(secs => ..)` over the edge values, on whichever server the tier runs on.
mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::baseline_schema_sql;
use common::migrator_db::{
    EmptyDb, TestMigration, TestSource, exec, fingerprint, limits, recorded_versions, text,
};
use diesel::pg::data_types::PgInterval;
use diesel::sql_types::{Double, Integer, Interval, Nullable};
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use vezha_adapter_postgres::{MigrationSet, migrate_up, migrate_up_with};

const LOCK_NAME: &str = "vezha:startup:business-database";

fn concurrently_source(first_sleep: &str) -> TestSource {
    TestSource(vec![
        TestMigration::new(
            "00000000000001_table",
            &format!(
                "CREATE TABLE qa_t (a int, b int); INSERT INTO qa_t SELECT g, g % 7 FROM generate_series(1, 20000) g; SELECT pg_sleep({first_sleep});"
            ),
            "DROP TABLE qa_t;",
            true,
        ),
        TestMigration::new(
            "00000000000002_index",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS qa_t_a_idx ON qa_t (a)",
            "DROP INDEX IF EXISTS qa_t_a_idx",
            false,
        ),
    ])
}

async fn index_valid(conn: &mut diesel_async::AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT coalesce((SELECT indisvalid::text FROM pg_index WHERE indexrelid = to_regclass('qa_t_a_idx')), 'absent') AS line",
    )
    .await
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-1: the waiting start and the CONCURRENTLY build
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qf1_a_second_start_waiting_for_the_lock_does_not_deadlock_with_the_concurrently_build_and_nothing_invalid_is_recorded()
 {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let source = concurrently_source("2.5");
    let (url_a, source_a) = (db.url().to_string(), source.clone());
    let first =
        tokio::spawn(async move { migrate_up_with(&url_a, source_a, LOCK_NAME, &limits()).await });
    // the second start queues on the lock while the first is still in its first migration (the sleep)
    tokio::time::sleep(Duration::from_millis(700)).await;
    let (url_b, source_b) = (db.url().to_string(), source.clone());
    let second =
        tokio::spawn(async move { migrate_up_with(&url_b, source_b, LOCK_NAME, &limits()).await });
    let (a, b) = (first.await.expect("joined"), second.await.expect("joined"));
    // FLIPPED (S-RAW-1b, QF-1): the waiting start polls `pg_try_advisory_lock` and holds no snapshot, so the build is not waiting for it: no
    // deadlock, both starts succeed, the first applies everything and the one that waited finds nothing left to do after it gets the lock
    let a = a.expect("the first start succeeds: the build is not a deadlock victim");
    let b = b.expect("the waiting start succeeds");
    assert_eq!(
        a.applied,
        ["00000000000001_table", "00000000000002_index"],
        "{a:?}"
    );
    assert!(
        b.applied.is_empty(),
        "the start that waited re-reads what is applied after it holds the lock: {b:?}"
    );
    let mut conn = db.connect().await;
    let third = migrate_up_with(db.url(), source.clone(), LOCK_NAME, &limits())
        .await
        .expect("the next start");
    let recorded = recorded_versions(&mut conn).await;
    assert_eq!(recorded.len(), 2, "both migrations recorded: {recorded:?}");
    assert!(third.applied.is_empty(), "nothing left to apply: {third:?}");
    assert_eq!(
        index_valid(&mut conn).await,
        "true",
        "the index is VALID and recorded"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-2: the statement bound inside the build
// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qf2_a_statement_bound_inside_the_concurrently_build_leaves_no_invalid_index_and_the_next_start_builds_a_valid_one()
 {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let source = concurrently_source("0");
    // 1) the table exists, the index migration not yet applied
    let table_only = TestSource(vec![source.0[0].clone()]);
    migrate_up_with(db.url(), table_only, LOCK_NAME, &limits())
        .await
        .expect("the table");
    // 2) a session with an OLD snapshot (a long query of another service): the build must wait for it
    let holder_url = db.url().to_string();
    let holder = tokio::spawn(async move {
        use diesel_async::{AsyncConnection, AsyncPgConnection};
        let mut conn = AsyncPgConnection::establish(&holder_url)
            .await
            .expect("holder");
        conn.batch_execute(
            "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM qa_t; SELECT pg_sleep(7); COMMIT;",
        )
        .await
        .expect("the holder's transaction");
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut bounded = limits();
    bounded.statement_timeout = Duration::from_secs(2);
    let err = migrate_up_with(db.url(), source.clone(), LOCK_NAME, &bounded)
        .await
        .expect_err("the bound fires inside the build");
    let message = err.to_string();
    assert!(
        message.contains("statement timeout"),
        "the server's own words: {message}"
    );
    // S-RAW-1b (QF-2): the facility reads `indisvalid` around a migration that runs outside a transaction and says what it found. Its own
    // cleanup (the migration's down, a DROP of the index) has to wait for the very holder that made the build time out, so it is bound by the
    // same statement bound and fails here: the error says the index is NOT dropped and that the next start drops it
    assert!(
        message.contains("INVALID") && message.contains("not recorded"),
        "the error says what was left and that nothing is recorded: {message}"
    );
    assert!(
        message.contains("NOT dropped"),
        "and that the cleanup could not run behind the holder: {message}"
    );
    let mut conn = db.connect().await;
    assert_eq!(
        index_valid(&mut conn).await,
        "false",
        "the cancelled build left an INVALID index"
    );
    assert_eq!(
        recorded_versions(&mut conn).await.len(),
        1,
        "the failed migration is not recorded"
    );
    holder.await.expect("holder ended");
    // 3) the next start: no holder; the leftover INVALID index is dropped by the migration's down BEFORE the build, the index is built for
    // real and the migration is recorded (FLIPPED: it used to take the INVALID name for present and record it)
    let again = migrate_up_with(db.url(), source, LOCK_NAME, &limits())
        .await
        .expect("the next start succeeds");
    assert_eq!(again.applied, ["00000000000002_index"]);
    assert_eq!(recorded_versions(&mut conn).await.len(), 2);
    assert_eq!(
        index_valid(&mut conn).await,
        "true",
        "QF-2 (FLIPPED): the index is VALID now, and recorded"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT (SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND query ILIKE '%qa_t_a_idx%')::text AS line"
        )
        .await,
        "0"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// QF-3: the documented way to run a down is not atomic any more
// ---------------------------------------------------------------------------------------------------------------------------------

/// The statements of a psql script the way psql sends them without `--single-transaction`: split at a `;` outside a dollar-quoted body, comment
/// lines dropped.
fn psql_statements(script: &str) -> Vec<String> {
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut tag: Option<String> = None;
    for line in script.lines() {
        if tag.is_none() && line.trim_start().starts_with("--") {
            continue;
        }
        let mut rest = line;
        while !rest.is_empty() {
            if let Some(open) = &tag {
                if let Some(at) = rest.find(open.as_str()) {
                    current.push_str(&rest[..at + open.len()]);
                    rest = &rest[at + open.len()..];
                    tag = None;
                } else {
                    current.push_str(rest);
                    rest = "";
                }
            } else if let Some(at) = rest.find('$') {
                let after = &rest[at + 1..];
                match after.find('$') {
                    Some(end)
                        if after[..end]
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_') =>
                    {
                        let t = format!("${}$", &after[..end]);
                        current.push_str(&rest[..at + t.len()]);
                        rest = &rest[at + t.len()..];
                        tag = Some(t);
                    }
                    _ => {
                        current.push_str(&rest[..at + 1]);
                        rest = &rest[at + 1..];
                    }
                }
            } else if let Some(at) = rest.find(';') {
                current.push_str(&rest[..=at]);
                statements.push(std::mem::take(&mut current));
                rest = &rest[at + 1..];
            } else {
                current.push_str(rest);
                rest = "";
            }
        }
        current.push('\n');
    }
    if !current.trim().is_empty() {
        statements.push(current);
    }
    statements
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

const DOWN_08: &str =
    include_str!("../migrations/business/00000000000008_incident_one_open/down.sql");

#[test]
fn qf3_the_down_header_says_one_transaction_and_the_file_is_one() {
    // FLIPPED (S-RAW-1b, QF-3): the header of the down says "in one transaction" and the documented command is `psql -v ON_ERROR_STOP=1 -f`,
    // which sends the statements one by one: so the file carries its own `BEGIN .. COMMIT` (no `-1` / `--single-transaction` needed)
    assert!(DOWN_08.contains("in one transaction"));
    assert!(DOWN_08.contains("psql -v ON_ERROR_STOP=1 -f"));
    let statements = psql_statements(DOWN_08);
    assert!(
        statements.len() > 5,
        "more than one statement: {:?}",
        statements.len()
    );
    assert_eq!(statements.first().map(String::as_str), Some("BEGIN;"));
    assert_eq!(statements.last().map(String::as_str), Some("COMMIT;"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qf3_a_down_run_the_documented_way_stops_half_way_and_keeps_nothing_of_what_it_did() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("up");
    let mut conn = db.connect().await;
    // a view over a column the down drops LAST makes the last statement fail
    exec(
        &mut conn,
        "CREATE VIEW qa_dependent AS SELECT repeat_count FROM incidents",
    )
    .await;
    let statements = psql_statements(DOWN_08);
    // as psql runs it: one statement after the other, each in its own transaction, stop at the first error
    let mut failed_at = None;
    let mut failure = String::new();
    {
        let mut session = db.connect().await;
        for (i, statement) in statements.iter().enumerate() {
            if let Err(e) = session.batch_execute(statement).await {
                failed_at = Some(i);
                failure = e.to_string();
                break;
            }
        }
    }
    // (FLIPPED, S-RAW-1b QF-3: the statement before the file's COMMIT is the last one that runs, and psql stops there)
    assert_eq!(
        failed_at,
        Some(statements.len() - 2),
        "the last statement before the COMMIT fails (the view): {failure}"
    );
    assert!(failure.contains("cannot drop column"), "{failure}");
    let mut conn = db.connect().await;
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS line FROM pg_indexes WHERE indexname = 'idx_incidents_one_open_per_alert'"
        )
        .await,
        "1",
        "the file is one BEGIN .. COMMIT: the failed run, whose session ended, left the index (the old script's guarantee)"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS line FROM information_schema.columns WHERE table_name = 'incidents' AND column_name = 'alert_key'"
        )
        .await,
        "1",
        "the column is still there"
    );
    assert_eq!(
        text(&mut conn, "SELECT count(*)::text AS line FROM __diesel_schema_migrations WHERE version = '00000000000001'").await,
        "1",
        "and the baseline's record is NOT forgotten when the revert did not finish"
    );
    // the same text in ONE transaction (what the old script did, and what `psql -1` does) leaves nothing
    let db2 = EmptyDb::create().await;
    migrate_up(db2.url(), MigrationSet::Business, &limits())
        .await
        .expect("up");
    let mut conn2 = db2.connect().await;
    exec(
        &mut conn2,
        "CREATE VIEW qa_dependent AS SELECT repeat_count FROM incidents",
    )
    .await;
    let atomic = format!("BEGIN;\n{DOWN_08}\nCOMMIT;");
    assert!(conn2.batch_execute(&atomic).await.is_err());
    // the session is left in the aborted transaction block the script opened: the end of a psql session rolls it back
    exec(&mut conn2, "ROLLBACK").await;
    assert_eq!(
        text(
            &mut conn2,
            "SELECT count(*)::text AS line FROM pg_indexes WHERE indexname = 'idx_incidents_one_open_per_alert'"
        )
        .await,
        "1",
        "in one transaction the failure leaves the index"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the upgrade path from older releases
// ---------------------------------------------------------------------------------------------------------------------------------

const RELEASES: [(&str, &str); 3] = [
    (
        "b16f0bdb",
        include_str!("fixtures/qa_sraw1_release_b16f0bdb.schema.txt"),
    ),
    (
        "c9a6e83e",
        include_str!("fixtures/qa_sraw1_release_c9a6e83e.schema.txt"),
    ),
    (
        "9d613421",
        include_str!("fixtures/qa_sraw1_release_9d613421.schema.txt"),
    ),
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_database_of_an_older_release_migrates_to_what_the_old_start_up_made_of_it_once() {
    let _ = NEEDS_DATABASE;
    for (release, schema) in RELEASES {
        // the database of that release (its start-up script, applied as that release did)
        let migrated = EmptyDb::create().await;
        let mut m = migrated.connect().await;
        exec(&mut m, schema).await;
        // the start-up of the release before the facility: its whole script on top
        let old = EmptyDb::create().await;
        let mut o = old.connect().await;
        exec(&mut o, schema).await;
        exec(&mut o, baseline_schema_sql()).await;

        let first = migrate_up(migrated.url(), MigrationSet::Business, &limits())
            .await
            .unwrap_or_else(|e| panic!("{release}: {e}"));
        assert_eq!(first.applied, MigrationSet::Business.names(), "{release}");
        // the migrated database is the old start-up's plus the one function the facility adds (and its bookkeeping table, which the
        // fingerprint leaves out)
        let mut got = fingerprint(&mut m).await;
        let helper: Vec<String> = got
            .iter()
            .filter(|l| l.contains("vezha_interval_secs"))
            .cloned()
            .collect();
        assert_eq!(
            helper.len(),
            1,
            "{release}: the helper function: {helper:?}"
        );
        got.retain(|l| !l.contains("vezha_interval_secs"));
        // S-RAW-9b: and the three views of the customers list (two columns each) and the four indexes of the foreign keys
        let views = [
            "vezha_cluster_counts",
            "vezha_server_counts",
            "vezha_license_counts",
        ];
        let indexes = [
            "idx_clusters_owner_id",
            "idx_servers_cluster_id",
            "idx_licenses_customer_id",
            "idx_alert_rules_cluster_id",
        ];
        for view in views {
            let columns = got
                .iter()
                .filter(|l| l.starts_with(&format!("column {view} ")))
                .count();
            assert_eq!(columns, 2, "{release}: the view {view}");
        }
        for index in indexes {
            let built = got
                .iter()
                .filter(|l| l.starts_with("index ") && l.contains(&format!(" INDEX {index} ")))
                .count();
            assert_eq!(built, 1, "{release}: the index {index}");
        }
        got.retain(|l| {
            !views.iter().any(|v| l.starts_with(&format!("column {v} ")))
                && !(l.starts_with("index ")
                    && indexes.iter().any(|i| l.contains(&format!(" INDEX {i} "))))
        });
        assert_eq!(
            got,
            fingerprint(&mut o).await,
            "{release}: the migrated database is the old start-up's"
        );
        assert_eq!(recorded_versions(&mut m).await.len(), 14, "{release}");
        let second = migrate_up(migrated.url(), MigrationSet::Business, &limits())
            .await
            .expect("second");
        assert!(second.applied.is_empty(), "{release}: {second:?}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_restart_does_not_repair_what_was_dropped_by_hand_but_the_first_start_of_an_old_database_does()
 {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let mut conn = db.connect().await;
    // an older release's database, no bookkeeping: the FIRST start applies the whole baseline (it heals once)
    exec(&mut conn, RELEASES[0].1).await;
    assert_eq!(
        text(&mut conn, "SELECT count(*)::text AS line FROM pg_tables WHERE tablename = 'notification_deliveries'").await,
        "0"
    );
    migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("first start");
    assert_eq!(
        text(&mut conn, "SELECT count(*)::text AS line FROM pg_tables WHERE tablename = 'notification_deliveries'").await,
        "1",
        "the first start built what the older release lacked"
    );
    // a hand-made drop: the next starts leave it (the deliberate behaviour change of the facility)
    exec(
        &mut conn,
        "DROP INDEX idx_notification_deliveries_cluster_id",
    )
    .await;
    exec(
        &mut conn,
        "ALTER TABLE clusters DROP COLUMN selected_charts_json",
    )
    .await;
    let again = migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("restart");
    assert!(again.applied.is_empty());
    assert_eq!(
        text(
            &mut conn,
            "SELECT (SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_notification_deliveries_cluster_id')::text || ',' || (SELECT count(*) FROM information_schema.columns WHERE table_name = 'clusters' AND column_name = 'selected_charts_json')::text AS line"
        )
        .await,
        "0,0",
        "no self-healing after the baseline is recorded (owner note 1 of the slice)"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// vezha_interval_secs
// ---------------------------------------------------------------------------------------------------------------------------------

diesel::define_sql_function! {
    #[sql_name = "make_interval"]
    fn make_interval_secs(years: Integer, months: Integer, weeks: Integer, days: Integer, hours: Integer, mins: Integer, secs: Nullable<Double>) -> Nullable<Interval>;
}
diesel::define_sql_function! {
    fn vezha_interval_secs(secs: Nullable<Double>) -> Nullable<Interval>;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn vezha_interval_secs_answers_what_make_interval_secs_answers_for_every_edge_value() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("up");
    let mut conn = db.connect().await;
    let probes: [Option<f64>; 24] = [
        Some(0.0),
        Some(-0.0),
        Some(0.5),
        Some(1e-7),
        Some(4e-7),
        Some(1.0),
        Some(-30.0),
        Some(-0.25),
        Some(1e9),
        Some(1e12),
        Some(1e15),
        Some(1e18),
        Some(1e300),
        Some(f64::MAX),
        Some(f64::NAN),
        Some(f64::INFINITY),
        Some(f64::NEG_INFINITY),
        Some(2_147_483_647.0),
        Some(60.0),
        Some(3_153_600_000.0),
        Some(9.3e18),
        Some(1.5),
        Some(86_400.0 * 365.0 * 1000.0),
        None,
    ];
    for probe in probes {
        let builtin: Result<Option<PgInterval>, String> =
            diesel::select(make_interval_secs(0, 0, 0, 0, 0, 0, probe))
                .get_result::<Option<PgInterval>>(&mut conn)
                .await
                .map_err(|e| e.to_string());
        let helper: Result<Option<PgInterval>, String> = diesel::select(vezha_interval_secs(probe))
            .get_result::<Option<PgInterval>>(&mut conn)
            .await
            .map_err(|e| e.to_string());
        assert_eq!(builtin, helper, "secs = {probe:?}");
    }
    // the flags the old call sites rely on: a pure function, parallel safe, strict
    assert_eq!(
        text(
            &mut conn,
            "SELECT provolatile::text || proparallel::text || proisstrict::text AS line FROM pg_proc WHERE proname = 'vezha_interval_secs'"
        )
        .await,
        text(
            &mut conn,
            "SELECT provolatile::text || proparallel::text || proisstrict::text AS line FROM pg_proc WHERE proname = 'make_interval' AND pronargs = 7"
        )
        .await
    );
}
