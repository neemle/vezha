//! VEZHA-206: the retention of `audit_log` rows (`audit_retention`).
//!
//! * plain tier: the setting (`AUDIT_DB_RETENTION_DAYS`), the SQL text, and the wiring (the
//!   worker is started by business-api and nowhere else);
//! * database tier: old rows deleted and recent ones kept, the batch bound and the per-run cap,
//!   `0` and an invalid value start nothing, a cluster deletion cascade is untouched, an
//!   idempotent re-run, two runs at once (two replicas), rows locked by someone else are
//!   skipped, one log line per run, a failing statement ends the run with a failure and the
//!   index serves the cutoff.

use std::time::Duration;

use uuid::Uuid;

// VEZHA-29 S-RAW-13: the worker's functions take the store port now; `connect_for_run`, `count_due`, `run_cycle` and `run_once` of the
// bodies below are the support module's spelling of them (a client or a URL of the database in, a session through the port inside)
use super::audit_retention::{
    DEFAULT_RETENTION_DAYS, ENV_DRY_RUN, MAX_RETENTION_DAYS, Retention, RunLimits, RunOutcome,
    Settings, dry_run_from_value, retention_from_value, start, supervise, wait_after,
};
use super::audit_retention_test_support::{connect_for_run, count_due, run_cycle, run_once};
use super::pg_test_harness::TestDb;
use super::{PgPool, connect_postgres};

const MAIN_SOURCE: &str = crate::source_corpus::MAIN;

// ---------------------------------------------------------------------------
// plain tier: the setting
// ---------------------------------------------------------------------------

#[test]
fn an_unset_setting_is_the_default_of_30_days() {
    assert_eq!(DEFAULT_RETENTION_DAYS, 30);
    assert_eq!(retention_from_value(None), Ok(Retention::Days(30)));
}

#[test]
fn a_blank_setting_is_invalid_and_not_the_default() {
    // F4: unset and blank differ. Blank is a value somebody set and got wrong (an env file with
    // `AUDIT_DB_RETENTION_DAYS=`): the retention is OFF with an error, it does not delete on 30
    for raw in ["", "   ", "\t", " \n "] {
        let verdict = retention_from_value(Some(raw));
        assert!(verdict.is_err(), "{raw:?} -> {verdict:?}");
        let message = verdict.unwrap_err();
        assert!(message.contains("AUDIT_DB_RETENTION_DAYS"), "{message}");
        assert!(message.contains("empty"), "{message}");
    }
}

#[test]
fn the_dry_run_switch_is_true_or_one_and_anything_unclear_does_not_delete() {
    for raw in [
        None,
        Some(""),
        Some("  "),
        Some("false"),
        Some("FALSE"),
        Some("0"),
        Some("no"),
        Some("off"),
    ] {
        assert_eq!(dry_run_from_value(raw), Ok(false), "{raw:?}");
    }
    for raw in ["true", "TRUE", " True ", "1", "yes", "on"] {
        assert_eq!(dry_run_from_value(Some(raw)), Ok(true), "{raw:?}");
    }
    // unclear: an error, which the caller treats as a dry run (a delete cannot be undone)
    for raw in ["2", "tru", "enable", "ture", "-1", "1 0"] {
        let verdict = dry_run_from_value(Some(raw));
        assert!(verdict.is_err(), "{raw:?} -> {verdict:?}");
        assert!(verdict.unwrap_err().contains(ENV_DRY_RUN), "{raw:?}");
    }
}

#[test]
fn the_wait_after_a_run_is_60_seconds_after_a_cap_5_minutes_after_a_failure_else_an_hour() {
    let run = |failed, capped| RunOutcome {
        deleted: 10,
        batches: 2,
        capped,
        failed,
    };
    assert_eq!(wait_after(&run(false, false)), Duration::from_secs(3600));
    assert_eq!(wait_after(&run(false, true)), Duration::from_secs(60));
    assert_eq!(wait_after(&run(true, false)), Duration::from_secs(300));
    // a run that failed AND had reached its cap waits for the failure, not the quick retry
    assert_eq!(wait_after(&run(true, true)), Duration::from_secs(300));
}

#[test]
fn zero_turns_the_retention_off() {
    for raw in ["0", " 0 ", "00", "000"] {
        assert_eq!(
            retention_from_value(Some(raw)),
            Ok(Retention::Disabled),
            "{raw:?}"
        );
    }
}

#[test]
fn a_whole_number_of_days_is_taken_as_it_is() {
    for (raw, days) in [
        ("1", 1),
        ("7", 7),
        ("30", 30),
        (" 90 ", 90),
        ("365", 365),
        ("036", 36),
        ("36500", MAX_RETENTION_DAYS),
    ] {
        assert_eq!(
            retention_from_value(Some(raw)),
            Ok(Retention::Days(days)),
            "{raw:?}"
        );
    }
}

#[test]
fn an_invalid_setting_is_an_error_and_never_a_number_of_days() {
    // the caller turns every one of these into "retention off": nothing is deleted
    for raw in [
        "-1",
        "-30",
        "+30",
        "30d",
        "abc",
        "1.5",
        "1e2",
        "0x10",
        "30 days",
        "3 0",
        "36501",
        "99999999999",
        "4294967296",
        "18446744073709551616",
        "\u{0663}\u{0660}", // Arabic-Indic digits are not ASCII digits
    ] {
        let verdict = retention_from_value(Some(raw));
        assert!(verdict.is_err(), "{raw:?} -> {verdict:?}");
        assert!(
            verdict.unwrap_err().contains("AUDIT_DB_RETENTION_DAYS"),
            "{raw:?}"
        );
    }
}

#[test]
fn no_value_of_the_setting_gives_a_cutoff_later_than_one_day() {
    // the smallest number of days the setting can name is 1: "delete everything" is not a value
    for raw in ["0", "1", "2", "30", "36500", "-1", "x", ""] {
        match retention_from_value(Some(raw)) {
            Ok(Retention::Days(days)) => assert!((1..=MAX_RETENTION_DAYS).contains(&days)),
            Ok(Retention::Disabled) | Err(_) => {}
        }
    }
}

#[test]
fn the_delete_statement_is_one_bounded_skip_locked_batch_by_created_at() {
    // VEZHA-29 S-RAW-13: the statement is two typed statements of one transaction, the selection and the delete of its ids; what this
    // test pinned of the old text (bounded, skip-locked, by `created_at`, no unbounded form) it pins of the typed text
    use vezha_adapter_postgres::audit_retention::{delete_statement, doomed_statement};
    use vezha_application::audit_retention::RowClass;
    let sql = doomed_statement(RowClass::Ordinary, 30, 500);
    assert!(sql.contains("FROM \"audit_log\""), "{sql}");
    assert!(
        sql.contains("\"audit_log\".\"created_at\" < (CURRENT_TIMESTAMP - $"),
        "the cutoff is the database's clock minus the days: {sql}"
    );
    assert!(
        sql.contains("ORDER BY \"audit_log\".\"created_at\""),
        "{sql}"
    );
    assert!(sql.contains("LIMIT $"), "{sql}");
    assert!(sql.contains("FOR UPDATE SKIP LOCKED"), "{sql}");
    let delete = delete_statement(&[Uuid::nil()]);
    assert!(
        delete.starts_with("DELETE FROM \"audit_log\" WHERE (\"audit_log\".\"id\" = ANY($1))"),
        "the delete is by the ids the selection locked: {delete}"
    );
    // no unbounded form: no DELETE without the cutoff (the delete only takes ids), no TRUNCATE
    assert_eq!(sql.matches("DELETE").count(), 0, "{sql}");
    assert_eq!(delete.matches("DELETE").count(), 1, "{delete}");
    for text in [&sql, &delete] {
        assert!(!text.to_uppercase().contains("TRUNCATE"), "{text}");
    }
}

#[test]
fn the_default_bounds_are_small_and_finite() {
    let limits = RunLimits::default();
    // F1: a smaller batch than the first version's 1000
    assert_eq!(limits.batch_rows, 500);
    assert!(limits.batch_rows > 0 && limits.batch_rows <= 5_000);
    assert!(limits.max_rows_per_run >= limits.batch_rows);
    assert!(limits.max_rows_per_run / limits.batch_rows <= 1_000);
    assert!(!limits.pause.is_zero());
    assert!(limits.statement_timeout <= Duration::from_secs(120));
}

#[test]
fn the_worker_is_started_by_business_api_and_only_there() {
    // one start site, in the function that runs business-api next to the Keycloak sync loop
    assert_eq!(
        MAIN_SOURCE
            .matches("audit_retention::spawn_from_lookup(")
            .count(),
        1
    );
    let run = MAIN_SOURCE.find("async fn run_business_api()").unwrap();
    let next_fn = MAIN_SOURCE[run + 10..].find("\nasync fn ").unwrap() + run + 10;
    let call = MAIN_SOURCE
        .find("audit_retention::spawn_from_lookup(")
        .unwrap();
    assert!(
        run < call && call < next_fn,
        "the start is outside run_business_api"
    );
    // the auxiliary modes start theirs in `spawn_aux_workers`: none of them is the retention
    let aux = MAIN_SOURCE.find("async fn spawn_aux_workers").unwrap();
    let aux_end = MAIN_SOURCE[aux..].find("async fn aux_mode_readyz").unwrap() + aux;
    assert!(!MAIN_SOURCE[aux..aux_end].contains("audit_retention"));
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

struct World {
    _db: TestDb,
    client: tokio_postgres::Client,
    cluster: Uuid,
    actor: Uuid,
}

async fn world() -> World {
    let db = TestDb::create().await.expect("a test database");
    let client = connect_postgres(db.url(), "audit-retention-test")
        .await
        .expect("connect to the test database");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    client
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ('{owner}', '{owner}@retention.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .unwrap();
    World {
        _db: db,
        client,
        cluster,
        actor: owner,
    }
}

impl World {
    /// `n` audit rows of `cluster`, each `age_days` days and a few seconds old (spread by the
    /// row number, so the order by `created_at` is known), under the action `action`.
    async fn seed_in(&self, cluster: Uuid, age_days: i32, n: i32, action: &str) {
        self.client
            .execute(
                "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, metadata, created_at) \
                 SELECT $1, 'User', $2, $3, 'Server', jsonb_build_object('g', g), \
                        NOW() - make_interval(days => $4) - make_interval(secs => g) \
                 FROM generate_series(1, $5) g",
                &[&cluster, &self.actor, &action, &age_days, &n],
            )
            .await
            .unwrap();
    }

    async fn seed(&self, age_days: i32, n: i32, action: &str) {
        self.seed_in(self.cluster, age_days, n, action).await;
    }

    async fn count(&self, filter: &str) -> i64 {
        self.client
            .query_one(
                &format!("SELECT count(*) FROM audit_log WHERE {filter}"),
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }
}

/// Limits with no pause, so a test does not wait.
fn limits(batch_rows: i64, max_rows_per_run: i64) -> RunLimits {
    RunLimits {
        batch_rows,
        max_rows_per_run,
        pause: Duration::ZERO,
        statement_timeout: Duration::from_secs(30),
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn rows_older_than_the_retention_are_deleted_and_recent_ones_kept() {
    let w = world().await;
    w.seed(31, 3, "Old31").await;
    w.seed(45, 2, "Old45").await;
    w.seed(400, 1, "Old400").await;
    w.seed(29, 2, "Recent29").await;
    w.seed(1, 2, "Recent1").await;
    w.seed(0, 4, "Fresh").await;
    assert_eq!(w.count("TRUE").await, 14);
    let before = crate::metrics::audit_retention_deleted().get();
    let outcome = run_once(&w.client, 30, &limits(1_000, 100_000)).await;
    assert_eq!(outcome.deleted, 6);
    assert!(!outcome.failed && !outcome.capped);
    assert_eq!(w.count("action LIKE 'Old%'").await, 0);
    assert_eq!(
        w.count("action IN ('Recent29', 'Recent1', 'Fresh')").await,
        8
    );
    assert!(crate::metrics::audit_retention_deleted().get() >= before + 6);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_retention_in_days_moves_the_cutoff() {
    let w = world().await;
    w.seed(100, 1, "D100").await;
    w.seed(10, 1, "D10").await;
    w.seed(3, 1, "D3").await;
    w.seed(0, 1, "D0").await;
    assert_eq!(run_once(&w.client, 7, &limits(10, 100)).await.deleted, 2);
    assert_eq!(w.count("action IN ('D3', 'D0')").await, 2);
    assert_eq!(run_once(&w.client, 1, &limits(10, 100)).await.deleted, 1);
    assert_eq!(w.count("action = 'D0'").await, 1);
    // even the smallest retention (one day) keeps today's rows
    assert_eq!(w.count("TRUE").await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_batch_size_bounds_every_statement_and_the_oldest_rows_go_first() {
    let w = world().await;
    w.seed(60, 250, "Old").await;
    // one batch of 100 per run: the cap is the batch (a run with room for exactly one batch)
    let first = run_once(&w.client, 30, &limits(100, 100)).await;
    assert_eq!((first.deleted, first.batches, first.capped), (100, 1, true));
    assert_eq!(w.count("TRUE").await, 150);
    // the oldest were taken: a row is `60 days and g seconds` old, so the oldest have the
    // largest g (151..=250 are gone, 1..=150 are left)
    let left: (i32, i32) = {
        let row = w
            .client
            .query_one(
                "SELECT min((metadata->>'g')::int), max((metadata->>'g')::int) FROM audit_log",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(left, (1, 150));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_run_makes_a_bounded_number_of_statements_and_the_cap_stops_it() {
    let w = world().await;
    w.seed(60, 250, "Old").await;
    // batch 100, cap 150: one batch of 100, one of 50 (the room left), then the cap
    let capped = run_once(&w.client, 30, &limits(100, 150)).await;
    assert_eq!(capped.deleted, 150);
    assert_eq!(capped.batches, 2);
    assert!(capped.capped && !capped.failed);
    assert_eq!(w.count("TRUE").await, 100);
    // the next run goes on: 100 left, one full batch, then a short one that ends the ordinary rows, and the
    // statement of the `Mcp` rows (TL-V25-01: a run sends one statement for each class), no cap hit
    let rest = run_once(&w.client, 30, &limits(100, 150)).await;
    assert_eq!(rest.deleted, 100);
    assert_eq!(rest.batches, 3);
    assert!(!rest.capped && !rest.failed);
    assert_eq!(w.count("TRUE").await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_short_batch_ends_the_run_in_one_statement() {
    // (TL-V25-01: "one statement" for each of the two classes, the ordinary rows and the `Mcp` rows: a short
    // batch ends a class, and a run is two statements at the least)
    let w = world().await;
    w.seed(60, 7, "Old").await;
    let outcome = run_once(&w.client, 30, &limits(100, 1_000)).await;
    assert_eq!((outcome.deleted, outcome.batches), (7, 2));
    // nothing due: one statement for each class that deletes nothing
    let none = run_once(&w.client, 30, &limits(100, 1_000)).await;
    assert_eq!((none.deleted, none.batches, none.capped), (0, 2, false));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_second_run_after_the_first_changes_nothing() {
    let w = world().await;
    w.seed(60, 20, "Old").await;
    w.seed(1, 5, "Recent").await;
    let first = run_once(&w.client, 30, &limits(8, 1_000)).await;
    assert_eq!(first.deleted, 20);
    let snapshot: String = w
        .client
        .query_one(
            "SELECT COALESCE(string_agg(id::text, ',' ORDER BY id), '') FROM audit_log",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    for _ in 0..3 {
        let again = run_once(&w.client, 30, &limits(8, 1_000)).await;
        assert_eq!((again.deleted, again.failed), (0, false));
    }
    let after: String = w
        .client
        .query_one(
            "SELECT COALESCE(string_agg(id::text, ',' ORDER BY id), '') FROM audit_log",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(snapshot, after);
    assert_eq!(w.count("TRUE").await, 5);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_deletion_cascade_and_the_retention_leave_each_other_alone() {
    let w = world().await;
    let other = Uuid::new_v4();
    w.client
        .execute(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ($1, $2, 'other', 300)",
            &[&other, &w.actor],
        )
        .await
        .unwrap();
    w.seed(60, 5, "OldA").await;
    w.seed(2, 3, "NewA").await;
    w.seed_in(other, 60, 4, "OldB").await;
    w.seed_in(other, 2, 2, "NewB").await;
    // the cluster delete cascades into ITS rows only (the foreign key, no worker involved)
    w.client
        .execute("DELETE FROM clusters WHERE id = $1", &[&other])
        .await
        .unwrap();
    assert_eq!(w.count("action IN ('OldB', 'NewB')").await, 0);
    assert_eq!(w.count("action IN ('OldA', 'NewA')").await, 8);
    // the retention deletes the old rows of the cluster that is left and nothing else
    let outcome = run_once(&w.client, 30, &limits(100, 1_000)).await;
    assert_eq!(outcome.deleted, 5);
    assert_eq!(w.count("action = 'NewA'").await, 3);
    // and the cluster itself, its owner and the schema are as they were
    let clusters: i64 = w
        .client
        .query_one("SELECT count(*) FROM clusters", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(clusters, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn rows_held_by_another_transaction_are_skipped_not_waited_for() {
    let w = world().await;
    w.seed(60, 10, "Locked").await;
    w.seed(60, 10, "Free").await;
    // another session (a cascade, or a second replica) holds the "Locked" rows
    let holder = connect_postgres(w._db.url(), "audit-retention-holder")
        .await
        .unwrap();
    holder.batch_execute("BEGIN").await.unwrap();
    holder
        .query(
            "SELECT id FROM audit_log WHERE action = 'Locked' FOR UPDATE",
            &[],
        )
        .await
        .unwrap();
    let outcome = tokio::time::timeout(
        Duration::from_secs(20),
        run_once(&w.client, 30, &limits(100, 1_000)),
    )
    .await
    .expect("the run must not wait for locked rows");
    assert_eq!((outcome.deleted, outcome.failed), (10, false));
    assert_eq!(w.count("action = 'Locked'").await, 10);
    holder.batch_execute("COMMIT").await.unwrap();
    // once the lock is gone the next run takes them
    assert_eq!(
        run_once(&w.client, 30, &limits(100, 1_000)).await.deleted,
        10
    );
    assert_eq!(w.count("TRUE").await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_replicas_running_at_once_delete_every_row_once_and_fail_nowhere() {
    let w = world().await;
    w.seed(60, 1_500, "Old").await;
    w.seed(1, 10, "Recent").await;
    let second = connect_postgres(w._db.url(), "audit-retention-replica-2")
        .await
        .unwrap();
    let small = limits(100, 100_000);
    let (a, b) = tokio::join!(
        run_once(&w.client, 30, &small),
        run_once(&second, 30, &small)
    );
    assert!(!a.failed && !b.failed, "{a:?} {b:?}");
    assert_eq!(a.deleted + b.deleted, 1_500, "{a:?} {b:?}");
    assert_eq!(w.count("action = 'Old'").await, 0);
    assert_eq!(w.count("action = 'Recent'").await, 10);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_run_writes_one_log_line() {
    let w = world().await;
    w.seed(60, 25, "Old").await;
    let buffer = crate::auth_db_outage_tests::LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // 25 rows in batches of 10: three statements for the ordinary rows and one for the `Mcp` rows, ONE line
    let outcome = run_once(&w.client, 30, &limits(10, 1_000)).await;
    assert_eq!((outcome.deleted, outcome.batches), (25, 4));
    let text = buffer.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("audit retention"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("deleted=25"), "{}", lines[0]);
    assert!(lines[0].contains("batches=4"), "{}", lines[0]);
    assert!(lines[0].contains("retention_days=30"), "{}", lines[0]);
    // a run that has nothing to do still says so, once
    let none = run_once(&w.client, 30, &limits(10, 1_000)).await;
    assert_eq!(none.deleted, 0);
    let text = buffer.text();
    assert_eq!(
        text.lines()
            .filter(|l| l.contains("audit retention"))
            .count(),
        2,
        "{text}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_statement_ends_the_run_as_a_failure_and_logs_one_warning() {
    let w = world().await;
    w.seed(60, 5, "Old").await;
    // (the run's session is the store's own connection: its backend is found among the other sessions of the database and ended)
    let victim = connect_for_run(w._db.url(), &limits(10, 100))
        .await
        .unwrap();
    w.client
        .execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = current_database() AND pid <> pg_backend_pid()",
            &[],
        )
        .await
        .unwrap();
    let buffer = crate::auth_db_outage_tests::LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let outcome = run_once(&victim, 30, &limits(10, 100)).await;
    assert!(outcome.failed);
    assert_eq!(outcome.deleted, 0);
    assert_eq!(
        w.count("TRUE").await,
        5,
        "a failed run deletes nothing it cannot count"
    );
    let text = buffer.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("audit retention"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].contains("WARN") && lines[0].contains("failed"),
        "{}",
        lines[0]
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cutoff_statement_can_use_the_created_at_index() {
    let w = world().await;
    let exists: bool = w
        .client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE tablename = 'audit_log' \
             AND indexname = 'idx_audit_log_created_at' \
             AND indexdef LIKE '%(created_at)%')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        exists,
        "the business schema has no created_at index on audit_log"
    );
    // the planner picks the index for the batch's subselect (the table is tiny, so a scan is
    // forbidden for the plan check: the point is that the index CAN serve the order and cutoff)
    w.seed(60, 50, "Old").await;
    w.client
        .batch_execute("SET enable_seqscan = off")
        .await
        .unwrap();
    let plan: String = w
        .client
        .query(
            "EXPLAIN SELECT id FROM audit_log \
             WHERE created_at < NOW() - make_interval(days => 30) \
             ORDER BY created_at LIMIT 100 FOR UPDATE SKIP LOCKED",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<_, String>(0))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(plan.contains("idx_audit_log_created_at"), "{plan}");
}

/// The lookup of a test: `AUDIT_DB_RETENTION_DAYS` = `value`.
fn lookup(value: &'static str) -> impl Fn(&str) -> Option<String> {
    move |key| (key == "AUDIT_DB_RETENTION_DAYS").then(|| value.to_string())
}

/// What the worker is started over (it was the in-tree pool; it is the store port, over this database).
async fn pool_of(w: &World) -> std::sync::Arc<dyn vezha_application::AuditRetention> {
    super::audit_retention_test_support::pool_of_url(w._db.url())
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn zero_and_invalid_settings_start_no_worker_and_delete_nothing() {
    let w = world().await;
    w.seed(60, 6, "Old").await;
    w.seed(1, 2, "Recent").await;
    let pool = pool_of(&w).await;
    for value in ["0", "-1", "abc", "1.5", "99999", "36501", "30d", "", "  "] {
        let started = start(
            pool.clone(),
            &lookup(value),
            limits(10, 100),
            Duration::ZERO,
        );
        assert!(started.is_none(), "{value:?} started a worker");
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(w.count("TRUE").await, 8, "nothing was deleted");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_valid_setting_starts_the_worker_which_deletes_the_old_rows() {
    let w = world().await;
    w.seed(60, 6, "Old").await;
    w.seed(5, 2, "Recent").await;
    let pool = pool_of(&w).await;
    let worker = start(pool, &lookup("30"), limits(4, 100), Duration::ZERO)
        .expect("30 days starts the worker");
    let mut waited = 0;
    while w.count("action = 'Old'").await > 0 {
        assert!(
            waited < 100,
            "the worker did not delete the old rows in 10 s"
        );
        waited += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    worker.abort();
    assert_eq!(w.count("action = 'Recent'").await, 2);
    // the default (the setting is not set at all) is also 30 days
    w.seed(60, 3, "Old2").await;
    let pool = pool_of(&w).await;
    let worker = start(pool, &|_: &str| None, limits(4, 100), Duration::ZERO)
        .expect("an unset value is the default of 30 days");
    let mut waited = 0;
    while w.count("action = 'Old2'").await > 0 {
        assert!(
            waited < 100,
            "the worker did not delete the old rows in 10 s"
        );
        waited += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    worker.abort();
}

// ---------------------------------------------------------------------------
// TL review fixes (F1, F4, F6, F8): the connection of its own, the first-run report and the dry
// run, the supervisor, the failure counters, the statement timeout
// ---------------------------------------------------------------------------

use crate::auth_db_outage_tests::LogBuffer;

/// A subscriber for the thread of the test, at INFO: every line of the worker.
fn capture() -> (LogBuffer, tracing::subscriber::DefaultGuard) {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (buffer, guard)
}

fn lines_with(text: &str, needle: &str) -> Vec<String> {
    text.lines()
        .filter(|l| l.contains(needle))
        .map(String::from)
        .collect()
}

/// The lookup of a test with both settings.
fn lookup2(days: &'static str, dry_run: &'static str) -> impl Fn(&str) -> Option<String> {
    move |key| match key {
        "AUDIT_DB_RETENTION_DAYS" => Some(days.to_string()),
        "AUDIT_DB_RETENTION_DRY_RUN" => Some(dry_run.to_string()),
        _ => None,
    }
}

#[tokio::test]
async fn a_panic_in_the_worker_is_logged_counted_and_the_worker_is_started_again() {
    let (buffer, _guard) = capture();
    let starts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let before = crate::metrics::audit_retention_panics().get();
    let make = {
        let starts = starts.clone();
        move || {
            let starts = starts.clone();
            async move {
                let n = starts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n < 2 {
                    panic!("retention test panic number {n}");
                }
                std::future::pending::<()>().await;
            }
        }
    };
    let supervisor = tokio::spawn(supervise(make, Duration::from_millis(20)));
    let mut waited = 0;
    while starts.load(std::sync::atomic::Ordering::SeqCst) < 3 {
        assert!(
            waited < 100,
            "the worker was not started again after its panics"
        );
        waited += 1;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // two panics, two ERROR lines with the text of the panic, two counts
    tokio::time::sleep(Duration::from_millis(50)).await;
    let text = buffer.text();
    let lines = lines_with(&text, "audit retention worker panicked");
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains("ERROR"), "{}", lines[0]);
    assert!(
        lines[0].contains("retention test panic number 0"),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].contains("retention test panic number 1"),
        "{}",
        lines[1]
    );
    assert!(crate::metrics::audit_retention_panics().get() >= before + 2);
    supervisor.abort();
}

#[tokio::test]
async fn a_worker_that_ends_is_started_again_and_the_end_of_the_supervisor_ends_the_worker() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    struct Flag(Arc<AtomicBool>);
    impl Drop for Flag {
        fn drop(&mut self) {
            self.0.store(false, SeqCst);
        }
    }
    let starts = Arc::new(AtomicUsize::new(0));
    let alive = Arc::new(AtomicBool::new(false));
    let make = {
        let (starts, alive) = (starts.clone(), alive.clone());
        move || {
            let (starts, alive) = (starts.clone(), alive.clone());
            async move {
                if starts.fetch_add(1, SeqCst) == 0 {
                    return; // the worker ends (it never should)
                }
                alive.store(true, SeqCst);
                let _flag = Flag(alive);
                std::future::pending::<()>().await;
            }
        }
    };
    let supervisor = tokio::spawn(supervise(make, Duration::from_millis(20)));
    let mut waited = 0;
    while !alive.load(SeqCst) {
        assert!(waited < 100, "the worker that ended was not started again");
        waited += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // aborting the supervisor must not leave the worker it supervises running
    supervisor.abort();
    let mut waited = 0;
    while alive.load(SeqCst) {
        assert!(waited < 100, "the worker outlived its supervisor");
        waited += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A trigger that makes every DELETE statement on `audit_log` take `seconds` seconds, so a batch
/// is a statement that is RUNNING on the server for a while (the database of a test is its own).
async fn slow_every_delete(w: &World, seconds: u32) {
    w.client
        .batch_execute(&format!(
            "CREATE FUNCTION slow_audit_delete() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_sleep({seconds}); RETURN NULL; END $$; \
             CREATE TRIGGER slow_audit_delete BEFORE DELETE ON audit_log \
             FOR EACH STATEMENT EXECUTE FUNCTION slow_audit_delete()"
        ))
        .await
        .unwrap();
}

/// How many retention batches are executing on the server right now.
async fn running_batches(w: &World) -> i64 {
    w.client
        .query_one(
            // (VEZHA-29 S-RAW-13: the batch is two statements of one transaction, and the one that sleeps in the planted trigger is the
            // DELETE of the ids the selection took: it was `WITH doomed AS ..`, the whole CTE, before)
            "SELECT count(*) FROM pg_stat_activity \
             WHERE state = 'active' AND query LIKE 'DELETE FROM \"audit_log\" WHERE%' \
             AND datname = current_database()",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_statement_over_the_limit_is_cancelled_by_the_server_and_the_run_fails() {
    // F8: the bound is the DATABASE's (`statement_timeout`), not only a client-side timer
    let w = world().await;
    w.seed(60, 5, "Old").await;
    slow_every_delete(&w, 5).await;
    let mut lim = limits(10, 100);
    lim.statement_timeout = Duration::from_millis(300);
    let own = connect_for_run(w._db.url(), &lim).await.unwrap();
    let (statement_timeout, lock_timeout) = own.bounds().await;
    assert_eq!(statement_timeout, "300ms");
    assert_eq!(lock_timeout, "5s");
    let (buffer, _guard) = capture();
    let failures = crate::metrics::audit_retention_failures().get();
    let started = std::time::Instant::now();
    let outcome = run_once(&own, 30, &lim).await;
    assert!(outcome.failed, "{outcome:?}");
    assert_eq!(outcome.deleted, 0);
    // the statement would have run 5 s and the client-side backstop is 15 s longer than the
    // limit: only the server can have ended it this early
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "took {:?}",
        started.elapsed()
    );
    let text = buffer.text();
    let lines = lines_with(&text, "audit retention run failed");
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("statement timeout"), "{}", lines[0]);
    assert!(crate::metrics::audit_retention_failures().get() > failures);
    assert_eq!(w.count("TRUE").await, 5, "nothing was deleted");
    assert_eq!(wait_after(&outcome), Duration::from_secs(300));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_running_retention_batch_does_not_delay_a_request_on_the_shared_pool() {
    // F1: the pool of business-api is ONE shared connection; a batch on it would queue every
    // request behind the statement. The worker has a connection of its own.
    let w = world().await;
    w.seed(60, 3, "Old").await;
    slow_every_delete(&w, 2).await;
    // the pool of business-api (the in-tree one) for the requests, and the store port for the worker
    let shared = PgPool::new(w._db.url(), "audit-retention-worker")
        .await
        .unwrap();
    let worker = start(
        pool_of(&w).await,
        &lookup("30"),
        limits(10, 100),
        Duration::ZERO,
    )
    .expect("30 days starts the worker");
    let mut waited = 0;
    while running_batches(&w).await == 0 {
        assert!(waited < 100, "the batch did not start in 10 s");
        waited += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // the batch is executing now (2 s): requests on the shared pool must not wait for it
    let started = std::time::Instant::now();
    for _ in 0..5 {
        let conn = shared.get().await.expect("the shared pool answers");
        let one: i32 = conn.query_one("SELECT 1", &[]).await.unwrap().get(0);
        assert_eq!(one, 1);
    }
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(700),
        "five requests on the shared pool took {took:?} while a batch was running"
    );
    assert_eq!(
        running_batches(&w).await,
        1,
        "the requests were not made while the batch ran"
    );
    // and the batch still finishes
    let mut waited = 0;
    while w.count("action = 'Old'").await > 0 {
        assert!(waited < 150, "the batch did not finish");
        waited += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    worker.abort();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_first_cycle_logs_the_rows_due_and_the_oldest_created_at_before_it_deletes() {
    // F4
    let w = world().await;
    w.seed(60, 4, "Old").await;
    w.seed(45, 2, "Mid").await;
    w.seed(1, 3, "Recent").await;
    let oldest: String = w
        .client
        .query_one("SELECT min(created_at)::text FROM audit_log", &[])
        .await
        .unwrap()
        .get(0);
    let due = count_due(&w.client, 30).await.unwrap();
    assert_eq!(
        (due.rows, due.oldest.as_deref()),
        (6, Some(oldest.as_str()))
    );
    let (buffer, _guard) = capture();
    let settings = Settings {
        days: 30,
        dry_run: false,
    };
    let wait = run_cycle(w._db.url(), settings, &limits(100, 1_000), true).await;
    assert_eq!(wait, Duration::from_secs(3600));
    let text = buffer.text();
    let report = lines_with(&text, "audit retention first run");
    assert_eq!(report.len(), 1, "{text}");
    assert!(report[0].contains("rows_due=6"), "{}", report[0]);
    assert!(report[0].contains(&oldest), "{} / {oldest}", report[0]);
    // the report comes BEFORE the run's own line, and the rows are gone
    let at = |needle: &str| text.find(needle).unwrap();
    assert!(at("audit retention first run") < at("audit retention run"));
    assert_eq!(w.count("action IN ('Old', 'Mid')").await, 0);
    assert_eq!(w.count("action = 'Recent'").await, 3);
    // a later cycle does not report again
    w.seed(60, 1, "Old2").await;
    run_cycle(w._db.url(), settings, &limits(100, 1_000), false).await;
    assert_eq!(
        lines_with(&buffer.text(), "audit retention first run").len(),
        1
    );
    assert_eq!(w.count("action = 'Old2'").await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_dry_run_logs_what_would_be_deleted_in_every_cycle_and_deletes_nothing() {
    let w = world().await;
    w.seed(60, 5, "Old").await;
    w.seed(1, 2, "Recent").await;
    let (buffer, _guard) = capture();
    let settings = Settings {
        days: 30,
        dry_run: true,
    };
    for first in [true, false] {
        let wait = run_cycle(w._db.url(), settings, &limits(100, 1_000), first).await;
        assert_eq!(wait, Duration::from_secs(3600));
    }
    assert_eq!(w.count("TRUE").await, 7, "a dry run deletes nothing");
    let text = buffer.text();
    let lines = lines_with(&text, "audit retention DRY RUN");
    assert_eq!(lines.len(), 2, "{text}");
    for line in &lines {
        assert!(line.contains("rows_due=5"), "{line}");
        assert!(line.contains("oldest_created_at="), "{line}");
    }
    // the run's own line ("audit retention run") never appears: there was no run
    assert!(
        lines_with(&text, "audit retention run").is_empty(),
        "{text}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_dry_run_switch_decides_whether_the_started_worker_deletes() {
    let w = world().await;
    let pool = pool_of(&w).await;
    // true, 1 and an unclear value (a delete cannot be undone): the worker deletes nothing
    for dry_run in ["true", "1", "banana"] {
        w.seed(60, 4, "Old").await;
        let (buffer, guard) = capture();
        let worker = start(
            pool.clone(),
            &lookup2("30", dry_run),
            limits(10, 100),
            Duration::ZERO,
        )
        .expect("the worker is started");
        let mut waited = 0;
        while lines_with(&buffer.text(), "audit retention DRY RUN: these").is_empty() {
            assert!(waited < 100, "{dry_run:?}: no dry run line in 10 s");
            waited += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        worker.abort();
        let text = buffer.text();
        drop(guard);
        assert_eq!(w.count("action = 'Old'").await, 4, "{dry_run:?}: {text}");
        if dry_run == "banana" {
            let errors = lines_with(&text, "DRY RUN is on");
            assert_eq!(errors.len(), 1, "{text}");
            assert!(errors[0].contains("ERROR"), "{}", errors[0]);
        }
        w.client
            .batch_execute("DELETE FROM audit_log")
            .await
            .unwrap();
    }
    // false, 0 (the switch's own value, not "zero days") and blank: the worker deletes
    for dry_run in ["false", "0", ""] {
        w.seed(60, 4, "Old").await;
        let worker = start(
            pool.clone(),
            &lookup2("30", dry_run),
            limits(10, 100),
            Duration::ZERO,
        )
        .expect("the worker is started");
        let mut waited = 0;
        while w.count("action = 'Old'").await > 0 {
            assert!(waited < 100, "{dry_run:?}: nothing was deleted in 10 s");
            waited += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        worker.abort();
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cycle_that_cannot_connect_is_skipped_counted_and_retried_in_5_minutes() {
    // F6: nothing listens on port 1
    let (buffer, _guard) = capture();
    let before = crate::metrics::audit_retention_failures().get();
    let settings = Settings {
        days: 30,
        dry_run: false,
    };
    let wait = run_cycle(
        "postgres://postgres@127.0.0.1:1/none",
        settings,
        &limits(10, 100),
        true,
    )
    .await;
    assert_eq!(wait, Duration::from_secs(300));
    assert!(crate::metrics::audit_retention_failures().get() > before);
    let text = buffer.text();
    let lines = lines_with(&text, "audit retention run skipped");
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("WARN"), "{}", lines[0]);
}
