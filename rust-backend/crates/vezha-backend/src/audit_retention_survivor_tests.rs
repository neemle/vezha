//! VEZHA-206 QA (independent): tests added because a mutant of the developer's suite survived
//! (TESTING.md, `## VEZHA-206 QA (independent)`, mutants table). Database tier.
//!
//! * `one_cluster_only`: every developer test seeds ONE cluster;
//! * `no_pause`: nothing measured the pause between two statements;
//! * `no_timeout`: nothing blocked a statement to see the bound end the run;
//! * `start_twice`: nothing counted the workers one start makes.

use std::time::{Duration, Instant};

use uuid::Uuid;

// VEZHA-29 S-RAW-13: `connect_for_run`, `count_due` and `run_once` are the support module's spelling of the worker's; the worker is started
// over the store port
use super::audit_retention::{RunLimits, start};
use super::audit_retention_test_support::{connect_for_run, count_due, run_once};
use super::connect_postgres;
use super::pg_test_harness::TestDb;

const DAY: i64 = 86_400;

struct World {
    db: TestDb,
    client: tokio_postgres::Client,
    actor: Uuid,
}

async fn world() -> World {
    let db = TestDb::create().await.expect("a test database");
    let client = connect_postgres(db.url(), "audit-retention-qa2")
        .await
        .expect("connect");
    let actor = Uuid::new_v4();
    client
        .execute(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ($1, $2, 'x', 'u', false)",
            &[&actor, &format!("{actor}@qa206b.test")],
        )
        .await
        .unwrap();
    World { db, client, actor }
}

impl World {
    async fn cluster(&self) -> Uuid {
        let id = Uuid::new_v4();
        self.client
            .execute(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
                 VALUES ($1, $2, 'c', 300)",
                &[&id, &self.actor],
            )
            .await
            .unwrap();
        id
    }

    async fn seed_secs(&self, cluster: Uuid, offset_secs: i64, n: i32, action: &str) {
        self.client
            .execute(
                "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) \
                 SELECT $1, 'User', $2, $3, 'Server', \
                        NOW() + make_interval(secs => $4::float8) - make_interval(secs => g / 1000.0) \
                 FROM generate_series(1, $5) g",
                &[&cluster, &self.actor, &action, &(offset_secs as f64), &n],
            )
            .await
            .unwrap();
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

fn limits(batch_rows: i64, max_rows_per_run: i64, pause_ms: u64) -> RunLimits {
    RunLimits {
        batch_rows,
        max_rows_per_run,
        pause: Duration::from_millis(pause_ms),
        statement_timeout: Duration::from_secs(120),
    }
}

/// Survivor `one_cluster_only`: a statement that took only the cluster of the oldest row passed
/// every developer test. The cutoff is over ALL clusters.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_cutoff_is_over_all_clusters_not_one() {
    let w = world().await;
    let mut clusters = Vec::new();
    for _ in 0..3 {
        let c = w.cluster().await;
        w.seed_secs(c, -(40 * DAY), 10, "Old").await;
        w.seed_secs(c, -(5 * DAY), 2, "Recent").await;
        clusters.push(c);
    }
    let outcome = run_once(&w.client, 30, &limits(7, 1_000, 0)).await;
    assert_eq!(outcome.deleted, 30);
    assert_eq!(w.count("action = 'Old'").await, 0);
    for c in clusters {
        assert_eq!(w.count(&format!("cluster_id = '{c}'")).await, 2);
    }
}

/// Survivor `no_pause`: 3500 old rows in batches of 1000 are three full batches (a pause after
/// each) and a short one: at least 3 pauses, and none is waited after the short batch that ends
/// the run.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_pause_is_taken_between_full_batches_and_not_after_the_last() {
    let w = world().await;
    let c = w.cluster().await;
    w.seed_secs(c, -(40 * DAY), 3_500, "Old").await;
    let started = Instant::now();
    let outcome = run_once(&w.client, 30, &limits(1_000, 100_000, 150)).await;
    let took = started.elapsed();
    // (three full batches, the short one, and the statement of the `Mcp` rows: TL-V25-01)
    assert_eq!((outcome.deleted, outcome.batches), (3_500, 5));
    assert!(
        took >= Duration::from_millis(3 * 150 - 20),
        "3 pauses of 150 ms were not taken: the run took {took:?}"
    );
    // a run that finds nothing due waits for nothing
    let started = Instant::now();
    let outcome = run_once(&w.client, 30, &limits(1_000, 100_000, 5_000)).await;
    assert_eq!((outcome.deleted, outcome.batches), (0, 2));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "waited after a short batch"
    );
}

/// Survivor `no_timeout`: a statement that is blocked (here by a table lock another session
/// holds, which SKIP LOCKED does not skip) ends the run as a failure at the bound. INTEGRATION:
/// the bound is now enforced by the DATABASE on the connection of the run (`connect_for_run`:
/// `statement_timeout`, with a `lock_timeout` of 5 s behind it), so the test uses that
/// connection and the run must end at the 400 ms bound, not at the lock timeout (5 s) or the
/// client backstop (the bound plus 15 s) that a plain connection ends at; before, the bound was
/// the client's alone and a plain connection was enough.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_blocked_statement_ends_the_run_as_a_failure_at_the_bound() {
    let w = world().await;
    let c = w.cluster().await;
    w.seed_secs(c, -(40 * DAY), 50, "Old").await;
    let bound = RunLimits {
        batch_rows: 10,
        max_rows_per_run: 100,
        pause: Duration::ZERO,
        statement_timeout: Duration::from_millis(400),
    };
    let own = connect_for_run(w.db.url(), &bound)
        .await
        .expect("the connection of a run");
    let holder = connect_postgres(w.db.url(), "audit-retention-qa-holder")
        .await
        .unwrap();
    holder
        .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let started = Instant::now();
    let outcome = tokio::time::timeout(Duration::from_secs(20), run_once(&own, 30, &bound))
        .await
        .expect("the run did not end at its statement bound (it waits for the lock)");
    assert!(outcome.failed, "{outcome:?}");
    assert_eq!((outcome.deleted, outcome.batches), (0, 0));
    // the bound is 400 ms; the lock timeout behind it is 5 s: ending before 3 s is the bound
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the run ended after {:?}, not at its statement bound",
        started.elapsed()
    );
    holder.batch_execute("ROLLBACK").await.unwrap();
}

/// Survivor `start_twice`: the worker is ONE task per start. Observable as ONE
/// "audit retention run" line for the first run (the next one is an hour away).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_one_start_is_one_worker_and_one_run_line() {
    let w = world().await;
    let c = w.cluster().await;
    w.seed_secs(c, -(40 * DAY), 20, "Old").await;
    let buffer = crate::auth_db_outage_tests::LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let pool = super::audit_retention_test_support::pool_of_url(w.db.url());
    let worker = start(
        pool,
        &|key: &str| (key == "AUDIT_DB_RETENTION_DAYS").then(|| "30".to_string()),
        limits(1_000, 100_000, 0),
        Duration::ZERO,
    )
    .expect("a worker");
    let mut waited = 0;
    while w.count("action = 'Old'").await > 0 {
        assert!(waited < 100, "the worker did not delete the rows");
        waited += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    worker.abort();
    let text = buffer.text();
    let runs = text
        .lines()
        .filter(|l| l.contains("audit retention run"))
        .count();
    assert_eq!(runs, 1, "{text}");
    let starts = text
        .lines()
        .filter(|l| l.contains("audit retention worker started"))
        .count();
    assert_eq!(starts, 1, "{text}");
}

/// Survivor `cut_le` (a mutant `created_at <= NOW() - ...`): the boundary itself. Inside ONE
/// transaction `NOW()` is the same instant for the insert and for the delete, so a row whose
/// `created_at` is EXACTLY the cutoff can be made: it is not older than the retention, and a row
/// one microsecond before it is.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_row_exactly_at_the_cutoff_is_kept_and_one_microsecond_older_goes() {
    let w = world().await;
    let c = w.cluster().await;
    w.client.batch_execute("BEGIN").await.unwrap();
    for (action, back) in [("AtCutoff", "0"), ("OneMicroOlder", "1 microsecond")] {
        w.client
            .execute(
                &format!(
                    "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) \
                     VALUES ($1, 'User', $2, $3, 'Server', NOW() - make_interval(days => 7) - interval '{back}')"
                ),
                &[&c, &w.actor, &action],
            )
            .await
            .unwrap();
    }
    // (VEZHA-29 S-RAW-13: the batch runs on a session of its own, which cannot see this transaction's uncommitted rows, so the boundary is
    // asked of the SELECTION the batch is built on: the typed statement of the store, run here in this transaction with its binds written
    // in. It must return the row one microsecond older and not the row exactly at the cutoff; the delete takes only what it returned.)
    let selection = super::audit_retention_test_support::inline_binds(
        &vezha_adapter_postgres::audit_retention::doomed_statement(
            vezha_application::audit_retention::RowClass::Ordinary,
            7,
            1_000,
        ),
    );
    let taken = w.client.query(&selection, &[]).await.unwrap();
    assert_eq!(taken.len(), 1, "exactly the older row is due");
    let taken_id: Uuid = taken[0].get(0);
    let action: String = w
        .client
        .query_one("SELECT action FROM audit_log WHERE id = $1", &[&taken_id])
        .await
        .unwrap()
        .get(0);
    assert_eq!(action, "OneMicroOlder");
    w.client.batch_execute("COMMIT").await.unwrap();
    assert_eq!(w.count("action = 'AtCutoff'").await, 1);
}

/// Survivor `no_clamp` (the `min(MAX_RETENTION_DAYS)` in `run_once` removed): `run_once` is
/// `pub(crate)` and takes any `u32`; a value that does not fit a PostgreSQL `INT` must neither
/// fail the run nor delete anything recent.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_huge_number_of_days_is_clamped_and_deletes_nothing_recent() {
    let w = world().await;
    let c = w.cluster().await;
    w.seed_secs(c, -(3 * DAY), 5, "Recent").await;
    for days in [u32::MAX, u32::from(u16::MAX) * 2, 36_501] {
        let outcome = run_once(&w.client, days, &limits(1_000, 100_000, 0)).await;
        assert!(!outcome.failed, "{days}: {outcome:?}");
        assert_eq!(outcome.deleted, 0, "{days}");
    }
    assert_eq!(w.count("TRUE").await, 5);
}

/// QA F3, FIXED in the integration (it was the characterisation `qa_note_run_once_itself_does_
/// not_floor_the_days_at_one`: `run_once(.., 0, ..)` deleted every row older than NOW()).
/// `run_once` now REFUSES 0 days itself, whoever calls it: a failed outcome, nothing deleted, and
/// no statement is sent (proved by a table lock that would make a sent statement wait).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_run_once_refuses_zero_days_and_deletes_nothing() {
    let w = world().await;
    let c = w.cluster().await;
    w.seed_secs(c, -5, 4, "FiveSecondsOld").await;
    w.seed_secs(c, -(40 * DAY), 3, "Old").await;
    let outcome = run_once(&w.client, 0, &limits(1_000, 100_000, 0)).await;
    assert!(outcome.failed, "{outcome:?}");
    assert_eq!((outcome.deleted, outcome.batches), (0, 0));
    assert_eq!(
        w.count("TRUE").await,
        7,
        "nothing is deleted, not even the old rows"
    );
    // no statement is sent: with the table locked, a statement would wait for the lock
    let holder = connect_postgres(w.db.url(), "audit-retention-qa-holder0")
        .await
        .unwrap();
    holder
        .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let started = Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(3),
        run_once(&w.client, 0, &limits(1_000, 100_000, 0)),
    )
    .await
    .expect("run_once(0) sent a statement (it waited for the table lock)");
    assert!(outcome.failed && outcome.deleted == 0);
    let due = tokio::time::timeout(Duration::from_secs(3), count_due(&w.client, 0))
        .await
        .expect("count_due(0) sent a statement (it waited for the table lock)");
    assert!(due.is_err(), "{due:?}");
    assert!(started.elapsed() < Duration::from_secs(3));
    holder.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(w.count("TRUE").await, 7);
}
