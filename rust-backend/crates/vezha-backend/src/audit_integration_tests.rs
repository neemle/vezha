//! VEZHA-206 integration fixes (the TL re-review of `run4-206-fix`), applied on `run4-206-int`:
//!
//! * fix 2: the first-run report is not lost when the first cycle fails (`run_cycle_reporting`,
//!   `first_after`);
//! * fix 3: `run_once` / `count_due` refuse 0 days (the survivor test of the QA's F3 is in
//!   `audit_retention_survivor_tests.rs`);
//! * fix 4: the first-run line says that up to `max_rows_per_run` rows go per run, and the count of
//!   rows due is bounded (`DUE_SQL`, `Due::rows_text`).
//!
//! Fix 1 (the writer's cap on a cut row shorter than 4096 characters) is in
//! `audit_command_tests.rs` and `terminal_audit_tests.rs`. See rust-backend/TESTING.md, "VEZHA-206
//! integration fixes".

use std::time::Duration;

use uuid::Uuid;

// VEZHA-29 S-RAW-13: `count_due` and `run_cycle_reporting` are the support module's spelling of the worker's (a client or a URL of the
// database in, a session through the store port inside); the bounded count is the typed probe of the adapter
use super::audit_retention::{DUE_COUNT_LIMIT, Due, RunLimits, Settings, first_after};
use super::audit_retention_test_support::{count_due, run_cycle_reporting};
use super::auth_db_outage_tests::LogBuffer;
use super::connect_postgres;
use super::pg_test_harness::TestDb;

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

#[test]
fn the_first_cycle_stays_the_first_until_its_report_was_written() {
    assert!(
        first_after(true, false),
        "a failed first cycle is asked for again"
    );
    assert!(!first_after(true, true), "a reported first cycle is over");
    assert!(!first_after(false, false));
    assert!(!first_after(false, true));
}

#[test]
fn the_count_of_rows_due_is_bounded_and_says_so_beyond_the_bound() {
    assert_eq!(DUE_COUNT_LIMIT, 1_000_000);
    // (the old statement looked at the oldest 1,000,001 rows of each class; the typed count lists the same rows, one `bool` a row, and
    // counts them)
    let listing = vezha_adapter_postgres::audit_retention::listing_statement(
        vezha_application::audit_retention::RowClass::Ordinary,
        30,
    );
    assert!(listing.contains("LIMIT $"), "{listing}");
    assert!(listing.contains("1000001"), "{listing}");
    assert!(
        listing.contains("ORDER BY \"audit_log\".\"created_at\""),
        "{listing}"
    );
    let due = |rows| Due { rows, oldest: None };
    assert_eq!(due(0).rows_text(), "0");
    assert_eq!(due(6).rows_text(), "6");
    assert_eq!(due(1_000_000).rows_text(), "1000000");
    assert_eq!(due(1_000_001).rows_text(), "over 1000000");
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

struct World {
    db: TestDb,
    client: tokio_postgres::Client,
    cluster: Uuid,
    actor: Uuid,
}

async fn world() -> World {
    let db = TestDb::create().await.expect("a test database");
    let client = connect_postgres(db.url(), "audit-integration-test")
        .await
        .expect("connect to the test database");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    client
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ('{owner}', '{owner}@integration.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .unwrap();
    World {
        db,
        client,
        cluster,
        actor: owner,
    }
}

impl World {
    async fn seed(&self, age_days: i32, n: i32, action: &str) {
        self.client
            .execute(
                "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) \
                 SELECT $1, 'User', $2, $3, 'Server', \
                        NOW() - make_interval(days => $4) - make_interval(secs => g) \
                 FROM generate_series(1, $5) g",
                &[&self.cluster, &self.actor, &action, &age_days, &n],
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

fn limits(batch_rows: i64, max_rows_per_run: i64) -> RunLimits {
    RunLimits {
        batch_rows,
        max_rows_per_run,
        pause: Duration::ZERO,
        statement_timeout: Duration::from_secs(30),
    }
}

const SETTINGS: Settings = Settings {
    days: 30,
    dry_run: false,
};

/// Fix 2, the connect failure: the first cycle cannot connect, reports "not reported", deletes
/// nothing; the next cycle (the worker asks for the first again) writes the report and deletes.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_first_cycle_that_cannot_connect_does_not_use_up_the_report() {
    let w = world().await;
    w.seed(60, 4, "Old").await;
    w.seed(1, 2, "Recent").await;
    let (buffer, _guard) = capture();
    let (wait, reported) = run_cycle_reporting(
        "postgres://postgres@127.0.0.1:1/none",
        SETTINGS,
        &limits(10, 100),
        true,
    )
    .await;
    assert_eq!(wait, Duration::from_secs(300));
    assert!(!reported, "no report was written");
    assert!(
        first_after(true, reported),
        "the worker asks for the first cycle again"
    );
    assert!(lines_with(&buffer.text(), "audit retention first run").is_empty());
    assert_eq!(w.count("action = 'Old'").await, 4);
    // the second cycle is still "the first": the report, then the run
    let (wait, reported) = run_cycle_reporting(w.db.url(), SETTINGS, &limits(10, 100), true).await;
    assert_eq!(wait, Duration::from_secs(3600));
    assert!(reported);
    assert!(!first_after(true, reported));
    let text = buffer.text();
    let report = lines_with(&text, "audit retention first run");
    assert_eq!(report.len(), 1, "{text}");
    assert!(report[0].contains("rows_due=4"), "{}", report[0]);
    assert_eq!(w.count("action = 'Old'").await, 0);
    assert_eq!(w.count("action = 'Recent'").await, 2);
    // a cycle that was not asked to report never reports "not reported"
    let (_, reported) = run_cycle_reporting(
        "postgres://postgres@127.0.0.1:1/none",
        SETTINGS,
        &limits(10, 100),
        false,
    )
    .await;
    assert!(reported);
}

/// Fix 2, the count failure: the count cannot finish (a table lock held by another session, the
/// statement bound of the run is 300 ms), so the first cycle writes no report and deletes NOTHING
/// (no report, no delete); once the lock is gone the next cycle reports and deletes.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_first_cycle_that_cannot_count_deletes_nothing_and_reports_on_the_next() {
    let w = world().await;
    w.seed(60, 5, "Old").await;
    let holder = connect_postgres(w.db.url(), "audit-integration-holder")
        .await
        .unwrap();
    holder
        .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let (buffer, _guard) = capture();
    let short = RunLimits {
        statement_timeout: Duration::from_millis(300),
        ..limits(10, 100)
    };
    let (wait, reported) = run_cycle_reporting(w.db.url(), SETTINGS, &short, true).await;
    assert_eq!(wait, Duration::from_secs(300));
    assert!(!reported);
    let text = buffer.text();
    assert_eq!(
        lines_with(&text, "audit retention could not count").len(),
        1,
        "{text}"
    );
    assert!(lines_with(&text, "audit retention first run").is_empty());
    assert!(
        lines_with(&text, "audit retention run").is_empty(),
        "{text}"
    );
    holder.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(w.count("action = 'Old'").await, 5, "nothing was deleted");
    let (wait, reported) = run_cycle_reporting(w.db.url(), SETTINGS, &limits(10, 100), true).await;
    assert_eq!(wait, Duration::from_secs(3600));
    assert!(reported);
    let text = buffer.text();
    assert_eq!(
        lines_with(&text, "audit retention first run").len(),
        1,
        "{text}"
    );
    assert_eq!(w.count("action = 'Old'").await, 0);
}

/// Fix 4: the first-run line says that up to `max_rows_per_run` rows go per run and the rest in
/// the runs that follow (it used to say "are deleted now"), with the rows due and the cap as
/// fields; 30 rows due, a cap of 20: the run deletes 20 and is capped.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_first_run_line_says_up_to_the_cap_per_run_and_the_rest_later() {
    let w = world().await;
    w.seed(60, 30, "Old").await;
    let (buffer, _guard) = capture();
    let (wait, reported) = run_cycle_reporting(w.db.url(), SETTINGS, &limits(10, 20), true).await;
    assert_eq!(
        wait,
        Duration::from_secs(60),
        "a capped run goes on in a minute"
    );
    assert!(reported);
    let text = buffer.text();
    let report = lines_with(&text, "audit retention first run");
    assert_eq!(report.len(), 1, "{text}");
    assert!(report[0].contains("rows_due=30"), "{}", report[0]);
    assert!(report[0].contains("max_rows_per_run=20"), "{}", report[0]);
    assert!(
        report[0].contains("up to max_rows_per_run"),
        "{}",
        report[0]
    );
    assert!(
        report[0].contains("the rest in the runs that follow"),
        "{}",
        report[0]
    );
    assert!(!report[0].contains("deleted now"), "{}", report[0]);
    assert_eq!(w.count("action = 'Old'").await, 10);
}

/// Fix 4: the count is bounded. A table that holds 1,000,002 due rows is counted to 1,000,001 and
/// reported as "over 1000000", with the oldest `created_at`; the line of the first cycle says so.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_count_of_a_huge_backlog_stops_at_the_bound_and_is_reported_as_over_it() {
    let w = world().await;
    w.seed(60, 1_000_002, "Old").await;
    let oldest: String = w
        .client
        .query_one("SELECT min(created_at)::text FROM audit_log", &[])
        .await
        .unwrap()
        .get(0);
    let due = count_due(&w.client, 30).await.unwrap();
    assert_eq!(
        due.rows,
        DUE_COUNT_LIMIT + 1,
        "the count stops at the bound"
    );
    assert_eq!(due.rows_text(), "over 1000000");
    assert_eq!(
        due.oldest.as_deref(),
        Some(oldest.as_str()),
        "the oldest is still the oldest"
    );
    let (buffer, _guard) = capture();
    let (_, reported) =
        run_cycle_reporting(w.db.url(), SETTINGS, &limits(1_000, 1_000), true).await;
    assert!(reported);
    let text = buffer.text();
    let report = lines_with(&text, "audit retention first run");
    assert_eq!(report.len(), 1, "{text}");
    assert!(
        report[0].contains("rows_due=\"over 1000000\"")
            || report[0].contains("rows_due=over 1000000"),
        "{}",
        report[0]
    );
}
