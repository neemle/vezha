//! The storage-health gauges of `/metrics` (VEZHA-2 S1, see `storage_health.rs`).
//!
//! Plain tier: the gauge logic with fake readings (series, absence, the cache, the failure path, the
//! deadline) and the text of the SQL. Database tier (`#[ignore]`): the SQL itself against a real
//! Postgres, in two worlds that the CI server can build without the extension: a plain Postgres
//! (TimescaleDB absent: the series must be ABSENT) and a plain-table STAND-IN of the TimescaleDB views
//! (`timescaledb_information.*` tables and `hypertable_size` / `chunks_detailed_size` functions that the
//! test fills), through the same function and through the real `/metrics` route. The stand-in proves the
//! statements, their joins and their parsing; it does not prove that the real views have these columns
//! (that is the owner's check on production, written in `TESTING.md`). The tests count nothing in
//! process-global counters: every `VezhaMetrics` here is the test's own.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use super::metrics::{IngestModeDrops, VezhaMetrics};
use super::oidc_stub::TokenSpec;
use super::pg_test_harness::TestDb;
use super::storage_health::*;
use super::*;

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// A source with a fixed answer that counts its reads (per source, not process-wide).
struct Fake {
    reads: AtomicUsize,
    answer: Mutex<Result<StorageReading, ReadError>>,
    delay: Duration,
}

impl Fake {
    fn new(answer: Result<StorageReading, ReadError>) -> Self {
        Self {
            reads: AtomicUsize::new(0),
            answer: Mutex::new(answer),
            delay: Duration::ZERO,
        }
    }
    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
    fn answer(&self, answer: Result<StorageReading, ReadError>) {
        *self.answer.lock().unwrap() = answer;
    }
}

impl StorageSource for Fake {
    fn read(&self) -> ReadFuture<'_> {
        Box::pin(async move {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.answer.lock().unwrap().clone()
        })
    }
}

/// A source whose read never ends.
struct Hanging;

impl StorageSource for Hanging {
    fn read(&self) -> ReadFuture<'_> {
        Box::pin(std::future::pending())
    }
}

fn job(id: i64, proc_name: &str, table: &str, age: Option<f64>, late: Option<f64>) -> JobReading {
    JobReading {
        job_id: id,
        proc_name: proc_name.into(),
        hypertable: table.into(),
        last_success_age_seconds: age,
        overdue_seconds: late,
    }
}

fn full_reading() -> StorageReading {
    StorageReading {
        database_bytes: 9_000_000,
        timescale: Some(TimescaleReading {
            jobs: vec![
                job(
                    1000,
                    "policy_compression",
                    "metric_samples",
                    Some(10_800.0),
                    Some(4_000.0),
                ),
                job(
                    1001,
                    "policy_refresh_continuous_aggregate",
                    "metric_samples_1m",
                    None,
                    Some(-100.0),
                ),
                job(1002, "policy_retention", "metric_samples", Some(30.0), None),
            ],
            overdue_chunks: 2,
            overdue_chunk_bytes: 3_000,
            hypertable_bytes: vec![
                ("metric_samples".into(), 5_000),
                ("metric_samples_1m".into(), 700),
            ],
        }),
    }
}

fn plain_reading() -> StorageReading {
    StorageReading {
        database_bytes: 123,
        timescale: None,
    }
}

/// `(name, labels, value)` of every `vezha_metrics_*` series of an exposition.
fn series(body: &str) -> Vec<(String, String, f64)> {
    body.lines()
        .filter(|line| line.starts_with("vezha_metrics_"))
        .map(|line| {
            let (key, value) = line.rsplit_once(' ').expect("a series has a value");
            let (name, labels) = match key.split_once('{') {
                Some((name, rest)) => (name, rest.trim_end_matches('}')),
                None => (key, ""),
            };
            (
                name.to_string(),
                labels.to_string(),
                value.parse().expect("a numeric value"),
            )
        })
        .collect()
}

fn value_of(all: &[(String, String, f64)], name: &str, labels: &str) -> Option<f64> {
    all.iter()
        .find(|(n, l, _)| n == name && l == labels)
        .map(|(_, _, v)| *v)
}

fn names(all: &[(String, String, f64)]) -> Vec<&str> {
    let mut names: Vec<&str> = all.iter().map(|(n, _, _)| n.as_str()).collect();
    names.dedup();
    names
}

fn metrics() -> Arc<VezhaMetrics> {
    VezhaMetrics::new(IngestModeDrops::default())
}

fn gauges(ttl: u64, retry: u64) -> StorageGauges {
    StorageGauges::with_settings(
        Duration::from_secs(ttl),
        Duration::from_secs(retry),
        Duration::from_secs(5),
    )
}

// ---------------------------------------------------------------------------
// plain tier: the series
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_full_reading_becomes_the_documented_series() {
    let m = metrics();
    let source = Fake::new(Ok(full_reading()));
    assert_eq!(
        m.storage.refresh(&source, Instant::now()).await,
        Refresh::Read
    );
    let all = series(&m.encode());

    assert_eq!(value_of(&all, "vezha_metrics_storage_up", ""), Some(1.0));
    assert_eq!(
        value_of(&all, "vezha_metrics_database_bytes", ""),
        Some(9_000_000.0)
    );
    let key = |id: &str, p: &str, t: &str| {
        format!("job_id=\"{id}\",proc_name=\"{p}\",hypertable=\"{t}\"")
    };
    assert_eq!(
        value_of(
            &all,
            "vezha_metrics_job_overdue_seconds",
            &key("1000", "policy_compression", "metric_samples")
        ),
        Some(4_000.0)
    );
    assert_eq!(
        value_of(
            &all,
            "vezha_metrics_job_last_success_age_seconds",
            &key("1000", "policy_compression", "metric_samples")
        ),
        Some(10_800.0)
    );
    // a job that is not late is a real 0 (it exists and is healthy), a negative lateness is clamped
    assert_eq!(
        value_of(
            &all,
            "vezha_metrics_job_overdue_seconds",
            &key(
                "1001",
                "policy_refresh_continuous_aggregate",
                "metric_samples_1m"
            )
        ),
        Some(0.0)
    );
    // no last success: no age series for that job (absent, not 0 and not "now")
    assert_eq!(
        value_of(
            &all,
            "vezha_metrics_job_last_success_age_seconds",
            &key(
                "1001",
                "policy_refresh_continuous_aggregate",
                "metric_samples_1m"
            )
        ),
        None
    );
    // no next_start: no overdue series for that job, its age is there
    assert_eq!(
        value_of(
            &all,
            "vezha_metrics_job_overdue_seconds",
            &key("1002", "policy_retention", "metric_samples")
        ),
        None
    );
    assert_eq!(
        value_of(
            &all,
            "vezha_metrics_job_last_success_age_seconds",
            &key("1002", "policy_retention", "metric_samples")
        ),
        Some(30.0)
    );
    assert_eq!(
        value_of(&all, "vezha_metrics_uncompressed_chunks_overdue", ""),
        Some(2.0)
    );
    assert_eq!(
        value_of(&all, "vezha_metrics_uncompressed_overdue_bytes", ""),
        Some(3_000.0)
    );
    assert_eq!(
        value_of(
            &all,
            "vezha_metrics_hypertable_bytes",
            "name=\"metric_samples\""
        ),
        Some(5_000.0)
    );
    assert_eq!(
        value_of(
            &all,
            "vezha_metrics_hypertable_bytes",
            "name=\"metric_samples_1m\""
        ),
        Some(700.0)
    );
}

#[tokio::test]
async fn a_database_without_timescaledb_serves_the_size_and_no_timescale_series_at_all() {
    let m = metrics();
    m.storage
        .refresh(&Fake::new(Ok(plain_reading())), Instant::now())
        .await;
    let all = series(&m.encode());
    assert_eq!(value_of(&all, "vezha_metrics_storage_up", ""), Some(1.0));
    assert_eq!(
        value_of(&all, "vezha_metrics_database_bytes", ""),
        Some(123.0)
    );
    // ABSENT, not 0: nothing of the TimescaleDB families is in the exposition, not even a name
    assert_eq!(
        names(&all),
        ["vezha_metrics_storage_up", "vezha_metrics_database_bytes"],
        "{all:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_a_metrics_database_no_series_is_served_and_the_scrape_still_works() {
    let app = TestApp::on_database().await;
    let token = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());
    let response = scrape(&app, &token).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(series(&response.text()).is_empty(), "{}", response.text());
}

#[tokio::test]
async fn a_failed_read_removes_every_series_but_storage_up_0_and_recovery_brings_them_back() {
    let m = metrics();
    let source = Fake::new(Ok(full_reading()));
    let t0 = Instant::now();
    m.storage.refresh(&source, t0).await;
    assert!(series(&m.encode()).len() > 5);

    // the next read (after the cache time) fails: no stale size next to an outage
    source.answer(Err(ReadError(
        "query: canceling statement due to statement timeout".into(),
    )));
    assert_eq!(
        m.storage.refresh(&source, t0 + CACHE_TTL).await,
        Refresh::Failed
    );
    let all = series(&m.encode());
    assert_eq!(names(&all), ["vezha_metrics_storage_up"], "{all:?}");
    assert_eq!(value_of(&all, "vezha_metrics_storage_up", ""), Some(0.0));

    source.answer(Ok(full_reading()));
    assert_eq!(
        m.storage
            .refresh(&source, t0 + CACHE_TTL + RETRY_AFTER_FAILURE)
            .await,
        Refresh::Read
    );
    let all = series(&m.encode());
    assert_eq!(value_of(&all, "vezha_metrics_storage_up", ""), Some(1.0));
    assert_eq!(
        value_of(&all, "vezha_metrics_database_bytes", ""),
        Some(9_000_000.0)
    );
}

#[tokio::test]
async fn the_very_first_read_failing_serves_storage_up_0_only() {
    let m = metrics();
    let source = Fake::new(Err(ReadError("pool: 0x00080003".into())));
    m.storage.refresh(&source, Instant::now()).await;
    let all = series(&m.encode());
    assert_eq!(names(&all), ["vezha_metrics_storage_up"]);
    assert_eq!(value_of(&all, "vezha_metrics_storage_up", ""), Some(0.0));
}

#[tokio::test]
async fn a_database_that_loses_timescaledb_drops_the_timescale_series() {
    let m = metrics();
    let source = Fake::new(Ok(full_reading()));
    let t0 = Instant::now();
    m.storage.refresh(&source, t0).await;
    source.answer(Ok(plain_reading()));
    m.storage.refresh(&source, t0 + CACHE_TTL).await;
    let all = series(&m.encode());
    assert_eq!(
        names(&all),
        ["vezha_metrics_storage_up", "vezha_metrics_database_bytes"],
        "{all:?}"
    );
}

// ---------------------------------------------------------------------------
// plain tier: the cache, the gate, the deadline
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_scrape_inside_the_cache_time_reads_nothing_and_one_after_it_reads_again() {
    let g = gauges(60, 15);
    let source = Fake::new(Ok(plain_reading()));
    let t0 = Instant::now();
    assert_eq!(g.refresh(&source, t0).await, Refresh::Read);
    for second in [0, 1, 30, 59] {
        assert_eq!(
            g.refresh(&source, t0 + Duration::from_secs(second)).await,
            Refresh::Cached,
            "at +{second}s"
        );
    }
    assert_eq!(
        source.reads(),
        1,
        "four scrapes inside the cache time read nothing"
    );
    assert_eq!(
        g.refresh(&source, t0 + Duration::from_secs(60)).await,
        Refresh::Read
    );
    assert_eq!(source.reads(), 2);
}

#[tokio::test]
async fn a_failed_read_is_retried_after_the_short_time_not_every_scrape() {
    let g = gauges(60, 15);
    let source = Fake::new(Err(ReadError("down".into())));
    let t0 = Instant::now();
    assert_eq!(g.refresh(&source, t0).await, Refresh::Failed);
    assert_eq!(
        g.refresh(&source, t0 + Duration::from_secs(14)).await,
        Refresh::Cached
    );
    assert_eq!(
        source.reads(),
        1,
        "a sick database is not asked every scrape"
    );
    assert_eq!(
        g.refresh(&source, t0 + Duration::from_secs(15)).await,
        Refresh::Failed
    );
    assert_eq!(source.reads(), 2);
    // and the retry time is not the cache time: after the outage the next read comes within 15 s
    source.answer(Ok(plain_reading()));
    assert_eq!(
        g.refresh(&source, t0 + Duration::from_secs(30)).await,
        Refresh::Read
    );
}

#[tokio::test]
async fn concurrent_scrapes_share_one_read() {
    let g = Arc::new(gauges(60, 15));
    let mut source = Fake::new(Ok(plain_reading()));
    source.delay = Duration::from_millis(80);
    let source = Arc::new(source);
    let now = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let (g, source) = (g.clone(), source.clone());
        tasks.push(tokio::spawn(async move { g.refresh(&*source, now).await }));
    }
    let mut outcomes = Vec::new();
    for task in tasks {
        outcomes.push(task.await.unwrap());
    }
    assert_eq!(source.reads(), 1, "sixteen scrapes at once, one read");
    assert_eq!(outcomes.iter().filter(|o| **o == Refresh::Read).count(), 1);
    assert_eq!(
        outcomes.iter().filter(|o| **o == Refresh::Cached).count(),
        15
    );
}

#[tokio::test]
async fn a_read_that_never_answers_is_cut_at_the_deadline_and_reported_down() {
    let m = metrics();
    let g = StorageGauges::with_settings(CACHE_TTL, RETRY_AFTER_FAILURE, Duration::from_millis(60));
    g.register(&mut prometheus_client::registry::Registry::default());
    let started = Instant::now();
    assert_eq!(g.refresh(&Hanging, started).await, Refresh::Failed);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    // the process-wide object is untouched by a test-local gauge set
    assert!(series(&m.encode()).is_empty());
}

// ---------------------------------------------------------------------------
// plain tier: the text of the SQL
// ---------------------------------------------------------------------------

/// A statement of a read must change nothing and be one statement.
fn is_read_only_single_statement(sql: &str) -> bool {
    let lower = sql.to_ascii_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .collect();
    let forbidden = [
        "insert", "update", "delete", "drop", "alter", "create", "truncate", "grant", "vacuum",
        "refresh", "call", "set",
    ];
    // the TimescaleDB functions that act (refresh_continuous_aggregate, add_*_policy, compress_chunk, ...)
    let acting = |w: &str| {
        [
            "refresh_",
            "add_",
            "remove_",
            "drop_",
            "alter_",
            "compress_",
            "decompress_",
            "run_job",
        ]
        .iter()
        .any(|prefix| w.starts_with(prefix))
    };
    !sql.contains(';') && !words.iter().any(|w| forbidden.contains(w) || acting(w))
}

#[test]
fn every_statement_of_a_read_is_one_read_only_statement() {
    for (name, sql) in [
        ("probe", PROBE_SQL),
        ("jobs", JOBS_SQL),
        ("chunks", OVERDUE_CHUNKS_SQL),
        ("sizes", HYPERTABLE_SIZES_SQL),
    ] {
        assert!(is_read_only_single_statement(sql), "{name}: {sql}");
    }
    // the planted failures: the check has teeth
    assert!(!is_read_only_single_statement(
        "SELECT 1; DROP TABLE metric_samples"
    ));
    assert!(!is_read_only_single_statement("DELETE FROM metric_samples"));
    assert!(!is_read_only_single_statement(
        "SELECT 1 FROM metric_samples; SELECT 2"
    ));
    assert!(!is_read_only_single_statement(
        "SELECT refresh_continuous_aggregate('metric_samples_1m', NULL, NULL)"
    ));
}

#[test]
fn the_sql_names_what_the_gauges_promise() {
    // the lateness is measured on the scheduler's own next_start of SCHEDULED jobs only
    assert!(JOBS_SQL.contains("timescaledb_information.job_stats"));
    assert!(JOBS_SQL.contains("now() - s.next_start"));
    assert!(JOBS_SQL.contains("now() - s.last_successful_finish"));
    assert!(JOBS_SQL.contains("WHERE j.scheduled"));
    // the aggregate's job is named by its view, not by `_materialized_hypertable_N`
    assert!(JOBS_SQL.contains("COALESCE(ca.view_name"));
    // "overdue" = still uncompressed 2 days after the range ended (the policy is 1 day)
    assert!(OVERDUE_CHUNKS_SQL.contains("NOT c.is_compressed"));
    assert!(OVERDUE_CHUNKS_SQL.contains("c.range_end < now() - INTERVAL '2 days'"));
    assert!(OVERDUE_CHUNKS_SQL.contains("c.hypertable_name = 'metric_samples'"));
    // both hypertables are sized
    assert!(HYPERTABLE_SIZES_SQL.contains("hypertable_size('metric_samples')"));
    assert!(HYPERTABLE_SIZES_SQL.contains("materialization_hypertable_name"));
    // the feature check looks at every object the three statements use
    for object in [
        "timescaledb_information.jobs",
        "timescaledb_information.job_stats",
        "timescaledb_information.chunks",
        "timescaledb_information.continuous_aggregates",
        "hypertable_size",
        "chunks_detailed_size",
        "metric_samples",
    ] {
        assert!(
            PROBE_SQL.contains(object),
            "the probe does not check {object}"
        );
    }
    // the bounds
    assert_eq!(CACHE_TTL, Duration::from_secs(60));
    let (retry, ttl) = std::hint::black_box((RETRY_AFTER_FAILURE, CACHE_TTL));
    assert!(retry < ttl);
    let statement = std::hint::black_box(STATEMENT_TIMEOUT_MS);
    assert!((1_000..=5_000).contains(&statement));
    // the whole read is cut at 5 s: Prometheus' default scrape timeout is 10 s, so the scrape that carries
    // a read still answers in time (the old 8 s left 2 s for the rest of the scrape); and the backstop
    // is longer than one statement, or a healthy read could never finish
    let deadline = std::hint::black_box(READ_DEADLINE);
    assert!(
        deadline <= Duration::from_secs(5),
        "the read deadline {deadline:?} leaves too little of Prometheus' 10 s scrape timeout"
    );
    assert!(deadline > Duration::from_millis(u64::from(statement)));
    // the system jobs: out by default, in with the switch, and only the two named system procs
    assert_eq!(
        SYSTEM_JOB_PROCS,
        ["policy_telemetry", "policy_job_stat_history_retention"]
    );
    for proc_name in SYSTEM_JOB_PROCS {
        assert!(JOBS_SQL.contains(&format!("'{proc_name}'")), "{proc_name}");
        assert!(!JOBS_WITH_SYSTEM_SQL.contains(proc_name), "{proc_name}");
    }
    // what a production read runs: the default leaves them out, the switch puts them in
    assert_eq!(Statements::production(false).jobs, JOBS_SQL);
    assert_eq!(Statements::production(true).jobs, JOBS_WITH_SYSTEM_SQL);
    assert_eq!(Statements::PRODUCTION.jobs, JOBS_SQL);
    assert_ne!(JOBS_SQL, JOBS_WITH_SYSTEM_SQL);
    assert!(JOBS_SQL.contains("j.proc_name NOT IN"));
    assert!(JOBS_WITH_SYSTEM_SQL.contains("WHERE j.scheduled ORDER BY s.job_id"));
    assert_eq!(
        JOBS_SQL.replace(
            " AND j.proc_name NOT IN ('policy_telemetry', 'policy_job_stat_history_retention')",
            ""
        ),
        JOBS_WITH_SYSTEM_SQL,
        "the two job statements differ by the system filter only"
    );
}

// ---------------------------------------------------------------------------
// plain tier: VEZHA-2 QA-fix batch (label values, stale while revalidate, system jobs)
// ---------------------------------------------------------------------------

#[test]
fn label_values_lose_the_characters_that_break_the_exposition() {
    assert_eq!(label_value("policy_compression"), "policy_compression");
    assert_eq!(label_value("metric_samples_1m"), "metric_samples_1m");
    assert_eq!(label_value(""), "");
    // quote, backslash, newline, carriage return, tab, NUL, DEL and a C1 control
    assert_eq!(
        label_value("we\"ird\\name\nsecond\rline\tx\0y\u{7f}z\u{85}w"),
        "we_ird_name_second_line_x_y_z_w"
    );
    // text that is not ASCII stays (the exposition is UTF-8)
    assert_eq!(
        label_value("tabelle_\u{e9}\u{65e5}\u{672c}"),
        "tabelle_\u{e9}\u{65e5}\u{672c}"
    );
    // the cap counts characters, never cuts inside one, and is exactly the documented number
    assert_eq!(MAX_LABEL_VALUE_CHARS, 128);
    assert_eq!(label_value(&"a".repeat(500)).chars().count(), 128);
    assert_eq!(label_value(&"a".repeat(128)), "a".repeat(128));
    let wide = "\u{65e5}".repeat(300);
    assert_eq!(label_value(&wide), "\u{65e5}".repeat(128));
    // a hostile value is cut first, so a quote past the cap does not matter
    assert_eq!(
        label_value(&format!("{}\"", "b".repeat(200))),
        "b".repeat(128)
    );
}

/// Every `vezha_metrics_` line of the exposition is `name{label="value",...} number`: the quotes inside the
/// braces pair up and nothing but the number follows the closing brace.
fn assert_well_formed(body: &str) {
    let mut checked = 0;
    for line in body.lines().filter(|l| l.starts_with("vezha_metrics_")) {
        let (head, value) = line.rsplit_once(' ').expect("a value");
        assert!(value.parse::<f64>().is_ok(), "broken line: {line:?}");
        if let Some((_, labels)) = head.split_once('{') {
            assert!(labels.ends_with('}'), "broken line: {line:?}");
            let inner = &labels[..labels.len() - 1];
            assert_eq!(inner.matches('"').count() % 2, 0, "broken line: {line:?}");
            for pair in inner.split("\",").filter(|p| !p.is_empty()) {
                assert!(pair.contains("=\""), "broken line: {line:?}");
            }
        }
        checked += 1;
    }
    assert!(checked > 0, "no vezha_metrics_ line in {body}");
}

#[tokio::test]
async fn hostile_label_values_are_sanitised_before_they_are_served() {
    let m = metrics();
    let reading = StorageReading {
        database_bytes: 1,
        timescale: Some(TimescaleReading {
            jobs: vec![job(
                7,
                "we\"ird\\name\nsecond line",
                "t\nx",
                Some(1.0),
                Some(2.0),
            )],
            overdue_chunks: 0,
            overdue_chunk_bytes: 0,
            hypertable_bytes: vec![("a\"b\nc".into(), 1), ("x".repeat(400), 2)],
        }),
    };
    m.storage
        .refresh(&Fake::new(Ok(reading)), Instant::now())
        .await;
    let body = m.encode();
    assert_well_formed(&body);
    let all = series(&body);
    assert_eq!(
        value_of(
            &all,
            "vezha_metrics_job_overdue_seconds",
            "job_id=\"7\",proc_name=\"we_ird_name_second line\",hypertable=\"t_x\""
        ),
        Some(2.0),
        "{body}"
    );
    assert_eq!(
        value_of(&all, "vezha_metrics_hypertable_bytes", "name=\"a_b_c\""),
        Some(1.0)
    );
    let capped = format!("name=\"{}\"", "x".repeat(128));
    assert_eq!(
        value_of(&all, "vezha_metrics_hypertable_bytes", &capped),
        Some(2.0)
    );
}

/// A read that takes `delay` and answers `reading`.
fn slow(reading: StorageReading, delay: Duration) -> Fake {
    let mut source = Fake::new(Ok(reading));
    source.delay = delay;
    source
}

#[tokio::test]
async fn while_a_read_is_in_flight_the_other_scrapes_serve_the_cached_series_at_once() {
    let m = metrics();
    let t0 = Instant::now();
    // a first answer: 123 bytes
    assert_eq!(
        m.storage.refresh(&Fake::new(Ok(plain_reading())), t0).await,
        Refresh::Read
    );
    // the cache time is over: the next scrape reads, and the read takes 600 ms
    let source = Arc::new(slow(full_reading(), Duration::from_millis(600)));
    let reader = {
        let (m, source) = (m.clone(), source.clone());
        tokio::spawn(async move { m.storage.refresh(&*source, t0 + CACHE_TTL).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(source.reads(), 1, "the read has started");
    // eight scrapes arrive meanwhile: none waits for the read, none starts another
    let started = Instant::now();
    for _ in 0..8 {
        assert_eq!(
            m.storage.refresh(&*source, t0 + CACHE_TTL).await,
            Refresh::Stale
        );
    }
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "the scrapes queued behind the read: {:?}",
        started.elapsed()
    );
    assert_eq!(source.reads(), 1, "the in-flight read is shared");
    // what they serve is the previous answer, the new one only after the read is done
    let all = series(&m.encode());
    assert_eq!(
        value_of(&all, "vezha_metrics_database_bytes", ""),
        Some(123.0)
    );
    assert_eq!(reader.await.unwrap(), Refresh::Read);
    let all = series(&m.encode());
    assert_eq!(
        value_of(&all, "vezha_metrics_database_bytes", ""),
        Some(9_000_000.0)
    );
}

#[tokio::test]
async fn a_hung_read_costs_the_scrape_that_carries_it_the_deadline_and_the_others_nothing() {
    let g = Arc::new(StorageGauges::with_settings(
        CACHE_TTL,
        RETRY_AFTER_FAILURE,
        Duration::from_millis(400),
    ));
    let t0 = Instant::now();
    assert_eq!(
        g.refresh(&Fake::new(Ok(plain_reading())), t0).await,
        Refresh::Read
    );
    let reader = {
        let g = g.clone();
        tokio::spawn(async move { g.refresh(&Hanging, t0 + CACHE_TTL).await })
    };
    tokio::time::sleep(Duration::from_millis(40)).await;
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let g = g.clone();
        tasks.push(tokio::spawn(async move {
            g.refresh(&Hanging, t0 + CACHE_TTL).await
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), Refresh::Stale);
    }
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "scrapes waited for the hung read: {:?}",
        started.elapsed()
    );
    // the one that carries the read is cut at the deadline and reports the outage
    assert_eq!(reader.await.unwrap(), Refresh::Failed);
}

#[tokio::test]
async fn a_scrape_cancelled_in_the_middle_of_a_read_does_not_leave_the_gate_held() {
    let g = Arc::new(StorageGauges::with_settings(
        CACHE_TTL,
        RETRY_AFTER_FAILURE,
        Duration::from_secs(30),
    ));
    let t0 = Instant::now();
    // the very first read hangs and its scrape is cancelled (a client that went away)
    let hung = {
        let g = g.clone();
        tokio::spawn(async move { g.refresh(&Hanging, t0).await })
    };
    tokio::time::sleep(Duration::from_millis(40)).await;
    hung.abort();
    let _ = hung.await;
    // the next scrape reads (it does not wait for a gate that nobody holds any more)
    let source = Fake::new(Ok(plain_reading()));
    let outcome = tokio::time::timeout(Duration::from_secs(2), g.refresh(&source, t0)).await;
    assert_eq!(outcome, Ok(Refresh::Read));
    assert_eq!(source.reads(), 1);
}

#[test]
fn the_system_jobs_switch_reads_the_documented_variable_as_a_flag() {
    let none = |_: &str| -> Option<String> { None };
    assert!(!include_system_jobs(&none));
    assert_eq!(
        INCLUDE_SYSTEM_JOBS_VAR,
        "STORAGE_HEALTH_INCLUDE_SYSTEM_JOBS"
    );
    let with = |value: &'static str| {
        move |name: &str| (name == INCLUDE_SYSTEM_JOBS_VAR).then(|| value.to_string())
    };
    for off in ["", "0", "false", "no", "off", "  ", "2"] {
        assert!(!include_system_jobs(&with(off)), "{off:?}");
    }
    for on in ["1", "true", "TRUE", "yes", "on", " ON "] {
        assert!(include_system_jobs(&with(on)), "{on:?}");
    }
    // another variable does not switch it
    assert!(!include_system_jobs(
        &|name| (name == "OTHER").then(|| "1".to_string())
    ));
    // a gauge set built for tests excludes them, the switch can be set
    assert!(!gauges(60, 15).includes_system_jobs());
    assert!(gauges(60, 15).with_system_jobs(true).includes_system_jobs());
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

const NEEDS_DB: &str =
    "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)";

async fn scrape(app: &TestApp, token: &str) -> HttpResponse {
    app.fetch(
        TestRequest::new("GET", "/metrics")
            .client_ip(&next_client_ip())
            .bearer(token),
    )
    .await
}

const RAW_TABLE: &str = "CREATE TABLE metric_samples (
        server_id TEXT NOT NULL, metric_key TEXT NOT NULL,
        metric_value DOUBLE PRECISION NOT NULL,
        recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        labels_json TEXT NOT NULL DEFAULT '');";

/// Plain tables and functions with the names and columns the statements use from TimescaleDB. The
/// sizes come from tables the test fills.
const STAND_IN: &str = "
    CREATE SCHEMA timescaledb_information;
    CREATE SCHEMA _timescaledb_internal;
    CREATE TABLE _timescaledb_internal._materialized_hypertable_2 (x int);
    CREATE TABLE timescaledb_information.jobs (
        job_id integer, proc_name name, scheduled boolean,
        hypertable_schema name, hypertable_name name);
    CREATE TABLE timescaledb_information.job_stats (
        job_id integer, last_successful_finish timestamptz, next_start timestamptz);
    CREATE TABLE timescaledb_information.continuous_aggregates (
        view_name name, hypertable_name name,
        materialization_hypertable_schema name, materialization_hypertable_name name);
    CREATE TABLE timescaledb_information.chunks (
        hypertable_name name, chunk_schema name, chunk_name name,
        is_compressed boolean, range_start timestamptz, range_end timestamptz);
    CREATE TABLE fake_hypertable_sizes (relation text, bytes bigint);
    CREATE TABLE fake_chunk_sizes (chunk_schema name, chunk_name name, total_bytes bigint);
    CREATE FUNCTION hypertable_size(h regclass) RETURNS bigint LANGUAGE sql STABLE AS
        $$ SELECT bytes FROM fake_hypertable_sizes WHERE relation = h::text $$;
    CREATE FUNCTION chunks_detailed_size(h regclass)
        RETURNS TABLE (chunk_schema name, chunk_name name, table_bytes bigint, index_bytes bigint,
                       toast_bytes bigint, total_bytes bigint, node_name name)
        LANGUAGE sql STABLE AS
        $$ SELECT chunk_schema, chunk_name, total_bytes, 0::bigint, 0::bigint, total_bytes, NULL::name
             FROM fake_chunk_sizes $$;
    -- the aggregate and its job
    INSERT INTO timescaledb_information.continuous_aggregates VALUES
        ('metric_samples_1m', 'metric_samples', '_timescaledb_internal', '_materialized_hypertable_2');
    -- jobs: a late compression job, a refresh job of the aggregate that never succeeded and is not late,
    -- an unscheduled one (must be left out), one that will never run again (infinite next_start), a system job
    INSERT INTO timescaledb_information.jobs VALUES
        (1000, 'policy_compression', true, 'public', 'metric_samples'),
        (1001, 'policy_refresh_continuous_aggregate', true, '_timescaledb_internal', '_materialized_hypertable_2'),
        (1002, 'policy_retention', false, 'public', 'metric_samples'),
        (1003, 'policy_retention', true, 'public', 'metric_samples'),
        (1004, 'policy_job_stat_history_retention', true, NULL, NULL);
    INSERT INTO timescaledb_information.job_stats VALUES
        (1000, now() - interval '3 hours', now() - interval '4000 seconds'),
        (1001, NULL, now() + interval '100 seconds'),
        (1002, now() - interval '1 day', now() - interval '1 day'),
        (1003, now() - interval '60 seconds', 'infinity'),
        (1004, now() - interval '10 seconds', now() + interval '1 hour');
    -- chunks of metric_samples: two overdue uncompressed, one compressed and old, one uncompressed and
    -- recent, one uncompressed old chunk of ANOTHER hypertable
    INSERT INTO timescaledb_information.chunks VALUES
        ('metric_samples', '_timescaledb_internal', '_hyper_1_1_chunk', false, now() - interval '5 days 6 hours', now() - interval '5 days'),
        ('metric_samples', '_timescaledb_internal', '_hyper_1_2_chunk', false, now() - interval '3 days 6 hours', now() - interval '3 days'),
        ('metric_samples', '_timescaledb_internal', '_hyper_1_3_chunk', true,  now() - interval '4 days 6 hours', now() - interval '4 days'),
        ('metric_samples', '_timescaledb_internal', '_hyper_1_4_chunk', false, now() - interval '1 day 6 hours', now() - interval '1 day'),
        ('other',          '_timescaledb_internal', '_hyper_9_9_chunk', false, now() - interval '9 days 6 hours', now() - interval '9 days');
    INSERT INTO fake_chunk_sizes VALUES
        ('_timescaledb_internal', '_hyper_1_1_chunk', 1000),
        ('_timescaledb_internal', '_hyper_1_2_chunk', 2000),
        ('_timescaledb_internal', '_hyper_1_3_chunk', 40),
        ('_timescaledb_internal', '_hyper_1_4_chunk', 500),
        ('_timescaledb_internal', '_hyper_9_9_chunk', 90000);
    INSERT INTO fake_hypertable_sizes VALUES
        ('metric_samples', 5000),
        ('_timescaledb_internal._materialized_hypertable_2', 700);";

async fn fresh(setup: &str) -> (TestDb, tokio_postgres::Client) {
    let db = TestDb::create_empty().await.expect("a disposable database");
    let client = connect_postgres(db.url(), "storage-health-setup")
        .await
        .expect("connect");
    client
        .batch_execute(setup)
        .await
        .expect("set up the schema");
    (db, client)
}

fn near(got: Option<f64>, want: f64) -> bool {
    got.is_some_and(|v| (v - want).abs() < 30.0)
}

fn expected_stand_in_reading(got: &StorageReading, with_system_jobs: bool) {
    assert!(got.database_bytes > 0);
    let ts = got.timescale.as_ref().expect("the stand-in has the views");
    // job 1002 is not scheduled: left out; the others in job_id order; 1004 is a system job
    // (`policy_job_stat_history_retention`), read only when the system jobs are asked for
    let ids: Vec<i64> = ts.jobs.iter().map(|j| j.job_id).collect();
    if with_system_jobs {
        assert_eq!(ids, [1000, 1001, 1003, 1004], "{:?}", ts.jobs);
    } else {
        assert_eq!(ids, [1000, 1001, 1003], "{:?}", ts.jobs);
    }
    let compression = &ts.jobs[0];
    assert_eq!(compression.proc_name, "policy_compression");
    assert_eq!(compression.hypertable, "metric_samples");
    assert!(
        near(compression.last_success_age_seconds, 10_800.0),
        "{compression:?}"
    );
    assert!(
        near(compression.overdue_seconds, 4_000.0),
        "{compression:?}"
    );
    // the aggregate's job carries the aggregate's name, never succeeded (no age), is not late (negative)
    let refresh = &ts.jobs[1];
    assert_eq!(refresh.hypertable, "metric_samples_1m");
    assert_eq!(refresh.last_success_age_seconds, None);
    assert!(
        refresh.overdue_seconds.is_some_and(|v| v < 0.0),
        "{refresh:?}"
    );
    // an infinite next_start is no lateness at all
    let never = &ts.jobs[2];
    assert!(near(never.last_success_age_seconds, 60.0));
    assert_eq!(never.overdue_seconds, None);
    // a job without a hypertable has the empty name
    if with_system_jobs {
        assert_eq!(ts.jobs[3].hypertable, "");
        assert_eq!(ts.jobs[3].proc_name, "policy_job_stat_history_retention");
    }
    assert_eq!((ts.overdue_chunks, ts.overdue_chunk_bytes), (2, 3_000));
    assert_eq!(
        ts.hypertable_bytes,
        [
            ("metric_samples".to_string(), 5_000),
            ("metric_samples_1m".to_string(), 700)
        ]
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn on_a_plain_postgres_without_timescaledb_only_the_database_size_is_read() {
    let _ = NEEDS_DB;
    let (_db, client) = fresh(RAW_TABLE).await;
    let got = read_storage(&client, STATEMENT_TIMEOUT_MS)
        .await
        .expect("an answer, not an error");
    assert!(got.database_bytes > 0);
    assert_eq!(
        got.timescale, None,
        "no extension: absent, not zero and not an error"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_statements_read_the_standin_views_as_documented() {
    let (_db, client) = fresh(&format!("{RAW_TABLE}{STAND_IN}")).await;
    let got = read_storage(&client, STATEMENT_TIMEOUT_MS)
        .await
        .expect("a reading");
    expected_stand_in_reading(&got, false);
}

/// `STORAGE_HEALTH_INCLUDE_SYSTEM_JOBS=1` reads the system job of the stand-in (1004) as well; the
/// default statements leave it out, and nothing else changes.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn with_the_system_jobs_switch_the_system_job_is_read_and_by_default_it_is_not() {
    let (_db, client) = fresh(&format!("{RAW_TABLE}{STAND_IN}")).await;
    let with = read_with(&client, STATEMENT_TIMEOUT_MS, &Statements::WITH_SYSTEM_JOBS)
        .await
        .expect("a reading");
    expected_stand_in_reading(&with, true);
    let without = read_storage(&client, STATEMENT_TIMEOUT_MS)
        .await
        .expect("a reading");
    expected_stand_in_reading(&without, false);
    // the same jobs, the system one apart (the ages differ between two reads: `now()` moves)
    let who = |r: &StorageReading| -> Vec<(i64, String, String)> {
        let jobs = &r.timescale.as_ref().expect("views").jobs;
        jobs.iter()
            .map(|j| (j.job_id, j.proc_name.clone(), j.hypertable.clone()))
            .collect()
    };
    assert_eq!(who(&with)[..3], who(&without)[..]);
    assert_eq!(who(&with).len(), 4);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_standin_assertions_catch_a_changed_statement() {
    // the planted failures: each change of a statement must make the reading differ from the expected one
    let (_db, client) = fresh(&format!("{RAW_TABLE}{STAND_IN}")).await;
    let expected = read_storage(&client, STATEMENT_TIMEOUT_MS)
        .await
        .expect("a reading");
    expected_stand_in_reading(&expected, false);

    let cases: [(&str, &str, &str); 6] = [
        ("jobs", "WHERE j.scheduled", "WHERE true"),
        (
            "jobs",
            "AND j.proc_name NOT IN ('policy_telemetry', 'policy_job_stat_history_retention')",
            "",
        ),
        ("chunks", "NOT c.is_compressed", "c.is_compressed"),
        ("chunks", "INTERVAL '2 days'", "INTERVAL '4 days'"),
        ("chunks", "c.hypertable_name = 'metric_samples'", "true"),
        (
            "jobs",
            "COALESCE(ca.view_name, j.hypertable_name, '')",
            "COALESCE(j.hypertable_name, '')",
        ),
    ];
    for (which, from, to) in cases {
        let mutated = |sql: &str| sql.replace(from, to);
        assert!(
            (which == "jobs" && JOBS_SQL.contains(from))
                || (which == "chunks" && OVERDUE_CHUNKS_SQL.contains(from)),
            "{from} is not in the {which} statement"
        );
        let (jobs, chunks) = (mutated(JOBS_SQL), mutated(OVERDUE_CHUNKS_SQL));
        let changed = read_with(
            &client,
            STATEMENT_TIMEOUT_MS,
            &Statements {
                probe: PROBE_SQL,
                jobs: &jobs,
                overdue_chunks: &chunks,
                hypertable_sizes: HYPERTABLE_SIZES_SQL,
            },
        )
        .await
        .expect("a reading");
        assert_ne!(
            changed.timescale, expected.timescale,
            "mutation `{from}` -> `{to}` was not noticed"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_database_with_the_views_but_not_the_functions_degrades_to_absent() {
    let (_db, client) = fresh(&format!("{RAW_TABLE}{STAND_IN}")).await;
    client
        .batch_execute("DROP FUNCTION chunks_detailed_size(regclass)")
        .await
        .unwrap();
    let got = read_storage(&client, STATEMENT_TIMEOUT_MS)
        .await
        .expect("an answer, not an error");
    assert_eq!(got.timescale, None);
    // and without the table the probe says absent too (no error from hypertable_size)
    client
        .batch_execute("DROP TABLE metric_samples; CREATE FUNCTION chunks_detailed_size(h regclass) RETURNS TABLE (chunk_schema name, chunk_name name, table_bytes bigint, index_bytes bigint, toast_bytes bigint, total_bytes bigint, node_name name) LANGUAGE sql AS $$ SELECT NULL::name, NULL::name, 0::bigint, 0::bigint, 0::bigint, 0::bigint, NULL::name WHERE false $$")
        .await
        .unwrap();
    let got = read_storage(&client, STATEMENT_TIMEOUT_MS)
        .await
        .expect("an answer, not an error");
    assert_eq!(got.timescale, None);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_statement_over_its_bound_is_cut_by_the_database_and_the_bound_does_not_leak() {
    let (_db, client) = fresh("SELECT 1").await;
    let started = Instant::now();
    let err = bounded_rows(&client, 150, "SELECT pg_sleep(5)")
        .await
        .expect_err("the sleep is cut");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(err.0.contains("statement timeout"), "{err:?}");
    // the connection is usable and its own statement_timeout is untouched (SET LOCAL ended with the batch)
    let rows = bounded_rows(&client, 150, "SHOW statement_timeout")
        .await
        .expect("usable");
    assert_eq!(
        rows[0].get(0),
        Some("150ms"),
        "inside the batch the bound applies"
    );
    let plain = client.simple_query("SHOW statement_timeout").await.unwrap();
    let outside = plain
        .iter()
        .find_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(r) => r.get(0).map(str::to_string),
            _ => None,
        })
        .expect("a row");
    assert_eq!(outside, "0", "the bound ended with its batch");
    // a bound that is long enough lets the statement through
    let rows = bounded_rows(&client, 2_000, "SELECT 7").await.unwrap();
    assert_eq!(rows[0].get(0), Some("7"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_scrape_route_serves_the_series_of_a_plain_postgres_and_of_the_standin() {
    // plain Postgres: the size, storage_up 1, nothing of TimescaleDB
    let (db, _client) = fresh(RAW_TABLE).await;
    let app = TestApp::builder()
        .database(
            crate::pg_test_harness::TestDb::create()
                .await
                .expect("create the business database"),
        )
        .metrics_database(db)
        .build()
        .await;
    let token = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());
    let response = scrape(&app, &token).await;
    assert_eq!(response.status, StatusCode::OK);
    let all = series(&response.text());
    assert_eq!(value_of(&all, "vezha_metrics_storage_up", ""), Some(1.0));
    assert!(value_of(&all, "vezha_metrics_database_bytes", "").is_some_and(|v| v > 0.0));
    assert_eq!(
        names(&all),
        ["vezha_metrics_storage_up", "vezha_metrics_database_bytes"],
        "{all:?}"
    );

    // the stand-in: the full documented set through the route
    let (db, client) = fresh(&format!("{RAW_TABLE}{STAND_IN}")).await;
    let app = TestApp::builder()
        .database(
            crate::pg_test_harness::TestDb::create()
                .await
                .expect("create the business database"),
        )
        .metrics_database(db)
        .build()
        .await;
    let token = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());
    let response = scrape(&app, &token).await;
    let all = series(&response.text());
    assert_eq!(
        value_of(&all, "vezha_metrics_uncompressed_chunks_overdue", ""),
        Some(2.0)
    );
    assert_eq!(
        value_of(&all, "vezha_metrics_uncompressed_overdue_bytes", ""),
        Some(3_000.0)
    );
    assert_eq!(
        value_of(
            &all,
            "vezha_metrics_hypertable_bytes",
            "name=\"metric_samples_1m\""
        ),
        Some(700.0)
    );
    let late = all
        .iter()
        .find(|(n, l, _)| {
            n == "vezha_metrics_job_overdue_seconds" && l.starts_with("job_id=\"1000\"")
        })
        .expect("the late compression job");
    assert!((late.2 - 4_000.0).abs() < 60.0, "{late:?}");
    // the system job of the stand-in (1004) is not served unless asked for
    assert!(
        !all.iter().any(|(_, l, _)| l.contains("job_id=\"1004\"")),
        "{all:?}"
    );
    // a second scrape inside the cache time serves the same numbers (and does not read again): the
    // stand-in changes under it and the exposition does not
    client
        .batch_execute("DELETE FROM timescaledb_information.chunks")
        .await
        .unwrap();
    let again = series(&scrape(&app, &token).await.text());
    assert_eq!(
        value_of(&again, "vezha_metrics_uncompressed_chunks_overdue", ""),
        Some(2.0)
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_broken_view_makes_the_scrape_report_down_and_serve_nothing_stale() {
    // the views exist but job_stats lost the column the statement needs: a failing read, not an absence
    let (db, client) = fresh(&format!("{RAW_TABLE}{STAND_IN}")).await;
    client
        .batch_execute("ALTER TABLE timescaledb_information.job_stats DROP COLUMN next_start")
        .await
        .unwrap();
    let app = TestApp::builder()
        .database(
            crate::pg_test_harness::TestDb::create()
                .await
                .expect("create the business database"),
        )
        .metrics_database(db)
        .build()
        .await;
    let token = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());
    let response = scrape(&app, &token).await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "a failing read never fails the scrape"
    );
    let all = series(&response.text());
    assert_eq!(names(&all), ["vezha_metrics_storage_up"], "{all:?}");
    assert_eq!(value_of(&all, "vezha_metrics_storage_up", ""), Some(0.0));
}

// QA of VEZHA-2 (run8-v2-qa): the reviewer's tests, a child module that uses the helpers above
#[path = "storage_health_qa_tests.rs"]
mod qa;
