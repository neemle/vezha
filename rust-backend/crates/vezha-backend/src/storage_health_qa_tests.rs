//! QA of VEZHA-2 S1 (run8-v2-qa): added by the independent reviewer, a child module of
//! `storage_health_tests` (it uses that module's fakes and helpers).
//!
//! Plain tier: the single-flight gate under a hung read, label hygiene, the parse of the values the
//! real TimescaleDB answers. Database tier: the statements are read-only (a read-only session runs
//! them, and a statement that writes is refused), and the `statement_timeout` of one read never
//! reaches a statement another task pipelines on the same connection.

use super::*;

/// Eight scrapes queue behind a read that never answers: every one returns after ONE deadline (the
/// first fails, the queued ones take its failure from the cache), not after eight of them. A scrape
/// of `/metrics` is therefore delayed by at most the deadline (5 s in production, since the QA-fix
/// batch; it was 8 s) plus the pool wait. This is the first-ever read: there is no answer to serve yet,
/// so the queued scrapes wait for it (after the first answer they get `Refresh::Stale` at once).
#[tokio::test]
async fn qa_scrapes_queued_behind_a_hung_read_wait_for_one_deadline_not_one_each() {
    let g = Arc::new(StorageGauges::with_settings(
        CACHE_TTL,
        RETRY_AFTER_FAILURE,
        Duration::from_millis(300),
    ));
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let g = g.clone();
        tasks.push(tokio::spawn(async move {
            g.refresh(&Hanging, Instant::now()).await
        }));
    }
    let mut outcomes = Vec::new();
    for task in tasks {
        outcomes.push(task.await.unwrap());
    }
    assert!(
        started.elapsed() < Duration::from_millis(1_800),
        "serialised deadlines: {:?}",
        started.elapsed()
    );
    assert_eq!(
        outcomes.iter().filter(|o| **o == Refresh::Failed).count(),
        1
    );
    assert_eq!(
        outcomes.iter().filter(|o| **o == Refresh::Cached).count(),
        7
    );
}

/// The series are REPLACED by every read: job ids that disappeared (a policy removed and added again
/// gets a new id) leave no series behind, so the label sets are bounded by the jobs that exist now.
#[tokio::test]
async fn qa_series_of_vanished_jobs_and_hypertables_do_not_accumulate() {
    let m = metrics();
    let t0 = Instant::now();
    let many = |from: i64, to: i64| StorageReading {
        database_bytes: 1,
        timescale: Some(TimescaleReading {
            jobs: (from..to)
                .map(|id| {
                    job(
                        id,
                        "policy_compression",
                        "metric_samples",
                        Some(1.0),
                        Some(2.0),
                    )
                })
                .collect(),
            overdue_chunks: 0,
            overdue_chunk_bytes: 0,
            hypertable_bytes: vec![(format!("t{from}"), 5)],
        }),
    };
    let source = Fake::new(Ok(many(0, 40)));
    m.storage.refresh(&source, t0).await;
    // 40 jobs x 2 families, plus storage_up, database_bytes, the two chunk gauges and one hypertable
    assert_eq!(series(&m.encode()).len(), 40 * 2 + 5);
    source.answer(Ok(many(100, 103)));
    m.storage.refresh(&source, t0 + CACHE_TTL).await;
    let all = series(&m.encode());
    assert_eq!(all.len(), 3 * 2 + 5, "{all:?}");
    assert!(all.iter().all(|(_, l, _)| !l.contains("job_id=\"1\"")));
    assert!(
        all.iter()
            .any(|(n, l, _)| n == "vezha_metrics_hypertable_bytes" && l == "name=\"t100\"")
    );
    assert!(!all.iter().any(|(_, l, _)| l == "name=\"t0\""));
}

/// FIXED DEFECT (it was pinned by the QA as `qa_pinned_defect_hostile_label_values_are_written_unescaped`;
/// low: the values come from the TimescaleDB catalog, i.e. from an administrator).
/// `prometheus-client` 0.23 writes a label value as it is: a quote or a newline in a job's `proc_name`
/// or in a hypertable name broke the exposition line, and a scraper then rejected the WHOLE scrape,
/// every other metric of the API with it. `storage_health::apply` now sanitises such values
/// (`label_value`), so the same input gives only well-formed lines.
#[tokio::test]
async fn qa_hostile_label_values_no_longer_break_a_line_of_the_exposition() {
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
            hypertable_bytes: vec![("a\"b\nc".into(), 1)],
        }),
    };
    m.storage
        .refresh(&Fake::new(Ok(reading)), Instant::now())
        .await;
    let body = m.encode();
    let own: Vec<&str> = body
        .lines()
        .filter(|l| l.starts_with("vezha_metrics_"))
        .collect();
    assert!(
        !body.contains("proc_name=\"we\"ird\\name"),
        "the quote is written raw (the old defect): {body}"
    );
    let broken = own.iter().any(|line| {
        !line
            .rsplit_once(' ')
            .is_some_and(|(_, v)| v.parse::<f64>().is_ok())
    });
    assert!(!broken, "a broken line in the exposition: {own:?}");
    // the series are all there (a value is changed, no series is dropped), and the newline is gone
    assert_eq!(own.len(), 2 + 2 + 2 + 1, "{own:?}");
    assert!(
        body.contains("proc_name=\"we_ird_name_second line\""),
        "{body}"
    );
    assert!(body.contains("hypertable=\"t_x\""), "{body}");
    assert!(body.contains("name=\"a_b_c\""), "{body}");
}

/// What the real TimescaleDB 2.32 answers for the age of a job that never ran is `Infinity` (its
/// `last_successful_finish` is `-infinity`): the parse must give "no value", never a failed read.
#[test]
fn qa_postgres_spellings_of_non_finite_floats_parse_and_are_not_values() {
    for text in ["Infinity", "-Infinity", "NaN"] {
        let parsed = text.parse::<f64>().expect("Rust parses Postgres' spelling");
        assert!(!parsed.is_finite(), "{text}");
    }
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

/// The statements only READ: a session that is read-only runs the whole read (a write in any of them
/// would be refused by the server and make the read fail). The planted failure: a statement that
/// writes is refused in that session, so the check has teeth.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_whole_read_runs_in_a_read_only_session_and_a_writing_statement_would_not() {
    let (_db, client) = fresh(&format!("{RAW_TABLE}{STAND_IN}")).await;
    client
        .batch_execute("SET default_transaction_read_only = on")
        .await
        .unwrap();
    let got = read_storage(&client, STATEMENT_TIMEOUT_MS)
        .await
        .expect("a read-only session runs every statement of the read");
    expected_stand_in_reading(&got, false);
    // the planted failure
    let writing = "WITH w AS (INSERT INTO fake_hypertable_sizes VALUES ('x', 1) RETURNING 1) \
                   SELECT 'metric_samples'::text, 1::bigint FROM w";
    let err = bounded_rows(&client, 2_000, writing)
        .await
        .expect_err("a write is refused in a read-only session");
    assert!(err.0.contains("read-only"), "{err:?}");
    let sizes = Statements {
        hypertable_sizes: writing,
        ..Statements::PRODUCTION
    };
    assert!(read_with(&client, 2_000, &sizes).await.is_err());
}

/// The bound of one read never reaches a statement another task sends on the same connection (the
/// metrics pool has ONE connection, shared): while a bounded batch runs, other tasks pipeline
/// `SHOW statement_timeout` on it, a hundred times; every one of them sees the default.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_bound_does_not_reach_statements_pipelined_on_the_same_connection() {
    let (_db, client) = fresh("SELECT 1").await;
    let client = Arc::new(client);
    let mut seen = Vec::new();
    let reader = {
        let client = client.clone();
        tokio::spawn(async move {
            let mut seen = Vec::new();
            for _ in 0..100 {
                let row = client
                    .query_one("SHOW statement_timeout", &[])
                    .await
                    .expect("a pipelined statement");
                seen.push(row.get::<_, String>(0));
            }
            seen
        })
    };
    for _ in 0..40 {
        let rows = bounded_rows(&client, 150, "SELECT pg_sleep(0.005)::text")
            .await
            .expect("a short bounded statement");
        assert_eq!(rows.len(), 1);
        // and one that is cut: the abort of its implicit transaction must not leave the bound behind
        let cut = bounded_rows(&client, 20, "SELECT pg_sleep(1)").await;
        assert!(cut.is_err());
    }
    seen.extend(reader.await.unwrap());
    assert_eq!(seen.len(), 100);
    assert!(
        seen.iter().all(|s| s == "0"),
        "a pipelined statement saw the bound of the read: {seen:?}"
    );
    let after = client
        .query_one("SHOW statement_timeout", &[])
        .await
        .unwrap();
    assert_eq!(after.get::<_, String>(0), "0");
    // a statement of the shared connection that runs longer than the bound of a read is not cut
    let long = client.query_one("SELECT pg_sleep(0.4)::text", &[]).await;
    assert!(long.is_ok());
}

/// A read the pool's caller gives up on (the deadline drops the future in the middle of the batch)
/// leaves the shared connection usable and without the bound.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_read_dropped_mid_statement_leaves_the_connection_usable_and_unbounded() {
    let (_db, client) = fresh("SELECT 1").await;
    for _ in 0..5 {
        let dropped = tokio::time::timeout(
            Duration::from_millis(60),
            bounded_rows(&client, 2_000, "SELECT pg_sleep(1.5)"),
        )
        .await;
        assert!(dropped.is_err(), "the read was not cut by the outer bound");
        let row = client
            .query_one("SHOW statement_timeout", &[])
            .await
            .expect("the connection answers after a dropped read");
        assert_eq!(row.get::<_, String>(0), "0");
    }
}
