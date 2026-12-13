//! VEZHA-29 S-RAW-13: the latency of the HOT audit insert (`write_audit_log`: every remote action, every OTP mint, every typed line of a
//! terminal session passes it), measured on the tree before the move and on the tree after it with the SAME file (the one place they
//! differ is the SHIM below: how a writer is made). It asserts NOTHING about time (no wall-clock threshold): it writes the numbers to the
//! log (`qa_sraw13_insert_latency: ...`) and the lab (`rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-13`) compares the two trees (the plan of the
//! raw-SQL removal, D9: no plan regression and p95 within +10 %, at realistic concurrency on a 4-CPU container).
//!
//! `SRAW13_WRITERS` (default 32) tasks write `SRAW13_PER_WRITER` (default 300) rows each, as fast as they can; each call is timed from
//! the moment it is made (a writer that waits for a connection is waiting INSIDE the measured call, which is what a request feels).
//! The rows are real rows of a cluster of the test's own database, one fixed action. Database tier (`#[ignore]`d).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::connect_postgres;
use crate::pg_test_harness::TestDb;

type Fut = Pin<Box<dyn Future<Output = ()> + Send>>;
type Writer = Arc<dyn Fn(Uuid, Uuid) -> Fut + Send + Sync>;

// SHIM: the ONLY lines of this file that differ between the tree before the move and the tree after it. Here: the in-tree pool of business-api
// (the pool `write_audit_log_on_pool` took, 10 connections in production) and the function that wrote the row.
async fn make_writer(url: &str) -> (Writer, String) {
    // (a test process builds `PgPool::new` with 4 connections; business-api has 10 in production: the pool is built with the size asked)
    let pool = crate::PgPool::with_config(
        url,
        "sraw13-measure",
        crate::pg_pool::PoolConfig::new(env_number("SRAW13_POOL", 10)),
    )
    .await
    .expect("the in-tree pool");
    let size = pool.stats().max_size;
    let writer: Writer = Arc::new(move |cluster, actor| {
        let pool = pool.clone();
        Box::pin(async move {
            crate::write_audit_log_on_pool(
                &pool,
                cluster,
                actor,
                "SrawMeasure",
                "Server",
                Some(actor),
                Some(r#"{"service":"nginx.service"}"#),
                Some("203.0.113.7"),
            )
            .await;
        })
    });
    (writer, format!("in-tree pool of {size}"))
}

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at.min(sorted.len() - 1)]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw13_insert_latency() {
    let db = TestDb::create().await.expect("a test database");
    let probe = connect_postgres(db.url(), "sraw13-measure-probe")
        .await
        .expect("connect");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@measure.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .expect("seed");
    let (writer, label) = make_writer(db.url()).await;
    let writers = env_number("SRAW13_WRITERS", 32);
    let per_writer = env_number("SRAW13_PER_WRITER", 300);
    // warm up: every connection of the pool exists before the clock starts
    let mut warm = Vec::new();
    for _ in 0..writers.min(16) {
        let writer = writer.clone();
        warm.push(tokio::spawn(async move {
            for _ in 0..5 {
                writer(cluster, owner).await;
            }
        }));
    }
    for task in warm {
        task.await.expect("warm-up");
    }
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..writers {
        let writer = writer.clone();
        tasks.push(tokio::spawn(async move {
            let mut taken = Vec::with_capacity(per_writer);
            for _ in 0..per_writer {
                let at = Instant::now();
                writer(cluster, owner).await;
                taken.push(at.elapsed());
            }
            taken
        }));
    }
    let mut all = Vec::new();
    for task in tasks {
        all.extend(task.await.expect("a writer"));
    }
    let elapsed = started.elapsed();
    all.sort();
    let rows: i64 = probe
        .query_one(
            "SELECT count(*) FROM audit_log WHERE action = 'SrawMeasure'",
            &[],
        )
        .await
        .expect("count")
        .get(0);
    // every call wrote its row exactly once (the warm-up included): the measurement is of a pipeline that loses nothing
    assert_eq!(
        usize::try_from(rows).unwrap(),
        writers * per_writer + writers.min(16) * 5,
        "a row was lost or duplicated"
    );
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    eprintln!(
        "qa_sraw13_insert_latency: path=[{label}] writers={writers} calls={} elapsed_s={:.2} throughput_per_s={:.0} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3} max_ms={:.3}",
        all.len(),
        elapsed.as_secs_f64(),
        all.len() as f64 / elapsed.as_secs_f64(),
        ms(percentile(&all, 0.50)),
        ms(percentile(&all, 0.95)),
        ms(percentile(&all, 0.99)),
        ms(*all.last().expect("a call")),
    );
}
