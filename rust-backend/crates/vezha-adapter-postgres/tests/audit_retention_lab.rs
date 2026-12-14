//! VEZHA-29 S-RAW-13: the LAB of the retention batch on a production-sized audit table (the acceptance of the raw-SQL removal, D9: no plan
//! regression, p95 not worse, the duration and the locks of a batch on a table of 1.2 million rows must not regress). It runs the OLD
//! statement (the CTE `WITH doomed AS (.. FOR UPDATE SKIP LOCKED) DELETE .. USING doomed`, kept below as test code) and the typed
//! batch of the store (`PgAuditRetention`, two statements in one transaction) on the SAME table in turns, batch after batch, and records the
//! time of each batch, then does the same while eight writers insert audit rows through `PgAuditLog` (the hot path), to see whether the
//! batch delays the insert and whether the insert delays the batch.
//!
//! Asserts only what is a fact (every batch deleted its rows, no writer failed); the numbers go to stderr
//! (`audit_retention_lab: ...`) and into `rust-backend/TESTING.md` (`## VEZHA-29 S-RAW-13`). Sized by `SRAW13_ROWS` and `SRAW13_BATCHES`: the
//! defaults (60,000 rows, 20 batches per statement) make it a quick check inside the database tier; the lab of the section runs it with
//! `SRAW13_ROWS=1200000 SRAW13_BATCHES=60`. Database tier (`#[ignore]`d).
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::audit_db::{RealRetentionFixture, SwitchableRetention};
use common::favorites_db::FavoritesDb;
use diesel::sql_types::{BigInt, Integer};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::PgAuditLog;
use vezha_application::audit_log::{AuditEntry, AuditLog};
use vezha_application::audit_retention::{AuditRetention, RowClass};
use vezha_application::testing::contract_bounds;

const OLD_BATCH: &str = "WITH doomed AS ( \
  SELECT id FROM audit_log \
  WHERE created_at < NOW() - make_interval(days => $1::INT) \
    AND left(action, 3) <> 'Mcp' \
  ORDER BY created_at \
  LIMIT $2 \
  FOR UPDATE SKIP LOCKED \
) \
DELETE FROM audit_log a USING doomed d WHERE a.id = d.id";

fn env_number(name: &str, default: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at.min(sorted.len() - 1)].as_secs_f64() * 1000.0
}

fn report(label: &str, mut taken: Vec<Duration>) {
    taken.sort();
    eprintln!(
        "audit_retention_lab: {label}: n={} p50_ms={:.2} p95_ms={:.2} p99_ms={:.2} max_ms={:.2}",
        taken.len(),
        percentile(&taken, 0.50),
        percentile(&taken, 0.95),
        percentile(&taken, 0.99),
        percentile(&taken, 1.0),
    );
}

/// Eight writers insert through the port until `stop`; the time of each insert.
fn writers(
    port: Arc<PgAuditLog>,
    cluster: Uuid,
    actor: Uuid,
    stop: Arc<AtomicBool>,
) -> Vec<tokio::task::JoinHandle<Vec<Duration>>> {
    (0..8)
        .map(|_| {
            let (port, stop) = (port.clone(), stop.clone());
            tokio::spawn(async move {
                let mut taken = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    let at = Instant::now();
                    port.append(&AuditEntry {
                        cluster_id: cluster,
                        actor_id: actor,
                        action: "SrawLab".to_string(),
                        resource_type: "Server".to_string(),
                        resource_id: None,
                        metadata_json: Some(r#"{"k":1}"#.to_string()),
                        ip: None,
                    })
                    .await
                    .expect("a writer");
                    taken.push(at.elapsed());
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                taken
            })
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn lab_the_retention_batch_old_statement_versus_the_typed_batch() {
    let _ = NEEDS_DATABASE;
    let rows = env_number("SRAW13_ROWS", 60_000);
    let batches = env_number("SRAW13_BATCHES", 20);
    let db = FavoritesDb::create().await;
    let (store, unreachable) = SwitchableRetention::new(db.url());
    let fixture = RealRetentionFixture::connect(db.url(), unreachable).await;
    let mut conn: AsyncPgConnection = db.connection().await;
    // a table like production: the rows of many clusters, 20 % `Mcp`, ages from 0 to 500 days, so about 92 % of the ordinary rows are due at 30 days
    let (cluster_id, owner_id) = fixture.cluster_and_owner();
    conn.batch_execute(&format!(
        "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
         SELECT gen_random_uuid(), '{cluster_id}', \
                CASE WHEN g % 5 = 0 THEN 'McpToken' ELSE 'User' END, '{owner_id}', \
                CASE WHEN g % 5 = 0 THEN 'McpCall' WHEN g % 3 = 0 THEN 'TerminalCommand' ELSE 'ServiceRestart' END, 'Server', \
                '{{\"command\":\"ls -la\"}}'::jsonb, '10.0.0.1', now() - make_interval(secs => (g::numeric / {rows}) * 500 * 86400) \
         FROM generate_series(1, {rows}) g"
    ))
    .await
    .expect("the table");
    conn.batch_execute("ANALYZE audit_log")
        .await
        .expect("analyze");
    let (cluster, actor) = fixture.cluster_and_owner();
    let port = Arc::new(PgAuditLog::new(db.pool(4)));
    let mut run = store.open_run(contract_bounds()).await.expect("open");

    // phase 1: batches alone, in turns (old, typed, old, typed ..): the table shrinks the same way under both
    let mut old = Vec::new();
    let mut typed = Vec::new();
    for _ in 0..batches {
        let at = Instant::now();
        let n = diesel::sql_query(OLD_BATCH)
            .bind::<Integer, _>(30)
            .bind::<BigInt, _>(500_i64)
            .execute(&mut conn)
            .await
            .expect("the old batch");
        old.push(at.elapsed());
        assert_eq!(n, 500, "the old batch took a full batch");
        let at = Instant::now();
        let n = run
            .delete_batch(RowClass::Ordinary, 30, 500)
            .await
            .expect("the typed batch");
        typed.push(at.elapsed());
        assert_eq!(n, 500, "the typed batch took a full batch");
    }
    report("batches alone, old statement", old);
    report("batches alone, typed batch", typed);

    // phase 2: the same with eight writers inserting through the port, then the writers' own latency alone for the baseline
    let stop = Arc::new(AtomicBool::new(false));
    let baseline = writers(port.clone(), cluster, actor, stop.clone());
    tokio::time::sleep(Duration::from_secs(5)).await;
    stop.store(true, Ordering::Relaxed);
    let mut quiet = Vec::new();
    for task in baseline {
        quiet.extend(task.await.expect("a writer"));
    }
    report("inserts while no batch runs", quiet);
    for (label, typed_phase) in [("old statement", false), ("typed batch", true)] {
        let stop = Arc::new(AtomicBool::new(false));
        let inserts = writers(port.clone(), cluster, actor, stop.clone());
        let mut batch_times = Vec::new();
        for _ in 0..batches {
            let at = Instant::now();
            let n = if typed_phase {
                run.delete_batch(RowClass::Ordinary, 30, 500)
                    .await
                    .expect("the typed batch")
            } else {
                diesel::sql_query(OLD_BATCH)
                    .bind::<Integer, _>(30)
                    .bind::<BigInt, _>(500_i64)
                    .execute(&mut conn)
                    .await
                    .expect("the old batch") as u64
            };
            batch_times.push(at.elapsed());
            assert_eq!(n, 500);
        }
        stop.store(true, Ordering::Relaxed);
        let mut seen = Vec::new();
        for task in inserts {
            seen.extend(task.await.expect("a writer"));
        }
        report(
            &format!("batches beside eight writers, {label}"),
            batch_times,
        );
        report(&format!("inserts beside {label} batches"), seen);
    }
}
