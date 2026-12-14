//! VEZHA-29 S-RAW-13 QA: WHERE does the +68 % at p95 (32 writers, pool of 10) of the hot audit insert come from? Four paths run in ONE
//! process against ONE server, alternating, round after round, so a loaded host hits them alike (the dev's table compared runs made
//! minutes apart on a host at load average 15 to 20).
//!
//! Path A, `raw-old`: the OLD statement on a `tokio_postgres::Client` of a small pool (LIFO semaphore pool, as the in-tree pool is), the SQL
//! text sent through `client.execute(&str, ..)`: the driver prepares it on EVERY call (Parse+Describe, one round trip) and then executes it
//! (a second one). This is the old code's exact call.
//!
//! Path B, `raw-cached`: the same statement, prepared once per connection: ONE round trip per insert (what a statement cache would give the
//! old path).
//!
//! Path C, `port`: the new path, `PgAuditLog::append` over a `PgPool` of the adapter (deadpool, `Verified` recycle, the instrumentation,
//! diesel-async, the statement cache), built as the favourites pool is built.
//!
//! Path D, `raw+verify`: B plus a `SELECT 1` before every insert on the same connection: the round trips of C (the `Verified` recycle) with
//! none of its machinery.
//!
//! Nothing here asserts time. `SRAW13_WRITERS` (default 32), `SRAW13_PER_WRITER` (default 200), `SRAW13_POOL` (default 10), `QA13_ROUNDS`
//! (default 5), `QA13_PAUSE_MS` (default 0: a closed loop). Database tier (`#[ignore]`d).

use std::sync::Arc;
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::connect_postgres;
use crate::pg_test_harness::TestDb;

const OLD_INSERT: &str = "INSERT INTO audit_log \
     (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
     VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, CASE WHEN $6::TEXT IS NOT NULL THEN $6::TEXT::JSONB ELSE NULL END, $7)";

static COUNTED_FAILURES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Path {
    RawOld,
    RawCached,
    Port,
    RawVerify,
}

impl Path {
    fn name(self) -> &'static str {
        match self {
            Path::RawOld => "A raw-old (prepare+execute per call)",
            Path::RawCached => "B raw-cached (1 round trip)",
            Path::Port => "C port (PgAuditLog over the adapter pool)",
            Path::RawVerify => "D raw+SELECT 1 (2 round trips)",
        }
    }
}

/// A LIFO pool of prepared raw clients: a semaphore for the places, a stack for the idle connections.
struct RawPool {
    idle: std::sync::Mutex<
        Vec<(
            tokio_postgres::Client,
            tokio_postgres::Statement,
            tokio_postgres::Statement,
        )>,
    >,
    permits: tokio::sync::Semaphore,
}

impl RawPool {
    async fn build(url: &str, size: usize) -> Arc<Self> {
        let mut idle = Vec::new();
        for _ in 0..size {
            let client = connect_postgres(url, "qa13-lat").await.expect("connect");
            let insert = client.prepare(OLD_INSERT).await.expect("prepare");
            let ping = client.prepare("SELECT 1").await.expect("prepare");
            idle.push((client, insert, ping));
        }
        Arc::new(Self {
            idle: std::sync::Mutex::new(idle),
            permits: tokio::sync::Semaphore::new(size),
        })
    }
}

async fn raw_call(pool: &RawPool, path: Path, cluster: Uuid, actor: Uuid) {
    let permit = pool.permits.acquire().await.expect("a place");
    let (client, insert, ping) = pool.idle.lock().unwrap().pop().expect("an idle connection");
    let meta: Option<String> = Some(r#"{"service":"nginx.service"}"#.to_string());
    let ip: Option<String> = Some("203.0.113.7".to_string());
    let (action, resource) = ("SrawMeasure".to_string(), "Server".to_string());
    let params: [&(dyn tokio_postgres::types::ToSql + Sync); 7] = [
        &cluster,
        &actor,
        &action,
        &resource,
        &Some(actor),
        &meta,
        &ip,
    ];
    match path {
        Path::RawOld => {
            client.execute(OLD_INSERT, &params).await.expect("insert");
        }
        Path::RawCached => {
            client.execute(&insert, &params).await.expect("insert");
        }
        Path::RawVerify => {
            client.execute(&ping, &[]).await.expect("ping");
            client.execute(&insert, &params).await.expect("insert");
        }
        Path::Port => unreachable!(),
    }
    pool.idle.lock().unwrap().push((client, insert, ping));
    drop(permit);
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at.min(sorted.len() - 1)].as_secs_f64() * 1000.0
}

struct Round {
    p50: f64,
    p95: f64,
    p99: f64,
    thr: f64,
}

async fn run_round(
    path: Path,
    writers: usize,
    per: usize,
    raw: &Arc<RawPool>,
    port: &Arc<dyn vezha_application::AuditLog>,
    cluster: Uuid,
    actor: Uuid,
) -> Round {
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..writers {
        let (raw, port) = (raw.clone(), port.clone());
        tasks.push(tokio::spawn(async move {
            let mut taken = Vec::with_capacity(per);
            for _ in 0..per {
                let at = Instant::now();
                if path == Path::Port {
                    port.append(&vezha_application::audit_log::AuditEntry {
                        cluster_id: cluster,
                        actor_id: actor,
                        action: "SrawMeasure".to_string(),
                        resource_type: "Server".to_string(),
                        resource_id: Some(actor),
                        metadata_json: Some(r#"{"service":"nginx.service"}"#.to_string()),
                        ip: Some("203.0.113.7".to_string()),
                    })
                    .await
                    // a call that cannot get a connection within the pool's bound is a COUNTED failure (fail-open), not an abort: it
                    // happens at 2 connections under the load of the full database tier
                    .is_err()
                    .then(|| COUNTED_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
                } else {
                    raw_call(&raw, path, cluster, actor).await;
                }
                taken.push(at.elapsed());
                // `QA13_PAUSE_MS`: the time a writer waits after each call (0: a closed loop that saturates; a pause is a paced load)
                let pause = env_number("QA13_PAUSE_MS", 0);
                if pause > 0 {
                    tokio::time::sleep(Duration::from_millis(pause as u64)).await;
                }
            }
            taken
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.expect("writer"));
    }
    let elapsed = started.elapsed().as_secs_f64();
    all.sort();
    Round {
        p50: percentile(&all, 0.5),
        p95: percentile(&all, 0.95),
        p99: percentile(&all, 0.99),
        thr: all.len() as f64 / elapsed,
    }
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw13_latency_paths_alternating() {
    let db = TestDb::create().await.expect("a test database");
    let probe = connect_postgres(db.url(), "qa13-lat-probe")
        .await
        .expect("probe");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@m.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .expect("seed");
    let writers = env_number("SRAW13_WRITERS", 32);
    let per = env_number("SRAW13_PER_WRITER", 200);
    let size = env_number("SRAW13_POOL", 10);
    let rounds = env_number("QA13_ROUNDS", 5);
    let raw = RawPool::build(db.url(), size).await;
    let config = vezha_adapter_postgres::PgConfig::new(db.url(), size)
        .expect("config")
        .with_socket_guard(vezha_adapter_postgres::SocketGuard::production())
        .with_statement_timeout(crate::bootstrap::config::REPOSITORY_STATEMENT_TIMEOUT);
    let pool = vezha_adapter_postgres::PgPool::build(&config).expect("pool");
    let port: Arc<dyn vezha_application::AuditLog> =
        Arc::new(vezha_adapter_postgres::PgAuditLog::new(pool));
    // warm: every connection of every pool exists and has its statements
    for path in [Path::RawOld, Path::RawCached, Path::Port, Path::RawVerify] {
        let _ = run_round(path, size.min(writers), 20, &raw, &port, cluster, owner).await;
    }
    let order = [Path::RawOld, Path::RawCached, Path::Port, Path::RawVerify];
    let mut results: Vec<(Path, Vec<Round>)> = order.iter().map(|p| (*p, Vec::new())).collect();
    for round in 0..rounds {
        for k in 0..order.len() {
            let path = order[(k + round) % order.len()];
            let r = run_round(path, writers, per, &raw, &port, cluster, owner).await;
            results
                .iter_mut()
                .find(|(p, _)| *p == path)
                .unwrap()
                .1
                .push(r);
        }
    }
    for (path, rs) in &results {
        let p50 = median(rs.iter().map(|r| r.p50).collect());
        let p95s: Vec<f64> = rs.iter().map(|r| r.p95).collect();
        let (lo, hi) = (
            p95s.iter().cloned().fold(f64::MAX, f64::min),
            p95s.iter().cloned().fold(0.0, f64::max),
        );
        eprintln!(
            "QA13-LAT writers={writers} pool={size} rounds={rounds} {:<48} p50 {:.2} ms  p95 {:.2} ms (min {lo:.1} max {hi:.1})  p99 {:.2} ms  thr {:.0}/s",
            path.name(),
            p50,
            median(p95s),
            median(rs.iter().map(|r| r.p99).collect()),
            median(rs.iter().map(|r| r.thr).collect()),
        );
    }
    eprintln!(
        "QA13-LAT counted failures of the port path, all rounds: {}",
        COUNTED_FAILURES.load(std::sync::atomic::Ordering::Relaxed)
    );
}
