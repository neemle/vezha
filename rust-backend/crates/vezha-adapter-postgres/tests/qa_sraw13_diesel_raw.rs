//! VEZHA-29 S-RAW-13 QA: the cost of the TYPED insert itself, without the pool: every writer owns ONE `AsyncPgConnection` (no deadpool, no
//! recycle check, no instrumentation, no gate), so the only things between the writer and the socket are diesel-async and the statement
//! cache. Two variants, alternating round after round in one process:
//!
//! * `E typed insert`        the statement of `PgAuditLog::append` on the writer's own connection;
//! * `F ping + typed insert` the same after a `SELECT 1` (what the pool's `Verified` recycle sends before every checkout).
//!
//! The backend crate's `qa_sraw13_latency_paths_alternating` measures the old statement on raw `tokio_postgres` clients and the full port
//! in the same way, so the two tables together separate the driver, the statement and the pool. Asserts nothing about time. Database tier.
mod common;

use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::sql_types::{Integer, Nullable, Text};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::functions::TextToJsonbMethods;
use vezha_adapter_postgres::schema::audit_log;

type Rounds = Vec<(f64, f64, f64, f64)>;

static COUNTED_FAILURES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at.min(sorted.len() - 1)].as_secs_f64() * 1000.0
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

async fn insert(conn: &mut AsyncPgConnection, cluster: Uuid, actor: Uuid) {
    let (action, resource) = ("SrawMeasure".to_string(), "Server".to_string());
    let metadata = Some(r#"{"service":"nginx.service"}"#.to_string());
    let ip = Some("203.0.113.7".to_string());
    diesel::insert_into(audit_log::table)
        .values((
            audit_log::cluster_id.eq(cluster),
            audit_log::actor_id.eq(actor),
            audit_log::action.eq(&action),
            audit_log::resource_type.eq(&resource),
            audit_log::resource_id.eq(Some(actor)),
            audit_log::metadata.eq(metadata
                .as_deref()
                .into_sql::<Nullable<Text>>()
                .parse_as_jsonb()),
            audit_log::ip.eq(ip.as_deref()),
        ))
        .execute(conn)
        .await
        .expect("insert");
}

async fn ping(conn: &mut AsyncPgConnection) {
    diesel::select(1_i32.into_sql::<Integer>())
        .get_result::<i32>(conn)
        .await
        .expect("ping");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa13_the_typed_insert_without_a_pool() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut seed = AsyncPgConnection::establish(db.url())
        .await
        .expect("connect");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    seed.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@m.test', 'x', 'u', false); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300)"
    ))
    .await
    .expect("seed");
    let writers = env_number("SRAW13_WRITERS", 32);
    let per = env_number("SRAW13_PER_WRITER", 200);
    let rounds = env_number("QA13_ROUNDS", 5);
    // one connection per writer, opened once
    let mut conns = Vec::new();
    for _ in 0..writers {
        let mut c = AsyncPgConnection::establish(db.url())
            .await
            .expect("connect");
        insert(&mut c, cluster, owner).await;
        ping(&mut c).await;
        conns.push(Some(c));
    }
    let mut results: Vec<(&str, Rounds)> = vec![
        ("E typed insert (diesel-async, own connection)", Vec::new()),
        ("F SELECT 1 + typed insert", Vec::new()),
    ];
    for round in 0..rounds {
        for k in 0..2 {
            let variant = (k + round) % 2;
            let started = Instant::now();
            let mut tasks = Vec::new();
            for slot in conns.iter_mut() {
                let mut conn = slot.take().unwrap();
                tasks.push(tokio::spawn(async move {
                    let mut taken = Vec::with_capacity(per);
                    for _ in 0..per {
                        let at = Instant::now();
                        if variant == 1 {
                            ping(&mut conn).await;
                        }
                        insert(&mut conn, cluster, owner).await;
                        taken.push(at.elapsed());
                    }
                    (conn, taken)
                }));
            }
            let mut all = Vec::new();
            for (slot, t) in conns.iter_mut().zip(tasks) {
                let (conn, taken) = t.await.expect("writer");
                *slot = Some(conn);
                all.extend(taken);
            }
            let elapsed = started.elapsed().as_secs_f64();
            all.sort();
            results[variant].1.push((
                percentile(&all, 0.5),
                percentile(&all, 0.95),
                percentile(&all, 0.99),
                all.len() as f64 / elapsed,
            ));
        }
    }
    for (name, rs) in &results {
        eprintln!(
            "QA13-LAT-DIESEL writers={writers} (one connection each) rounds={rounds} {name:<46} p50 {:.2} ms  p95 {:.2} ms  p99 {:.2} ms  thr {:.0}/s",
            median(rs.iter().map(|r| r.0).collect()),
            median(rs.iter().map(|r| r.1).collect()),
            median(rs.iter().map(|r| r.2).collect()),
            median(rs.iter().map(|r| r.3).collect()),
        );
    }
}

/// The whole port over the adapter's pool, closed loop, `SRAW13_WRITERS` writers on `SRAW13_POOL` connections (the QA run executes this
/// twice, with and without a scratch patch of `GatedManager::recycle` that skips the `SELECT 1` of a connection used a moment ago: the
/// experiment of the latency section of TESTING.md, never part of the tree).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa13_the_port_over_the_pool_closed_loop() {
    use std::sync::Arc;
    use vezha_adapter_postgres::{PgAuditLog, PgConfig, PgPool, SocketGuard};
    use vezha_application::audit_log::{AuditEntry, AuditLog};
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut seed = AsyncPgConnection::establish(db.url())
        .await
        .expect("connect");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    seed.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@m.test', 'x', 'u', false); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300)"
    ))
    .await
    .expect("seed");
    let writers = env_number("SRAW13_WRITERS", 32);
    let per = env_number("SRAW13_PER_WRITER", 200);
    // VEZHA-29 S-RAW-13b (QF-2), FLIPPED: the default was the favourites class's 2 connections, on which this closed loop lost rows to the
    // 5 s acquire bound under load (a counted loss, the capacity limit of a security control). The audit log has a class of its own now,
    // of 8 (`AUDIT_POOL_MAX_SIZE` of the backend: the smallest pool that meets D9, `## VEZHA-29 S-RAW-13b`), and 32 writers on it lose
    // nothing: the assertion at the end.
    let size = env_number("SRAW13_POOL", 8);
    let rounds = env_number("QA13_ROUNDS", 5);
    let config = PgConfig::new(db.url(), size)
        .expect("config")
        .with_socket_guard(SocketGuard::production())
        .with_statement_timeout(Duration::from_secs(15));
    let port = Arc::new(PgAuditLog::new(PgPool::build(&config).expect("pool")));
    let entry = |n: usize| AuditEntry {
        cluster_id: cluster,
        actor_id: owner,
        action: "SrawMeasure".to_string(),
        resource_type: "Server".to_string(),
        resource_id: Some(owner),
        metadata_json: Some(r#"{"service":"nginx.service"}"#.to_string()),
        ip: Some(format!("203.0.113.{}", n % 200)),
    };
    for n in 0..size * 3 {
        port.append(&entry(n)).await.expect("warm");
    }
    let mut taken_rounds = Vec::new();
    for _ in 0..rounds {
        let started = Instant::now();
        let mut tasks = Vec::new();
        for w in 0..writers {
            let (port, e) = (port.clone(), entry(w));
            tasks.push(tokio::spawn(async move {
                let mut taken = Vec::with_capacity(per);
                for _ in 0..per {
                    let at = Instant::now();
                    // a call that cannot get a connection within the pool's bound is a COUNTED failure (the audit path is fail-open): the
                    // experiment counts it and goes on, it does not abort (under the load of the full database tier it happens at 2 connections)
                    if port.append(&e).await.is_err() {
                        COUNTED_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    taken.push(at.elapsed());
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
        taken_rounds.push((
            percentile(&all, 0.5),
            percentile(&all, 0.95),
            percentile(&all, 0.99),
            all.len() as f64 / elapsed,
        ));
    }
    let fast = std::env::var_os("QA13_FAST_RECYCLE").is_some();
    let failed = COUNTED_FAILURES.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!(
        "QA13-LAT-PORT writers={writers} pool={size} recycle={} rounds={rounds} counted_failures={failed} p50 {:.2} ms  p95 {:.2} ms  p99 {:.2} ms  thr {:.0}/s",
        if fast {
            "hot-skip (scratch patch)"
        } else {
            "Verified (the tree)"
        },
        median(taken_rounds.iter().map(|r| r.0).collect()),
        median(taken_rounds.iter().map(|r| r.1).collect()),
        median(taken_rounds.iter().map(|r| r.2).collect()),
        median(taken_rounds.iter().map(|r| r.3).collect()),
    );
    if size >= 8 {
        assert_eq!(
            failed, 0,
            "{writers} writers on the audit class's {size} connections lose no row to the acquire bound"
        );
    }
}
