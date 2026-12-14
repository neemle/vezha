//! VEZHA-29 S-RAW-13b (QF-2 of the S-RAW-13 QA): WHICH pool class does the hot audit insert get? A lab, not a gate: it prints tables
//! (`SRAW13B-LAB ...` lines) and asserts nothing about a clock. Database tier (`#[ignore]`d), the same lab as the QA's: the 4-CPU worker
//! against the 4-CPU Postgres, arms alternating inside ONE process so that a loaded host hits them alike.
//!
//! The arms are built as the composition root builds an adapter pool since S-RAW-2c (`pool_config_with`: the statement bound, the socket
//! guard, `plan_cache_mode = force_custom_plan`, no verifying `SELECT 1` within 5 s of the last hand-out), of the size the arm names:
//!
//! * `old-10`: the OLD statement on a pool of 10 raw `tokio_postgres` clients, the text sent as the in-tree code sent it (prepared on every
//!   call: two round trips), the yardstick of D9;
//! * `pool-N`: the audit port over an adapter pool of N connections.
//!
//! Scenarios (`SRAW13B_SCEN`, comma separated, default all):
//!
//! * `closed`: W writers (8 and 32) write as fast as they can, `SRAW13B_PER` rows each; the p50 / p95 / p99 of a call and the inserts a
//!   second, median of `SRAW13B_ROUNDS` rounds, with the number of calls that ended `Unavailable` (the acquire bound);
//! * `open`: a fixed OFFERED rate (`SRAW13B_RATES`, default 300,600,1000 inserts a second) spread over 64 paced writers for
//!   `SRAW13B_SECONDS` seconds (default 12: longer than the 5 s acquire bound, so a pool that cannot keep up shows the counted loss),
//!   per arm: the calls that ended `Unavailable` and the p95;
//! * `alongside`: the directory pool's OTHER users (the access reads every cluster route asks: owner, member row, grant) run beside the
//!   audit writers, with the audit log (a) on the DIRECTORY pool of 6 with them, (b) on a pool of its own of 4 or 8; per arm the p95 of
//!   an access read and of an audit insert, and what each pool did.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_application::ClusterAccess;
use vezha_application::audit_log::{AuditEntry, AuditLog};

use crate::connect_postgres;
use crate::pg_test_harness::TestDb;

const OLD_INSERT: &str = "INSERT INTO audit_log \
     (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
     VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, CASE WHEN $6::TEXT IS NOT NULL THEN $6::TEXT::JSONB ELSE NULL END, $7)";

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn scenario_on(name: &str) -> bool {
    std::env::var("SRAW13B_SCEN")
        .map(|v| v.split(',').any(|s| s.trim() == name))
        .unwrap_or(true)
}

type Fut = Pin<Box<dyn Future<Output = bool> + Send>>;
/// One call of an arm: `true` when it succeeded, `false` when it was a counted failure (the pool refused it).
type Op = Arc<dyn Fn() -> Fut + Send + Sync>;

fn entry(cluster: Uuid, actor: Uuid) -> AuditEntry {
    AuditEntry {
        cluster_id: cluster,
        actor_id: actor,
        action: "SrawMeasure".to_string(),
        resource_type: "Server".to_string(),
        resource_id: Some(actor),
        metadata_json: Some(r#"{"service":"nginx.service"}"#.to_string()),
        ip: Some("203.0.113.7".to_string()),
    }
}

/// The configuration of an adapter pool of `size` connections as `pool_config_with` builds every class.
fn lab_config(url: &str, size: usize) -> vezha_adapter_postgres::PgConfig {
    crate::bootstrap::config::lab_pool_config(url, size).expect("a usable connection string")
}

fn port_op(port: Arc<dyn AuditLog>, cluster: Uuid, actor: Uuid) -> Op {
    Arc::new(move || {
        let port = port.clone();
        Box::pin(async move { port.append(&entry(cluster, actor)).await.is_ok() })
    })
}

/// A LIFO pool of raw clients (a semaphore for the places, a stack for the idle connections): the old statement as the old code sent it.
struct RawPool {
    idle: std::sync::Mutex<Vec<tokio_postgres::Client>>,
    permits: tokio::sync::Semaphore,
}

impl RawPool {
    async fn build(url: &str, size: usize) -> Arc<Self> {
        let mut idle = Vec::new();
        for _ in 0..size {
            idle.push(connect_postgres(url, "sraw13b-old").await.expect("connect"));
        }
        Arc::new(Self {
            idle: std::sync::Mutex::new(idle),
            permits: tokio::sync::Semaphore::new(size),
        })
    }
}

fn old_op(pool: Arc<RawPool>, cluster: Uuid, actor: Uuid) -> Op {
    Arc::new(move || {
        let pool = pool.clone();
        Box::pin(async move {
            let permit = pool.permits.acquire().await.expect("a place");
            let client = pool.idle.lock().unwrap().pop().expect("an idle client");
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
            let ok = client.execute(OLD_INSERT, &params).await.is_ok();
            pool.idle.lock().unwrap().push(client);
            drop(permit);
            ok
        })
    })
}

struct Cell {
    p50: f64,
    p95: f64,
    p99: f64,
    thr: f64,
    failed: u64,
    calls: u64,
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at.min(sorted.len() - 1)].as_secs_f64() * 1000.0
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

/// `writers` tasks, each `per` calls back to back.
async fn closed(op: &Op, writers: usize, per: usize) -> Cell {
    let started = Instant::now();
    let failed = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for _ in 0..writers {
        let (op, failed) = (op.clone(), failed.clone());
        tasks.push(tokio::spawn(async move {
            let mut taken = Vec::with_capacity(per);
            for _ in 0..per {
                let at = Instant::now();
                if !op().await {
                    failed.fetch_add(1, Ordering::Relaxed);
                }
                taken.push(at.elapsed());
            }
            taken
        }));
    }
    let mut all = Vec::new();
    for task in tasks {
        all.extend(task.await.expect("writer"));
    }
    let elapsed = started.elapsed().as_secs_f64();
    all.sort();
    Cell {
        p50: percentile(&all, 0.5),
        p95: percentile(&all, 0.95),
        p99: percentile(&all, 0.99),
        thr: all.len() as f64 / elapsed,
        failed: failed.load(Ordering::Relaxed),
        calls: all.len() as u64,
    }
}

/// `rate` calls a second ARRIVE for `seconds` (a true open loop: one task is spawned per arrival at a fixed interval and does not wait
/// for the answers of the earlier ones, so a pool that cannot keep up builds a queue, which ends at the 5 s acquire bound as a counted
/// loss). The window is `seconds` of arrivals, then every call is awaited.
async fn open(op: &Op, rate: usize, seconds: u64) -> Cell {
    let interval = Duration::from_secs_f64(1.0 / rate as f64);
    let started = Instant::now();
    let failed = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    let mut next = tokio::time::Instant::now();
    while started.elapsed() < Duration::from_secs(seconds) {
        let (op, failed) = (op.clone(), failed.clone());
        tasks.push(tokio::spawn(async move {
            let at = Instant::now();
            if !op().await {
                failed.fetch_add(1, Ordering::Relaxed);
            }
            at.elapsed()
        }));
        next += interval;
        tokio::time::sleep_until(next).await;
    }
    let arrived = started.elapsed().as_secs_f64();
    let mut all = Vec::new();
    for task in tasks {
        all.push(task.await.expect("a call"));
    }
    let drained = started.elapsed().as_secs_f64();
    all.sort();
    eprintln!(
        "SRAW13B-LAB   (arrivals {arrived:.1} s, all answered after {drained:.1} s: a queue that drains late is the backlog)"
    );
    Cell {
        p50: percentile(&all, 0.5),
        p95: percentile(&all, 0.95),
        p99: percentile(&all, 0.99),
        thr: all.len() as f64 / arrived,
        failed: failed.load(Ordering::Relaxed),
        calls: all.len() as u64,
    }
}

async fn seeded_database() -> (TestDb, Uuid, Uuid) {
    let db = TestDb::create().await.expect("a test database");
    let probe = connect_postgres(db.url(), "sraw13b-probe")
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
    (db, owner, cluster)
}

fn print_row(scenario: &str, arm: &str, cells: &[Cell]) {
    let p95s: Vec<f64> = cells.iter().map(|c| c.p95).collect();
    let (lo, hi) = (
        p95s.iter().cloned().fold(f64::MAX, f64::min),
        p95s.iter().cloned().fold(0.0, f64::max),
    );
    eprintln!(
        "SRAW13B-LAB {scenario:<22} {arm:<14} p50 {:>7.2}  p95 {:>8.2} (min {lo:.1} max {hi:.1})  p99 {:>8.2}  thr {:>6.0}/s  failed {:>5}/{:<6}",
        median(cells.iter().map(|c| c.p50).collect()),
        median(p95s),
        median(cells.iter().map(|c| c.p99).collect()),
        median(cells.iter().map(|c| c.thr).collect()),
        cells.iter().map(|c| c.failed).sum::<u64>(),
        cells.iter().map(|c| c.calls).sum::<u64>(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); prints tables, asserts no clock"]
async fn sraw13b_lab_pool_class_closed_and_open_loops() {
    let (db, owner, cluster) = seeded_database().await;
    let rounds = env_number("SRAW13B_ROUNDS", 5);
    let per = env_number("SRAW13B_PER", 200);
    let sizes: Vec<usize> = std::env::var("SRAW13B_SIZES")
        .unwrap_or_else(|_| "2,4,6,8,10".to_string())
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let raw = RawPool::build(db.url(), 10).await;
    let mut arms: Vec<(String, Op)> = vec![("old-10".to_string(), old_op(raw, cluster, owner))];
    for size in &sizes {
        let pool =
            vezha_adapter_postgres::PgPool::build(&lab_config(db.url(), *size)).expect("pool");
        let port: Arc<dyn AuditLog> = Arc::new(vezha_adapter_postgres::PgAuditLog::new(pool));
        arms.push((format!("pool-{size}"), port_op(port, cluster, owner)));
        // `SRAW13B_VERIFY=<seconds>`: the same pool with another verify window (0: every checkout verified by a round trip, as before
        // S-RAW-2c), for the audit class's own window (section 2b of the S-RAW-13b record)
        if let Some(window) = std::env::var("SRAW13B_VERIFY")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
        {
            let mut config = lab_config(db.url(), *size);
            config.verify_idle_after = Duration::from_secs_f64(window);
            let pool = vezha_adapter_postgres::PgPool::build(&config).expect("pool");
            let port: Arc<dyn AuditLog> = Arc::new(vezha_adapter_postgres::PgAuditLog::new(pool));
            arms.push((
                format!("pool-{size}-v{window}s"),
                port_op(port, cluster, owner),
            ));
        }
    }
    // warm: every connection of every arm exists
    for (_, op) in &arms {
        let _ = closed(op, 10, 10).await;
    }
    if scenario_on("closed") {
        let writer_counts: Vec<usize> = std::env::var("SRAW13B_WRITERS_LIST")
            .unwrap_or_else(|_| "8,32".to_string())
            .split(',')
            .filter_map(|s| s.trim().parse().ok())
            .collect();
        for writers in writer_counts {
            let mut cells: Vec<Vec<Cell>> = arms.iter().map(|_| Vec::new()).collect();
            for round in 0..rounds {
                for k in 0..arms.len() {
                    let at = (k + round) % arms.len();
                    cells[at].push(closed(&arms[at].1, writers, per).await);
                }
            }
            for (at, (name, _)) in arms.iter().enumerate() {
                print_row(&format!("closed writers={writers}"), name, &cells[at]);
            }
        }
    }
    if scenario_on("open") {
        let seconds = env_number("SRAW13B_SECONDS", 12) as u64;
        let rates: Vec<usize> = std::env::var("SRAW13B_RATES")
            .unwrap_or_else(|_| "300,600,1000".to_string())
            .split(',')
            .filter_map(|s| s.trim().parse().ok())
            .collect();
        for rate in rates {
            for (name, op) in &arms {
                let cell = open(op, rate, seconds).await;
                print_row(&format!("open offered={rate}/s"), name, &[cell]);
            }
        }
    }
}

/// The directory pool's other users: the access reads of a request (the owner, the member row, the grant), `readers` tasks, each pausing
/// `think` between requests. Returns the per-read latencies and the number of failed reads.
async fn gate_readers(
    access: Arc<vezha_adapter_postgres::PgClusterAccess>,
    cluster: Uuid,
    user: Uuid,
    readers: usize,
    think: Duration,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> (Vec<Duration>, u64) {
    let mut tasks = Vec::new();
    for _ in 0..readers {
        let (access, stop) = (access.clone(), stop.clone());
        tasks.push(tokio::spawn(async move {
            let mut taken = Vec::new();
            let mut failed = 0u64;
            while !stop.load(Ordering::Relaxed) {
                for step in 0..3 {
                    let at = Instant::now();
                    let ok = match step {
                        0 => access.owner(cluster).await.is_ok(),
                        1 => access.member_role(cluster, user).await.is_ok(),
                        _ => access.holds_grant(cluster, user).await.is_ok(),
                    };
                    if !ok {
                        failed += 1;
                    }
                    taken.push(at.elapsed());
                }
                if !think.is_zero() {
                    tokio::time::sleep(think).await;
                }
            }
            (taken, failed)
        }));
    }
    let mut all = Vec::new();
    let mut failed = 0;
    for task in tasks {
        let (taken, f) = task.await.expect("reader");
        all.extend(taken);
        failed += f;
    }
    (all, failed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); prints tables, asserts no clock"]
async fn sraw13b_lab_pool_class_beside_the_directory_users() {
    let (db, owner, cluster) = seeded_database().await;
    let rounds = env_number("SRAW13B_ROUNDS", 5);
    let writers = env_number("SRAW13B_WRITERS", 8);
    let readers = env_number("SRAW13B_READERS", 16);
    let think = Duration::from_millis(env_number("SRAW13B_THINK_MS", 5) as u64);
    let seconds = env_number("SRAW13B_SECONDS", 4) as u64;
    let directory_config =
        crate::bootstrap::config::repository_pool_config(db.url(), 10).expect("directory config");
    let directory = vezha_adapter_postgres::PgPool::build(&directory_config).expect("directory");
    let access = Arc::new(vezha_adapter_postgres::PgClusterAccess::new(
        directory.clone(),
    ));
    // arms: where the audit log is, `None` = no audit writers at all (the readers' own baseline)
    let own = |size: usize| {
        let pool =
            vezha_adapter_postgres::PgPool::build(&lab_config(db.url(), size)).expect("pool");
        Arc::new(vezha_adapter_postgres::PgAuditLog::new(pool)) as Arc<dyn AuditLog>
    };
    let arms: Vec<(&str, Option<Arc<dyn AuditLog>>)> = vec![
        ("readers-only", None),
        (
            "audit-on-dir-6",
            Some(Arc::new(vezha_adapter_postgres::PgAuditLog::new(
                directory.clone(),
            ))),
        ),
        ("audit-own-4", Some(own(4))),
        ("audit-own-8", Some(own(8))),
    ];
    // warm
    for (_, audit) in &arms {
        if let Some(audit) = audit {
            let _ = closed(&port_op(audit.clone(), cluster, owner), 8, 10).await;
        }
    }
    let mut rows: Vec<BesideRow> = arms.iter().map(|_| BesideRow::default()).collect();
    for round in 0..rounds {
        for k in 0..arms.len() {
            let at = (k + round) % arms.len();
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let readers_task = tokio::spawn(gate_readers(
                access.clone(),
                cluster,
                owner,
                readers,
                think,
                stop.clone(),
            ));
            let started = Instant::now();
            let audit_cell = match &arms[at].1 {
                Some(audit) => {
                    let op = port_op(audit.clone(), cluster, owner);
                    Some(open_closed_for(&op, writers, seconds).await)
                }
                None => {
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    None
                }
            };
            let elapsed = started.elapsed().as_secs_f64();
            stop.store(true, Ordering::Relaxed);
            let (mut taken, gate_failed) = readers_task.await.expect("readers");
            taken.sort();
            let row = &mut rows[at];
            row.read_p50.push(percentile(&taken, 0.5));
            row.read_p95.push(percentile(&taken, 0.95));
            row.reads_per_s.push(taken.len() as f64 / elapsed);
            row.read_failed += gate_failed;
            if let Some(cell) = audit_cell {
                row.audit_p95.push(cell.p95);
                row.audit_failed += cell.failed;
                row.audit_per_s.push(cell.thr);
            }
        }
    }
    for (at, (name, _)) in arms.iter().enumerate() {
        let r = &rows[at];
        let median_or_zero = |v: &Vec<f64>| if v.is_empty() { 0.0 } else { median(v.clone()) };
        eprintln!(
            "SRAW13B-LAB beside-dir w={writers} r={readers} think={}ms {name:<15} access read p50 {:>6.2} p95 {:>7.2} ms {:>6.0} reads/s failed {:>4} | audit p95 {:>7.2} ms {:>6.0}/s failed {:>4}",
            think.as_millis(),
            median_or_zero(&r.read_p50),
            median_or_zero(&r.read_p95),
            median_or_zero(&r.reads_per_s),
            r.read_failed,
            median_or_zero(&r.audit_p95),
            median_or_zero(&r.audit_per_s),
            r.audit_failed,
        );
    }
}

/// What one arm of the beside-the-directory-users lab collects over its rounds.
#[derive(Default)]
struct BesideRow {
    read_p50: Vec<f64>,
    read_p95: Vec<f64>,
    reads_per_s: Vec<f64>,
    read_failed: u64,
    audit_p95: Vec<f64>,
    audit_per_s: Vec<f64>,
    audit_failed: u64,
}

/// `writers` writers back to back for `seconds` seconds (a closed loop with a clock stop, the readers' window).
async fn open_closed_for(op: &Op, writers: usize, seconds: u64) -> Cell {
    let started = Instant::now();
    let failed = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    // S-RAW-13b QA: `SRAW13B_AUDIT_THINK_MS` makes the audit writers pause between rows, so the lab can also be run at a REALISTIC rate
    // of audit rows (the dev's default is a closed loop: every writer back to back, the pool's saturation)
    let audit_think = Duration::from_millis(env_number("SRAW13B_AUDIT_THINK_MS", 0) as u64);
    for _ in 0..writers {
        let (op, failed) = (op.clone(), failed.clone());
        tasks.push(tokio::spawn(async move {
            let mut taken = Vec::new();
            while started.elapsed() < Duration::from_secs(seconds) {
                let at = Instant::now();
                if !op().await {
                    failed.fetch_add(1, Ordering::Relaxed);
                }
                taken.push(at.elapsed());
                if !audit_think.is_zero() {
                    tokio::time::sleep(audit_think).await;
                }
            }
            taken
        }));
    }
    let mut all = Vec::new();
    for task in tasks {
        all.extend(task.await.expect("writer"));
    }
    let elapsed = started.elapsed().as_secs_f64();
    all.sort();
    Cell {
        p50: percentile(&all, 0.5),
        p95: percentile(&all, 0.95),
        p99: percentile(&all, 0.99),
        thr: all.len() as f64 / elapsed,
        failed: failed.load(Ordering::Relaxed),
        calls: all.len() as u64,
    }
}
