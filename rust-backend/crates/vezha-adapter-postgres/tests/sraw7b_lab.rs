//! VEZHA-29 S-RAW-7b: the pool-size lab of the agent pool (opt-in: `SRAW7B_LAB=<name>[,<name>]`, nothing is asserted on a clock; the numbers go
//! to `rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-7b`). It re-asks the two questions the S-RAW-7 QA found the microbenchmark did not:
//!
//! * `fleet`: the STEADY load of N connected agents at the rate the code runs. Per stream and per 30 s the agent side does the policy loop
//!   (`policy_row` with the owner's standing and mismatch policy, `licence_facts`, `geo_rules`, then the licence AGAIN for the days metric
//!   in `compute_license_days`) and ONE `touch_last_seen` (the `LastSeenRefresher`: one per stream per 30 s, bounded at 1 s, at most 8 in
//!   flight per process, never retried: a refresh that finds the cap full is "put off", counted, not issued). The streams' phases are spread
//!   over the 30 s, so the load is the steady rate N / 30 cycles a second from the first second.
//! * `storm`: N agents say hello at the same instant (a restart of a fleet): at the port a hello is `policy_row`, `licence_facts`,
//!   `geo_rules` and `record_hello`; the handler bounds the whole hello at 10 s; how many are served inside the deadline.
//!
//! The ARMS (pool sizes) alternate round after round inside ONE process, the starting arm rotating, so the load of the shared host is the same
//! for every arm; a cell of the tables is the median of the rounds' per-round percentiles. Shapes of the cycle (`SRAW7B_SHAPE`): `fold` (the
//! code of S-RAW-7b: 4 port calls per cycle), `reuse` (3: the licence of the days metric taken from the policy step's read, NOT built) and
//! `s7` (the shape of S-RAW-7 as it was measured by the QA: 5 calls, the fifth a keyed read standing in for the mismatch statement that is a
//! column of the policy row now). Environment: `SRAW7B_SIZES` (default `4,6,8,10,12`), `SRAW7B_ROUNDS` (9), `SRAW7B_AGENTS` (`5000`),
//! `SRAW7B_SECS` (36), `SRAW7B_STORM` (`5000`), `SRAW7B_SHAPE` (`fold`).

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use tokio::sync::Semaphore;
use uuid::Uuid;
use vezha_adapter_postgres::{PgAgentRuntime, PgConfig, PgPool, PlanCacheMode, SocketGuard};
use vezha_application::agent_runtime::{AgentRuntime, HelloRecord};

fn wanted(name: &str) -> bool {
    std::env::var("SRAW7B_LAB")
        .map(|v| v.split(',').any(|n| n == name || n == "all"))
        .unwrap_or(false)
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn list(name: &str, default: &str) -> Vec<u64> {
    std::env::var(name)
        .unwrap_or_else(|_| default.to_string())
        .split(',')
        .filter_map(|n| n.trim().parse().ok())
        .collect()
}

/// The pool's bound on the wait for a connection, set per arm from the shape token (`fold@9`); 0 is the adapter's default (5 s).
static ACQUIRE_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn split_token(token: &str) -> (String, u64) {
    match token.split_once('@') {
        Some((name, secs)) => (name.to_string(), secs.parse().expect("seconds")),
        None => (token.to_string(), 0),
    }
}

/// The agent pool as the composition root builds it (`agent_pool_config`): production bounds, custom plans, the database zone, the lock bound.
fn production(url: &str, size: usize) -> PgConfig {
    let mut config = production_with_default_acquire(url, size);
    let secs = ACQUIRE_SECS.load(std::sync::atomic::Ordering::SeqCst);
    if secs > 0 {
        config.acquire_timeout = Duration::from_secs(secs);
    }
    config
}

fn production_with_default_acquire(url: &str, size: usize) -> PgConfig {
    PgConfig::new(url, size)
        .expect("config")
        .with_socket_guard(SocketGuard::production())
        .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
        .with_verify_idle_after(vezha_adapter_postgres::config::DEFAULT_VERIFY_IDLE_AFTER)
        .with_statement_timeout(Duration::from_secs(15))
        .with_lock_timeout(Duration::from_secs(1))
        .with_database_time_zone()
}

#[derive(QueryableByName)]
struct Id {
    #[diesel(sql_type = diesel::sql_types::Uuid)]
    id: Uuid,
}

async fn establish(url: &str) -> AsyncPgConnection {
    AsyncPgConnection::establish(url)
        .await
        .expect("a connection")
}

async fn seed(url: &str, agents: u64) -> (Uuid, Vec<Uuid>) {
    let mut c = establish(url).await;
    let owner = Uuid::new_v4();
    let cluster = Uuid::new_v4();
    let licence = Uuid::new_v4();
    c.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{owner}', 'lab@qa.test', 'x', 'lab');
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'lab', 120);
         INSERT INTO servers (id, cluster_id, name) SELECT gen_random_uuid(), '{cluster}', 'lab-' || n FROM generate_series(1, {agents}) n;
         INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id)
           VALUES ('{licence}', '{owner}', 'Total', CURRENT_DATE - 30, 12, CURRENT_DATE + 300, '{owner}');
         INSERT INTO server_license_assignments (id, server_id, license_id, activates_at)
           SELECT gen_random_uuid(), id, '{licence}', CURRENT_DATE - 1 FROM servers;
         ANALYZE;"
    ))
    .await
    .expect("seed");
    let ids: Vec<Id> = diesel::sql_query("SELECT id FROM servers ORDER BY name")
        .load(&mut c)
        .await
        .expect("ids");
    (owner, ids.into_iter().map(|r| r.id).collect())
}

/// Between two arms: dead row versions of the refreshes are cleaned, so that every arm starts from the same table.
async fn tidy(url: &str) {
    let mut c = establish(url).await;
    c.batch_execute("VACUUM servers").await.expect("vacuum");
    tokio::time::sleep(Duration::from_secs(2)).await;
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}

/// The policy loop's database reads of one 30 s refresh, in the shape asked for.
async fn policy_cycle(
    rt: &dyn AgentRuntime,
    server: Uuid,
    owner: Uuid,
    shape: &str,
) -> Result<(), String> {
    let e = |e: vezha_application::RepoError| e.to_string();
    rt.policy_row(server).await.map_err(e)?;
    rt.licence_facts(server).await.map_err(e)?;
    rt.geo_rules(owner).await.map_err(e)?;
    if shape == "s7" {
        // the keyed read that stood for the mismatch statement before it was a column of the policy row
        rt.policy_row(server).await.map_err(e)?;
    }
    if shape != "reuse" {
        // `compute_license_days` reads the licence a second time
        rt.licence_facts(server).await.map_err(e)?;
    }
    Ok(())
}

/// What a hello does at the port: the policy reads and the hello's write (the pin is a no-op for a server that has its address).
async fn hello_at_port(
    rt: &dyn AgentRuntime,
    server: Uuid,
    owner: Uuid,
    shape: &str,
) -> Result<(), String> {
    let e = |e: vezha_application::RepoError| e.to_string();
    rt.policy_row(server).await.map_err(e)?;
    rt.licence_facts(server).await.map_err(e)?;
    rt.geo_rules(owner).await.map_err(e)?;
    if shape == "s7" {
        rt.policy_row(server).await.map_err(e)?;
    }
    rt.record_hello(
        server,
        HelloRecord {
            agent_version: Some("1.0".into()),
            arch: None,
            last_ip: None,
            has_gui: false,
        },
    )
    .await
    .map_err(e)
}

fn rotated(sizes: &[u64], shapes: &[String], round: usize) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = shapes
        .iter()
        .flat_map(|shape| sizes.iter().map(move |size| (shape.clone(), *size)))
        .collect();
    let len = v.len().max(1);
    v.rotate_left(round % len);
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in lab (SRAW7B_LAB=fleet), needs VEZHA_TEST_DATABASE_URL"]
async fn sraw7b_lab_fleet() {
    if !wanted("fleet") {
        return;
    }
    let sizes = list("SRAW7B_SIZES", "4,6,8,10,12");
    let rounds = number("SRAW7B_ROUNDS", 9) as usize;
    let secs = number("SRAW7B_SECS", 36);
    let shapes: Vec<String> = std::env::var("SRAW7B_SHAPE")
        .unwrap_or_else(|_| "fold".into())
        .split(',')
        .map(str::to_string)
        .collect();
    for agents in list("SRAW7B_AGENTS", "5000") {
        let db = FavoritesDb::create().await;
        let (owner, servers) = seed(db.url(), agents).await;
        for round in 0..rounds {
            for (shape, size) in rotated(&sizes, &shapes, round) {
                let token = shape;
                let (shape, acquire) = split_token(&token);
                ACQUIRE_SECS.store(acquire, std::sync::atomic::Ordering::SeqCst);
                tidy(db.url()).await;
                let size = size as usize;
                let rt: Arc<dyn AgentRuntime> = Arc::new(PgAgentRuntime::new(
                    PgPool::build(&production(db.url(), size)).expect("pool"),
                ));
                for s in servers.iter().take(size.max(8)) {
                    let _ = policy_cycle(&*rt, *s, owner, &shape).await;
                }
                let cap = Arc::new(Semaphore::new(8));
                let began = Instant::now();
                let mut tasks = Vec::new();
                for (k, s) in servers.iter().enumerate() {
                    let (rt, s, cap) = (rt.clone(), *s, cap.clone());
                    let shape = shape.clone();
                    // every stream's policy loop and refresh tick every 30 s from a start spread over the first 30 s
                    let phase = Duration::from_millis((k as u64 * 6007) % 30_000);
                    tasks.push(tokio::spawn(async move {
                        let (mut cycles, mut touches) = (Vec::new(), Vec::new());
                        let (mut failed, mut put_off) = (0usize, 0usize);
                        tokio::time::sleep(phase).await;
                        while began.elapsed() < Duration::from_secs(secs) {
                            let t = Instant::now();
                            if policy_cycle(&*rt, s, owner, &shape).await.is_err() {
                                failed += 1;
                            } else {
                                cycles.push(t.elapsed().as_secs_f64() * 1000.0);
                            }
                            match cap.clone().try_acquire_owned() {
                                Err(_) => put_off += 1,
                                Ok(place) => {
                                    let t = Instant::now();
                                    match tokio::time::timeout(
                                        Duration::from_secs(1),
                                        rt.touch_last_seen(s),
                                    )
                                    .await
                                    {
                                        Ok(Ok(())) => {
                                            touches.push(t.elapsed().as_secs_f64() * 1000.0)
                                        }
                                        _ => failed += 1,
                                    }
                                    drop(place);
                                }
                            }
                            // (the next tick is 30 s away, or the end of the arm if that comes first)
                            let left = Duration::from_secs(secs).saturating_sub(began.elapsed());
                            tokio::time::sleep(Duration::from_secs(30).min(left)).await;
                        }
                        (cycles, touches, failed, put_off)
                    }));
                }
                let (mut cycles, mut touches, mut failed, mut put_off) =
                    (Vec::new(), Vec::new(), 0usize, 0usize);
                for t in tasks {
                    let (c, h, f, p) = t.await.expect("agent");
                    cycles.extend(c);
                    touches.extend(h);
                    failed += f;
                    put_off += p;
                }
                eprintln!(
                    "SRAW7B fleet agents={agents} shape={token} round={round} pool={size} secs={secs}: cycles={} p50={:.1} p95={:.1} p99={:.1} | refreshes={} p50={:.1} p95={:.1} p99={:.1} | put_off={put_off} failed={failed}",
                    cycles.len(),
                    pct(&mut cycles, 0.5),
                    pct(&mut cycles, 0.95),
                    pct(&mut cycles, 0.99),
                    touches.len(),
                    pct(&mut touches, 0.5),
                    pct(&mut touches, 0.95),
                    pct(&mut touches, 0.99),
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in lab (SRAW7B_LAB=storm), needs VEZHA_TEST_DATABASE_URL"]
async fn sraw7b_lab_storm() {
    if !wanted("storm") {
        return;
    }
    let sizes = list("SRAW7B_SIZES", "4,6,8,10,12");
    let rounds = number("SRAW7B_ROUNDS", 9) as usize;
    let shapes: Vec<String> = std::env::var("SRAW7B_SHAPE")
        .unwrap_or_else(|_| "fold".into())
        .split(',')
        .map(str::to_string)
        .collect();
    let storms = list("SRAW7B_STORM", "5000");
    let most = storms.iter().copied().max().unwrap_or(5000);
    let db = FavoritesDb::create().await;
    let (owner, servers) = seed(db.url(), most).await;
    for round in 0..rounds {
        for (shape, size) in rotated(&sizes, &shapes, round) {
            let token = shape;
            let (shape, acquire) = split_token(&token);
            ACQUIRE_SECS.store(acquire, std::sync::atomic::Ordering::SeqCst);
            for &agents in &storms {
                tidy(db.url()).await;
                let size = size as usize;
                let rt: Arc<dyn AgentRuntime> = Arc::new(PgAgentRuntime::new(
                    PgPool::build(&production(db.url(), size)).expect("pool"),
                ));
                // a warm pool: `size` concurrent cycles before the crowd
                let mut warm = Vec::new();
                for s in servers.iter().take(size) {
                    let (rt, s, shape) = (rt.clone(), *s, shape.clone());
                    warm.push(tokio::spawn(async move {
                        let _ = policy_cycle(&*rt, s, owner, &shape).await;
                    }));
                }
                for w in warm {
                    w.await.expect("warm");
                }
                let began = Instant::now();
                let mut tasks = Vec::new();
                for s in servers.iter().take(agents as usize) {
                    let (rt, s, shape) = (rt.clone(), *s, shape.clone());
                    tasks.push(tokio::spawn(async move {
                        let t = Instant::now();
                        let r = tokio::time::timeout(
                            Duration::from_secs(10),
                            hello_at_port(&*rt, s, owner, &shape),
                        )
                        .await;
                        (matches!(r, Ok(Ok(()))), t.elapsed().as_millis() as f64)
                    }));
                }
                let (mut ok, mut lat) = (0usize, Vec::new());
                for t in tasks {
                    let (good, ms) = t.await.expect("hello");
                    ok += usize::from(good);
                    lat.push(ms);
                }
                eprintln!(
                    "SRAW7B storm agents={agents} shape={token} round={round} pool={size}: served={ok} drained_ms={} p50={:.0} p95={:.0} max={:.0}",
                    began.elapsed().as_millis(),
                    pct(&mut lat.clone(), 0.5),
                    pct(&mut lat.clone(), 0.95),
                    pct(&mut lat, 1.0)
                );
            }
        }
    }
}
