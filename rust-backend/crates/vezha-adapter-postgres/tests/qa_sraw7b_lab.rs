//! VEZHA-29 S-RAW-7b QA: the LABS (opt-in: `QA_SRAW7B_LAB=<name>[,<name>]`, nothing is asserted on a clock; the numbers go to
//! `rust-backend/TESTING.md`). Names:
//!
//! * `recovery`: a RECONNECT STORM with the agent's real retry rule (`agent/src/grpc/reconnect.rs`: after a failed or refused hello it waits a
//!   FIXED 5 s with no jitter, then says hello again): N agents say hello at one instant, each hello is bounded at the handler's 10 s, a hello
//!   that fails is retried 5 s after it failed. Measured: the time until the LAST agent is served, the hellos tried (the retry amplification) and
//!   how many failed. Arms (pool size x acquire bound) alternate, the starting arm rotates round after round.
//! * `delete`: server DELETES (a heavy one: many incident events) while a fleet of agents hammers the agent pool: frame writes of the victims'
//!   own agents (they wait for the delete's row lock and are cut at the lock bound), hellos, bootstrap-token takes. Counted: deletes that
//!   failed, their duration, the writes that failed, the takes that failed.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::{
    PgAgentRuntime, PgConfig, PgPool, PgServerRegistry, PlanCacheMode, SocketGuard,
};
use vezha_application::agent_runtime::{AgentRuntime, HelloRecord};
use vezha_application::server_registry::ServerRegistry;

fn wanted(name: &str) -> bool {
    std::env::var("QA_SRAW7B_LAB")
        .map(|v| v.split(',').any(|n| n == name || n == "all"))
        .unwrap_or(false)
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn production(url: &str, size: usize, acquire_secs: u64) -> PgConfig {
    let mut config = PgConfig::new(url, size)
        .expect("config")
        .with_socket_guard(SocketGuard::production())
        .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
        .with_verify_idle_after(vezha_adapter_postgres::config::DEFAULT_VERIFY_IDLE_AFTER)
        .with_statement_timeout(Duration::from_secs(15))
        .with_lock_timeout(Duration::from_secs(1))
        .with_database_time_zone();
    config.acquire_timeout = Duration::from_secs(acquire_secs);
    config
}

#[derive(QueryableByName)]
struct Id {
    #[diesel(sql_type = diesel::sql_types::Uuid)]
    id: Uuid,
}

async fn seed(url: &str, agents: u64) -> (Uuid, Uuid, Vec<Uuid>) {
    let mut c = AsyncPgConnection::establish(url)
        .await
        .expect("a connection");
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
    (owner, cluster, ids.into_iter().map(|r| r.id).collect())
}

async fn hello_at_port(rt: &dyn AgentRuntime, server: Uuid, owner: Uuid) -> Result<(), String> {
    let e = |e: vezha_application::RepoError| e.to_string();
    rt.policy_row(server).await.map_err(e)?;
    rt.licence_facts(server).await.map_err(e)?;
    rt.geo_rules(owner).await.map_err(e)?;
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

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}

/// The arms: (pool size, acquire bound in seconds), rotated so that the starting arm changes every round.
fn arms(round: usize) -> Vec<(usize, u64)> {
    let sizes: Vec<usize> = std::env::var("QA_SRAW7B_SIZES")
        .unwrap_or_else(|_| "4,6,8".into())
        .split(',')
        .filter_map(|n| n.parse().ok())
        .collect();
    let bounds: Vec<u64> = std::env::var("QA_SRAW7B_BOUNDS")
        .unwrap_or_else(|_| "5,9".into())
        .split(',')
        .filter_map(|n| n.parse().ok())
        .collect();
    let mut v: Vec<(usize, u64)> = sizes
        .iter()
        .flat_map(|s| bounds.iter().map(move |b| (*s, *b)))
        .collect();
    let len = v.len().max(1);
    v.rotate_left(round % len);
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in lab (QA_SRAW7B_LAB=recovery), needs VEZHA_TEST_DATABASE_URL"]
async fn qa_sraw7b_lab_recovery() {
    if !wanted("recovery") {
        return;
    }
    let agents = number("QA_SRAW7B_AGENTS", 5000);
    let rounds = number("QA_SRAW7B_ROUNDS", 5) as usize;
    let db = FavoritesDb::create().await;
    let (owner, _, servers) = seed(db.url(), agents).await;
    for round in 0..rounds {
        for (size, bound) in arms(round) {
            {
                let mut c = AsyncPgConnection::establish(db.url()).await.expect("c");
                c.batch_execute("VACUUM servers").await.expect("vacuum");
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            let rt: Arc<dyn AgentRuntime> = Arc::new(PgAgentRuntime::new(
                PgPool::build(&production(db.url(), size, bound)).expect("pool"),
            ));
            // a warm pool
            let mut warm = Vec::new();
            for s in servers.iter().take(size) {
                let (rt, s) = (rt.clone(), *s);
                warm.push(tokio::spawn(async move {
                    let _ = hello_at_port(&*rt, s, owner).await;
                }));
            }
            for w in warm {
                w.await.expect("warm");
            }
            let began = Instant::now();
            let tried = Arc::new(AtomicUsize::new(0));
            let failed = Arc::new(AtomicUsize::new(0));
            // `QA_SRAW7B_ADMIT` (default 0 = off): a bound on the hellos that are IN the pool at once (a semaphore in front of the
            // hello, the wait for its place inside the hello's 10 s): the mitigation the QA proposes, measured, not a product feature
            let admit = number("QA_SRAW7B_ADMIT", 0) as usize;
            let gate = Arc::new(tokio::sync::Semaphore::new(if admit == 0 {
                tokio::sync::Semaphore::MAX_PERMITS
            } else {
                admit
            }));
            let mut tasks = Vec::new();
            for s in servers.iter().take(agents as usize) {
                let (rt, s, tried, failed, gate) =
                    (rt.clone(), *s, tried.clone(), failed.clone(), gate.clone());
                tasks.push(tokio::spawn(async move {
                    let mut first_ok_at = None;
                    for attempt in 0..8 {
                        tried.fetch_add(1, Ordering::Relaxed);
                        let r = tokio::time::timeout(Duration::from_secs(10), async {
                            let _place = gate.acquire().await.expect("gate");
                            hello_at_port(&*rt, s, owner).await
                        })
                        .await;
                        if matches!(r, Ok(Ok(()))) {
                            first_ok_at = Some((began.elapsed(), attempt));
                            break;
                        }
                        failed.fetch_add(1, Ordering::Relaxed);
                        // the agent's pacing after a stream that ended: a fixed 5 s, no jitter
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                    first_ok_at
                }));
            }
            let (mut at, mut never, mut first_try) = (Vec::new(), 0usize, 0usize);
            for t in tasks {
                match t.await.expect("agent") {
                    Some((when, attempt)) => {
                        at.push(when.as_secs_f64());
                        first_try += usize::from(attempt == 0);
                    }
                    None => never += 1,
                }
            }
            eprintln!(
                "QASRAW7B recovery agents={agents} round={round} pool={size} acquire={bound}s: all served after {:.1}s (p50 {:.1}s p95 {:.1}s), served on the first try {first_try}, hellos tried {}, failed {}, never served {never}",
                pct(&mut at.clone(), 1.0),
                pct(&mut at.clone(), 0.5),
                pct(&mut at, 0.95),
                tried.load(Ordering::Relaxed),
                failed.load(Ordering::Relaxed),
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in lab (QA_SRAW7B_LAB=delete), needs VEZHA_TEST_DATABASE_URL"]
async fn qa_sraw7b_lab_delete() {
    if !wanted("delete") {
        return;
    }
    let agents = number("QA_SRAW7B_AGENTS", 5000);
    let victims = number("QA_SRAW7B_VICTIMS", 12) as usize;
    let events = number("QA_SRAW7B_EVENTS", 200_000);
    let db = FavoritesDb::create().await;
    let (owner, cluster, servers) = seed(db.url(), agents).await;
    let victim_ids: Vec<Uuid> = servers.iter().take(victims).copied().collect();
    {
        let mut c = AsyncPgConnection::establish(db.url()).await.expect("c");
        for v in &victim_ids {
            c.batch_execute(&format!(
                "WITH i AS (INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global)
                            VALUES (gen_random_uuid(), '{cluster}', 'lab', '{v}', 'Alert', 'warning', false) RETURNING id)
                 INSERT INTO incident_events (id, incident_id, event_type, message)
                 SELECT gen_random_uuid(), i.id, 'Opened', 'event ' || n FROM i, generate_series(1, {events}) n;"
            ))
            .await
            .expect("events");
        }
        c.batch_execute("ANALYZE").await.expect("analyze");
    }
    let size = number("QA_SRAW7B_POOL", 6) as usize;
    let rt = Arc::new(PgAgentRuntime::new(
        PgPool::build(&production(db.url(), size, 9)).expect("pool"),
    ));
    let registry = PgServerRegistry::new(db.pool(2), db.pool(2));
    let go = Arc::new(AtomicBool::new(true));
    let others: Vec<Uuid> = servers.iter().skip(victims).copied().collect();
    // the fleet, UNDER the pool's capacity (the first version of this lab offered 2,000 writes a second to a pool of six that commits about 1,200 a
    // second on this host: its "failures" were saturation, not the lock): other agents' frames 150 a second, hellos 50 a second, a mint + take
    // 50 a second, and ONE hot agent on the server that is being deleted: a frame write every 2 ms (500 a second, 15,000 times its real rate),
    // so that the delete's row lock is always asked for by a frame write
    // counters: 0 other frames ok, 1 other frames failed, 2 hello ok, 3 hello failed, 4 take ok, 5 take failed, 6 victim frames ok,
    // 7 victim frames cut at the lock bound (an error), 8 victim frames cut by the caller's 1 s (not answered)
    let counters: Arc<[AtomicUsize; 9]> = Arc::new(Default::default());
    let current = Arc::new(AtomicUsize::new(usize::MAX));
    let victim_set = Arc::new(victim_ids.clone());
    let mut tasks = Vec::new();
    {
        let (rt, go, c, others) = (rt.clone(), go.clone(), counters.clone(), others.clone());
        tasks.push(tokio::spawn(async move {
            let mut k = 0usize;
            while go.load(Ordering::Relaxed) {
                k += 1;
                let (rt, s, c) = (rt.clone(), others[(k * 11) % others.len()], c.clone());
                tokio::spawn(async move {
                    let r =
                        tokio::time::timeout(Duration::from_secs(1), rt.touch_last_seen(s)).await;
                    match r {
                        Ok(Ok(())) => c[0].fetch_add(1, Ordering::Relaxed),
                        _ => c[1].fetch_add(1, Ordering::Relaxed),
                    };
                });
                tokio::time::sleep(Duration::from_micros(6600)).await;
            }
        }));
    }
    {
        let (rt, go, c, victims, current) = (
            rt.clone(),
            go.clone(),
            counters.clone(),
            victim_set.clone(),
            current.clone(),
        );
        tasks.push(tokio::spawn(async move {
            while go.load(Ordering::Relaxed) {
                let at = current.load(Ordering::Relaxed);
                if let Some(s) = victims.get(at).copied() {
                    let (rt, c) = (rt.clone(), c.clone());
                    tokio::spawn(async move {
                        let r = tokio::time::timeout(Duration::from_secs(1), rt.touch_last_seen(s))
                            .await;
                        match r {
                            Ok(Ok(())) => c[6].fetch_add(1, Ordering::Relaxed),
                            Ok(Err(_)) => c[7].fetch_add(1, Ordering::Relaxed),
                            Err(_) => c[8].fetch_add(1, Ordering::Relaxed),
                        };
                    });
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }));
    }
    {
        let (rt, go, c, others) = (rt.clone(), go.clone(), counters.clone(), others.clone());
        tasks.push(tokio::spawn(async move {
            let mut k = 0usize;
            while go.load(Ordering::Relaxed) {
                k += 1;
                let (rt, s, c) = (rt.clone(), others[(k * 7) % others.len()], c.clone());
                tokio::spawn(async move {
                    let r = tokio::time::timeout(
                        Duration::from_secs(10),
                        hello_at_port(&*rt, s, owner),
                    )
                    .await;
                    match r {
                        Ok(Ok(())) => c[2].fetch_add(1, Ordering::Relaxed),
                        _ => c[3].fetch_add(1, Ordering::Relaxed),
                    };
                });
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }));
    }
    {
        let (rt, go, c, others) = (rt.clone(), go.clone(), counters.clone(), others.clone());
        tasks.push(tokio::spawn(async move {
            let mut k = 0usize;
            while go.load(Ordering::Relaxed) {
                k += 1;
                let s = others[(k * 13) % others.len()];
                let hash = Uuid::new_v4().as_bytes().to_vec();
                let r = async {
                    rt.issue_bootstrap_token(hash.clone(), s, 5).await?;
                    rt.take_bootstrap_token(hash, s).await
                }
                .await;
                match r {
                    Ok(Some(_)) => c[4].fetch_add(1, Ordering::Relaxed),
                    _ => c[5].fetch_add(1, Ordering::Relaxed),
                };
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }));
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (mut ok, mut failed, mut durations) = (0usize, 0usize, Vec::new());
    for (at, v) in victim_ids.iter().enumerate() {
        current.store(at, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let t = Instant::now();
        match registry.delete(*v).await {
            Ok(()) => ok += 1,
            Err(e) => {
                failed += 1;
                eprintln!("QASRAW7B delete failed: {e}");
            }
        }
        durations.push(t.elapsed().as_secs_f64() * 1000.0);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    current.store(usize::MAX, Ordering::Relaxed);
    go.store(false, Ordering::Relaxed);
    for t in tasks {
        t.await.expect("task");
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let n = |i: usize| counters[i].load(Ordering::Relaxed);
    eprintln!(
        "QASRAW7B delete agents={agents} pool={size} events/victim={events}: deletes ok {ok} failed {failed}, duration p50 {:.0} ms p95 {:.0} ms max {:.0} ms; other frames ok {} failed {}; hellos ok {} failed {}; mint+take ok {} failed {}; the hot victim's frames: ok {} cut by the lock bound {} not answered in 1 s {}",
        pct(&mut durations.clone(), 0.5),
        pct(&mut durations.clone(), 0.95),
        pct(&mut durations, 1.0),
        n(0),
        n(1),
        n(2),
        n(3),
        n(4),
        n(5),
        n(6),
        n(7),
        n(8)
    );
}

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    n: i64,
}

async fn sessions(url: &str) -> i64 {
    let mut c = AsyncPgConnection::establish(url)
        .await
        .expect("a connection");
    diesel::sql_query(
        "SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'",
    )
    .get_result::<Count>(&mut c)
    .await
    .expect("count")
    .n
}

/// A REAL kernel black hole (`iptables DROP`, `VEZHA_TEST_NETFAULT=1`, `CAP_NET_ADMIN`, a NUMERIC host in `VEZHA_TEST_DATABASE_URL`) with the
/// pool AS BUILT (6 connections, lock 1 s, acquire 9 s): frames cut at their own 1 s, a hello that holds on its own, one agent's hung hello
/// against the others' frames (head of line across the six connections), and the recovery after the heal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in lab (QA_SRAW7B_LAB=blackhole), needs VEZHA_TEST_DATABASE_URL with a numeric host and VEZHA_TEST_NETFAULT=1"]
async fn qa_sraw7b_lab_blackhole() {
    if !wanted("blackhole") {
        return;
    }
    use common::qa_hole::{Hole, Kind};
    let db = FavoritesDb::create().await;
    let (owner, _, servers) = seed(db.url(), 64).await;
    let rt = Arc::new(PgAgentRuntime::new(
        PgPool::build(&production(db.url(), 6, 9)).expect("pool"),
    ));
    let mut warm = Vec::new();
    for s in servers.iter().take(12).copied() {
        let rt = rt.clone();
        warm.push(tokio::spawn(async move {
            for _ in 0..40 {
                let _ = rt.touch_last_seen(s).await;
            }
        }));
    }
    for w in warm {
        w.await.expect("warm");
    }
    let size = rt.pool().stats().size;
    let hole = Hole::to(db.url(), Kind::Full);
    hole.open();
    let began = Instant::now();
    // (a) eight hellos (the handler's 10 s deadline each) start AT ONCE in the hole and hold connections as long as they can
    let mut hellos = Vec::new();
    for s in servers.iter().skip(20).take(8).copied() {
        let rt = rt.clone();
        hellos.push(tokio::spawn(async move {
            let t = Instant::now();
            let r =
                tokio::time::timeout(Duration::from_secs(10), hello_at_port(&*rt, s, owner)).await;
            (r.is_ok(), t.elapsed().as_millis())
        }));
    }
    // (b) meanwhile the frames of the other agents: a refresh every 250 ms for 12 s, each bounded at 1 s as `LastSeenRefresher`
    let mut frames = Vec::new();
    for k in 0..48usize {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let (rt, s) = (rt.clone(), servers[k % 12]);
        frames.push(tokio::spawn(async move {
            let t = Instant::now();
            let r = tokio::time::timeout(Duration::from_secs(1), rt.touch_last_seen(s)).await;
            (
                match r {
                    Ok(Ok(())) => "ok",
                    Ok(Err(_)) => "err",
                    Err(_) => "cut",
                },
                t.elapsed().as_millis(),
            )
        }));
    }
    let mut frame_report = std::collections::BTreeMap::<&str, usize>::new();
    let mut longest_frame = 0;
    for f in frames {
        let (what, ms) = f.await.expect("frame");
        *frame_report.entry(what).or_default() += 1;
        longest_frame = longest_frame.max(ms);
    }
    let mut hello_ms = Vec::new();
    for h in hellos {
        let (_, ms) = h.await.expect("hello");
        hello_ms.push(ms as f64);
    }
    let in_hole = rt.pool().stats();
    let hole_open = began.elapsed();
    hole.heal();
    let healed = Instant::now();
    let mut recovered = None;
    for _ in 0..300 {
        if let Ok(Ok(())) =
            tokio::time::timeout(Duration::from_secs(1), rt.touch_last_seen(servers[1])).await
        {
            recovered = Some(healed.elapsed());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let after_heal = sessions(db.url()).await;
    tokio::time::sleep(Duration::from_secs(35)).await;
    let later = sessions(db.url()).await;
    eprintln!(
        "QASRAW7B blackhole pool 6 (warm size {size}): hole open {hole_open:?}; frames {frame_report:?} longest {longest_frame} ms; 8 simultaneous hellos in the hole: max {:.0} ms, p50 {:.0} ms; pool in the hole {in_hole:?}; recovered {recovered:?} after the heal; sessions after heal {after_heal}, 35 s later {later}",
        pct(&mut hello_ms.clone(), 1.0),
        pct(&mut hello_ms, 0.5)
    );
}
