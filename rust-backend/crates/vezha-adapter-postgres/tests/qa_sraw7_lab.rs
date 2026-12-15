//! VEZHA-29 S-RAW-7 QA: the LABS of the agent pool (opt-in: `QA_SRAW7_LAB=<name>[,<name>]`, nothing is asserted on a clock; the numbers go to
//! `rust-backend/TESTING.md`). Names: `blackhole` (a REAL kernel hole, needs `VEZHA_TEST_NETFAULT=1`, `CAP_NET_ADMIN` and a NUMERIC host in
//! `VEZHA_TEST_DATABASE_URL`), `locks` (head-of-line blocking: rows of `servers` locked while other agents work), `fleet` (the steady
//! load of a fleet of N agents at the rate the code runs: 5 reads and a refresh per stream per 30 s).

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::favorites_db::FavoritesDb;
use common::qa_hole::{Hole, Kind};
use diesel::QueryableByName;
use diesel::sql_types::BigInt;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::{PgAgentRuntime, PgConfig, PgPool, PlanCacheMode, SocketGuard};
use vezha_application::agent_runtime::{AgentRuntime, HelloRecord};

fn wanted(name: &str) -> bool {
    std::env::var("QA_SRAW7_LAB")
        .map(|v| v.split(',').any(|n| n == name || n == "all"))
        .unwrap_or(false)
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// The agent pool as the composition root builds it (see `agent_pool_config`): production bounds, custom plans, the database zone.
fn production(url: &str, size: usize) -> PgConfig {
    PgConfig::new(url, size)
        .expect("config")
        .with_socket_guard(SocketGuard::production())
        .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
        .with_verify_idle_after(vezha_adapter_postgres::config::DEFAULT_VERIFY_IDLE_AFTER)
        .with_statement_timeout(Duration::from_secs(15))
        .with_database_time_zone()
}

#[derive(QueryableByName)]
struct N {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

async fn sessions(url: &str) -> i64 {
    let mut c = AsyncPgConnection::establish_for_lab(url).await;
    diesel::sql_query(
        "SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'",
    )
    .get_result::<N>(&mut c)
    .await
    .expect("count")
    .n
}

trait Establish {
    async fn establish_for_lab(url: &str) -> AsyncPgConnection;
}
impl Establish for AsyncPgConnection {
    async fn establish_for_lab(url: &str) -> AsyncPgConnection {
        use diesel_async::AsyncConnection;
        AsyncPgConnection::establish(url)
            .await
            .expect("a connection")
    }
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}

async fn seed(url: &str, agents: u64) -> (Uuid, Vec<Uuid>) {
    let mut c = AsyncPgConnection::establish_for_lab(url).await;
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
    #[derive(QueryableByName)]
    struct Id {
        #[diesel(sql_type = diesel::sql_types::Uuid)]
        id: Uuid,
    }
    let ids: Vec<Id> = diesel::sql_query("SELECT id FROM servers ORDER BY name")
        .load(&mut c)
        .await
        .expect("ids");
    (owner, ids.into_iter().map(|r| r.id).collect())
}

/// What a hello does at the port, in the order of the code: the policy row (with the owner's mismatch policy since S-RAW-7b), the licence,
/// the geo rules, the hello's write (the pin is a no-op for a server with no address).
async fn hello_at_port(rt: &dyn AgentRuntime, server: Uuid, owner: Uuid) -> Result<(), String> {
    rt.policy_row(server).await.map_err(|e| e.to_string())?;
    rt.licence_facts(server).await.map_err(|e| e.to_string())?;
    rt.geo_rules(owner).await.map_err(|e| e.to_string())?;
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
    .map_err(|e| e.to_string())
}

/// The 30 s refresh of a live stream: the policy reads and the licence days.
async fn policy_cycle(rt: &dyn AgentRuntime, server: Uuid, owner: Uuid) -> Result<(), String> {
    rt.policy_row(server).await.map_err(|e| e.to_string())?;
    rt.licence_facts(server).await.map_err(|e| e.to_string())?;
    rt.geo_rules(owner).await.map_err(|e| e.to_string())?;
    rt.licence_facts(server).await.map_err(|e| e.to_string())?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in lab (QA_SRAW7_LAB=blackhole), needs VEZHA_TEST_DATABASE_URL"]
async fn qa_sraw7_lab_blackhole() {
    if !wanted("blackhole") {
        return;
    }
    for gap_ms in [300u64, 900, 1300] {
        let db = FavoritesDb::create().await;
        let (owner, servers) = seed(db.url(), 16).await;
        let rt = Arc::new(PgAgentRuntime::new(
            PgPool::build(&production(db.url(), 4)).expect("pool"),
        ));
        // warm four connections: concurrent callers
        let mut warm = Vec::new();
        for s in servers.iter().take(8).copied() {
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
        tokio::time::sleep(Duration::from_millis(gap_ms)).await;
        let hole = Hole::to(db.url(), Kind::Full);
        hole.open();
        let mut outcomes = Vec::new();
        let began = Instant::now();
        // a refresh every 250 ms for 6 s, each bounded at 1 s as `LastSeenRefresher` does (at most 8 in flight)
        let mut tasks = Vec::new();
        for k in 0..24usize {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let (rt, s) = (rt.clone(), servers[k % servers.len()]);
            tasks.push(tokio::spawn(async move {
                let t = Instant::now();
                let r = tokio::time::timeout(Duration::from_secs(1), rt.touch_last_seen(s)).await;
                (
                    match r {
                        Ok(Ok(())) => "ok",
                        Ok(Err(_)) => "err",
                        Err(_) => "cut at 1 s",
                    },
                    t.elapsed().as_millis(),
                )
            }));
        }
        for t in tasks {
            outcomes.push(t.await.expect("task"));
        }
        let cut = outcomes.iter().filter(|o| o.0 == "cut at 1 s").count();
        let errs = outcomes.iter().filter(|o| o.0 == "err").count();
        let oks = outcomes.iter().filter(|o| o.0 == "ok").count();
        let longest = outcomes.iter().map(|o| o.1).max().unwrap_or(0);
        // the hello path has no bound of its own at the port (the handler's deadline is): how long would it hold on its own?
        let hello_started = Instant::now();
        let hello = tokio::time::timeout(
            Duration::from_secs(45),
            policy_cycle(&*rt, servers[0], owner),
        )
        .await;
        let hello_took = hello_started.elapsed();
        let stats_in_hole = rt.pool().stats();
        hole.heal();
        let healed = Instant::now();
        let mut recovered = None;
        for _ in 0..200 {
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
            "QA-SRAW7-LAB blackhole gap {gap_ms} ms: warm pool size {size}; 24 refreshes in the hole: ok {oks}, error {errs}, cut by the 1 s bound {cut}, longest {longest} ms (hole open {:?}); \
             one policy cycle on its own: {:?} after {hello_took:?}; pool in the hole {:?}; recovered {:?} after the heal; server sessions right after heal {after_heal}, 35 s later {later}",
            began.elapsed(),
            hello.map(|r| r.is_ok()),
            stats_in_hole,
            recovered
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in lab (QA_SRAW7_LAB=locks), needs VEZHA_TEST_DATABASE_URL"]
async fn qa_sraw7_lab_locks() {
    if !wanted("locks") {
        return;
    }
    let window = Duration::from_secs(number("QA_SRAW7_LAB_SECS", 30));
    // (label, pool size, lock_timeout of the pool): the old in-tree pool's size, the S-RAW-7 pool of four as it was built (no lock bound), and
    // the pool as S-RAW-7b builds it (`AGENT_POOL_MAX_SIZE`, or `QA_SRAW7_LAB_POOL`) with its `lock_timeout` of 1 s
    let chosen = number(
        "QA_SRAW7_LAB_POOL",
        vezha_adapter_postgres::AGENT_POOL_MAX_SIZE as u64,
    ) as usize;
    for (label, pool_size, lock_ms) in [
        (
            "pool 10 (the in-tree pool's size), no lock bound".to_string(),
            10usize,
            None,
        ),
        (
            "pool 4 as S-RAW-7 built it, no lock bound".to_string(),
            4,
            None,
        ),
        (
            format!("pool {chosen} (S-RAW-7b), no lock bound"),
            chosen,
            None,
        ),
        (
            format!("pool {chosen} (S-RAW-7b), lock_timeout 1 s"),
            chosen,
            Some(1000u64),
        ),
    ] {
        let db = FavoritesDb::create().await;
        let (owner, servers) = seed(db.url(), 64).await;
        let mut config = production(db.url(), pool_size);
        if let Some(ms) = lock_ms {
            config = config.with_lock_timeout(Duration::from_millis(ms));
        }
        let rt = Arc::new(PgAgentRuntime::new(PgPool::build(&config).expect("pool")));
        // a long lock on four server rows (a DBA session, a migration step): UPDATEs of those rows wait, reads do not
        let mut holder = AsyncPgConnection::establish_for_lab(db.url()).await;
        // (`QA_SRAW7_LAB_LOCKED`: how many rows are locked, 4 as the QA measured it; S-RAW-7b asks for as many as the pool has connections)
        let locked_count = number("QA_SRAW7_LAB_LOCKED", 4) as usize;
        let locked: Vec<Uuid> = servers.iter().take(locked_count).copied().collect();
        let list = locked
            .iter()
            .map(|s| format!("'{s}'"))
            .collect::<Vec<_>>()
            .join(",");
        holder
            .batch_execute(&format!(
                "BEGIN; SELECT 1 FROM servers WHERE id IN ({list}) FOR UPDATE"
            ))
            .await
            .expect("lock");
        let others: Vec<Uuid> = servers.iter().skip(locked_count.max(8)).copied().collect();
        let began = Instant::now();
        // the four agents of the locked rows: a hello (bounded by the handler's 10 s deadline, a dropped call closes its connection), then
        // their reconnect after 3 s, over and over
        let mut stuck = Vec::new();
        for s in &locked {
            let (rt, s) = (rt.clone(), *s);
            stuck.push(tokio::spawn(async move {
                let (mut tries, mut failed) = (0usize, 0usize);
                while began.elapsed() < window {
                    tries += 1;
                    let r = tokio::time::timeout(
                        Duration::from_secs(10),
                        hello_at_port(&*rt, s, owner),
                    )
                    .await;
                    if !matches!(r, Ok(Ok(()))) {
                        failed += 1;
                    }
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                (tries, failed)
            }));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        // the other agents: a refresh every 50 ms (bounded at 1 s as the product does), a hello every 400 ms
        let mut touches = Vec::new();
        let mut hellos = Vec::new();
        let mut k = 0usize;
        while began.elapsed() < window {
            tokio::time::sleep(Duration::from_millis(50)).await;
            k += 1;
            let (rt1, s1) = (rt.clone(), others[k % others.len()]);
            touches.push(tokio::spawn(async move {
                let t = Instant::now();
                let r = tokio::time::timeout(Duration::from_secs(1), rt1.touch_last_seen(s1)).await;
                (matches!(r, Ok(Ok(()))), t.elapsed().as_millis())
            }));
            if k.is_multiple_of(8) {
                let (rt2, s2) = (rt.clone(), others[(k * 3) % others.len()]);
                hellos.push(tokio::spawn(async move {
                    let t = Instant::now();
                    let r = tokio::time::timeout(
                        Duration::from_secs(10),
                        hello_at_port(&*rt2, s2, owner),
                    )
                    .await;
                    (matches!(r, Ok(Ok(()))), t.elapsed().as_millis())
                }));
            }
        }
        let mut touch_ok = 0usize;
        let mut touch_ms = Vec::new();
        for t in touches {
            let (ok, ms) = t.await.expect("touch");
            touch_ok += usize::from(ok);
            touch_ms.push(ms as f64);
        }
        let mut hello_ok = 0usize;
        let mut hello_ms = Vec::new();
        for h in hellos {
            let (ok, ms) = h.await.expect("hello");
            hello_ok += usize::from(ok);
            hello_ms.push(ms as f64);
        }
        let waited = began.elapsed();
        holder.batch_execute("ROLLBACK").await.expect("unlock");
        let mut stuck_report = Vec::new();
        for s in stuck {
            stuck_report.push(s.await.expect("stuck"));
        }
        eprintln!(
            "QA-SRAW7-LAB locks [{label}] {locked_count} rows locked for {waited:?}: other agents' refreshes ok {touch_ok}/{} (p95 {:.0} ms); hellos ok {hello_ok}/{} (p50 {:.0} ms, p95 {:.0} ms, max {:.0} ms); the four locked agents (tries, failed): {stuck_report:?}",
            touch_ms.len(),
            pct(&mut touch_ms, 0.95),
            hello_ms.len(),
            pct(&mut hello_ms.clone(), 0.5),
            pct(&mut hello_ms.clone(), 0.95),
            pct(&mut hello_ms, 1.0),
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in lab (QA_SRAW7_LAB=fleet), needs VEZHA_TEST_DATABASE_URL"]
async fn qa_sraw7_lab_fleet() {
    if !wanted("fleet") {
        return;
    }
    let secs = number("QA_SRAW7_LAB_SECS", 45);
    for agents in [5_000u64, 10_000, 15_000, 20_000] {
        for pool_size in [4usize, 10] {
            let db = FavoritesDb::create().await;
            let (owner, servers) = seed(db.url(), agents).await;
            let rt: Arc<dyn AgentRuntime> = Arc::new(PgAgentRuntime::new(
                PgPool::build(&production(db.url(), pool_size)).expect("pool"),
            ));
            // warm
            for s in servers.iter().take(8) {
                let _ = policy_cycle(&*rt, *s, owner).await;
            }
            let began = Instant::now();
            let mut tasks = Vec::new();
            for (k, s) in servers.iter().enumerate() {
                let (rt, s) = (rt.clone(), *s);
                // every stream's policy loop and refresh tick every 30 s from a start spread over the first 30 s
                let phase = Duration::from_millis((k as u64 * 6007) % 30_000);
                tasks.push(tokio::spawn(async move {
                    let mut cycles = Vec::new();
                    let mut touches = Vec::new();
                    let mut failed = 0usize;
                    tokio::time::sleep(phase).await;
                    while began.elapsed() < Duration::from_secs(secs) {
                        let t = Instant::now();
                        if policy_cycle(&*rt, s, owner).await.is_err() {
                            failed += 1;
                        } else {
                            cycles.push(t.elapsed().as_secs_f64() * 1000.0);
                        }
                        let t = Instant::now();
                        match tokio::time::timeout(Duration::from_secs(1), rt.touch_last_seen(s))
                            .await
                        {
                            Ok(Ok(())) => touches.push(t.elapsed().as_secs_f64() * 1000.0),
                            _ => failed += 1,
                        }
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    (cycles, touches, failed)
                }));
            }
            let (mut cycles, mut touches, mut failed) = (Vec::new(), Vec::new(), 0usize);
            for t in tasks {
                let (c, h, f) = t.await.expect("agent");
                cycles.extend(c);
                touches.extend(h);
                failed += f;
            }
            eprintln!(
                "QA-SRAW7-LAB fleet agents {agents} pool {pool_size} ({secs} s): policy cycles {} p50 {:.1} p95 {:.1} p99 {:.1} ms; refreshes {} p50 {:.1} p95 {:.1} p99 {:.1} ms; failed {failed}",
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

// ---------------------------------------------------------------------------------------------------------------------------------

/// `capacity`: the closed-loop throughput of the agent pool per size (what one connection's service time is on this host): 64 callers
/// hammer one read (the licence facts) and the keyed write (the refresh) for 8 s each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in lab (QA_SRAW7_LAB=capacity), needs VEZHA_TEST_DATABASE_URL"]
async fn qa_sraw7_lab_capacity() {
    if !wanted("capacity") {
        return;
    }
    let db = FavoritesDb::create().await;
    let (_owner, servers) = seed(db.url(), 2000).await;
    for pool_size in [2usize, 4, 6, 8, 10, 16] {
        let rt: Arc<dyn AgentRuntime> = Arc::new(PgAgentRuntime::new(
            PgPool::build(&production(db.url(), pool_size)).expect("pool"),
        ));
        for kind in ["read(licence_facts)", "write(touch_last_seen)"] {
            let deadline = Instant::now() + Duration::from_secs(8);
            let mut tasks = Vec::new();
            for t in 0..64usize {
                let (rt, servers) = (rt.clone(), servers.clone());
                tasks.push(tokio::spawn(async move {
                    let (mut n, mut lat) = (0u64, Vec::new());
                    while Instant::now() < deadline {
                        let s = servers[(t * 131 + n as usize * 7) % servers.len()];
                        let started = Instant::now();
                        let ok = if kind.starts_with("read") {
                            rt.licence_facts(s).await.is_ok()
                        } else {
                            rt.touch_last_seen(s).await.is_ok()
                        };
                        if ok {
                            n += 1;
                            lat.push(started.elapsed().as_secs_f64() * 1000.0);
                        }
                    }
                    (n, lat)
                }));
            }
            let (mut total, mut lat) = (0u64, Vec::new());
            for t in tasks {
                let (n, l) = t.await.expect("caller");
                total += n;
                lat.extend(l);
            }
            eprintln!(
                "QA-SRAW7-LAB capacity pool {pool_size} {kind}: {:.0} calls/s, so {:.2} ms of one connection per call; latency under 64 callers p50 {:.1} p95 {:.1} ms",
                total as f64 / 8.0,
                pool_size as f64 * 1000.0 / (total as f64 / 8.0),
                pct(&mut lat.clone(), 0.5),
                pct(&mut lat, 0.95)
            );
        }
    }
}

/// `storm`: N agents say hello at the same instant (a restart of a fleet): at the port, each hello is the five reads and the write; the
/// handler bounds the whole hello at 10 s. How many are served, how many fail, how long the storm takes to drain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in lab (QA_SRAW7_LAB=storm), needs VEZHA_TEST_DATABASE_URL"]
async fn qa_sraw7_lab_storm() {
    if !wanted("storm") {
        return;
    }
    let db = FavoritesDb::create().await;
    let (owner, servers) = seed(db.url(), 5000).await;
    for agents in [500usize, 1000, 2000, 5000] {
        for pool_size in [4usize, 10] {
            let rt: Arc<dyn AgentRuntime> = Arc::new(PgAgentRuntime::new(
                PgPool::build(&production(db.url(), pool_size)).expect("pool"),
            ));
            let _ = policy_cycle(&*rt, servers[0], owner).await;
            let began = Instant::now();
            let mut tasks = Vec::new();
            for s in servers.iter().take(agents) {
                let (rt, s) = (rt.clone(), *s);
                tasks.push(tokio::spawn(async move {
                    let t = Instant::now();
                    let r = tokio::time::timeout(
                        Duration::from_secs(10),
                        hello_at_port(&*rt, s, owner),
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
                "QA-SRAW7-LAB storm {agents} simultaneous hellos, pool {pool_size}: served {ok}/{agents} within the 10 s deadline, drained in {:?}; latency p50 {:.0} p95 {:.0} max {:.0} ms",
                began.elapsed(),
                pct(&mut lat.clone(), 0.5),
                pct(&mut lat.clone(), 0.95),
                pct(&mut lat, 1.0)
            );
        }
    }
}
