//! VEZHA-29 S-RAW-7, D9 (the acceptance of a hot path: no plan regression and p95 within +10 % of the OLD statement): the LAB of the agent side's
//! two hot paths, the OLD path (the statement on a connection of the in-tree pool, text and discipline as they were) against the NEW path (the
//! port on the agent pool) in ONE process, arms alternating round after round so that the load of the shared host is the same for both.
//!
//! * `last_seen_at`: the fleet's presence refresh. The code bounds a stream to ONE refresh per `LAST_SEEN_REFRESH_INTERVAL` (30 s) and the
//!   process to `LAST_SEEN_MAX_IN_FLIGHT` (8) at once, so a fleet of `N` connected agents offers `N / 30` statements a second whatever its frame
//!   rate (a frame every second per agent, a heartbeat every 10 s): the arm sends exactly that, open loop (every call is timed from the instant
//!   it was DUE, so a statement that waits for a place pays for it), with the process cap; a call that finds the cap full is counted as put off,
//!   as the product counts it.
//! * the policy read of a hello (and of every 30 s refresh): the five statements of `resolve_server_policy` (server/cluster/owner row, the
//!   licence facts, the two geo reads, the owner's mismatch policy) from `C` concurrent hellos, old = the five statements on one in-tree
//!   connection, new = `resolve_server_policy` through the port.
//!
//! Opt-in (`#[ignore]`, no gate, no assertion on a clock): `SRAW7_LAB_AGENTS` (default 1000), `SRAW7_LAB_SECS` (default 20),
//! `SRAW7_LAB_ROUNDS` (default 3), `SRAW7_LAB_HELLOS` (concurrent hellos, default 64); the numbers go to `rust-backend/TESTING.md`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::pg_pool::PgPool;
use crate::pg_test_harness::TestDb;

fn env_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// One line of the report: the arm, the per-round p50, p95 and p99, and how many calls were put off.
type LabRow = (String, Vec<f64>, Vec<f64>, Vec<f64>, usize);

#[derive(Default)]
struct Samples(Vec<f64>);

impl Samples {
    fn percentile(&mut self, p: f64) -> f64 {
        if self.0.is_empty() {
            return f64::NAN;
        }
        self.0.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
        let at = ((self.0.len() as f64 - 1.0) * p).round() as usize;
        self.0[at]
    }
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    values[values.len() / 2]
}

/// The OLD statement of the refresh, on the in-tree pool, as `LastSeenRefresher` ran it.
async fn old_touch(pool: &PgPool, server: Uuid) -> bool {
    let Some(conn) = pool
        .usable_connection_within(Duration::from_millis(250))
        .await
    else {
        return false;
    };
    conn.execute(
        "UPDATE servers SET last_seen_at = NOW() WHERE id = $1",
        &[&server],
    )
    .await
    .is_ok()
}

/// One arm of the refresh lab: `rate` statements a second for `secs`, open loop, at most 8 in flight.
async fn touch_arm<F, Fut>(servers: &[Uuid], rate: u64, secs: u64, call: F) -> (Samples, usize)
where
    F: Fn(Uuid) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = bool> + Send + 'static,
{
    let cap = Arc::new(Semaphore::new(8));
    let call = Arc::new(call);
    let samples = Arc::new(std::sync::Mutex::new(Samples::default()));
    let put_off = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let start = Instant::now();
    let total = rate * secs;
    let mut tasks = Vec::new();
    for n in 0..total {
        let due = start + Duration::from_secs_f64(n as f64 / rate as f64);
        tokio::time::sleep_until(tokio::time::Instant::from_std(due)).await;
        let Ok(permit) = cap.clone().try_acquire_owned() else {
            put_off.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            continue;
        };
        let (call, samples) = (call.clone(), samples.clone());
        let server = servers[(n as usize * 7919) % servers.len()];
        tasks.push(tokio::spawn(async move {
            let ok = call(server).await;
            let ms = due.elapsed().as_secs_f64() * 1000.0;
            drop(permit);
            if ok {
                samples.lock().expect("samples").0.push(ms);
            }
        }));
    }
    for task in tasks {
        let _ = task.await;
    }
    let samples = std::mem::take(&mut *samples.lock().expect("samples"));
    (samples, put_off.load(std::sync::atomic::Ordering::Relaxed))
}

const OLD_POLICY: &str = "SELECT s.cluster_id, s.platform_paused, COALESCE(s.pinned_ip, '') AS pinned_ip, s.ip_stick_mode, s.ingest_mode, c.owner_id, \
     c.enabled_collectors_json, u.id AS owner_row_id, u.blocked_at AS owner_blocked_at, u.deleted_at AS owner_deleted_at, \
     u.platform_paused AS owner_platform_paused, u.is_admin AS owner_is_admin \
     FROM servers s JOIN clusters c ON c.id = s.cluster_id LEFT JOIN app_users u ON u.id = c.owner_id WHERE s.id = $1";
const OLD_LICENCE: &str = "SELECT CURRENT_DATE AS db_date, l.level, l.start_date, l.end_date, l.is_active, \
     (l.paused_at IS NOT NULL) AS paused, (l.deleted_at IS NOT NULL) AS deleted, sla.activates_at, (sla.deactivated_at IS NOT NULL) AS deactivated \
     FROM server_license_assignments sla JOIN licenses l ON l.id = sla.license_id WHERE sla.server_id = $1 \
     ORDER BY sla.activates_at DESC, sla.created_at DESC, sla.id";

/// The five statements of one hello's policy read, on ONE connection of the in-tree pool, as `load_policy_facts` ran them.
async fn old_policy(pool: &PgPool, server: Uuid, owner: Uuid) -> bool {
    let Ok(conn) = pool.get().await else {
        return false;
    };
    let ok = async {
        conn.query_opt(OLD_POLICY, &[&server]).await?;
        conn.query(OLD_LICENCE, &[&server]).await?;
        conn.query(
            "SELECT level, code FROM geo_blocks WHERE customer_id = $1",
            &[&owner],
        )
        .await?;
        conn.query(
            "SELECT level, code FROM global_geo_blocks WHERE block_type IN ('Ingress', 'Total')",
            &[],
        )
        .await?;
        conn.query_opt(
            "SELECT ip_mismatch_policy FROM app_users WHERE id = $1",
            &[&owner],
        )
        .await?;
        Ok::<(), tokio_postgres::Error>(())
    }
    .await;
    ok.is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in lab of the hot paths (VEZHA-29 S-RAW-7, D9); needs VEZHA_TEST_DATABASE_URL"]
async fn sraw7_lab_the_hot_paths_old_statement_against_the_port() {
    // a lab, not a test: it runs only when asked (`SRAW7_LAB=1`), so the database tier that runs every ignored test passes it at once
    if std::env::var("SRAW7_LAB").is_err() {
        return;
    }
    let agents = env_number("SRAW7_LAB_AGENTS", 1000);
    let secs = env_number("SRAW7_LAB_SECS", 20);
    let rounds = env_number("SRAW7_LAB_ROUNDS", 3);
    let hellos = env_number("SRAW7_LAB_HELLOS", 64) as usize;
    let db = TestDb::create().await.expect("the lab database");
    let admin = crate::connect_postgres(db.url(), "sraw7-lab-seed")
        .await
        .expect("seed connection");
    let owner = Uuid::new_v4();
    let cluster = Uuid::new_v4();
    let licence = Uuid::new_v4();
    admin
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name) VALUES ('{owner}', 'lab@sraw7.test', 'x', 'lab');
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'lab', 120);
             INSERT INTO servers (id, cluster_id, name) SELECT gen_random_uuid(), '{cluster}', 'lab-' || n FROM generate_series(1, {agents}) n;
             INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id)
               VALUES ('{licence}', '{owner}', 'Total', CURRENT_DATE - 30, 12, CURRENT_DATE + 300, '{owner}');
             INSERT INTO server_license_assignments (id, server_id, license_id, activates_at)
               SELECT gen_random_uuid(), id, '{licence}', CURRENT_DATE - 1 FROM servers;
             ANALYZE;"
        ))
        .await
        .expect("seed the lab");
    let servers: Vec<Uuid> = admin
        .query("SELECT id FROM servers", &[])
        .await
        .expect("the servers")
        .iter()
        .map(|r| r.get(0))
        .collect();

    // the old path: the in-tree pool as business-api builds it (10 connections); the new path: the agent pool as the composition builds it
    let old_pool = PgPool::with_config(
        db.url(),
        "sraw7-lab-old",
        crate::pg_pool::PoolConfig::new(10),
    )
    .await
    .expect("the in-tree pool");
    // `SRAW7_LAB_POOL`: the size of the agent pool under test (default: the product's, `AGENT_POOL_MAX_SIZE`), for the sweep of the decision
    let pool_size = env_number(
        "SRAW7_LAB_POOL",
        vezha_adapter_postgres::AGENT_POOL_MAX_SIZE as u64,
    ) as usize;
    let mut config = crate::bootstrap::config::agent_pool_config(db.url(), 10)
        .expect("the agent pool's configuration");
    config.max_size = pool_size;
    let runtime: Arc<dyn vezha_application::AgentRuntime> = Arc::new(
        vezha_adapter_postgres::PgAgentRepositories::lazy(&config)
            .expect("the agent runtime")
            .runtime,
    );
    let rate = (agents / 30).max(1);
    eprintln!(
        "SRAW7-LAB agents={agents} refresh_rate={rate}/s secs={secs} rounds={rounds} hellos={hellos} agent_pool={} in_tree_pool={}",
        pool_size,
        old_pool.stats().max_size
    );
    // warm both (a connection each, the statement prepared)
    for server in servers.iter().take(16) {
        old_touch(&old_pool, *server).await;
        let _ = runtime.touch_last_seen(*server).await;
    }

    let mut rows: Vec<LabRow> = Vec::new();
    let (mut old_p50, mut old_p95, mut old_p99, mut new_p50, mut new_p95, mut new_p99) =
        (vec![], vec![], vec![], vec![], vec![], vec![]);
    let (mut old_off, mut new_off) = (0usize, 0usize);
    for round in 0..rounds {
        let pool = old_pool.clone();
        let (mut old, off) = touch_arm(&servers, rate, secs, move |s| {
            let pool = pool.clone();
            async move { old_touch(&pool, s).await }
        })
        .await;
        old_p50.push(old.percentile(0.50));
        old_p95.push(old.percentile(0.95));
        old_p99.push(old.percentile(0.99));
        old_off += off;
        let runtime = runtime.clone();
        let (mut new, off) = touch_arm(&servers, rate, secs, move |s| {
            let runtime = runtime.clone();
            async move { runtime.touch_last_seen(s).await.is_ok() }
        })
        .await;
        new_p50.push(new.percentile(0.50));
        new_p95.push(new.percentile(0.95));
        new_p99.push(new.percentile(0.99));
        new_off += off;
        eprintln!(
            "SRAW7-LAB refresh round {round}: old p50 {:.2} p95 {:.2} p99 {:.2} ms | new p50 {:.2} p95 {:.2} p99 {:.2} ms",
            old_p50[round as usize],
            old_p95[round as usize],
            old_p99[round as usize],
            new_p50[round as usize],
            new_p95[round as usize],
            new_p99[round as usize]
        );
    }
    rows.push((
        "refresh old".into(),
        old_p50.clone(),
        old_p95.clone(),
        old_p99.clone(),
        old_off,
    ));
    rows.push((
        "refresh new".into(),
        new_p50.clone(),
        new_p95.clone(),
        new_p99.clone(),
        new_off,
    ));

    // the policy read of C concurrent hellos, repeated
    let (mut hold_p50, mut hold_p95, mut hold_p99, mut hnew_p50, mut hnew_p95, mut hnew_p99) =
        (vec![], vec![], vec![], vec![], vec![], vec![]);
    for _ in 0..rounds {
        for arm in ["old", "new"] {
            let mut samples = Samples::default();
            for batch in 0..20 {
                let mut tasks = Vec::new();
                for k in 0..hellos {
                    let server = servers[(batch * hellos + k) % servers.len()];
                    let (pool, runtime) = (old_pool.clone(), runtime.clone());
                    tasks.push(tokio::spawn(async move {
                        let started = Instant::now();
                        let ok = if arm == "old" {
                            old_policy(&pool, server, owner).await
                        } else {
                            let line = crate::grpc_modes::resolve_server_policy_probe(
                                &*runtime, server, None, None,
                            )
                            .await;
                            !line.starts_with("status")
                        };
                        (ok, started.elapsed().as_secs_f64() * 1000.0)
                    }));
                }
                for task in tasks {
                    let (ok, ms) = task.await.expect("a hello");
                    if ok {
                        samples.0.push(ms);
                    }
                }
            }
            let (p50, p95, p99) = (
                samples.percentile(0.5),
                samples.percentile(0.95),
                samples.percentile(0.99),
            );
            if arm == "old" {
                hold_p50.push(p50);
                hold_p95.push(p95);
                hold_p99.push(p99);
            } else {
                hnew_p50.push(p50);
                hnew_p95.push(p95);
                hnew_p99.push(p99);
            }
        }
    }
    rows.push(("policy read old".into(), hold_p50, hold_p95, hold_p99, 0));
    rows.push(("policy read new".into(), hnew_p50, hnew_p95, hnew_p99, 0));
    eprintln!("SRAW7-LAB | arm | p50 ms (median of rounds) | p95 ms | p99 ms | put off |");
    for (label, p50, p95, p99, off) in rows {
        eprintln!(
            "SRAW7-LAB | {label} | {:.2} | {:.2} | {:.2} | {off} |",
            median(p50),
            median(p95),
            median(p99)
        );
    }
}
