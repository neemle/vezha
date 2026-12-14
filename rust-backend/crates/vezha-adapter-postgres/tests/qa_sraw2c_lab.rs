//! VEZHA-29 S-RAW-2c QA lab (database tier, `#[ignore]`d, prints tables, asserts no clock): the cells of the dev's table (writers x pool
//! size) before / after, each half of the change alone, and the planning cost of the typed statements seen by `pg_stat_statements`.
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::schema::{audit_log, clusters};
use vezha_adapter_postgres::{PgPool, PlanCacheMode, RepoError, SocketGuard};

#[derive(diesel::QueryableByName)]
struct Stat {
    #[diesel(sql_type = diesel::sql_types::Text)]
    head: String,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    calls: i64,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    plans: i64,
    #[diesel(sql_type = diesel::sql_types::Double)]
    plan_ms: f64,
    #[diesel(sql_type = diesel::sql_types::Double)]
    exec_ms: f64,
}

/// The planning cost of the two hottest typed statements as the SERVER counts it (`pg_stat_statements` with `track_planning`, created in
/// the admin database): 32 writers on a pool of 4, `auto` (the base) against `force_custom_plan`, per statement: calls, plans, mean planning
/// and execution time per plan / call, and the planning share of the execution. `QA2C_LAB=1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: QA2C_* environment, prints a table"]
async fn qa_sraw2c_lab_planning_cost() {
    use diesel_async::{AsyncConnection, AsyncPgConnection};
    let _ = NEEDS_DATABASE;
    if std::env::var("QA2C_LAB").is_err() {
        return;
    }
    let db = FavoritesDb::create().await;
    db.connection()
        .await
        .batch_execute(SEED)
        .await
        .expect("seed");
    let rows: Vec<(Uuid, String)> = {
        let mut c = db.connection().await;
        clusters::table
            .select((clusters::id, clusters::name))
            .load(&mut c)
            .await
            .expect("ids")
    };
    let rows = Arc::new(rows);
    let cluster = rows[0].0;
    let run = Duration::from_millis(env_u64("QA2C_RUN_MS", 4000));
    for (stmt, like) in [
        ("pk", "%from \"clusters\"%"),
        ("audit", "%insert into \"audit_log\"%"),
    ] {
        for (arm, mode) in [
            ("auto", None),
            ("custom", Some(PlanCacheMode::ForceCustomPlan)),
        ] {
            let mut admin = AsyncPgConnection::establish(&common::database_url())
                .await
                .expect("admin");
            admin
                .batch_execute("SELECT pg_stat_statements_reset()")
                .await
                .expect("pg_stat_statements");
            let mut cfg = db
                .config(4)
                .with_socket_guard(SocketGuard::production())
                .with_verify_idle_after(Duration::from_secs(5));
            cfg.acquire_timeout = Duration::from_secs(30);
            if let Some(m) = mode {
                cfg = cfg.with_plan_cache_mode(m);
            }
            let pool = Arc::new(PgPool::build(&cfg).unwrap());
            let began = Instant::now();
            let mut tasks = Vec::new();
            for c in 0..32usize {
                let pool = pool.clone();
                let rows = rows.clone();
                tasks.push(tokio::spawn(async move {
                    let mut i = c;
                    let mut n = 0u64;
                    while began.elapsed() < run {
                        if stmt == "audit" {
                            let mut conn = pool.get().await.expect("a connection");
                            conn.condemn();
                            diesel::insert_into(audit_log::table)
                                .values((
                                    audit_log::cluster_id.eq(cluster),
                                    audit_log::actor_type.eq("User"),
                                    audit_log::actor_id.eq(cluster),
                                    audit_log::action.eq("qa.insert"),
                                    audit_log::resource_type.eq("server"),
                                    audit_log::resource_id.eq(Some(cluster)),
                                    audit_log::ip.eq(Some("10.0.0.1")),
                                ))
                                .execute(&mut *conn)
                                .await
                                .expect("insert");
                            conn.absolve();
                        } else {
                            let (id, expected) = &rows[i % rows.len()];
                            assert_eq!(&lookup(&pool, *id).await.expect("lookup"), expected);
                        }
                        i += 1;
                        n += 1;
                    }
                    n
                }));
            }
            let mut total = 0;
            for t in tasks {
                total += t.await.unwrap();
            }
            let stats: Vec<Stat> = diesel::sql_query(format!(
                "SELECT left(regexp_replace(query, '[[:space:]]+', ' ', 'g'), 70) AS head, calls, plans, mean_plan_time AS plan_ms, mean_exec_time AS exec_ms \
                 FROM pg_stat_statements WHERE calls >= 100 AND query ILIKE '{like}' AND query NOT ILIKE '%pg_stat%' ORDER BY calls DESC LIMIT 2"
            ))
            .load(&mut admin)
            .await
            .expect("stats");
            for s in stats {
                println!(
                    "QA2C-PLAN {stmt:6} {arm:7} {total} calls in {:.1} s | calls {:>7} plans {:>7} | planning {:.4} ms per plan ({:.4} ms per call), exec {:.4} ms per call | planning/exec {:.0} % | {}",
                    began.elapsed().as_secs_f64(),
                    s.calls,
                    s.plans,
                    s.plan_ms,
                    s.plan_ms * s.plans as f64 / s.calls as f64,
                    s.exec_ms,
                    100.0 * (s.plan_ms * s.plans as f64 / s.calls as f64) / s.exec_ms.max(1e-9),
                    s.head
                );
            }
            pool.close();
        }
    }
}

const SEED: &str = "
INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, platform_paused, ip_mismatch_policy)
  VALUES ('a0000000-0000-4000-8000-000000000001', 'qa@sraw2c.test', 'x', 'Qa', false, now(), 'Free', false, 'Deny');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at)
  SELECT md5('c' || g)::uuid, 'a0000000-0000-4000-8000-000000000001', 'c-' || g, 60, now() FROM generate_series(1, 200) g;
";

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

async fn lookup(pool: &PgPool, id: Uuid) -> Result<String, RepoError> {
    let mut conn = pool.get().await?;
    conn.condemn();
    let result = clusters::table
        .filter(clusters::id.eq(id))
        .select(clusters::name)
        .first::<String>(&mut *conn)
        .await
        .map_err(RepoError::from);
    conn.absolve();
    result
}

#[derive(Clone, Copy)]
struct Arm {
    name: &'static str,
    mode: Option<PlanCacheMode>,
    window: Duration,
}

/// `QA2C_CELLS` (default `1/1,8/2,8/4,32/2,32/4,1/4,32/1`): `writers/pool` cells; `QA2C_STMT` (`pk` or `audit`); `QA2C_REPEAT` (5) alternating
/// repeats of the four arms (`before` = `auto` + every checkout verified, `mode` = the plan mode alone, `verify` = the window alone, `after` =
/// both: this slice); `QA2C_RUN_MS` (2500) per run. A closed loop: every writer checks out, runs one typed statement, returns, repeats.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: QA2C_* environment, prints a table"]
async fn qa_sraw2c_lab_cell_matrix() {
    let _ = NEEDS_DATABASE;
    if std::env::var("QA2C_LAB").is_err() {
        return; // a lab: the database tier only checks that it builds and starts; QA2C_LAB=1 runs it
    }
    let db = FavoritesDb::create().await;
    db.connection()
        .await
        .batch_execute(SEED)
        .await
        .expect("seed");
    let ids: Vec<(Uuid, String)> = {
        let mut c = db.connection().await;
        clusters::table
            .select((clusters::id, clusters::name))
            .load(&mut c)
            .await
            .expect("ids")
    };
    let rows = Arc::new(ids);
    let arms = [
        Arm {
            name: "before",
            mode: None,
            window: Duration::ZERO,
        },
        Arm {
            name: "mode",
            mode: Some(PlanCacheMode::ForceCustomPlan),
            window: Duration::ZERO,
        },
        Arm {
            name: "verify",
            mode: None,
            window: Duration::from_secs(5),
        },
        Arm {
            name: "after",
            mode: Some(PlanCacheMode::ForceCustomPlan),
            window: Duration::from_secs(5),
        },
    ];
    let cells =
        std::env::var("QA2C_CELLS").unwrap_or_else(|_| "1/1,8/2,8/4,32/2,32/4,1/4,32/1".into());
    let stmt = std::env::var("QA2C_STMT").unwrap_or_else(|_| "pk".into());
    let repeat = env_u64("QA2C_REPEAT", 5);
    let run = Duration::from_millis(env_u64("QA2C_RUN_MS", 2500));
    let cluster = rows[0].0;
    // (calls/s, p50, p95) of every run, by (cell, arm)
    type Sample = (f64, f64, f64);
    type Runs = std::collections::BTreeMap<(String, &'static str), Vec<Sample>>;
    let mut results: Runs = Default::default();
    for _ in 0..repeat {
        for cell in cells.split(',') {
            let (w, p) = cell.split_once('/').expect("writers/pool");
            let (writers, size): (usize, usize) = (w.parse().unwrap(), p.parse().unwrap());
            for arm in arms {
                let mut cfg = db
                    .config(size)
                    .with_socket_guard(SocketGuard::production())
                    .with_verify_idle_after(arm.window);
                cfg.acquire_timeout = Duration::from_secs(30);
                if let Some(m) = arm.mode {
                    cfg = cfg.with_plan_cache_mode(m);
                }
                let pool = Arc::new(PgPool::build(&cfg).unwrap());
                {
                    let mut held = Vec::new();
                    for _ in 0..size {
                        held.push(pool.get().await.unwrap());
                    }
                }
                let began = Instant::now();
                let mut tasks = Vec::new();
                for c in 0..writers {
                    let pool = pool.clone();
                    let rows = rows.clone();
                    let stmt = stmt.clone();
                    tasks.push(tokio::spawn(async move {
                        let mut lat = Vec::new();
                        let mut i = c;
                        while began.elapsed() < run {
                            let t = Instant::now();
                            if stmt == "audit" {
                                let mut conn = pool.get().await.expect("a connection");
                                conn.condemn();
                                diesel::insert_into(audit_log::table)
                                    .values((
                                        audit_log::cluster_id.eq(cluster),
                                        audit_log::actor_type.eq("User"),
                                        audit_log::actor_id.eq(cluster),
                                        audit_log::action.eq("qa.insert"),
                                        audit_log::resource_type.eq("server"),
                                        audit_log::resource_id.eq(Some(cluster)),
                                        audit_log::ip.eq(Some("10.0.0.1")),
                                    ))
                                    .execute(&mut *conn)
                                    .await
                                    .expect("insert");
                                conn.absolve();
                            } else {
                                let (id, expected) = &rows[i % rows.len()];
                                assert_eq!(&lookup(&pool, *id).await.expect("lookup"), expected);
                            }
                            lat.push(t.elapsed().as_secs_f64() * 1000.0);
                            i += 1;
                        }
                        lat
                    }));
                }
                let mut all = Vec::new();
                for t in tasks {
                    all.extend(t.await.unwrap());
                }
                let secs = began.elapsed().as_secs_f64();
                all.sort_by(|a, b| a.partial_cmp(b).unwrap());
                let pct = |q: f64| all[((all.len() as f64 - 1.0) * q).round() as usize];
                results
                    .entry((cell.to_string(), arm.name))
                    .or_default()
                    .push((all.len() as f64 / secs, pct(0.5), pct(0.95)));
                pool.close();
            }
        }
    }
    let median = |v: &Vec<(f64, f64, f64)>, f: fn(&(f64, f64, f64)) -> f64| {
        let mut x: Vec<f64> = v.iter().map(f).collect();
        x.sort_by(|a, b| a.partial_cmp(b).unwrap());
        x[x.len() / 2]
    };
    for cell in cells.split(',') {
        let base = &results[&(cell.to_string(), "before")];
        let (bc, bp) = (median(base, |r| r.0), median(base, |r| r.2));
        for arm in arms {
            let v = &results[&(cell.to_string(), arm.name)];
            let (c, p50, p95) = (median(v, |r| r.0), median(v, |r| r.1), median(v, |r| r.2));
            println!(
                "QA2C-CELL {stmt} writers/pool {cell:>5} {:7}: median of {} runs {c:8.0} calls/s ({:+5.1} %), p50 {p50:6.2} ms, p95 {p95:6.2} ms ({:+5.1} %)  runs: {}",
                arm.name,
                v.len(),
                (c / bc - 1.0) * 100.0,
                (p95 / bp - 1.0) * 100.0,
                v.iter()
                    .map(|r| format!("{:.0}", r.0))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }
    }
}
