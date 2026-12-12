//! VEZHA-35 PG2c-7 (F-4 of the PG2c-6 QA): the ORPHAN BACKENDS of a long black hole, on a real kernel.
//!
//! The lab of the QA (`qa_pg2c6_netfault.rs`, `four_replicas_...`) with the question the QA could not answer, because its run ended 25 s
//! after the heal: how long do the SERVER's backends of the swallowed connections stay? Four pools of 22 connections (the product's
//! directory-pool configuration: guard, `statement_timeout` 15 s, `lock_timeout` 2 s, acquire 3 s) are warmed, a request stream of 20 per
//! second per pool runs, a hole of 45 s opens at t = 5 s and heals at t = 50 s, and the run goes on until t = 150 s. The server's
//! backends are counted every second through `PG2C7_ADMIN_URL` (the same server by an address the hole does not cover): the TOTAL, the
//! ORPHANS (the backends the warm connections had, by pid, that are still there: the client's kernel closed their sockets at 30 s and
//! the RST died in the hole), and the backends STARTED within the last second.
//!
//! The server closes a dead client by its own keepalive: `tcp_keepalives_idle` is 7200 s on a server nobody configured (the QA saw 172
//! of 176 backends after the run), and the pools now send `tcp_keepalives_idle=10 tcp_keepalives_interval=5 tcp_keepalives_count=3
//! tcp_user_timeout=30000` in the startup `options` of every connection (PG2c-7, `PgConfig::dial_string`). `PG2C7_BASELINE=1` makes the
//! run only print (the run on the tree before the change); without it the property is asserted: no orphan 45 s after the heal.
//!
//! `#[ignore]`d, `real_netfault` in the name (the database tier skips it), needs `VEZHA_TEST_NETFAULT=1`, `CAP_NET_ADMIN`, `iptables`,
//! `ip6tables`, a NUMERIC address in `VEZHA_TEST_DATABASE_URL` and `PG2C7_ADMIN_URL`. About 160 s per family.
mod common;

use std::time::{Duration, Instant};

use common::qa_hole::{Hole, Kind};
use common::{NEEDS_DATABASE, database_url, pg_sleep, pid};
use diesel::IntoSql;
use diesel::sql_types::{BigInt, Integer};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use vezha_adapter_postgres::{PgConfig, PgPool, SocketGuard};

fn pg2c7(line: impl AsRef<str>) {
    eprintln!("PG2C7 | {}", line.as_ref());
}

/// The repositories' directory pool as the product configures it (`repository_pool_config`).
fn product_config(size: usize) -> PgConfig {
    let mut c = PgConfig::new(&database_url(), size)
        .expect("a usable connection string")
        .with_socket_guard(SocketGuard::production())
        .with_statement_timeout(Duration::from_secs(15))
        .with_lock_timeout(Duration::from_secs(2));
    c.acquire_timeout = Duration::from_secs(3);
    c
}

#[derive(Default, Clone)]
struct Sample {
    start: f64,
    ok: bool,
}

/// One row of the server's view: seconds since the start, all backends of the database, the ORIGINAL pids still there, the backends
/// started within the last second.
type View = (f64, i64, i64, i64);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL, PG2C7_ADMIN_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn pg2c7_real_netfault_orphan_backends_four_pools_of_twenty_two_through_a_forty_five_second_hole()
 {
    let _ = NEEDS_DATABASE;
    let family = if database_url().contains('[') {
        "IPv6"
    } else {
        "IPv4"
    };
    let baseline = std::env::var("PG2C7_BASELINE").as_deref() == Ok("1");
    let admin_url = std::env::var("PG2C7_ADMIN_URL")
        .expect("PG2C7_ADMIN_URL: the server by an address the hole does not cover");
    let mut admin = AsyncPgConnection::establish(&admin_url)
        .await
        .expect("an admin connection");
    let hole = Hole::to(&database_url(), Kind::Full);

    // four pools of 22, warm; the pids of the warm connections are the ones whose backends must be gone after the hole
    let mut pools = Vec::new();
    let mut original: Vec<i32> = Vec::new();
    for _ in 0..4 {
        let pool = PgPool::build(&product_config(22)).expect("the pool");
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..22 {
            let pool = pool.clone();
            tasks.spawn(async move {
                let mut conn = pool.get().await.expect("a connection");
                let backend = pid(&mut *conn).await;
                diesel::select(pg_sleep(0.5))
                    .execute(&mut *conn)
                    .await
                    .expect("sleep");
                backend
            });
        }
        while let Some(done) = tasks.join_next().await {
            original.push(done.expect("a warm-up task"));
        }
        pools.push(pool);
    }
    original.sort_unstable();
    original.dedup();
    let pid_list = original
        .iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let view_sql = format!(
        "(SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid())"
    );
    let orphan_sql =
        format!("(SELECT count(*) FROM pg_stat_activity WHERE pid = ANY(ARRAY[{pid_list}]))");
    let started_sql = "(SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_start > now() - interval '1 second')";
    pg2c7(format!(
        "{family}: {} warm connections (distinct backends) in four pools of 22",
        original.len()
    ));

    let t0 = Instant::now();
    let samples = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Sample>::new()));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut generators = Vec::new();
    for pool in &pools {
        let pool = pool.clone();
        let samples = samples.clone();
        let stop = stop.clone();
        generators.push(tokio::spawn(async move {
            let mut requests = tokio::task::JoinSet::new();
            let mut tick = tokio::time::interval(Duration::from_millis(50));
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                tick.tick().await;
                let pool = pool.clone();
                let samples = samples.clone();
                requests.spawn(async move {
                    let started = t0.elapsed().as_secs_f64();
                    let ok = async {
                        let mut conn = pool.get().await.map_err(|_| ())?;
                        diesel::select(1_i32.into_sql::<Integer>())
                            .get_result::<i32>(&mut *conn)
                            .await
                            .map(|_| ())
                            .map_err(|_| ())
                    }
                    .await
                    .is_ok();
                    samples.lock().unwrap().push(Sample { start: started, ok });
                });
            }
            while requests.join_next().await.is_some() {}
        }));
    }

    const OPEN_AT: f64 = 5.0;
    const HEAL_AT: f64 = 50.0;
    const END_AT: f64 = 150.0;
    let mut view: Vec<View> = Vec::new();
    let (mut opened, mut healed) = (false, false);
    loop {
        let t = t0.elapsed().as_secs_f64();
        if !opened && t >= OPEN_AT {
            hole.open();
            opened = true;
            pg2c7(format!("{family}   t={t:.1}: hole opened"));
        }
        if !healed && t >= HEAL_AT {
            hole.heal();
            healed = true;
            pg2c7(format!("{family}   t={t:.1}: hole healed"));
        }
        if t >= END_AT {
            break;
        }
        let row: (i64, i64, i64) = diesel::select((
            diesel::dsl::sql::<BigInt>(&view_sql),
            diesel::dsl::sql::<BigInt>(&orphan_sql),
            diesel::dsl::sql::<BigInt>(started_sql),
        ))
        .get_result(&mut admin)
        .await
        .expect("view");
        view.push((t, row.0, row.1, row.2));
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for g in generators {
        let _ = tokio::time::timeout(Duration::from_secs(60), g).await;
    }

    // the table: the server's view at the marks (the last sample at or before each mark)
    for mark in [
        0.0, 4.0, 20.0, 30.0, 40.0, 49.0, 52.0, 55.0, 60.0, 65.0, 70.0, 75.0, 80.0, 90.0, 100.0,
        120.0, 140.0,
    ] {
        if let Some((t, total, orphans, started)) = view.iter().rev().find(|(t, ..)| *t <= mark) {
            pg2c7(format!(
                "{family}   t={t:>5.1} ({:+.0} s from the heal): server backends {total:>3}, orphans of the warm connections {orphans:>3}, started within the last second {started:>3}",
                t - HEAL_AT
            ));
        }
    }
    let orphans_gone_at = view
        .iter()
        .find(|(t, _, orphans, _)| *t > HEAL_AT - 25.0 && *orphans == 0)
        .map(|(t, ..)| *t);
    let peak = view.iter().map(|v| v.1).max().unwrap_or(0);
    let last = view.last().copied().unwrap_or_default();
    let max_started = view.iter().map(|v| v.3).max().unwrap_or(0);
    pg2c7(format!(
        "{family} summary: peak {peak} backends, at the end {} backends and {} orphans, most started within one second {max_started}, the first sample with no orphan: {}",
        last.1,
        last.2,
        orphans_gone_at.map_or("never".to_string(), |t| format!(
            "t={t:.1} ({:+.1} s from the heal)",
            t - HEAL_AT
        ))
    ));
    let late_failures = samples
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.start >= HEAL_AT + 5.0 && !s.ok)
        .count();
    pg2c7(format!(
        "{family}: requests started 5 s or more after the heal that failed: {late_failures}"
    ));
    assert_eq!(
        late_failures, 0,
        "the pools serve every request from 5 s after the heal"
    );
    if !baseline {
        let at_45 = view
            .iter()
            .rev()
            .find(|(t, ..)| *t <= HEAL_AT + 45.0)
            .copied()
            .expect("a sample");
        assert_eq!(
            at_45.2, 0,
            "no orphan backend of the swallowed connections 45 s after the heal (the server's own keepalive found them)"
        );
    }
}
