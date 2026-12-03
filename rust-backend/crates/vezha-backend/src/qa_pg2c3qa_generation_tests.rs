//! VEZHA-35 PG2c-3 QA (independent), database tier: `PgPool::mark_generation_stalled` against a REAL database, the questions the review asks
//! of it: (a) a healthy request that holds a connection the report retires is NOT killed (its statement completes, the connection is
//! closed only when it lets go), (b) a report is one report per generation (the outage is logged once), (c) what the report costs the
//! pool in connections, MEASURED: the places of the held connections are given back at once, so while the holders still run the pool
//! has up to twice its size open (the accounting of 22 connections per replica is exceeded for the length of those statements), and
//! every report makes a full reconnect of the pool one attempt at a time (the thrash a tick that keeps timing out causes).

use std::time::{Duration, Instant};

use crate::pg_pool::{PgPool, PoolConfig};
use crate::pg_test_harness::TestDb;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c3qa_the_generation_report_does_not_kill_a_healthy_statement_and_costs_what_it_costs()
 {
    let db = TestDb::create_empty().await.expect("a test database");
    let url = db.url().to_string();
    let size = 4;
    let pool = PgPool::with_config(&url, "qa-gen", PoolConfig::new(size))
        .await
        .expect("a pool");
    // warm to full size: four connections held at once, then given back
    let mut warm = Vec::new();
    for _ in 0..size {
        warm.push(pool.get().await.expect("a connection"));
    }
    drop(warm);
    assert_eq!(pool.open_connections(), size);
    let generation = pool.generation();
    assert!(generation >= 3, "ids 0..3 exist: {generation}");

    // (a) four holders run a one-second statement; the report retires all four while they run
    let mut holders = Vec::new();
    for _ in 0..size {
        let conn = pool.get().await.expect("a connection");
        holders.push(tokio::spawn(async move {
            let row = conn
                .query_one("SELECT pg_sleep(1.0)::text, 42::int", &[])
                .await
                .map(|r| r.get::<_, i32>(1));
            drop(conn);
            row
        }));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(pool.stats().in_use, size);
    assert!(
        pool.mark_generation_stalled(generation),
        "the first report of this generation"
    );
    assert!(
        !pool.mark_generation_stalled(generation),
        "the second report of the same generation is not a first one (an outage is logged once)"
    );
    // (c) the places were given back at once: four NEW callers are served while the four old statements still run
    let started = Instant::now();
    let mut newcomers = Vec::new();
    for _ in 0..size {
        newcomers.push(pool.get().await.expect("a place given back"));
    }
    let overshoot = pool.open_connections();
    eprintln!(
        "qa pg2c3qa generation | pool of {size}: after the report {overshoot} connections are open while the {size} retired holders still run (the new ones took {:?} to open, one attempt at a time)",
        started.elapsed()
    );
    // (a) every healthy statement completed: not one was interrupted by the report
    for holder in holders {
        let answer = holder
            .await
            .expect("a holder")
            .expect("the statement of a retired connection completes");
        assert_eq!(answer, 42);
    }
    assert!(
        overshoot > size,
        "the report gives the places of held connections back at once, so the pool has more than its size open meanwhile ({overshoot} of {size})"
    );
    drop(newcomers);
    // once the holders let go, the retired connections are closed: only connections made after the report remain
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        pool.open_connections() <= size,
        "after the holders let go the pool is back within its size: {}",
        pool.open_connections()
    );
    let after = pool.get().await.expect("a connection");
    assert!(
        pool.generation() > generation,
        "a connection made after the report has a higher id"
    );
    drop(after);

    // (c) thrash: every report of the newest generation retires the whole pool, and the next callers reconnect one attempt at a time
    let rounds = 10;
    let before = pool.generation();
    let started = Instant::now();
    for _ in 0..rounds {
        // the pool warm: `size` connections open
        let mut held = Vec::new();
        for _ in 0..size {
            held.push(pool.get().await.expect("a connection"));
        }
        drop(held);
        let _ = pool.mark_generation_stalled(pool.generation());
    }
    let made = pool.generation() - before;
    eprintln!(
        "qa pg2c3qa generation | {rounds} reports of a healthy pool of {size}: {made} connections opened in {:?} ({:.1} per report)",
        started.elapsed(),
        made as f64 / rounds as f64
    );
    assert!(
        made >= (rounds * (size - 1)) as u64,
        "each report retired the pool's connections and the next callers opened them again: {made}"
    );
}
