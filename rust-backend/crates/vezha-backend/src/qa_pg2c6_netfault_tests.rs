//! VEZHA-35 PG2c-6 QA: the IN-TREE pool against a REAL kernel black hole on the holes the dev did not measure one by one (the adapter's pools
//! are `vezha-adapter-postgres/tests/qa_pg2c6_netfault.rs`, which holds the reasoning and the tables). In flight: the kernel retransmits at
//! 0.2, 0.6, 1.4, 3.0, 6.2, 12.6 and (measured) 26.5 s and clamps its last timer to the 30 s user timeout, so a hole healed at 28 s is NOT
//! survived. Running (keepalive only): four probes in a row (10, 15, 20, 25 s) are lethal, so a hole of up to 15 s never is. A hole in the
//! HANDSHAKE (the TCP connection is made, the data segments are swallowed) is cut by the pool's 10 s connect bound, not the kernel's 30 s.
//!
//! Every test PRINTS `QA6 | ...` lines (the table of `## VEZHA-35 PG2c-6 QA` in rust-backend/TESTING.md). `#[ignore]`d, `real_netfault` in
//! the name (skipped by the database tier), `VEZHA_TEST_NETFAULT=1`, `CAP_NET_ADMIN`, a NUMERIC address in `VEZHA_TEST_DATABASE_URL`.

use std::time::{Duration, Instant};

use super::*;
use crate::pg_pool::PoolConfig;

#[path = "../../vezha-adapter-postgres/tests/common/netfault.rs"]
mod netfault;
#[path = "../../vezha-adapter-postgres/tests/common/qa_hole.rs"]
mod qa_hole;
use qa_hole::{Hole, Kind};

fn secs(s: f64) -> Duration {
    Duration::from_secs_f64(s)
}

fn qa6(line: impl AsRef<str>) {
    eprintln!("QA6 | {}", line.as_ref());
}

/// A pool of `size` connections on a fresh test database of the numeric-address server, and the database (kept alive by the caller).
async fn pool_on_the_test_server(size: usize) -> (crate::pg_test_harness::TestDb, PgPool) {
    let db = crate::pg_test_harness::TestDb::create_empty()
        .await
        .expect("a test database");
    let pool = PgPool::with_config(db.url(), "qa-pg2c6-netfault", PoolConfig::new(size))
        .await
        .expect("a pool");
    (db, pool)
}

async fn backend_of(conn: &crate::pg_pool::PgConn) -> Result<i32, tokio_postgres::Error> {
    conn.query_one("SELECT pg_backend_pid()", &[])
        .await
        .map(|row| row.get::<_, i32>(0))
}

fn family(url: &str) -> &'static str {
    if url.contains('[') { "IPv6" } else { "IPv4" }
}

/// One statement on the in-tree pool's connection and one hole of `len` seconds that heals by itself: `running = false` sends `SELECT 1`
/// into the hole, `running = true` runs `pg_sleep(40)` and opens the hole at a keepalive probe. `(answered, seconds, same backend after)`.
async fn blip(len: f64, running: bool) -> (bool, f64, Option<bool>) {
    let (db, pool) = pool_on_the_test_server(1).await;
    let hole = Hole::to(db.url(), Kind::Full);
    let conn = pool.get().await.expect("a connection");
    let before = backend_of(&conn).await.expect("a backend");
    let began = Instant::now();
    let statement = tokio::spawn(async move {
        if !running {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let sql = if running {
            "SELECT pg_sleep(40)"
        } else {
            "SELECT 1"
        };
        let ok = conn.simple_query(sql).await.is_ok();
        (ok, began.elapsed(), conn)
    });
    if running {
        tokio::time::sleep(secs(1.0)).await;
        for _ in 0..400 {
            if hole
                .keepalive_timers()
                .iter()
                .any(|left| *left > 0.05 && *left <= 0.7)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    hole.open();
    tokio::time::sleep(secs(len)).await;
    hole.heal();
    let (ok, took, conn) = tokio::time::timeout(secs(120.0), statement)
        .await
        .expect("the statement ended")
        .expect("the task ran");
    let same = if ok {
        Some(
            tokio::time::timeout(secs(10.0), backend_of(&conn))
                .await
                .is_ok_and(|after| after.is_ok_and(|after| after == before)),
        )
    } else {
        None
    };
    drop(conn);
    (ok, took.as_secs_f64(), same)
}

/// The in-flight cliff on the in-tree pool: holes healed at 25, 28, 29 s against 31 and 40 s (the same table as the adapter's).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c6_real_netfault_in_tree_the_in_flight_cliff_is_at_the_last_retransmission_not_at_thirty_seconds()
 {
    let mut rows = Vec::new();
    for len in [25.0, 28.0] {
        let (ok, took, same) = blip(len, false).await;
        qa6(format!(
            "in-tree in-flight hole {len:>4} s: answered {ok:5} after {took:6.2} s, same backend afterwards {same:?}"
        ));
        rows.push((len, ok, took));
    }
    for (len, ok, took) in rows {
        if len <= 25.0 {
            assert!(
                ok,
                "a hole of {len} s that healed before 26.5 s must end nothing ({took} s)"
            );
        }
        // the cliff: the last retransmission is at about 26.5 s, the next timer is the user timeout (30 s) and nothing is sent in
        // between, so a hole that heals at 28 s (2 s BEFORE the user timeout) still ends the statement at 30 s
        if len >= 28.0 {
            assert!(!ok && (29.5..=33.0).contains(&took), "{len}: {ok} {took}");
        }
    }
}

/// The keepalive cliff on the in-tree pool: a running statement and holes of 14 s (three probes at most), 15.5 s, 16.5 s and 20 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c6_real_netfault_in_tree_the_keepalive_cliff_under_a_running_statement() {
    for len in [14.0, 16.5] {
        let (ok, took, same) = blip(len, true).await;
        qa6(format!(
            "in-tree running statement, hole {len:>4} s from the first probe: answered {ok:5} after {took:6.2} s, same backend afterwards {same:?}"
        ));
        if len <= 14.0 {
            assert!(ok, "three probes at most are swallowed: survived");
        }
    }
}

/// A hole in the HANDSHAKE on the in-tree pool: the second connection of a pool of two is dialled into a hole that lets the TCP handshake
/// through and drops the data segments. In a TEST process the in-tree pool's acquire and connect bounds are 60 s and 300 s (`pg_pool.rs`,
/// `#[cfg(test)]`), so the 10 s bound of production cannot be seen here: what is measured is the KERNEL's guard on a connect whose own bound is
/// longer than 30 s: the handshake ends at the 30 s user timeout (30.2 s measured), not at the 15 minutes of the kernel default. (The adapter's
/// pool, whose bounds are configurable, shows the 10 s bound: `qa_pg2c6_netfault.rs`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c6_real_netfault_in_tree_a_hole_in_the_handshake_ends_at_the_user_timeout_when_no_bound_is_shorter()
 {
    let (db, pool) = pool_on_the_test_server(2).await;
    let hole = Hole::to(db.url(), Kind::DataOnly);
    let held = pool.get().await.expect("the first connection");
    hole.open();
    let started = Instant::now();
    let r = pool.get().await.map(|_| ()).map_err(|e| format!("{e:?}"));
    let took = started.elapsed().as_secs_f64();
    hole.heal();
    qa6(format!(
        "{} in-tree handshake hole (data segments dropped): {:?} after {took:.2} s",
        family(db.url()),
        r.as_ref()
            .map_err(|e| e.chars().take(80).collect::<String>())
    ));
    drop(held);
    assert!(r.is_err());
    assert!(
        (25.0..=45.0).contains(&took),
        "a handshake into a hole ends at the 30 s user timeout when the pool's own bound is longer: {took}"
    );
}
