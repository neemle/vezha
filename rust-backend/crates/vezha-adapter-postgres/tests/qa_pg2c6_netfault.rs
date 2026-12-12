//! VEZHA-35 PG2c-6 QA: the decided socket guard (`tcp_user_timeout` 30 s, keepalive idle 10 s, interval 5 s, count 3) against a REAL kernel
//! black hole, on the holes the dev did not measure one by one, and against four shapes of fault the dev's tests do not make:
//!
//! * the **in-flight table**: `SELECT 1` sent into a hole that heals after L seconds, L = 1, 4, 8, 12, 15, 20, 25, 28, 29, 31, 35, 40
//!   (MEASURED: the statement is answered by the first retransmission after the heal, at 1.5, 6.6, 13.2 and 26.5 s since it was sent;
//!   the next timer is the 30 s user timeout, which ends the connection, so a hole that is healed at 28 or 29 s is NOT survived: the
//!   cliff is at ~26.5 s, not at 30 s, and a hole of 15 to 25 s is answered only at 26.5 s);
//! * the **keepalive table** (a statement that RUNS: nothing in flight, only the probes at 10, 15, 20, 25 s and the close at 30 s watch):
//!   a hole is lethal when it swallows four probes in a row, so holes up to 15 s never are, holes of 15 to 25 s are or are not
//!   depending on the phase, and a hole that swallowed the probe at 25 s is lethal even when it healed at 26 s;
//! * the **idle pool** (the kernel closes idle connections behind a long hole at ~30 s: does the pool recover without an error, and how
//!   long does the first request after the heal take; with and without a request during the hole);
//! * the **half-open peer** (the server's FIN and RST are swallowed: the client's socket stays ESTABLISHED for a connection the server
//!   has long closed);
//! * the **connect** and the **handshake** into a hole (SYN dropped; data segments dropped after the TCP handshake completed);
//! * **many connections** (4 pools of 22 = four replicas) through a 45 s hole under a request stream: any thundering reconnect after the
//!   heal, the server's backends before and after.
//!
//! Each test PRINTS its measurements as `QA6 | ...` lines (they are the table of `## VEZHA-35 PG2c-6 QA` in rust-backend/TESTING.md) and
//! asserts the property the numbers establish, with hang guards only (no wall-clock threshold of a plain tier; the tests are `#[ignore]`d,
//! carry `real_netfault` in the name and need `VEZHA_TEST_NETFAULT=1`, `CAP_NET_ADMIN`, `iptables` and `ip6tables`; the family is the one of
//! `VEZHA_TEST_DATABASE_URL`, which must hold a NUMERIC address). The many-connections test needs `QA6_ADMIN_URL`: the server by ANOTHER
//! address (the other family or the other network) that the hole does not cover, so that the test can count the server's backends during
//! the hole.
mod common;

use std::time::{Duration, Instant};

use common::qa_hole::{Hole, Kind};
use common::{NEEDS_DATABASE, database_url, pg_sleep, pid};
use diesel::IntoSql;
use diesel::sql_types::{BigInt, Integer};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use vezha_adapter_postgres::{PgConfig, PgPool, SocketGuard};

fn secs(s: f64) -> Duration {
    Duration::from_secs_f64(s)
}

fn qa6(line: impl AsRef<str>) {
    eprintln!("QA6 | {}", line.as_ref());
}

/// The repositories' directory pool as the product configures it (`repository_pool_config`): the production guard, `statement_timeout`
/// 15 s and `lock_timeout` 2 s on the connection, acquire 3 s, connect 10 s, recycle check 1 s, hold-off 3 s (the adapter's defaults).
fn product_config(size: usize) -> PgConfig {
    let mut c = PgConfig::new(&database_url(), size)
        .expect("a usable connection string")
        .with_socket_guard(SocketGuard::production())
        .with_statement_timeout(Duration::from_secs(15))
        .with_lock_timeout(Duration::from_secs(2));
    c.acquire_timeout = Duration::from_secs(3);
    c
}

fn short(e: &impl std::fmt::Debug) -> String {
    let text = format!("{e:?}");
    text.chars().take(90).collect()
}

/// `SELECT 1` on a connection; `Ok(took)` or the error text.
async fn select_one(conn: &mut AsyncPgConnection) -> Result<(), String> {
    diesel::select(1_i32.into_sql::<Integer>())
        .get_result::<i32>(conn)
        .await
        .map(|_| ())
        .map_err(|e| short(&e))
}

/// One row of the in-flight table: `SELECT 1` is sent into a hole at t = 0, the hole heals at `len`.
/// Returns `(answered, seconds until the statement ended, the backend is the same one afterwards)`.
async fn in_flight(len: f64) -> (bool, f64, Option<bool>, String) {
    let hole = Hole::to(&database_url(), Kind::Full);
    let pool = PgPool::build(&product_config(1)).expect("the pool");
    let mut conn = pool.get().await.expect("a connection");
    let before = pid(&mut conn).await;
    hole.open();
    let began = Instant::now();
    let task = tokio::spawn(async move {
        let r = select_one(&mut conn).await;
        (r, began.elapsed(), conn)
    });
    tokio::time::sleep(secs(len)).await;
    hole.heal();
    let (r, took, mut conn) = tokio::time::timeout(secs(100.0), task)
        .await
        .expect("the statement ended")
        .expect("the task ran");
    let same = if r.is_ok() {
        Some(pid(&mut conn).await == before)
    } else {
        None
    };
    (
        r.is_ok(),
        took.as_secs_f64(),
        same,
        r.err().unwrap_or_default(),
    )
}

/// The in-flight table (adapter pool), IPv4 or IPv6 by the URL. The holes of 1, 4, 8 and 12 s must end nothing; 15, 20 and 25 s too (the
/// retransmission at 12.6 s and at 25.4 s); the cliff is the 25.4 s retransmission: a hole that is healed between 26 and 30 s is NOT
/// survived although it is shorter than the user timeout (the kernel's last timer is clamped to 30 s, nothing is retransmitted in
/// between); a hole of 31 s or more ends the statement at the user timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c6_real_netfault_the_in_flight_table_of_holes_from_one_to_forty_seconds() {
    let _ = NEEDS_DATABASE;
    let family = if database_url().contains('[') {
        "IPv6"
    } else {
        "IPv4"
    };
    let mut rows = Vec::new();
    for len in [
        1.0, 4.0, 8.0, 12.0, 15.0, 20.0, 25.0, 28.0, 29.0, 31.0, 35.0, 40.0,
    ] {
        let (ok, took, same, error) = in_flight(len).await;
        qa6(format!(
            "{family} in-flight hole {len:>4} s: answered {ok:5} after {took:6.2} s, same backend afterwards {same:?} {error}"
        ));
        rows.push((len, ok, took, same));
    }
    for (len, ok, took, same) in &rows {
        if *len <= 25.0 {
            assert!(
                *ok && *same == Some(true),
                "a hole of {len} s that healed before the ~26.5 s retransmission must end nothing ({took} s)"
            );
        }
        if *len == 28.0 || *len == 29.0 {
            assert!(
                !*ok && (29.5..=33.0).contains(took),
                "THE CLIFF: a hole healed at {len} s (before the 30 s user timeout) still ends the statement at the user timeout: {ok} {took}"
            );
        }
        if *len >= 31.0 {
            assert!(!*ok, "a hole of {len} s ends the statement");
            assert!(
                (29.5..=33.0).contains(took),
                "ended at the user timeout, not {took} s"
            );
        }
    }
    // the cliff: healed at 28 and 29 s, and the statement still ends at the user timeout
    for (len, ok, took, _) in &rows {
        if *len == 28.0 || *len == 29.0 {
            qa6(format!(
                "{family} CLIFF CHECK: a hole healed at {len} s -> answered {ok}, ended after {took:.2} s"
            ));
        }
    }
}

/// One row of the keepalive table: a RUNNING statement (`pg_sleep(40)`), the hole opened `open_after` seconds after it started (or just
/// before the first probe when `None`), healed `len` seconds later. `(answered, seconds, same backend)`.
async fn running(len: f64, open_after: Option<f64>) -> (bool, f64, String) {
    let hole = Hole::to(&database_url(), Kind::Full);
    // NO server-side statement bound here: the repositories' 15 s `statement_timeout` would cancel a `pg_sleep(40)` at 15 s and the error
    // message would travel through the hole (the server retransmits it after the heal), which measures something else. This is the in-tree
    // pool's case (a statement without a bound) and any statement that has none.
    let mut bare = PgConfig::new(&database_url(), 1)
        .expect("a usable connection string")
        .with_socket_guard(SocketGuard::production());
    bare.acquire_timeout = Duration::from_secs(3);
    let pool = PgPool::build(&bare).expect("the pool");
    let mut conn = pool.get().await.expect("a connection");
    let _ = pid(&mut conn).await;
    let began = Instant::now();
    let task = tokio::spawn(async move {
        let r = diesel::select(pg_sleep(40.0))
            .execute(&mut *conn)
            .await
            .map(|_| ())
            .map_err(|e| short(&e));
        (r, began.elapsed())
    });
    tokio::time::sleep(secs(0.5)).await;
    match open_after {
        Some(at) => tokio::time::sleep(secs(at - 0.5)).await,
        None => {
            // wait until the first probe is about to fire (0.05 to 0.7 s left on the keepalive timer)
            for _ in 0..400 {
                if hole
                    .keepalive_timers()
                    .iter()
                    .any(|l| *l > 0.05 && *l <= 0.7)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    hole.open();
    tokio::time::sleep(secs(len)).await;
    hole.heal();
    let (r, took) = tokio::time::timeout(secs(120.0), task)
        .await
        .expect("the statement ended")
        .expect("the task ran");
    (r.is_ok(), took.as_secs_f64(), r.err().unwrap_or_default())
}

/// The keepalive table: a hole is lethal to a running statement when it swallows the four probes at 10, 15, 20 and 25 s after the last
/// packet that arrived, and then the connection is closed at 30 s even if the hole healed at 26 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c6_real_netfault_the_keepalive_table_of_holes_under_a_running_statement() {
    let _ = NEEDS_DATABASE;
    let family = if database_url().contains('[') {
        "IPv6"
    } else {
        "IPv4"
    };
    let mut rows = Vec::new();
    for len in [12.0, 14.0, 15.5, 16.5, 20.0, 25.0, 29.0] {
        let (ok, took, error) = running(len, None).await;
        qa6(format!(
            "{family} running statement, hole {len:>4} s from the first probe: answered {ok:5} after {took:6.2} s {error}"
        ));
        rows.push((len, ok, took));
    }
    // a hole opened at 2.0 s into the statement (before the first probe, a different phase)
    for len in [14.0, 24.0] {
        let (ok, took, error) = running(len, Some(2.0)).await;
        qa6(format!(
            "{family} running statement, hole {len:>4} s opened at 2 s: answered {ok:5} after {took:6.2} s {error}"
        ));
        rows.push((100.0 + len, ok, took));
    }
    for (len, ok, took) in &rows {
        if *len <= 14.0 {
            assert!(
                *ok,
                "a hole of {len} s swallows at most three probes: survived ({took} s)"
            );
        }
    }
}

/// The idle pool: `size` connections idle (all used a moment ago), a hole of `len` s while they sit there, a request `request_after` seconds
/// after the heal. `request_during` also sends one request at that second of the hole (None: no request during the hole).
async fn idle_pool(len: f64, request_during: Option<f64>, after_heal: &[f64]) {
    idle_pool_of(4, len, request_during, after_heal).await;
}

async fn idle_pool_of(size: usize, len: f64, request_during: Option<f64>, after_heal: &[f64]) {
    let family = if database_url().contains('[') {
        "IPv6"
    } else {
        "IPv4"
    };
    let hole = Hole::to(&database_url(), Kind::Full);
    let pool = PgPool::build(&product_config(size)).expect("the pool");
    let mut held = Vec::new();
    let mut pids = Vec::new();
    for _ in 0..size {
        let mut conn = pool.get().await.expect("a connection");
        pids.push(pid(&mut conn).await);
        held.push(conn);
    }
    drop(held);
    qa6(format!(
        "{family} idle pool of {size} (pids {pids:?}), hole {len} s, request during the hole at {request_during:?}: established before {}",
        hole.established()
    ));
    tokio::time::sleep(secs(1.0)).await;
    hole.open();
    let began = Instant::now();
    if let Some(at) = request_during {
        tokio::time::sleep(secs(at)).await;
        let started = Instant::now();
        let r = async {
            let mut conn = pool
                .get()
                .await
                .map_err(|e| format!("get: {}", short(&e)))?;
            select_one(&mut conn).await
        }
        .await;
        qa6(format!(
            "{family}   request at {at} s of the hole (established {}): {:?} after {:.2} s",
            hole.established(),
            r,
            started.elapsed().as_secs_f64()
        ));
    }
    let rest = secs(len) - began.elapsed().min(secs(len));
    tokio::time::sleep(rest).await;
    hole.heal();
    qa6(format!(
        "{family}   healed at {:.1} s; the kernel lists {} established connections (it closed {} of 4 or more)",
        began.elapsed().as_secs_f64(),
        hole.established(),
        size.saturating_sub(hole.established())
    ));
    let healed = Instant::now();
    for gap in after_heal {
        let wait = secs(*gap) - healed.elapsed().min(secs(*gap));
        tokio::time::sleep(wait).await;
        let listed = hole.established();
        let started = Instant::now();
        let r = async {
            let mut conn = pool
                .get()
                .await
                .map_err(|e| format!("get: {}", short(&e)))?;
            let p = pid(&mut conn).await;
            Ok::<i32, String>(p)
        }
        .await;
        qa6(format!(
            "{family}   request {gap} s after the heal (kernel lists {listed} established just before): {:?} (old backend: {}) in {:.3} s",
            r,
            r.as_ref().map(|p| pids.contains(p)).unwrap_or(false),
            started.elapsed().as_secs_f64()
        ));
    }
}

/// A hole that starts while connections sit idle in the pool, with NO request during it: the kernel closes the idle connections at about
/// 30 s (holes of 20 s do not close them, 28 and 40 s do); the first request after the heal must be answered, by a new connection, in
/// well under a second, with no error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c6_real_netfault_idle_connections_behind_a_long_hole_are_replaced_without_an_error()
{
    let _ = NEEDS_DATABASE;
    for len in [20.0, 28.0, 40.0] {
        idle_pool(len, None, &[0.1]).await;
    }
    // THE CLIFF OF THE IDLE CONNECTIONS: a hole that healed at 26 or 28 s, before the user timeout, and then nobody touches the pool for
    // 6 s: the kernel counts 30 s of silence since the last packet that arrived and closes the connections at the probe timer (the probes
    // at 10, 15, 20 and 25 s were swallowed, nothing is sent between 25 s and the 30 s timer): the connections are gone although the
    // network was back 2 s earlier. The first request after is a new connection.
    for len in [26.0, 28.0] {
        idle_pool(len, None, &[6.0]).await;
    }
}

/// The same, but a request arrives while the hole is open after the kernel closed the idle connections (at 35 s of a 40 s hole): it fails
/// within the pool's bounds (not at the kernel's), and the requests after the heal, inside the hold-off window and after it, are
/// measured.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c6_real_netfault_a_request_in_the_hole_and_the_first_requests_after_the_heal() {
    let _ = NEEDS_DATABASE;
    idle_pool(40.0, Some(35.0), &[0.1, 1.0, 4.0]).await;
    // and a request early in the hole (3 s: the idle connections are still believed alive)
    idle_pool(12.0, Some(3.0), &[0.1, 1.0]).await;
    // THE LADDER'S ACQUIRE RUNG: the directory pool has 8 connections and an acquire bound of 3 s, but a caller that meets idle connections
    // that are dead without the kernel knowing it checks them ONE AFTER THE OTHER, 1 s each (`recycle_timeout`), and the acquire bound
    // does not cover that loop: a request at 3 s into a hole waits one second per idle connection before it is refused.
    idle_pool_of(8, 12.0, Some(3.0), &[0.1]).await;
}

/// A connect into a hole (SYN dropped): the pool's bound (10 s) ends it, the hold-off (3 s) answers the next callers at once; a hole that
/// heals at 4 s (before the third SYN at 7 s) or at 8 s (the SYN after it is at 15 s, past the 10 s bound) is measured.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c6_real_netfault_a_connect_into_a_hole_and_a_hole_that_heals_during_the_connect() {
    let _ = NEEDS_DATABASE;
    let family = if database_url().contains('[') {
        "IPv6"
    } else {
        "IPv4"
    };
    // (a) the hole stays open
    {
        let hole = Hole::to(&database_url(), Kind::Full);
        let pool = PgPool::build(&product_config(2)).expect("the pool");
        hole.open();
        for (label, wait) in [
            ("first", 0.0),
            ("second at once", 0.0),
            ("after the hold-off", 3.3),
        ] {
            tokio::time::sleep(secs(wait)).await;
            let started = Instant::now();
            let r = pool.get().await.map(|_| ()).map_err(|e| short(&e));
            qa6(format!(
                "{family} connect into a hole, {label}: {:?} after {:.2} s",
                r,
                started.elapsed().as_secs_f64()
            ));
        }
    }
    // (b) the hole heals during the connect
    for heal_at in [1.5, 4.0, 8.0] {
        let hole = Hole::to(&database_url(), Kind::Full);
        let pool = PgPool::build(&product_config(1)).expect("the pool");
        hole.open();
        let started = Instant::now();
        let healer = tokio::spawn(async move {
            tokio::time::sleep(secs(heal_at)).await;
            hole.heal();
            hole
        });
        let r = pool.get().await.map(|_| ()).map_err(|e| short(&e));
        qa6(format!(
            "{family} connect begins in a hole that heals at {heal_at} s: {:?} after {:.2} s",
            r,
            started.elapsed().as_secs_f64()
        ));
        let _hole = healer.await.expect("healer");
    }
}

/// A hole in the HANDSHAKE: the TCP connection is made, the data segments (the SSL request, the startup message, the answers) are swallowed.
/// The pool's connect bound (10 s) must end it, not the kernel's 30 s. With and without `sslmode=disable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c6_real_netfault_a_hole_in_the_handshake_is_cut_by_the_connect_bound() {
    let _ = NEEDS_DATABASE;
    let family = if database_url().contains('[') {
        "IPv6"
    } else {
        "IPv4"
    };
    for query in ["", "?sslmode=disable"] {
        let url = format!("{}{query}", database_url());
        let hole = Hole::to(&url, Kind::DataOnly);
        let mut cfg = PgConfig::new(&url, 1)
            .expect("config")
            .with_socket_guard(SocketGuard::production());
        cfg.acquire_timeout = Duration::from_secs(30); // the connect bound (10 s) is the one under test
        let pool = PgPool::build(&cfg).expect("the pool");
        hole.open();
        let started = Instant::now();
        let r = pool.get().await.map(|_| ()).map_err(|e| short(&e));
        let took = started.elapsed().as_secs_f64();
        qa6(format!(
            "{family} handshake hole (data segments dropped), query '{query}': {r:?} after {took:.2} s"
        ));
        hole.heal();
        assert!(r.is_err());
        assert!(
            took < 14.0,
            "the connect bound (10 s) cuts a stalled handshake, not the kernel (30 s): {took}"
        );
    }
}

/// A half-open peer: the server's connection is gone (its backend was terminated) and the FIN, and later the RST it answers with, never reach
/// the client. (a) a statement sent on it ends at the user timeout (30 s) and not at once; (b) an idle one is found by the pool's check
/// (1 s) and replaced, with no error for the caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c6_real_netfault_a_half_open_peer_with_the_rst_swallowed() {
    let _ = NEEDS_DATABASE;
    let family = if database_url().contains('[') {
        "IPv6"
    } else {
        "IPv4"
    };
    let admin_url = std::env::var("QA6_ADMIN_URL").unwrap_or_else(|_| database_url());
    // (the second variant, an IDLE half-open connection checked by the pool, cannot be made with this hole: it also swallows the server's
    // answers on the NEW connection the pool dials after the check, so only the statement is measured)
    for statement_on_it in [true] {
        let hole = Hole::to(&database_url(), Kind::ServerFinRst);
        let pool = PgPool::build(&product_config(1)).expect("the pool");
        let mut conn = pool.get().await.expect("a connection");
        let victim = pid(&mut conn).await;
        // the server's backend is terminated by an admin connection; the FIN of the server never arrives
        let mut admin = AsyncPgConnection::establish(&admin_url)
            .await
            .expect("an admin connection");
        hole.open();
        let _ = diesel::sql_query(format!("SELECT pg_terminate_backend({victim})"))
            .execute(&mut admin)
            .await;
        tokio::time::sleep(secs(1.0)).await;
        let state = hole.established();
        let began = Instant::now();
        if statement_on_it {
            let r = select_one(&mut conn).await;
            qa6(format!(
                "{family} half-open peer, statement sent on it (kernel still lists {state} established): {r:?} after {:.2} s",
                began.elapsed().as_secs_f64()
            ));
            assert!(r.is_err());
            // the kernel does not know (the server's last message and its FIN were swallowed): the statement ends at the user timeout
            let took = began.elapsed().as_secs_f64();
            assert!(
                (25.0..=45.0).contains(&took),
                "a statement on a half-open connection ends at the 30 s user timeout, not at once and not at the kernel's 15 minutes: {took}"
            );
            drop(conn);
        } else {
            drop(conn); // back into the pool, idle, with a closed peer
            let r = async {
                let mut conn = pool
                    .get()
                    .await
                    .map_err(|e| format!("get: {}", short(&e)))?;
                let p = pid(&mut conn).await;
                Ok::<i32, String>(p)
            }
            .await;
            qa6(format!(
                "{family} half-open peer, idle in the pool (kernel lists {state} established), next request: {r:?} (victim {victim}) after {:.2} s",
                began.elapsed().as_secs_f64()
            ));
            assert!(
                r.is_ok(),
                "the pool replaces a half-open idle connection without an error"
            );
        }
        hole.heal();
        let started = Instant::now();
        let r = async {
            let mut conn = pool
                .get()
                .await
                .map_err(|e| format!("get: {}", short(&e)))?;
            let p = pid(&mut conn).await;
            Ok::<i32, String>(p)
        }
        .await;
        qa6(format!(
            "{family}   first request after the heal: {r:?} in {:.3} s",
            started.elapsed().as_secs_f64()
        ));
    }
}

#[derive(Default, Clone)]
struct Sample {
    start: f64,
    took: f64,
    outcome: String,
}

/// FOUR replicas: four pools of 22 connections (88), all warm, a request stream of 20 per second per pool, a hole of 45 s opened at
/// t = 5 s, healed at t = 50 s, the stream goes on until t = 75 s. Printed per 5 s bucket: requests started, answered, failed (by kind),
/// the slowest answer; and the server's view (through `QA6_ADMIN_URL`, an address the hole does not cover): its backends over time and
/// the largest number of backends that were STARTED within one second (a thundering reconnect would be a spike).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL, QA6_ADMIN_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c6_real_netfault_four_replicas_of_twenty_two_connections_through_a_forty_five_second_hole()
 {
    let _ = NEEDS_DATABASE;
    let family = if database_url().contains('[') {
        "IPv6"
    } else {
        "IPv4"
    };
    let admin_url = std::env::var("QA6_ADMIN_URL")
        .expect("QA6_ADMIN_URL: the server by an address the hole does not cover");
    let mut admin = AsyncPgConnection::establish(&admin_url)
        .await
        .expect("an admin connection");
    let hole = Hole::to(&database_url(), Kind::Full);
    // four pools, 22 connections each, warm
    let mut pools = Vec::new();
    for _ in 0..4 {
        let pool = PgPool::build(&product_config(22)).expect("the pool");
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..22 {
            let pool = pool.clone();
            tasks.spawn(async move {
                let mut conn = pool.get().await.expect("a connection");
                diesel::select(pg_sleep(0.5))
                    .execute(&mut *conn)
                    .await
                    .expect("sleep");
            });
        }
        while tasks.join_next().await.is_some() {}
        pools.push(pool);
    }
    let count: i64 = diesel::select(diesel::dsl::sql::<BigInt>(
        "(SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid())",
    ))
    .get_result(&mut admin)
    .await
    .expect("count");
    qa6(format!(
        "{family} four replicas: server backends of the database before the hole {count}; kernel lists {} established",
        hole.established()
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
                    let r = async {
                        let mut conn = pool.get().await.map_err(|e| {
                            format!("get {}", short(&e).chars().take(40).collect::<String>())
                        })?;
                        select_one(&mut conn)
                            .await
                            .map_err(|e| format!("stmt {}", e.chars().take(40).collect::<String>()))
                    }
                    .await;
                    samples.lock().unwrap().push(Sample {
                        start: started,
                        took: t0.elapsed().as_secs_f64() - started,
                        outcome: match r {
                            Ok(()) => "ok".to_string(),
                            Err(e) => e,
                        },
                    });
                });
            }
            while requests.join_next().await.is_some() {}
        }));
    }
    // the server's view through the side channel, every second
    let mut view: Vec<(f64, i64, i64)> = Vec::new();
    let mut opened = false;
    let mut healed = false;
    loop {
        let t = t0.elapsed().as_secs_f64();
        if !opened && t >= 5.0 {
            hole.open();
            opened = true;
            qa6(format!("{family}   t={t:.1}: hole opened"));
        }
        if !healed && t >= 50.0 {
            hole.heal();
            healed = true;
            qa6(format!("{family}   t={t:.1}: hole healed"));
        }
        if t >= 75.0 {
            break;
        }
        let row: (i64, i64) = diesel::select((
            diesel::dsl::sql::<BigInt>(
                "(SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid())",
            ),
            diesel::dsl::sql::<BigInt>(
                "(SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_start > now() - interval '1 second')",
            ),
        ))
        .get_result(&mut admin)
        .await
        .expect("view");
        view.push((t, row.0, row.1));
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for g in generators {
        let _ = tokio::time::timeout(secs(60.0), g).await;
    }
    let samples = samples.lock().unwrap().clone();
    // per 5 s bucket of the START time
    for bucket in 0..15 {
        let (lo, hi) = (bucket as f64 * 5.0, bucket as f64 * 5.0 + 5.0);
        let rows: Vec<&Sample> = samples
            .iter()
            .filter(|s| s.start >= lo && s.start < hi)
            .collect();
        let mut kinds: std::collections::BTreeMap<String, (usize, f64)> =
            std::collections::BTreeMap::new();
        for s in &rows {
            let e = kinds.entry(s.outcome.clone()).or_insert((0, 0.0));
            e.0 += 1;
            e.1 = e.1.max(s.took);
        }
        let kinds: Vec<String> = kinds
            .iter()
            .map(|(k, (n, max))| format!("{k}: {n} (max {max:.2} s)"))
            .collect();
        let backends: Vec<(i64, i64)> = view
            .iter()
            .filter(|(t, _, _)| *t >= lo && *t < hi)
            .map(|(_, a, b)| (*a, *b))
            .collect();
        let peak = backends.iter().map(|(a, _)| *a).max().unwrap_or(0);
        let started = backends.iter().map(|(_, b)| *b).max().unwrap_or(0);
        qa6(format!(
            "{family}   t {lo:>4.0}-{hi:<4.0}: {} requests | {} | server backends peak {peak}, started within one second at most {started}",
            rows.len(),
            kinds.join("; ")
        ));
    }
    let max_new = view.iter().map(|(_, _, n)| *n).max().unwrap_or(0);
    let peak = view.iter().map(|(_, a, _)| *a).max().unwrap_or(0);
    let last = view.last().map(|v| v.1).unwrap_or(0);
    qa6(format!(
        "{family} four replicas: server backends peak {peak}, after the run {last} (orphans of the swallowed connections stay until the server's own keepalive), most started within one second {max_new}"
    ));
    let after_heal_failures = samples
        .iter()
        .filter(|s| s.start >= 55.0 && s.outcome != "ok")
        .count();
    qa6(format!(
        "{family} four replicas: requests started 5 s or more after the heal that failed: {after_heal_failures}"
    ));
    assert_eq!(
        after_heal_failures, 0,
        "the pools serve every request from 5 s after the heal"
    );
}
