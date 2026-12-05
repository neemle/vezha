//! VEZHA-35 PG2c-5 (F-A of the PG2c-4 QA): the adapter's connections against a REAL network black hole.
//!
//! A pool's own timers (acquire, connect, recycle) never end a statement whose packets a network swallowed AFTER the connection was
//! handed out: the statement waits for the kernel, which gives up on unacknowledged data after `tcp_retries2` (about 15 minutes), and
//! the place of the pool it holds is held for that long. The pools therefore dial with `tcp_user_timeout` and TCP keepalive
//! (`SocketGuard::production`, 10 s and 10 s + 3 x 5 s). These tests make the network drop the packets in the kernel (`iptables`,
//! `common/netfault.rs`; the in-process endpoint of `fault.rs` cannot: its own kernel acknowledges what it swallows) and MEASURE:
//!
//! * a hole that starts right after a connection was handed out: the statement sent into it ends with an error, and the pool serves
//!   the first ordinary request after the heal;
//! * a hole that starts while a statement is RUNNING (nothing in flight to retransmit): the keepalive probes find it;
//! * the control: the same hole with no guard leaves the statements pending for as long as the test looks;
//! * the socket option as the kernel holds it (`ss -o`), not as a connection string says it.
//!
//! No assertion depends on how fast the host is: every bound below is a KERNEL timer (the tasks only wait for it), asserted with a
//! factor of margin that is written next to it. Run by `scripts/ci/netfault-tests.sh` (root or `CAP_NET_ADMIN`, `iptables`, `ss`);
//! the tests are `#[ignore]`d, carry `real_netfault` in their names and are skipped by the database tier (`backend-tests.sh`).
mod common;

use std::time::{Duration, Instant};

use common::netfault::{NetHole, parse_keepalive_timers, secs, tcp_retries2};
use common::{NEEDS_DATABASE, config, database_url, pg_sleep, pid};
use diesel::IntoSql;
use diesel::sql_types::Integer;
use diesel_async::RunQueryDsl;
use tokio::task::JoinSet;
use vezha_adapter_postgres::{PgConfig, PgPool, PooledConn, SocketGuard};

/// The pool the production configuration makes, on the disposable server, of `size` connections.
fn guarded_config(size: usize) -> PgConfig {
    config(&database_url(), size).with_socket_guard(SocketGuard::production())
}

/// `tcp_user_timeout` as a bound: data sent into a hole ends the connection at 10 s; three times that is the margin for the kernel's
/// timer granularity and the tasks' scheduling (the kernel clamps the last retransmission timer to the user timeout, so the real figure
/// is 10 to 11 s).
const SENT_INTO_A_HOLE_ENDS_WITHIN: Duration = Duration::from_secs(30);

/// Keepalive as a bound: 10 s idle, then 3 probes 5 s apart is 25 s at most (less when `tcp_user_timeout` ends it first); twice that.
const IDLE_THROUGH_A_HOLE_ENDS_WITHIN: Duration = Duration::from_secs(50);

/// What a statement did: how long until it ended and whether it ended in an error.
type Ended = (Duration, bool);

/// `n` connections handed out and checked (a statement ran on each), NOT given back: the callers have them when the hole begins.
async fn held_connections(pool: &PgPool, n: usize) -> Vec<PooledConn> {
    let mut held = Vec::new();
    for _ in 0..n {
        let mut conn = pool.get().await.expect("a connection");
        conn.condemn(); // a statement that fails leaves no connection behind
        let _ = pid(&mut conn).await;
        held.push(conn);
    }
    held
}

/// Sends `SELECT 1` (or `pg_sleep(secs)`) on every connection at once, from its own task; the tasks' results are collected within
/// `outer`. `Err` is the timeout: at least one statement had not ended.
async fn statements_on(
    held: Vec<PooledConn>,
    sleep: Option<f64>,
    outer: Duration,
) -> Result<Vec<Ended>, ()> {
    let began = Instant::now();
    let mut tasks = JoinSet::new();
    for mut conn in held {
        tasks.spawn(async move {
            let failed = match sleep {
                // (`pg_sleep` returns void: `execute`, not a typed result, which would fail to decode when it ended)
                Some(seconds) => diesel::select(pg_sleep(seconds))
                    .execute(&mut *conn)
                    .await
                    .is_err(),
                None => diesel::select(1_i32.into_sql::<Integer>())
                    .get_result::<i32>(&mut *conn)
                    .await
                    .is_err(),
            };
            (began.elapsed(), failed)
        });
    }
    let all = async {
        let mut ended = Vec::new();
        while let Some(done) = tasks.join_next().await {
            ended.push(done.expect("the statement task ran"));
        }
        ended
    };
    tokio::time::timeout(outer, all).await.map_err(|_| ())
}

/// After the heal the pool serves its first ordinary request; the time it took is printed (it is the connect, the connections of the
/// hole are gone). `within` is generous: the pool's connect bound is 3 s here and a request may wait for one connect.
async fn first_request_after_the_heal(pool: &PgPool, within: Duration) -> Duration {
    let started = Instant::now();
    let answered = tokio::time::timeout(within, async {
        let mut conn = pool.get().await?;
        diesel::select(1_i32.into_sql::<Integer>())
            .get_result::<i32>(&mut *conn)
            .await
            .map_err(vezha_adapter_postgres::RepoError::from)
    })
    .await
    .expect(
        "the first request after the heal is answered, it does not wait for a swallowed connection",
    );
    assert_eq!(answered.expect("a working connection"), 1);
    started.elapsed()
}

/// THE F-A SCENARIO. A black hole that begins right after the callers were handed their connections (a busy replica: every connection
/// is that young): the statements they send are swallowed; with the guard each ends with an error at `tcp_user_timeout`, the connection
/// is closed with the caller (it holds none of the pool's places any more) and the first request after the heal is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN): scripts/ci/netfault-tests.sh"]
async fn real_netfault_a_hole_right_after_use_ends_the_statements_and_the_pool_serves_after_the_heal()
 {
    let _ = NEEDS_DATABASE;
    let mut hole = NetHole::to(&database_url());
    let pool = PgPool::build(&guarded_config(3)).expect("the pool");
    let held = held_connections(&pool, 3).await;
    hole.open();
    let ended = statements_on(held, None, SENT_INTO_A_HOLE_ENDS_WITHIN + secs(30))
        .await
        .expect("every statement ended: the guard turns a swallowed statement into an error");
    let slowest = ended.iter().map(|(took, _)| *took).max().unwrap();
    eprintln!("netfault | right after use, guard on: {ended:?}; slowest {slowest:?}");
    assert!(ended.iter().all(|(_, failed)| *failed), "{ended:?}");
    assert!(
        slowest <= SENT_INTO_A_HOLE_ENDS_WITHIN,
        "a statement sent into the hole ended after {slowest:?}, the bound is {SENT_INTO_A_HOLE_ENDS_WITHIN:?}"
    );
    assert_eq!(
        pool.stats().size,
        0,
        "the callers hold no place of the pool any more"
    );
    hole.heal();
    let took = first_request_after_the_heal(&pool, secs(20)).await;
    eprintln!("netfault | right after use, guard on: first request after the heal {took:?}");
}

/// A hole that begins while a statement is RUNNING: the statement was sent and acknowledged, so nothing is in flight and
/// `tcp_user_timeout` has nothing to time; the keepalive probes of the idle socket find the hole (10 s idle, 3 probes 5 s apart).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN): scripts/ci/netfault-tests.sh"]
async fn real_netfault_a_hole_under_a_running_statement_is_found_by_the_keepalive() {
    let _ = NEEDS_DATABASE;
    let mut hole = NetHole::to(&database_url());
    let pool = PgPool::build(&guarded_config(3)).expect("the pool");
    let held = held_connections(&pool, 3).await;
    // the statement would run for 100 s on its own: far beyond the 50 s bound, so an end inside it is the guard's and nothing else
    let running = tokio::spawn(statements_on(
        held,
        Some(100.0),
        IDLE_THROUGH_A_HOLE_ENDS_WITHIN + secs(30),
    ));
    tokio::time::sleep(secs(1)).await; // the statements are running on the server
    hole.open();
    let began = Instant::now();
    let ended = running
        .await
        .expect("the task ran")
        .expect("every statement ended: the keepalive turns a silent hole into an error");
    let slowest = ended.iter().map(|(took, _)| *took).max().unwrap();
    eprintln!(
        "netfault | under a running statement, guard on: {ended:?}; slowest {slowest:?} (hole open {:?})",
        began.elapsed()
    );
    assert!(ended.iter().all(|(_, failed)| *failed), "{ended:?}");
    assert!(
        slowest <= IDLE_THROUGH_A_HOLE_ENDS_WITHIN + secs(1),
        "a statement under a hole ended after {slowest:?}, the bound is {IDLE_THROUGH_A_HOLE_ENDS_WITHIN:?}"
    );
    hole.heal();
    let took = first_request_after_the_heal(&pool, secs(20)).await;
    eprintln!(
        "netfault | under a running statement, guard on: first request after the heal {took:?}"
    );
}

/// THE CONTROL: the same hole, the same statements, a pool WITHOUT the guard (the operating system's defaults): thirty seconds in,
/// no statement has ended. This is the measurement the guard is judged against (and the plant: remove the guard and the two tests
/// above fail). Not applicable when the kernel is set to give up early (`tcp_retries2` below 9 is under a minute).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN): scripts/ci/netfault-tests.sh"]
async fn real_netfault_without_the_guard_the_statements_wait_for_the_kernel() {
    let _ = NEEDS_DATABASE;
    if tcp_retries2().is_some_and(|n| n < 9) {
        eprintln!(
            "netfault | CONTROL NOT APPLICABLE: tcp_retries2 = {:?}, the kernel gives up within a minute by itself",
            tcp_retries2()
        );
        return;
    }
    let mut hole = NetHole::to(&database_url());
    let pool = PgPool::build(&config(&database_url(), 3)).expect("the pool (no guard)");
    let held = held_connections(&pool, 3).await;
    hole.open();
    let outcome = statements_on(held, None, secs(30)).await;
    eprintln!(
        "netfault | right after use, NO guard: after 30 s the statements are {}",
        if outcome.is_err() {
            "still pending"
        } else {
            "ended"
        }
    );
    hole.heal();
    assert!(
        outcome.is_err(),
        "without the guard a statement sent into a hole waits for the kernel (tcp_retries2 = {:?}): {outcome:?}",
        tcp_retries2()
    );
}

/// The socket option as the KERNEL holds it (`ss -o`): the guard's connections run a keepalive timer of at most 10 s, the unguarded
/// control runs the default two hours. A connection string that carries the key is not proof that the driver set the option.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN): scripts/ci/netfault-tests.sh"]
async fn real_netfault_the_kernel_holds_the_keepalive_the_pool_asked_for() {
    let _ = NEEDS_DATABASE;
    let hole = NetHole::to(&database_url());
    let guarded = PgPool::build(&guarded_config(2)).expect("the pool");
    let held = held_connections(&guarded, 2).await;
    let timers = hole.keepalive_timers();
    eprintln!("netfault | keepalive timers with the guard: {timers:?}");
    assert!(
        timers
            .iter()
            .filter(|left| **left > 0.0 && **left <= 10.5)
            .count()
            >= 2,
        "the two connections show a keepalive timer with an idle time of 10 s: {timers:?}"
    );
    drop(held);
    guarded.close();
    // let the sockets close before the control looks
    tokio::time::sleep(secs(1)).await;
    let plain = PgPool::build(&config(&database_url(), 2)).expect("the pool (no guard)");
    let held = held_connections(&plain, 2).await;
    let timers = hole.keepalive_timers();
    eprintln!("netfault | keepalive timers with no guard: {timers:?}");
    drop(held);
    assert!(
        timers.iter().filter(|left| **left > 3600.0).count() >= 2,
        "without the guard the idle time is the system's two hours: {timers:?}"
    );
}

/// The parser of `ss -o` times (a plain test: no network, runs in the plain tier).
#[test]
fn the_keepalive_timer_text_of_ss_is_read_in_seconds() {
    let output = "ESTAB 0 0 10.0.0.2:41234 10.0.0.3:5432 timer:(keepalive,8.512sec,0)\n\
                  ESTAB 0 0 10.0.0.2:41235 10.0.0.3:5432 timer:(keepalive,7.512ms,0)\n\
                  ESTAB 0 0 10.0.0.2:41236 10.0.0.3:5432 timer:(keepalive,1min12sec,0)\n\
                  ESTAB 0 0 10.0.0.2:41237 10.0.0.3:5432 timer:(keepalive,1hour58min,0)\n\
                  ESTAB 0 0 10.0.0.2:41238 10.0.0.3:5432 timer:(on,200ms,1)";
    let timers = parse_keepalive_timers(output);
    assert_eq!(timers.len(), 4, "{timers:?}");
    assert!((timers[0] - 8.512).abs() < 1e-9);
    assert!((timers[1] - 0.007_512).abs() < 1e-9);
    assert!((timers[2] - 72.0).abs() < 1e-9);
    assert!((timers[3] - (3600.0 + 58.0 * 60.0)).abs() < 1e-9);
    // the host and port of a URL
    assert_eq!(
        common::netfault::host_port("postgres://postgres@pg-host:5433/postgres"),
        ("pg-host".to_string(), 5433)
    );
    assert_eq!(
        common::netfault::host_port("postgres://u:p@127.0.0.1/db?sslmode=disable"),
        ("127.0.0.1".to_string(), 5432)
    );
}
