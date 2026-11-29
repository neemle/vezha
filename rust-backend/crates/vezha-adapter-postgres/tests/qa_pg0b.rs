//! VEZHA-35 PG0b QA: adversarial tests of the single-flight pool, the error mapping and the configuration, written by the
//! independent reviewer (rust-backend/TESTING.md, `## VEZHA-35 PG0b QA and TL review`). Every test name starts with
//! `qa_`. The ones that need no server run in the plain tier (the endpoints are fakes of this file or `FaultyPostgres`);
//! the ones that need the disposable Postgres are `#[ignore]`d and run in the database tier.
//!
//! | # | test | tier | what it attacks |
//! |---|---|---|---|
//! | 1 | `qa_a_cancelled_leader_does_not_wedge_the_gate` | plain | the leader of a reconnect is dropped mid-connect: the queued callers are served, no failure is recorded |
//! | 1b | `qa_cancelled_callers_leak_no_place_of_the_pool` | plain | 30 callers dropped while the connect hangs: the pool holds no ghost place and no waiter |
//! | 2 | `qa_a_success_of_one_class_clears_the_hold_off_of_the_other` / `qa_the_hold_off_window_restarts_at_the_latest_failure` | plain | the hold-off is cleared by a success and measured from the LAST failure |
//! | 3 | `qa_a_thousand_callers_make_one_attempt_per_hold_off_window` | plain | 1000 callers on a refusing endpoint: one attempt per window |
//! | 4 | `qa_a_blackholed_endpoint_bounds_every_caller` | plain | an endpoint that accepts and never answers: every caller is bounded, one attempt |
//! | 5 | `qa_a_reset_or_garbage_in_the_handshake_is_a_failure_not_a_hang` | plain | RST, garbage and a truncated message from the server during the handshake |
//! | 6 | `qa_idle_connections_killed_by_pg_terminate_backend_are_replaced_at_checkout` | db | a storm of killed idle connections; one killed while held |
//! | 7 | `qa_the_sqlstate_table_on_the_wire` | db | the mapping of the SQLSTATEs a real server raises, constraint names with quotes / unicode / 63 bytes |
//! | 8 | `qa_no_secret_reaches_an_error_text` (+ `qa_a_bad_url_never_echoes_its_password`) | db / plain | bound values and passwords never print |
//! | 9 | `qa_config_*` | plain / db | `sslmode`, `options`, the .NET form |
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::fault::FaultyPostgres;
use common::{NEEDS_DATABASE, config, database_url, pid};
use diesel::sql_types::Text;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant as TokioInstant;
use vezha_adapter_postgres::gate::Clock;
use vezha_adapter_postgres::{
    CallerClass, ConnectGate, GateLimits, PgConfig, PgPool, RepoError, Unavailable,
    normalize_connection_string,
};

fn limits(unauthenticated: Duration) -> GateLimits {
    GateLimits {
        connect: Duration::from_secs(10),
        standard: Duration::from_secs(5),
        unauthenticated,
    }
}

fn in_secs(n: u64) -> TokioInstant {
    TokioInstant::now() + Duration::from_secs(n)
}

fn in_ms(n: u64) -> TokioInstant {
    TokioInstant::now() + Duration::from_millis(n)
}

/// A clock the test moves by hand.
fn manual_clock() -> (Clock, Arc<std::sync::Mutex<Instant>>) {
    let now = Arc::new(std::sync::Mutex::new(Instant::now()));
    let shared = now.clone();
    (Arc::new(move || *shared.lock().unwrap()), now)
}

/// A server that does not exist: the forwarding endpoint of the harness in front of a closed port, refusing at once.
async fn refusing_endpoint() -> FaultyPostgres {
    let fake = FaultyPostgres::forwarding("postgres://postgres@127.0.0.1:1/postgres").await;
    fake.refuse_new_connections();
    fake
}

// ---------------------------------------------------------------------------------------------------------------
// 1. cancellation

/// The leader of a reconnect (the caller whose attempt is in flight) is dropped while it connects (an HTTP client
/// that went away, a `timeout` around the handler). The lock of the gate must go with it: the callers that queued
/// behind it are served in turn, none is wedged, and the cancelled attempt is NOT a failure (no hold-off).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_a_cancelled_leader_does_not_wedge_the_gate() {
    let gate = Arc::new(ConnectGate::new(
        limits(Duration::from_secs(2)),
        Duration::from_secs(30),
    ));
    let g = gate.clone();
    let leader = tokio::spawn(async move {
        g.run::<u32, String, _, _>(CallerClass::Standard, in_secs(5), || {
            std::future::pending::<Result<u32, String>>()
        })
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
    });
    let started = Instant::now();
    while gate.attempts() < 1 {
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the leader never started"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut waiters = Vec::new();
    for _ in 0..5 {
        let g = gate.clone();
        waiters.push(tokio::spawn(async move {
            g.run::<u32, String, _, _>(CallerClass::Standard, in_secs(5), || async {
                Ok::<u32, String>(7)
            })
            .await
            .map_err(|e| e.to_string())
        }));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(gate.attempts(), 1, "the waiters queue, they do not attempt");
    leader.abort();
    let _ = leader.await;
    for waiter in waiters {
        let answer = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("a waiter is wedged behind a cancelled leader")
            .unwrap();
        assert_eq!(answer.unwrap(), 7);
    }
    assert!(!gate.cooling_down(), "a cancelled attempt is not a failure");
    assert_eq!(
        gate.attempts(),
        6,
        "the leader's attempt and the five of the waiters"
    );
}

/// Thirty callers of a pool of four hang on a blackholed endpoint and are dropped; the pool must hold no ghost
/// place (`size`), no waiter, and the next caller must be answered (here: the endpoint refuses, at once).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_cancelled_callers_leak_no_place_of_the_pool() {
    let fake = FaultyPostgres::forwarding("postgres://postgres@127.0.0.1:1/postgres").await;
    fake.blackhole();
    let mut c = config(fake.url(), 4);
    c.acquire_timeout = Duration::from_secs(5);
    c.connect_timeout = Duration::from_secs(5);
    c.reconnect_backoff = Duration::from_secs(30);
    let pool = PgPool::build(&c).unwrap();
    let mut jobs = Vec::new();
    for _ in 0..30 {
        let p = pool.clone();
        jobs.push(tokio::spawn(async move { p.get().await.err() }));
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(fake.accepted(), 1, "one attempt in flight, the rest queue");
    for job in &jobs {
        job.abort();
    }
    for job in jobs {
        let _ = job.await;
    }
    let stats = pool.stats();
    assert_eq!(
        stats.size, 0,
        "no ghost connection after the cancellations: {stats:?}"
    );
    assert_eq!(
        stats.waiters, 0,
        "no waiter after the cancellations: {stats:?}"
    );
    // the gate is free again: the next caller is not wedged behind the dead leader; the endpoint now refuses at once
    fake.refuse_new_connections();
    let started = Instant::now();
    let answer = pool
        .get()
        .await
        .err()
        .unwrap_or_else(|| panic!("the endpoint refuses"));
    assert!(answer.is_unavailable(), "{answer}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the next caller waited {:?} behind a cancelled leader",
        started.elapsed()
    );
    assert_eq!(pool.stats().size, 0);
}

// ---------------------------------------------------------------------------------------------------------------
// 2. the hold-off: a success clears it, a failure restarts it

/// An unauthenticated attempt that stops at its SHORT bound holds off the unauthenticated class only; a standard
/// caller of the same gate gets through, and that success must clear the unauthenticated hold-off at once (the clock
/// is not moved: only the success can have cleared it). Mutant: `succeeded()` does not clear the sibling.
#[tokio::test]
async fn qa_a_success_of_one_class_clears_the_hold_off_of_the_other() {
    let (clock, _now) = manual_clock();
    let gate = ConnectGate::with_clock(
        limits(Duration::from_millis(80)),
        Duration::from_secs(30),
        clock,
    );
    let r = gate
        .run::<u32, String, _, _>(CallerClass::Unauthenticated, in_ms(80), || {
            std::future::pending::<Result<u32, String>>()
        })
        .await;
    assert!(matches!(
        r,
        Err(vezha_adapter_postgres::GateError::TimedOut(_))
    ));
    assert!(gate.holding_off_for(CallerClass::Unauthenticated));
    assert!(!gate.holding_off_for(CallerClass::Standard));
    let refused = gate
        .run::<u32, String, _, _>(CallerClass::Unauthenticated, in_secs(5), || async {
            Ok::<u32, String>(1)
        })
        .await;
    assert!(matches!(
        refused,
        Err(vezha_adapter_postgres::GateError::HeldOff)
    ));
    // a standard caller succeeds: both hold-offs are gone
    let ok = gate
        .run::<u32, String, _, _>(CallerClass::Standard, in_secs(5), || async {
            Ok::<u32, String>(2)
        })
        .await;
    assert_eq!(ok.ok(), Some(2));
    assert!(
        !gate.holding_off_for(CallerClass::Unauthenticated),
        "a success must clear the unauthenticated hold-off"
    );
    let again = gate
        .run::<u32, String, _, _>(CallerClass::Unauthenticated, in_secs(5), || async {
            Ok::<u32, String>(3)
        })
        .await;
    assert_eq!(again.ok(), Some(3));
}

/// A failure after a recovery starts a NEW window: the clock is moved past the first window, a success clears, a
/// second failure arms the full window again (half of it later: still held off; past it: not).
#[tokio::test]
async fn qa_the_hold_off_window_restarts_at_the_latest_failure() {
    let (clock, now) = manual_clock();
    let gate = ConnectGate::with_clock(
        limits(Duration::from_secs(2)),
        Duration::from_secs(10),
        clock,
    );
    async fn fail(gate: &ConnectGate) -> Result<u32, vezha_adapter_postgres::GateError<String>> {
        gate.run::<u32, String, _, _>(CallerClass::Standard, in_secs(5), || async {
            Err::<u32, String>("refused".into())
        })
        .await
    }
    assert!(fail(&gate).await.is_err());
    assert!(gate.cooling_down());
    *now.lock().unwrap() += Duration::from_secs(11);
    assert!(!gate.cooling_down(), "past the window");
    let ok = gate
        .run::<u32, String, _, _>(CallerClass::Standard, in_secs(5), || async {
            Ok::<u32, String>(1)
        })
        .await;
    assert!(ok.is_ok());
    assert!(fail(&gate).await.is_err());
    assert!(
        gate.cooling_down(),
        "a second failure arms the window again"
    );
    *now.lock().unwrap() += Duration::from_secs(6);
    assert!(
        gate.cooling_down(),
        "6 s after the SECOND failure: still held off (the window is 10 s)"
    );
    *now.lock().unwrap() += Duration::from_secs(5);
    assert!(!gate.cooling_down());
}

/// A SURVIVOR of the developer's mutation set (QA mutant X1: `failures_for(Unauthenticated)` ignores the
/// unauthenticated class's own failures; the second hold-off look after the lock was removed as "equivalent", which holds
/// only while every failure is counted). An unauthenticated caller that arrives while another unauthenticated attempt is
/// in flight, and whose own deadline outlasts that attempt, must SHARE the attempt's short-bound failure and not make a
/// second attempt of 2 s against a database that is merely slow (VEZHA-251).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_a_queued_unauthenticated_caller_shares_the_short_bound_failure() {
    let gate = Arc::new(ConnectGate::new(
        limits(Duration::from_millis(300)),
        Duration::from_secs(30),
    ));
    let g = gate.clone();
    let leader = tokio::spawn(async move {
        g.run::<u32, String, _, _>(CallerClass::Unauthenticated, in_ms(300), || {
            std::future::pending::<Result<u32, String>>()
        })
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
    });
    while gate.attempts() < 1 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // arrives 100 ms later, with a deadline that outlasts the leader's 300 ms bound
    tokio::time::sleep(Duration::from_millis(100)).await;
    let second = gate
        .run::<u32, String, _, _>(CallerClass::Unauthenticated, in_secs(5), || async {
            Ok::<u32, String>(9)
        })
        .await;
    assert!(
        matches!(second, Err(vezha_adapter_postgres::GateError::Shared)),
        "the queued caller must share the failure, not attempt: {second:?}"
    );
    assert_eq!(gate.attempts(), 1, "one attempt for both callers");
    assert!(leader.await.unwrap().is_err());
    // and the standard class is not held off by it
    assert!(!gate.cooling_down());
}

/// A SURVIVOR of the developer's mutation set (QA mutant X5: the `remaining.is_zero()` check removed). A caller that
/// gets the lock with its deadline already spent has no time for an attempt: it makes none (`attempts` stays 0) and,
/// above all, a zero-length attempt that "times out" must not be recorded as a failed connect: that would arm the
/// hold-off of EVERY class for the whole window against a database nobody asked.
#[tokio::test]
async fn qa_a_caller_with_no_time_left_makes_no_attempt_and_arms_no_hold_off() {
    let gate = ConnectGate::new(limits(Duration::from_secs(2)), Duration::from_secs(30));
    let spent = TokioInstant::now();
    let r = gate
        .run::<u32, String, _, _>(CallerClass::Standard, spent, || {
            std::future::pending::<Result<u32, String>>()
        })
        .await;
    assert!(
        matches!(r, Err(vezha_adapter_postgres::GateError::WaitedOut)),
        "{r:?}"
    );
    assert_eq!(gate.attempts(), 0, "no attempt without time");
    assert!(
        !gate.cooling_down(),
        "a caller that never attempted cannot hold the pool off"
    );
    assert!(!gate.holding_off_for(CallerClass::Unauthenticated));
}

// ---------------------------------------------------------------------------------------------------------------
// 3. a crowd on a refusing endpoint

/// 1000 callers of a pool of 8 against an endpoint that refuses: ONE connect attempt for the whole crowd, 999 answers
/// without an attempt, all within the window; after the window the next crowd makes exactly one more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_a_thousand_callers_make_one_attempt_per_hold_off_window() {
    let fake = refusing_endpoint().await;
    let mut c = config(fake.url(), 8);
    c.reconnect_backoff = Duration::from_secs(4);
    c.acquire_timeout = Duration::from_secs(3);
    let pool = PgPool::build(&c).unwrap();
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    for round in 1..=2u64 {
        let started = Instant::now();
        let mut jobs = Vec::new();
        for _ in 0..1000 {
            let p = pool.clone();
            jobs.push(tokio::spawn(async move { p.get().await.err() }));
        }
        for j in jobs {
            let e = j.await.unwrap().expect("the endpoint refuses");
            assert!(e.is_unavailable(), "{e}");
            *tally.entry(format!("{e:?}")).or_default() += 1;
        }
        let took = started.elapsed();
        assert!(
            took < c.reconnect_backoff,
            "the crowd outlasted the window ({took:?}): the host is too loaded for this test"
        );
        assert_eq!(
            pool.connect_attempts(),
            round,
            "round {round}: one attempt for the crowd"
        );
        assert_eq!(fake.accepted() as u64, round);
        if round == 1 {
            tokio::time::sleep(c.reconnect_backoff + Duration::from_millis(300)).await;
        }
    }
    eprintln!("qa 1000 callers: answers {tally:?}");
}

// ---------------------------------------------------------------------------------------------------------------
// 4. a slow-accept (blackholed) endpoint

/// An endpoint that accepts the TCP connection and never speaks (a database behind a dropped network): 25 callers,
/// the standard bound 600 ms; every one of them is answered within the bound (slack included), ONE attempt reaches the
/// endpoint, and the next caller is held off at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_a_blackholed_endpoint_bounds_every_caller() {
    let fake = FaultyPostgres::forwarding("postgres://postgres@127.0.0.1:1/postgres").await;
    fake.blackhole();
    let mut c = config(fake.url(), 8);
    c.acquire_timeout = Duration::from_millis(600);
    c.connect_timeout = Duration::from_secs(3);
    c.reconnect_backoff = Duration::from_secs(30);
    let pool = PgPool::build(&c).unwrap();
    let started = Instant::now();
    let mut jobs = Vec::new();
    for _ in 0..25 {
        let p = pool.clone();
        jobs.push(tokio::spawn(async move {
            let t = Instant::now();
            (p.get().await.err(), t.elapsed())
        }));
    }
    let mut worst = Duration::ZERO;
    for j in jobs {
        let (e, took) = j.await.unwrap();
        let e = e.expect("the database never answers");
        assert!(e.is_unavailable(), "{e}");
        worst = worst.max(took);
    }
    assert!(
        worst < Duration::from_millis(2500),
        "a caller was bound for {worst:?} (bound 600 ms)"
    );
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(fake.accepted(), 1, "one attempt reached the endpoint");
    assert_eq!(pool.connect_attempts(), 1);
    let again = Instant::now();
    let e = pool.get().await.err().unwrap();
    assert!(
        matches!(e, RepoError::Unavailable(Unavailable::HeldOff(_))),
        "{e:?}"
    );
    assert!(
        again.elapsed() < Duration::from_millis(250),
        "held off at once"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// 5. a server that breaks the handshake

#[derive(Clone, Copy)]
enum Break {
    /// RST: `SO_LINGER` 0 and close, after the startup packet was read.
    Reset,
    /// Bytes that are no protocol message.
    Garbage,
    /// An authentication message that declares more than it sends, then close.
    Truncated,
}

async fn breaking_endpoint(how: Break) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let seen = accepted.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            seen.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                let _ = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await;
                match how {
                    Break::Reset => {
                        let _ = stream.set_zero_linger();
                    }
                    Break::Garbage => {
                        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                    }
                    Break::Truncated => {
                        let _ = stream.write_all(b"R\x00\x00\x00\x0c\x00\x00").await;
                    }
                }
                drop(stream);
            });
        }
    });
    (format!("postgres://postgres:SECRETPW@{addr}/x"), accepted)
}

/// A server that resets the connection, answers with garbage or cuts a message in the middle: the connect is a
/// FAILURE (`Unavailable(Connect)`), within the bound, counted once, the crowd behind it shares the hold-off, and the
/// error text holds nothing of the connection string.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_a_reset_or_garbage_in_the_handshake_is_a_failure_not_a_hang() {
    for how in [Break::Reset, Break::Garbage, Break::Truncated] {
        let (url, accepted) = breaking_endpoint(how).await;
        let mut c = config(&url, 4);
        c.reconnect_backoff = Duration::from_secs(30);
        let pool = PgPool::build(&c).unwrap();
        let started = Instant::now();
        let first = pool
            .get_as(CallerClass::Standard)
            .await
            .err()
            .unwrap_or_else(|| panic!("the handshake breaks"));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "hung {:?}",
            started.elapsed()
        );
        let repo = first;
        assert!(
            matches!(repo, RepoError::Unavailable(Unavailable::Connect(Some(_)))),
            "{repo:?}"
        );
        assert!(!format!("{repo} {repo:?}").contains("SECRETPW"));
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        assert!(pool.cooling_down());
        let second = pool.get().await.err().unwrap();
        assert!(
            matches!(
                second,
                RepoError::Unavailable(Unavailable::HeldOff(Some(_)))
            ),
            "{second:?}"
        );
        assert!(!format!("{second} {second:?}").contains("SECRETPW"));
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "no second attempt inside the window"
        );
        assert_eq!(pool.stats().size, 0);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 6. recycle of killed connections (db)

async fn admin() -> AsyncPgConnection {
    AsyncPgConnection::establish(&database_url())
        .await
        .expect("an admin connection")
}

diesel::define_sql_function! { fn pg_terminate_backend(pid: diesel::sql_types::Integer) -> diesel::sql_types::Bool; }

/// Four connections idle in the pool are killed with `pg_terminate_backend`; four concurrent callers must all get a
/// WORKING connection (a new backend), none of them an error, none the killed one. Then one connection is killed
/// while a caller HOLDS it: its statement fails with `Unavailable(Closed)`, and after it is dropped (without
/// `condemn`) the next checkout still works (the verified recycle replaces it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_idle_connections_killed_by_pg_terminate_backend_are_replaced_at_checkout() {
    let _ = NEEDS_DATABASE;
    let pool = PgPool::build(&config(&database_url(), 4)).unwrap();
    let mut held = Vec::new();
    let mut killed = Vec::new();
    for _ in 0..4 {
        let mut c = pool.get().await.unwrap();
        killed.push(pid(&mut c).await);
        held.push(c);
    }
    drop(held); // all four idle
    assert_eq!(pool.stats().idle, 4);
    let mut a = admin().await;
    for p in &killed {
        diesel::select(pg_terminate_backend(*p))
            .get_result::<bool>(&mut a)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = pool.connect_attempts();
    let mut jobs = Vec::new();
    for _ in 0..4 {
        let p = pool.clone();
        jobs.push(tokio::spawn(async move {
            let t = Instant::now();
            let mut c = p.get().await.expect("a replaced connection");
            let new_pid = pid(&mut c).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            (new_pid, t.elapsed())
        }));
    }
    let mut fresh = std::collections::BTreeSet::new();
    for j in jobs {
        let (new_pid, took) = j.await.unwrap();
        assert!(
            !killed.contains(&new_pid),
            "a killed backend was handed out"
        );
        assert!(took < Duration::from_secs(2), "{took:?}");
        fresh.insert(new_pid);
    }
    assert_eq!(fresh.len(), 4);
    assert_eq!(
        pool.connect_attempts() - before,
        4,
        "each killed connection was replaced by exactly one new connect"
    );
    assert_eq!(pool.stats().size, 4);

    // killed while held
    let mut c = pool.get().await.unwrap();
    let victim = pid(&mut c).await;
    diesel::select(pg_terminate_backend(victim))
        .get_result::<bool>(&mut a)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let e = diesel::select(common::pg_sleep(0.0))
        .get_result::<String>(&mut *c)
        .await
        .expect_err("the backend is gone");
    assert_eq!(
        RepoError::from(e),
        RepoError::Unavailable(Unavailable::Closed)
    );
    drop(c); // NOT condemned
    let mut next = pool
        .get()
        .await
        .expect("the recycle replaced the dead connection");
    assert_ne!(pid(&mut next).await, victim);
}

// ---------------------------------------------------------------------------------------------------------------
// 7. the SQLSTATE table on the wire (db)

async fn raise(conn: &mut AsyncPgConnection, code: &str, constraint: Option<&str>) -> RepoError {
    let extra = constraint
        .map(|c| format!(", CONSTRAINT = '{}'", c.replace('\'', "''")))
        .unwrap_or_default();
    let sql =
        format!("DO $qa$ BEGIN RAISE EXCEPTION 'qa' USING ERRCODE = '{code}'{extra}; END $qa$");
    let e = diesel::sql_query(sql)
        .execute(conn)
        .await
        .expect_err("the block raises");
    RepoError::from(e)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_sqlstate_table_on_the_wire() {
    let _ = NEEDS_DATABASE;
    let pool = PgPool::build(&config(&database_url(), 1)).unwrap();
    let mut conn = pool.get().await.unwrap();
    let mut table = Vec::new();
    for code in [
        "23505", "23503", "23502", "23514", "23P01", "57014", "55P03", "40001", "40P01", "53300",
        "53100", "53200", "57P01", "57P02", "57P03", "08000", "08001", "08003", "08004", "08006",
        "08007", "08P01", "25P02", "25006", "22P02", "22003", "42P01", "42601", "42501", "28000",
        "28P01", "3D000", "0A000", "XX000", "P0001",
    ] {
        let e = raise(&mut conn, code, None).await;
        table.push((code, e));
    }
    for (code, e) in &table {
        eprintln!("qa sqlstate {code} -> {e:?}");
    }
    let get = |c: &str| table.iter().find(|(k, _)| *k == c).unwrap().1.clone();
    // the mapped ones (the dev's claims, on the wire)
    assert!(matches!(get("23505"), RepoError::UniqueViolation { .. }));
    assert!(matches!(
        get("23503"),
        RepoError::ForeignKeyViolation { .. }
    ));
    assert!(matches!(get("23502"), RepoError::NotNullViolation { .. }));
    assert_eq!(get("57014"), RepoError::Timeout);
    // QA F4, closed in PG1: 55P03 is a lock that could not be taken (`lock_timeout` AND `NOWAIT`), not a statement timeout
    assert_eq!(get("55P03"), RepoError::LockNotAvailable);
    for closed in [
        "57P01", "57P02", "57P03", "08000", "08003", "08006", "08007", "08P01", "25P02",
    ] {
        assert_eq!(
            get(closed),
            RepoError::Unavailable(Unavailable::Closed),
            "{closed}"
        );
    }
    // QA F4, closed in PG1 (these eight used to be pinned as `Internal`): a retry class for serialization failures and
    // deadlocks, a connect class for 08001 / 08004, an overload class for 53xxx
    assert_eq!(
        get("40001"),
        RepoError::Retryable(vezha_adapter_postgres::Retryable::SerializationFailure)
    );
    assert_eq!(
        get("40P01"),
        RepoError::Retryable(vezha_adapter_postgres::Retryable::Deadlock)
    );
    for connect in ["08001", "08004"] {
        assert_eq!(
            get(connect),
            RepoError::Unavailable(Unavailable::Connect(None)),
            "{connect}"
        );
    }
    for overload in ["53300", "53100", "53200"] {
        assert_eq!(
            get(overload),
            RepoError::Unavailable(Unavailable::Overloaded),
            "{overload}"
        );
    }

    // constraint names the server reports: quotes, unicode, a very long one (RAISE takes any text; a real identifier
    // is cut at 63 bytes by the server, see below)
    for name in [
        "plain_key",
        "with\"quote",
        "it's",
        "ünï_çødé_ключ_键",
        "a b  c",
        &"x".repeat(1000),
    ] {
        match raise(&mut conn, "23505", Some(name)).await {
            RepoError::UniqueViolation { constraint } => {
                assert_eq!(
                    constraint.as_deref(),
                    Some(name),
                    "constraint name round trip"
                );
            }
            other => panic!("23505 with constraint {name:?} mapped to {other:?}"),
        }
    }
    // a REAL constraint whose identifier has a quote, unicode and is longer than 63 bytes (the server truncates it)
    conn.batch_execute(
        "CREATE TEMP TABLE qa_c (id int, CONSTRAINT \"ünï\"\"q'uote_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" UNIQUE (id))",
    )
    .await
    .unwrap();
    conn.batch_execute("INSERT INTO qa_c VALUES (1)")
        .await
        .unwrap();
    let e = diesel::sql_query("INSERT INTO qa_c VALUES (1)")
        .execute(&mut *conn)
        .await
        .err()
        .unwrap();
    match RepoError::from(e) {
        RepoError::UniqueViolation { constraint } => {
            let name = constraint.expect("a constraint name");
            assert!(name.starts_with("ünï\"q'uote_a"), "{name}");
            assert!(
                name.len() <= 63,
                "the server cuts identifiers at 63 bytes: {}",
                name.len()
            );
        }
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 8. secrets

/// A statement that fails with a secret BOUND parameter or a secret stored value: the secret never reaches the
/// `Display` or `Debug` of the `RepoError` (the server's message quotes it: `invalid input syntax for type integer:
/// "SECRET.."`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_no_secret_reaches_an_error_text() {
    let _ = NEEDS_DATABASE;
    let pool = PgPool::build(&config(&database_url(), 1)).unwrap();
    let mut conn = pool.get().await.unwrap();
    let secret = "SECRET-PW-0123456789";
    let mut errors = Vec::new();
    // a cast the server rejects, quoting the value in its message
    errors.push(
        diesel::sql_query("SELECT $1::int4 AS n")
            .bind::<Text, _>(secret)
            .execute(&mut *conn)
            .await
            .expect_err("invalid input syntax"),
    );
    // a unique violation whose DETAIL quotes the key value
    conn.batch_execute("CREATE TEMP TABLE qa_s (k text UNIQUE, n int NOT NULL)")
        .await
        .unwrap();
    conn.batch_execute(&format!("INSERT INTO qa_s VALUES ('{secret}', 1)"))
        .await
        .unwrap();
    errors.push(
        diesel::sql_query("INSERT INTO qa_s VALUES ($1, 2)")
            .bind::<Text, _>(secret)
            .execute(&mut *conn)
            .await
            .expect_err("unique"),
    );
    // a not-null violation: the failing ROW is in the DETAIL
    errors.push(
        diesel::sql_query("INSERT INTO qa_s VALUES ($1, NULL)")
            .bind::<Text, _>(secret)
            .execute(&mut *conn)
            .await
            .expect_err("not null"),
    );
    // a stored secret read back as the wrong type (a deserialisation error of the client side)
    errors.push(
        diesel::sql_query("SELECT k FROM qa_s")
            .get_result::<IntRow>(&mut *conn)
            .await
            .expect_err("type mismatch"),
    );
    // an invalid value for a parameter of a function
    errors.push(
        diesel::sql_query("SELECT set_config('statement_timeout', $1, true)")
            .bind::<Text, _>(secret)
            .execute(&mut *conn)
            .await
            .expect_err("invalid setting"),
    );
    for e in errors {
        let raw_leaks = format!("{e} {e:?}").contains(secret);
        let repo = RepoError::from(e);
        let shown = format!("{repo} / {repo:?}");
        eprintln!("qa secret: {shown} (the raw diesel error leaks: {raw_leaks})");
        assert!(
            !shown.contains(secret),
            "the secret reached the RepoError text: {shown}"
        );
    }
}

#[derive(diesel::QueryableByName, Debug)]
struct IntRow {
    #[diesel(sql_type = diesel::sql_types::Integer)]
    #[allow(dead_code)]
    k: i32,
}

/// A malformed connection URL with a password in it: the text of what the caller sees (the `RepoError`, the gate's
/// error Display / Debug, which is what the log line prints) holds no part of the string. Plain tier: no server.
#[tokio::test]
async fn qa_a_bad_url_never_echoes_its_password() {
    for url in [
        "postgres://u:SECRETPW@h:notaport/db",
        "postgres://u:SECRETPW%ZZ@127.0.0.1:1/db",
        "postgres://u:SECRETPW@[::1/db",
        "postgres://u:SECRETPW@127.0.0.1:1/db?sslmode=prefer",
        "postgres://u:SECRETPW@127.0.0.1:1/db?connect_timeout=SECRETPW",
        "postgres://u:SECRETPW@127.0.0.1:1/db?target_session_attrs=SECRETPW",
        "postgres://u:SECRETPW@127.0.0.1:1/db?unknown_key=SECRETPW",
        "postgres://u:SECRETPW@127.0.0.1:1/db?options=SECRETPW",
    ] {
        let mut c = config(url, 1);
        c.connect_timeout = Duration::from_millis(500);
        let pool = PgPool::build(&c).unwrap();
        let e = pool
            .get_as(CallerClass::Standard)
            .await
            .err()
            .unwrap_or_else(|| panic!("a bad url cannot connect"));
        let shown = format!("{e} | {e:?} | {c:?}");
        let rendered = format!("{shown} | {:?}", RepoError::from(e));
        eprintln!(
            "qa bad url {url:?} -> {}",
            rendered.replace("SECRETPW", "<LEAK>")
        );
        assert!(
            !rendered.contains("SECRETPW"),
            "a password was echoed for {url}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 9. configuration

/// QA finding F2, CLOSED in PG1 (this test used to pin the defect: `qa_config_pinned_defect_dotnet_ssl_mode_require_is_
/// silently_dropped`): the .NET form silently dropped an SSL setting and said `sslmode=disable`, so a deployment that wrote
/// `SSL Mode=Require` believed the link encrypted. The normaliser now REFUSES a key that asks for TLS (the adapter has no
/// TLS connector), naming the key and never the value; what does not ask for TLS stays accepted.
#[test]
fn qa_config_dotnet_ssl_mode_require_is_refused_not_dropped() {
    // asking for TLS, in every spelling of the key and every value that means it
    for (key, value) in [
        ("SSL Mode", "Require"),
        ("SslMode", "VerifyCA"),
        ("ssl mode", "VerifyFull"),
        ("SSL_MODE", "verify-full"),
        ("Encrypt", "true"),
        ("Encrypt", "Yes"),
        ("encrypt", "Strict"),
        // a value nobody can read as "no TLS" is not run in clear on a guess
        ("SSL Mode", "Requier"),
        ("Encrypt", "Require"),
        ("SSL Certificate", "/etc/client.crt"),
        ("Root Certificate", "/etc/ca.crt"),
        ("SSL Key", "/etc/client.key"),
    ] {
        let e = normalize_connection_string(&format!(
            "Host=db;Database=d;Username=u;Password=SECRETPW;{key}={value}"
        ))
        .expect_err(&format!("{key}={value} asks for TLS: it must be refused"));
        let shown = format!("{e} | {e:?}");
        assert!(shown.contains("TLS"), "{key}={value}: {shown}");
        assert!(!shown.contains("SECRETPW"), "{key}={value}: {shown}");
        // (a three-letter value such as `Yes` could be a piece of the fixed text: only the longer ones are told apart)
        assert!(
            value.len() <= 3 || !shown.contains(value),
            "{key}={value}: the text names the key, never the value: {shown}"
        );
        assert!(
            PgConfig::new(
                &format!("Host=db;Database=d;Username=u;Password=SECRETPW;{key}={value}"),
                1
            )
            .is_err(),
            "{key}={value}: the configuration is refused as well"
        );
    }
    // not asking for TLS: accepted, and `sslmode=disable` is what is said
    for (key, value) in [
        ("SSL Mode", "Disable"),
        ("SslMode", "allow"),
        ("SslMode", "Prefer"),
        ("Encrypt", "false"),
        ("Encrypt", "No"),
        // meaningful only with TLS, and no requirement for it goes with it
        ("Trust Server Certificate", "true"),
        ("Trust Server Certificate", "Require"),
        ("Options", "Require"),
    ] {
        let got = normalize_connection_string(&format!(
            "Host=db;Database=d;Username=u;Password=p;{key}={value}"
        ))
        .unwrap_or_else(|e| panic!("{key}={value} asks for no TLS: {e}"));
        assert!(
            got.contains("sslmode=disable") && !got.to_lowercase().contains("require"),
            "{key}={value}: {got}"
        );
    }
    // a password that LOOKS like a setting is a password
    let got =
        normalize_connection_string("Host=db;Database=d;Username=u;Password=Require").unwrap();
    assert!(
        got.contains("password='Require'") && got.contains("sslmode=disable"),
        "{got}"
    );
    // the URL form says the same: `require`, `verify-ca`, `verify-full` fail at the start, `prefer` and `disable` pass
    for url in [
        "postgres://u@h/db?sslmode=require",
        "postgresql://u@h/db?sslmode=verify-ca",
        "postgres://u@h/db?application_name=x&SSLMODE=VERIFY-FULL",
        "postgres://u@h/db?sslmode=Requier",
        "postgres://u@h/db?sslrootcert=/ca.crt",
    ] {
        assert!(normalize_connection_string(url).is_err(), "{url}");
    }
    for url in [
        "postgres://u@h/db?sslmode=disable",
        "postgres://u@h/db?sslmode=prefer",
        "postgres://u@h/db?sslmode=allow&application_name=x",
        "postgres://u@h/db",
    ] {
        assert_eq!(normalize_connection_string(url).unwrap(), url);
    }
}

/// `options` smuggling into a configuration that sets its own `statement_timeout`: which spellings does the refusal
/// catch, which evade it? The evaders are pinned here with what the server then reports (`qa_config_options_*` in the
/// db tier tells whose setting wins).
#[test]
fn qa_config_options_spellings_against_the_refusal() {
    let with_timeout = |url: &str| {
        PgConfig::new(url, 1)
            .unwrap()
            .with_statement_timeout(Duration::from_millis(250))
            .dial_string()
    };
    for refused in [
        "postgres://u@h/db?options=-c%20statement_timeout%3D0",
        "postgres://u@h/db?sslmode=disable&options=-c%20statement_timeout%3D0",
        "postgres://u@h/db?OPTIONS=-c%20statement_timeout%3D0",
        "postgresql://u@h/db?Options=x",
    ] {
        assert!(with_timeout(refused).is_err(), "{refused} must be refused");
    }
    for evader in [
        "postgres://u@h/db?%6Fptions=-c%20statement_timeout%3D0",
        "postgres://u@h/db?options%00=x",
    ] {
        let dial = with_timeout(evader);
        eprintln!("qa options evader {evader:?} -> {dial:?}");
    }
    // a fragment: the appended `?options=` lands inside the fragment / the database name
    let dial = with_timeout("postgres://u@h/db#frag").unwrap();
    eprintln!("qa fragment -> {dial}");
}

/// `sslmode=require` (and `verify-ca`, `verify-full`) with a build that has no TLS: the configuration is REFUSED at the start
/// (PG1, QA F2: before, the pool was built and every connect failed; the refusal is the same loud failure, earlier, with the
/// key named and no value); `disable` and `prefer` (the libpq default, which connects in clear when the server has no TLS to
/// offer) connect in clear, as the backend does today.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_config_sslmode_require_fails_loudly_and_prefer_connects_in_clear() {
    let _ = NEEDS_DATABASE;
    let base = database_url();
    let sep = if base.contains('?') { '&' } else { '?' };
    for (mode, must_connect) in [
        ("disable", true),
        ("prefer", true),
        ("require", false),
        ("verify-ca", false),
        ("verify-full", false),
    ] {
        let url = format!("{base}{sep}sslmode={mode}");
        if !must_connect {
            let refused =
                PgConfig::new(&url, 1).expect_err(&format!("sslmode={mode} asks for TLS"));
            assert!(
                refused.to_string().contains("TLS") && !refused.to_string().contains(mode),
                "sslmode={mode}: {refused}"
            );
            continue;
        }
        let pool = PgPool::build(&config(&url, 1)).unwrap();
        let got = pool.get().await;
        assert!(got.is_ok(), "sslmode={mode}: {:?}", got.as_ref().err());
    }
}

/// An `options` that evades the refusal must not override the pool's `statement_timeout`: the server reports ours.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_config_options_cannot_override_the_statement_timeout() {
    let _ = NEEDS_DATABASE;
    let base = database_url();
    let sep = if base.contains('?') { '&' } else { '?' };
    for smuggled in [
        "%6Fptions=-c%20statement_timeout%3D0",
        "OPTIONS=-c%20statement_timeout%3D0",
    ] {
        let url = format!("{base}{sep}{smuggled}");
        let cfg = config(&url, 1).with_statement_timeout(Duration::from_millis(250));
        if cfg.dial_string().is_err() {
            continue; // refused: fine
        }
        let pool = PgPool::build(&cfg).unwrap();
        let mut c = match pool.get().await {
            Ok(c) => c,
            Err(_) => continue, // refused by the driver: fine
        };
        let shown = diesel::select(common::current_setting("statement_timeout"))
            .get_result::<String>(&mut *c)
            .await
            .unwrap();
        assert_eq!(shown, "250ms", "{smuggled}: the smuggled options won");
    }
}
