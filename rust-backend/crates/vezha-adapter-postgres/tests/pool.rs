//! VEZHA-35 PG0b: the eleven fault-injection tests of the SP spike's pool section, ported to the adapter's own pool
//! (`PgPool`): what VEZHA-33 / 214 / 218 / 251 pinned on the in-tree pool, proven on the pool the adapter really uses.
//! Every test runs on `FaultyPostgres` (`common/fault.rs`, a copy of the backend's harness: it lives in the binary
//! crate and cannot be reused from here).
//!
//! | # | test | needs the server |
//! |---|---|---|
//! | 1 | `max_size_and_acquire_timeout` | yes |
//! | 2 | `lazy_growth_and_reuse` | yes |
//! | 3 | `caller_class_bounds_on_a_slow_connect` (spike: `bounded_connect_per_call`) | yes |
//! | 4 | `refused_then_recovered_on_the_same_pool_through_the_hold_off` | yes |
//! | 5 | `stalled_connection_is_not_reused` (the `Verified` recycle) | yes |
//! | 6 | `condemned_connection_leaves_the_pool_at_once` (spike: the `Fast` recycle variant) | yes |
//! | 7 | `statement_timeout_per_connection_through_the_url` | yes |
//! | 8 | `statement_timeout_per_transaction_through_set_config` | yes |
//! | 9 | `max_lifetime` | yes |
//! | 10 | `single_flight_reconnect` (spike: `gap_no_single_flight_reconnect`, the gap measured, now closed) | NO (a refusing endpoint) |
//! | 11 | `a_connection_dropped_after_the_deadline_of_its_bound_is_removed` (spike: the bridge from a `tokio_postgres::Client`, a route this adapter does not take) | yes |
//!
//! The ten that need the server are `#[ignore]`d and run in the database tier (`VEZHA_TEST_DATABASE_URL`).
mod common;

use std::time::{Duration, Instant};

use common::fault::FaultyPostgres;
use common::{NEEDS_DATABASE, config, current_setting, database_url, pg_sleep, pid};
use diesel_async::AsyncConnection;
use diesel_async::RunQueryDsl;
use tokio::time::Instant as TokioInstant;
use vezha_adapter_postgres::{
    CallerClass, PgPool, RepoError, TxOptions, Unavailable, set_local_timeouts,
};

/// 1. max size and the acquire timeout: the third caller of a pool of two is refused after the bound, never hangs.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn max_size_and_acquire_timeout() {
    let _ = NEEDS_DATABASE;
    let mut c = config(&database_url(), 2);
    c.acquire_timeout = Duration::from_millis(300);
    let pool = PgPool::build(&c).unwrap();
    let a = pool.get().await.unwrap();
    let b = pool.get().await.unwrap();
    let started = Instant::now();
    let third = pool.get().await;
    assert_eq!(
        third.err(),
        Some(RepoError::Unavailable(Unavailable::Exhausted))
    );
    assert!(
        started.elapsed() >= Duration::from_millis(280)
            && started.elapsed() < Duration::from_millis(1500)
    );
    drop(a);
    let mut again = pool.get().await.unwrap(); // the released connection is handed out again
    let _ = pid(&mut again).await;
    drop((b, again));
}

/// 2. lazy growth and reuse: a sequential caller keeps ONE backend, concurrent holders grow the pool.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn lazy_growth_and_reuse() {
    let pool = PgPool::build(&config(&database_url(), 4)).unwrap();
    let mut pids = std::collections::BTreeSet::new();
    for _ in 0..5 {
        let mut c = pool.get().await.unwrap();
        pids.insert(pid(&mut c).await);
    }
    assert_eq!(
        pids.len(),
        1,
        "sequential use must reuse one connection: {pids:?}"
    );
    assert_eq!(pool.stats().size, 1);
    let mut held = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..3 {
        let mut c = pool.get().await.unwrap();
        seen.insert(pid(&mut c).await);
        held.push(c);
    }
    assert_eq!(seen.len(), 3);
    assert_eq!(pool.stats().size, 3);
}

/// 3. the bound of a caller depends on its CLASS (VEZHA-251), per call, on one pool: a connect that takes 3 s is cut
/// at 300 ms for an unauthenticated caller and that failure is held against ITS class only (VEZHA-251 QA); a standard
/// caller of the same pool, with the longer bound, gets through once the delay is gone.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn caller_class_bounds_on_a_slow_connect() {
    let fake = FaultyPostgres::forwarding(&database_url()).await;
    fake.delay_new_connections(Duration::from_secs(3));
    let mut c = config(fake.url(), 2);
    c.acquire_timeout = Duration::from_secs(5);
    c.connect_timeout = Duration::from_secs(5);
    c.unauthenticated_timeout = Duration::from_millis(300);
    c.reconnect_backoff = Duration::from_secs(30);
    let pool = PgPool::build(&c).unwrap();
    let started = Instant::now();
    let r = pool.get_as(CallerClass::Unauthenticated).await;
    assert!(
        matches!(
            r.as_ref().err(),
            Some(RepoError::Unavailable(Unavailable::Connect(Some(cause)))) if cause.contains("timed out")
        ),
        "{:?}",
        r.as_ref().err()
    );
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    // the next unauthenticated caller is held off at once, without an attempt of its own
    let accepted = fake.accepted();
    let r = pool.get_as(CallerClass::Unauthenticated).await;
    // held off, and told why: the failure the window stands for is the cause of this caller's refusal too (QA F5)
    assert!(
        matches!(
            r.as_ref().err(),
            Some(RepoError::Unavailable(Unavailable::HeldOff(Some(cause)))) if cause.contains("timed out")
        ),
        "{:?}",
        r.as_ref().err()
    );
    assert_eq!(fake.accepted(), accepted);
    assert!(
        !pool.cooling_down(),
        "a short-bound failure does not hold the standard class off"
    );
    // the standard caller connects through the same slow database once it is fast again
    fake.delay_new_connections(Duration::ZERO);
    let mut ok = pool.get().await.unwrap();
    let _ = pid(&mut ok).await;
}

/// 4. the database goes away and comes back: the SAME pool recovers, and inside the hold-off window the pool does not
/// touch the endpoint at all (VEZHA-214).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn refused_then_recovered_on_the_same_pool_through_the_hold_off() {
    let fake = FaultyPostgres::forwarding(&database_url()).await;
    let mut c = config(fake.url(), 2);
    c.reconnect_backoff = Duration::from_millis(400);
    let pool = PgPool::build(&c).unwrap();
    let first = {
        let mut conn = pool.get().await.unwrap();
        pid(&mut conn).await
    };
    fake.cut(); // live connections closed, new ones accepted and closed
    let started = Instant::now();
    let err = pool.get().await.err().expect("the database is down");
    assert!(
        matches!(&err, RepoError::Unavailable(Unavailable::Connect(Some(_)))),
        "the leader's refusal carries the driver's cause: {err:?}"
    );
    assert!(started.elapsed() < Duration::from_millis(2500));
    // inside the window: refused at once, the endpoint sees nothing
    let accepted = fake.accepted();
    let held = pool.get().await.err().expect("held off");
    // and the caller that is held off is told why (QA F5): the failure the window stands for
    assert!(
        matches!(&held, RepoError::Unavailable(Unavailable::HeldOff(Some(_)))),
        "{held:?}"
    );
    if let (
        RepoError::Unavailable(Unavailable::HeldOff(Some(held_cause))),
        RepoError::Unavailable(Unavailable::Connect(Some(leader_cause))),
    ) = (&held, &err)
    {
        assert_eq!(
            held_cause, leader_cause,
            "the held-off caller and the leader name the same cause"
        );
    }
    assert_eq!(
        fake.accepted(),
        accepted,
        "no attempt inside the hold-off window"
    );
    fake.restore();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut conn = pool.get().await.unwrap();
    let second = pid(&mut conn).await;
    assert_ne!(
        first, second,
        "the closed connection must have been replaced"
    );
    assert!(!pool.cooling_down(), "a success clears the hold-off");
}

/// 5. VEZHA-218: a statement that is never answered (blackhole). The connection that carried it is not handed to the
/// next caller: the `Verified` recycle (a `SELECT 1` bounded by `recycle_timeout`) finds it dead and a new one is made.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn stalled_connection_is_not_reused() {
    let fake = FaultyPostgres::forwarding(&database_url()).await;
    let mut c = config(fake.url(), 2);
    c.recycle_timeout = Duration::from_millis(500);
    let pool = PgPool::build(&c).unwrap();
    let stalled = {
        let mut conn = pool.get().await.unwrap();
        let p = pid(&mut conn).await;
        fake.blackhole();
        // the enclosing bound of the caller fires first: the future is DROPPED in the middle of the statement
        let r = tokio::time::timeout(Duration::from_millis(400), pid(&mut conn)).await;
        assert!(r.is_err(), "the statement must still be unanswered");
        p
    }; // the connection goes back into the pool here, with a statement in flight
    fake.restore(); // NEW connections relay again; the swallowed one stays dead
    let started = Instant::now();
    let mut conn = pool.get().await.unwrap();
    // a stalled connection handed out again would never answer: fail instead of hanging
    let fresh = tokio::time::timeout(Duration::from_secs(5), pid(&mut conn))
        .await
        .expect("the stalled connection was handed out again: its statement is never answered");
    assert_ne!(
        stalled, fresh,
        "the stalled connection was handed out again"
    );
    assert!(
        started.elapsed() < Duration::from_millis(2500),
        "{:?}",
        started.elapsed()
    );
}

/// 6. the other half of VEZHA-218: a connection the caller CONDEMNS leaves the pool at once (it does not wait for the
/// next recycle to find it dead, and holds no place of the pool in the meantime).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn condemned_connection_leaves_the_pool_at_once() {
    let fake = FaultyPostgres::forwarding(&database_url()).await;
    let pool = PgPool::build(&config(fake.url(), 2)).unwrap();
    let mut conn = pool.get().await.unwrap();
    let stalled = pid(&mut conn).await;
    fake.blackhole();
    let r = tokio::time::timeout(Duration::from_millis(400), pid(&mut conn)).await;
    assert!(r.is_err());
    conn.condemn();
    assert!(conn.is_condemned());
    drop(conn);
    assert_eq!(
        pool.stats().size,
        0,
        "the condemned connection left the pool"
    );
    fake.restore();
    let mut again = pool.get().await.unwrap();
    assert_ne!(stalled, pid(&mut again).await);
}

/// 7. per-connection `statement_timeout`, through the connection string (`options`): no SQL at all.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn statement_timeout_per_connection_through_the_url() {
    let c = config(&database_url(), 1).with_statement_timeout(Duration::from_millis(250));
    let pool = PgPool::build(&c).unwrap();
    let mut conn = pool.get().await.unwrap();
    let started = Instant::now();
    let err = diesel::select(pg_sleep(2.0))
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        RepoError::from(err),
        RepoError::Timeout,
        "57014 is the Timeout of the error mapping"
    );
    let setting = diesel::select(current_setting("statement_timeout"))
        .get_result::<String>(&mut *conn)
        .await
        .unwrap();
    assert_eq!(setting, "250ms");
}

/// 8. per-transaction bounds (the in-tree `SET LOCAL`), through the declared function `set_config(.., true)`:
/// `set_local_timeouts` inside `conn.transaction(..)`; the settings are gone with the transaction.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn statement_timeout_per_transaction_through_set_config() {
    let pool = PgPool::build(&config(&database_url(), 1)).unwrap();
    let mut conn = pool.get().await.unwrap();
    let options = TxOptions {
        statement_timeout: Duration::from_millis(200),
        ..TxOptions::default()
    };
    let started = Instant::now();
    let r: Result<(), RepoError> = conn
        .transaction(async |tx| {
            set_local_timeouts(tx, options).await?;
            diesel::select(pg_sleep(2.0)).execute(tx).await?;
            Ok(())
        })
        .await;
    assert!(started.elapsed() < Duration::from_millis(1500));
    assert_eq!(r.unwrap_err(), RepoError::Timeout);
    // the LOCAL settings are gone with the transaction
    for name in [
        "statement_timeout",
        "lock_timeout",
        "idle_in_transaction_session_timeout",
    ] {
        let v = diesel::select(current_setting(name))
            .get_result::<String>(&mut *conn)
            .await
            .unwrap();
        assert_eq!(v, "0", "{name} after the transaction");
    }
    diesel::select(pg_sleep(0.3))
        .execute(&mut *conn)
        .await
        .unwrap();
    // and inside a transaction that does not time out the three are what `TxOptions::default()` says
    let seen: Vec<String> = conn
        .transaction(async |tx| {
            set_local_timeouts(tx, TxOptions::default()).await?;
            let mut seen = Vec::new();
            for name in [
                "lock_timeout",
                "statement_timeout",
                "idle_in_transaction_session_timeout",
            ] {
                seen.push(
                    diesel::select(current_setting(name))
                        .get_result::<String>(tx)
                        .await?,
                );
            }
            Ok::<_, RepoError>(seen)
        })
        .await
        .unwrap();
    assert_eq!(seen, ["5s", "15s", "30s"]);
    // and a transaction that COMMITTED leaves nothing behind either: `set_config(.., true)` ends with the transaction (a
    // session-level setting would survive the commit; the rolled-back transaction above would hide it)
    for name in [
        "statement_timeout",
        "lock_timeout",
        "idle_in_transaction_session_timeout",
    ] {
        let v = diesel::select(current_setting(name))
            .get_result::<String>(&mut *conn)
            .await
            .unwrap();
        assert_eq!(v, "0", "{name} after a committed transaction");
    }
}

/// 9. maximum lifetime: a connection older than the limit is replaced when it is next handed out.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn max_lifetime() {
    let mut c = config(&database_url(), 2);
    c.max_lifetime = Duration::from_millis(400);
    let pool = PgPool::build(&c).unwrap();
    let a = {
        let mut conn = pool.get().await.unwrap();
        pid(&mut conn).await
    };
    let b = {
        let mut conn = pool.get().await.unwrap();
        pid(&mut conn).await
    };
    assert_eq!(a, b, "younger than the limit: reused");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let third = {
        let mut conn = pool.get().await.unwrap();
        pid(&mut conn).await
    };
    assert_ne!(a, third, "older than the limit: replaced");
}

/// 10. THE GAP OF THE SPIKE, CLOSED (VEZHA-214 / 251): 20 concurrent callers against a database that refuses put 20
/// connect attempts on the endpoint with deadpool alone; through the gate they put ONE per hold-off window and share
/// its answer. No server needed: the endpoint refuses every connection.
#[tokio::test]
async fn single_flight_reconnect() {
    let fake = FaultyPostgres::forwarding("postgres://postgres@127.0.0.1:1/postgres").await;
    fake.refuse_new_connections();
    let mut c = config(fake.url(), 8);
    c.reconnect_backoff = Duration::from_secs(30);
    let pool = PgPool::build(&c).unwrap();
    let before = fake.accepted();
    let mut jobs = Vec::new();
    for _ in 0..20 {
        let p = pool.clone();
        jobs.push(tokio::spawn(async move { p.get().await.err() }));
    }
    let mut errors = Vec::new();
    for j in jobs {
        errors.push(j.await.unwrap().expect("the database refuses"));
    }
    let attempts = fake.accepted() - before;
    assert_eq!(
        attempts, 1,
        "20 concurrent callers, one connect attempt on the endpoint"
    );
    assert_eq!(pool.connect_attempts(), 1);
    assert!(errors.iter().all(RepoError::is_unavailable));
    // one real failure, the other nineteen share its answer or are held off
    assert_eq!(
        errors
            .iter()
            .filter(|e| matches!(e, RepoError::Unavailable(Unavailable::Connect(Some(_)))))
            .count(),
        1,
        "{errors:?}"
    );
    // and every one of the twenty is told the SAME cause: the leader's (QA F5: a queued caller used to get a bare
    // `HeldOff` and the cause was only in the log line)
    let cause_of = |e: &RepoError| match e {
        RepoError::Unavailable(Unavailable::Connect(Some(c)))
        | RepoError::Unavailable(Unavailable::HeldOff(Some(c))) => c.clone(),
        other => panic!("a refusal with no cause: {other:?}"),
    };
    let first = cause_of(&errors[0]);
    assert!(
        errors.iter().all(|e| cause_of(e) == first),
        "one cause for twenty callers: {errors:?}"
    );
    // and the window holds for the callers that come later, with the same cause
    let later = pool.get().await.err();
    assert_eq!(
        later,
        Some(RepoError::Unavailable(Unavailable::HeldOff(Some(first))))
    );
    assert_eq!(fake.accepted() - before, 1);
}

/// 10b. `connect` (the start of a process) against a database that is down fails with the pool's answer and no
/// connection string in the text.
#[tokio::test]
async fn connect_against_a_database_that_is_down_fails_without_leaking_the_string() {
    let fake = FaultyPostgres::forwarding("postgres://app:hunter2@127.0.0.1:1/postgres").await;
    fake.refuse_new_connections();
    // the endpoint's URL carries the credentials of the upstream URL it was built from
    assert!(fake.url().contains("hunter2"));
    let pool = PgPool::connect(&config(fake.url(), 2)).await;
    let e = pool.expect_err("no database");
    // QA F5: the start of a process says WHY it failed (the driver's text, which holds no credential), not only the class
    match &e {
        RepoError::Unavailable(Unavailable::Connect(Some(cause))) => {
            // the driver's own text: diesel-async keeps only the top of tokio-postgres's chain (`error communicating with the
            // server`, `error connecting to server`, or the server's message: `db error: FATAL: password authentication failed
            // for user ..`), never the connection string
            assert!(
                cause.to_lowercase().contains("server") || cause.to_lowercase().contains("connect"),
                "the cause names what failed: {cause}"
            );
        }
        other => panic!("a start against a database that is down: {other:?}"),
    }
    assert!(!format!("{e} {e:?}").contains("hunter2"));
}

/// 11. a connection dropped at or after the deadline of an enclosing bound is REMOVED from the pool, not returned (the
/// in-tree `TICK_CONNECTION` rule: the statement that ran out of time may still sit in front of every later one).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_dropped_after_the_deadline_of_its_bound_is_removed() {
    let pool = PgPool::build(&config(&database_url(), 2)).unwrap();
    // inside its bound: returned to the pool
    let mut conn = pool.get().await.unwrap();
    conn.set_deadline(TokioInstant::now() + Duration::from_secs(30));
    let p = pid(&mut conn).await;
    drop(conn);
    assert_eq!(pool.stats().size, 1);
    // past its bound: removed
    let mut conn = pool.get().await.unwrap();
    assert_eq!(
        pid(&mut conn).await,
        p,
        "the connection came back to the pool"
    );
    conn.set_deadline(TokioInstant::now() + Duration::from_millis(50));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(conn.is_condemned());
    drop(conn);
    assert_eq!(
        pool.stats().size,
        0,
        "dropped after the deadline: closed, not recycled"
    );
    let mut fresh = pool.get().await.unwrap();
    assert_ne!(pid(&mut fresh).await, p);
}
