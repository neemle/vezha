//! VEZHA-29 S-RAW-13c QA, plain tier, paused clock, no wall-clock threshold: the two bounds of the slice attacked from the inside.
//!
//! This file is a CHILD of `audit_log` (`#[path]`), so that it reaches the private `PageGate`; it also reaches the crate's `call::within`.
//!
//! * the client bound (`within`): at the instant the server answers and the client's bound fires TOGETHER, which one wins (the answer:
//!   `tokio::time::timeout` polls the statement before its timer), the statement future is dropped (not leaked) when the bound fires, an
//!   error the server sent is passed through untouched at every instant up to the bound, and a statement that completes exactly once is
//!   started exactly once;
//! * the page gate: a place is given back on every way a page can end (an error, a drop at any await, a panic of the task that holds it),
//!   1,000 cancelled waiters leave the gate whole, the waiters are served in the order they asked, and the refusal's words are the pool's.

use super::*;
use crate::call::within;
use crate::error::Unavailable;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;
use tokio::time::Instant;

/// A flag that says when the future holding it is dropped.
struct DropFlag(Arc<AtomicBool>);
impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Tie: the answer of the statement and the client's bound are due at the SAME instant. The statement's own result wins, whichever it
/// is (a stored row is not counted a loss, the server's own cancellation is not renamed `Unanswered`): `timeout` polls the statement
/// first. Exactly one outcome either way: the call has ONE result, so one count.
#[tokio::test(start_paused = true)]
async fn at_the_instant_of_the_bound_the_statements_own_answer_wins_and_there_is_one_outcome() {
    let bound = Duration::from_millis(15_100);
    // the answer arrives at exactly the bound: Ok
    let started = Instant::now();
    let answered = within(bound, async {
        tokio::time::sleep_until(started + bound).await;
        Ok::<u8, RepoError>(1)
    })
    .await;
    assert_eq!(answered, Ok(1), "a tie is the statement's");
    // the server's own cancellation (57014) arrives at exactly the bound: the server's error, not `Unanswered`
    let started = Instant::now();
    let cancelled = within(bound, async {
        tokio::time::sleep_until(started + bound).await;
        Err::<u8, _>(RepoError::Timeout)
    })
    .await;
    assert_eq!(cancelled, Err(RepoError::Timeout), "a tie is the server's");
    // one tick LATER than the bound the client has given up: `Unanswered`
    let started = Instant::now();
    let late = within(bound, async {
        tokio::time::sleep_until(started + bound + Duration::from_nanos(1)).await;
        Ok::<u8, RepoError>(1)
    })
    .await;
    assert_eq!(late, Err(RepoError::Unavailable(Unavailable::Unanswered)));
    // one tick EARLIER: the answer
    let started = Instant::now();
    let early = within(bound, async {
        tokio::time::sleep_until(started + bound - Duration::from_nanos(1)).await;
        Ok::<u8, RepoError>(1)
    })
    .await;
    assert_eq!(early, Ok(1));
}

/// A server error at every instant up to the bound is passed through (never rewritten as the client's own cause), and the server's
/// 15 s cancellation, which arrives 100 ms BEFORE the client's bound on a healthy network, is what the caller sees.
#[tokio::test(start_paused = true)]
async fn a_server_error_at_any_instant_before_the_bound_is_the_servers() {
    let bound = Duration::from_millis(15_100);
    for at in [0u64, 1, 999, 14_000, 14_999, 15_000, 15_050, 15_099] {
        let started = Instant::now();
        let result = within(bound, async {
            tokio::time::sleep(Duration::from_millis(at)).await;
            Err::<(), _>(RepoError::Timeout)
        })
        .await;
        assert_eq!(result, Err(RepoError::Timeout), "at {at} ms");
        assert_eq!(started.elapsed(), Duration::from_millis(at));
    }
}

/// The statement future is DROPPED when the bound fires (not parked, not polled again): whatever it held (the connection it borrows) is
/// released at that instant, and a result it could produce later is never seen.
#[tokio::test(start_paused = true)]
async fn the_statement_future_is_dropped_at_the_bound() {
    let dropped = Arc::new(AtomicBool::new(false));
    let polls = Arc::new(AtomicU32::new(0));
    let (flag, counter) = (DropFlag(dropped.clone()), polls.clone());
    let bound = Duration::from_secs(15);
    // (the outer timeout is only the net of the test: a missing bound fails the assertion instead of hanging the run)
    let outcome = tokio::time::timeout(
        bound * 3,
        within(bound, async move {
            let _held = flag;
            counter.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<Result<(), RepoError>>().await
        }),
    )
    .await;
    assert_eq!(
        outcome,
        Ok(Err(RepoError::Unavailable(Unavailable::Unanswered)))
    );
    assert!(dropped.load(Ordering::SeqCst), "dropped at the bound");
    assert_eq!(polls.load(Ordering::SeqCst), 1, "started once");
    // the clock goes on: nothing of it runs again
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(polls.load(Ordering::SeqCst), 1);
}

/// The place of a page is the permit: it comes back when the page ends by an error, by a drop at any await point, and when the task that
/// holds it panics (the unwind drops it).
#[tokio::test(start_paused = true)]
async fn a_place_comes_back_on_an_error_a_drop_and_a_panic() {
    let gate = PageGate::new(1);
    let wait = Duration::from_secs(5);
    // an error after the place was taken
    async fn page_that_fails(gate: &PageGate, wait: Duration) -> Result<(), PortError> {
        let _place = gate.admit(wait).await?;
        Err(PortError::Timeout)
    }
    assert_eq!(page_that_fails(&gate, wait).await, Err(PortError::Timeout));
    assert_eq!(gate.places.available_permits(), 1, "after an error");
    // a drop while the page waits for its connection (here: forever) after it was admitted
    let held = {
        let gate = gate.clone();
        tokio::spawn(async move {
            let _place = gate.admit(wait).await.expect("a place");
            std::future::pending::<()>().await
        })
    };
    tokio::task::yield_now().await;
    assert_eq!(gate.places.available_permits(), 0, "held by the page");
    held.abort();
    let _ = held.await;
    assert_eq!(gate.places.available_permits(), 1, "after an abort");
    // a panic of the task that holds the place
    let panicking = {
        let gate = gate.clone();
        tokio::spawn(async move {
            let _place = gate.admit(wait).await.expect("a place");
            panic!("a page that panics");
        })
    };
    assert!(panicking.await.expect_err("it panicked").is_panic());
    assert_eq!(gate.places.available_permits(), 1, "after a panic");
    // and the next page is admitted at once
    let asked = Instant::now();
    let _again = gate.admit(wait).await.expect("a place");
    assert_eq!(asked.elapsed(), Duration::ZERO);
}

/// 1,000 pages that wait for the one place and are all cancelled (the clients went away) leave nothing behind: the holder's release
/// serves the next page at once, and the gate is whole again.
#[tokio::test(start_paused = true)]
async fn a_thousand_cancelled_waiters_leave_the_gate_whole() {
    let gate = PageGate::new(1);
    let holder = gate
        .admit(Duration::from_secs(5))
        .await
        .expect("the one place");
    let waiters: Vec<_> = (0..1000)
        .map(|_| {
            let gate = gate.clone();
            tokio::spawn(async move { gate.admit(Duration::from_secs(3600)).await.is_ok() })
        })
        .collect();
    tokio::task::yield_now().await;
    for waiter in &waiters {
        waiter.abort();
    }
    for waiter in waiters {
        let _ = waiter.await;
    }
    drop(holder);
    assert_eq!(gate.places.available_permits(), 1, "every place is back");
    let asked = Instant::now();
    let next = gate.admit(Duration::from_secs(5)).await.expect("a place");
    assert_eq!(asked.elapsed(), Duration::ZERO, "served at once");
    drop(next);
    // and the same with the waiters refused by the wait, not cancelled
    let holder = gate.admit(Duration::from_secs(5)).await.expect("a place");
    let refused: Vec<_> = (0..1000)
        .map(|_| {
            let gate = gate.clone();
            tokio::spawn(async move { gate.admit(Duration::from_secs(5)).await.is_err() })
        })
        .collect();
    for waiter in refused {
        assert!(waiter.await.expect("a waiter"), "refused at the wait");
    }
    drop(holder);
    assert_eq!(gate.places.available_permits(), 1);
}

/// The waiters are served in the order they asked (the semaphore is fair): a reader that came first is not overtaken by one that came
/// later while the place keeps changing hands.
#[tokio::test(start_paused = true)]
async fn the_waiters_for_a_place_are_served_in_the_order_they_asked() {
    let gate = PageGate::new(1);
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let holder = gate.admit(Duration::from_secs(5)).await.expect("a place");
    let mut tasks = Vec::new();
    for n in 0..8u32 {
        let (gate, order) = (gate.clone(), order.clone());
        tasks.push(tokio::spawn(async move {
            let place = gate
                .admit(Duration::from_secs(3600))
                .await
                .expect("a place");
            order.lock().expect("order").push(n);
            drop(place);
        }));
        tokio::task::yield_now().await;
    }
    drop(holder);
    for task in tasks {
        task.await.expect("a waiter");
    }
    assert_eq!(*order.lock().expect("order"), (0..8).collect::<Vec<_>>());
}

/// The refusal says only what the pool's own refusals say: a number of places and the audit read, nothing of the database.
#[tokio::test(start_paused = true)]
async fn the_refusal_of_a_page_is_the_pools_unavailable_with_no_detail_of_the_database() {
    let gate = PageGate::new(1);
    let _held = gate.admit(Duration::from_secs(1)).await.expect("a place");
    let refused = gate
        .admit(Duration::from_secs(5))
        .await
        .expect_err("refused");
    assert!(refused.is_unavailable());
    assert!(refused.to_string().len() < 120, "{refused}");
    let text = refused.to_string().to_lowercase();
    for word in [
        "postgres",
        "select",
        "audit_log",
        "app_users",
        "connection string",
        "password",
    ] {
        assert!(!text.contains(word), "{text}");
    }
}
