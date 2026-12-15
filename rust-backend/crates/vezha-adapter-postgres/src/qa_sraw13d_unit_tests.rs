//! VEZHA-29 S-RAW-13d QA, plain tier, no wall-clock threshold: the task that owns the place of a page, attacked from the inside.
//!
//! This file is a CHILD of `audit_log` (`#[path]`), so that it reaches the private `PageGate`, the crate's `call::owned_by_a_task` and
//! `call::Caller`. Everything is counted with objects that report their own end (a guard whose `Drop` runs) or with the gate's permits;
//! the runtime's clock is paused where a statement's length is simulated.
//!
//! * no task and no place leaks after 5,000 callers that go away at an instant of their own;
//! * a runtime that is shut down while a page runs drops the task, its place and what it holds, and does not wait for the statement;
//! * a task that panics after its caller has gone still gives its place back;
//! * the page gate under 1,000 abandoned waiters behind an owned place: the place goes to a waiter that stays, in the order asked;
//! * the write bound given to the port is taken as given (zero included: recorded), never above the pool's.

use super::*;
use crate::call::{TaskEnded, owned_by_a_task};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

/// Counts the tasks (more exactly the work futures) that are alive: +1 when created, -1 when dropped.
struct Alive(Arc<AtomicUsize>);
impl Alive {
    fn new(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter.clone())
    }
}
impl Drop for Alive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn one_place_gate() -> PageGate {
    PageGate::new(1)
}

/// 5,000 callers, each of which goes away at an instant of its own (before the first poll of the work, in the middle of the statement,
/// after it): when the last statement has ended, every work future has been dropped, the runtime has no task of the calls left, and the
/// one place of the gate is free. Nothing the call spawned outlives its statement.
#[tokio::test(start_paused = true)]
async fn five_thousand_callers_that_go_away_leave_no_task_and_no_place() {
    let gate = one_place_gate();
    let alive = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(AtomicUsize::new(0));
    let baseline_tasks = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    for round in 0..5000u32 {
        let place = gate
            .admit(Duration::from_secs(60))
            .await
            .expect("the place of the previous round came back");
        let (alive_for_task, started_for_task) = (alive.clone(), started.clone());
        let caller = tokio::spawn(owned_by_a_task(place, move |_caller| async move {
            let _alive = Alive::new(&alive_for_task);
            started_for_task.fetch_add(1, Ordering::SeqCst);
            // a statement of two to nine milliseconds
            tokio::time::sleep(Duration::from_millis(2 + u64::from(round % 8))).await;
            round
        }));
        // the caller goes away at an instant of the statement: before the work started, or somewhere in it
        match round % 4 {
            0 => {}
            1 => tokio::task::yield_now().await,
            2 => {
                tokio::task::yield_now().await;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            _ => {
                tokio::task::yield_now().await;
                tokio::time::sleep(Duration::from_millis(12)).await;
            }
        }
        caller.abort();
        let _ = caller.await;
        // the next round's `admit` is what waits for the statement to end: it must get the place back by itself
    }
    // let the last statement end
    tokio::time::sleep(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        alive.load(Ordering::SeqCst),
        0,
        "every work future was dropped"
    );
    assert_eq!(
        gate.places.available_permits(),
        1,
        "the one place is free after the last statement"
    );
    let tasks = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    assert_eq!(
        tasks, baseline_tasks,
        "no task of a call is left in the runtime"
    );
    assert!(
        started.load(Ordering::SeqCst) > 1000,
        "the work did start for most rounds ({})",
        started.load(Ordering::SeqCst)
    );
}

/// The runtime that carries the task is shut down (the process stops: a graceful stop ended the server, the runtime is dropped) while a
/// page's statement is still running: the task is dropped with what it holds (the place, the connection of the page) and the drop of the
/// runtime does not wait for the statement. If the runtime waited, this test would never end.
#[test]
fn a_runtime_that_stops_while_a_page_runs_drops_the_task_and_does_not_wait_for_the_statement() {
    let dropped = Arc::new(AtomicBool::new(false));
    let gate = one_place_gate();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    let in_flight = Arc::new(AtomicBool::new(false));
    {
        let (dropped, gate, in_flight) = (dropped.clone(), gate.clone(), in_flight.clone());
        runtime.spawn(async move {
            let place = gate.admit(Duration::from_secs(1)).await.expect("a place");
            let _ = owned_by_a_task(place, move |_caller| async move {
                let _hold = DropFlagOwned(dropped);
                in_flight.store(true, Ordering::SeqCst);
                // a statement that does not end in this test
                std::future::pending::<()>().await;
            })
            .await;
        });
    }
    while !in_flight.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    assert_eq!(
        gate.places.available_permits(),
        0,
        "the page owns the place"
    );
    drop(runtime);
    assert!(
        dropped.load(Ordering::SeqCst),
        "the task was dropped with the runtime, and what it held with it"
    );
    assert_eq!(
        gate.places.available_permits(),
        1,
        "the place went back when the task was dropped"
    );
}

struct DropFlagOwned(Arc<AtomicBool>);
impl Drop for DropFlagOwned {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The caller has gone, THEN the work panics (a bug in the third statement, an `unwrap` on a row): the place and what the work holds are
/// released by the unwinding of the task, and the next page is served. (The dev's test panics with the caller still waiting.)
#[tokio::test(start_paused = true)]
async fn a_task_that_panics_after_its_caller_has_gone_gives_its_place_back() {
    let gate = one_place_gate();
    let held = Arc::new(AtomicBool::new(false));
    let place = gate.admit(Duration::from_secs(1)).await.expect("a place");
    let held_in = held.clone();
    let caller = tokio::spawn(owned_by_a_task(place, move |caller| async move {
        let _connection = DropFlagOwned(held_in);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(caller.is_gone());
        if caller.is_gone() {
            panic!("the third statement failed (the test's own)");
        }
        0u8
    }));
    tokio::task::yield_now().await;
    caller.abort();
    let _ = caller.await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        held.load(Ordering::SeqCst),
        "the connection it held was dropped"
    );
    assert_eq!(
        gate.places.available_permits(),
        1,
        "a panic after the caller left leaks no place"
    );
    let next = gate.admit(Duration::from_millis(1)).await.expect("served");
    let again = owned_by_a_task(next, |_caller| async { 5u8 }).await;
    assert_eq!(again, Ok(5));
}

/// A caller that is still waiting when its task panics is told so (`TaskEnded`), and the place is back (a second reader is not refused).
#[tokio::test(start_paused = true)]
async fn a_task_that_panics_while_its_caller_waits_is_task_ended_and_the_gate_is_whole() {
    let gate = one_place_gate();
    for _ in 0..50 {
        let place = gate.admit(Duration::from_secs(1)).await.expect("a place");
        let outcome: Result<u8, TaskEnded> = owned_by_a_task(place, |_caller| async {
            if true {
                panic!("the page task panicked (the test's own)");
            }
            1u8
        })
        .await;
        assert_eq!(outcome, Err(TaskEnded));
        assert_eq!(gate.places.available_permits(), 1);
    }
}

/// 1,000 readers queue for the place of a page that is running (its statement outlives them: they all give up, each at an instant of its
/// own), then one reader that stays asks: it gets the place when the statement ends, never before, and not one of the abandoned readers
/// took the place on its way out (the gate has one permit, not 1 + the number that were cancelled at the instant it was released).
#[tokio::test(start_paused = true)]
async fn a_thousand_abandoned_waiters_behind_an_owned_place_take_nothing_when_it_is_released() {
    let gate = one_place_gate();
    let place = gate.admit(Duration::from_secs(1)).await.expect("a place");
    let running = tokio::spawn(owned_by_a_task(place, |_caller| async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        1u8
    }));
    tokio::task::yield_now().await;
    let waiters: Vec<_> = (0..1000u64)
        .map(|n| {
            let gate = gate.clone();
            tokio::spawn(async move {
                // the waiter would wait the acquire bound; it is gone at 1 to 4.99 s, i.e. some leave right before the place is free
                let _ = tokio::time::timeout(
                    Duration::from_millis(1 + n * 5),
                    gate.admit(Duration::from_secs(5)),
                )
                .await;
            })
        })
        .collect();
    for waiter in waiters {
        waiter.await.expect("a waiter");
    }
    assert_eq!(gate.places.available_permits(), 0, "still owned");
    let stayer = {
        let gate = gate.clone();
        tokio::spawn(async move { gate.admit(Duration::from_secs(5)).await.is_ok() })
    };
    assert_eq!(running.await.expect("the page task"), Ok(1));
    assert!(
        stayer.await.expect("the reader that stayed"),
        "it is served when the statement ends"
    );
    tokio::task::yield_now().await;
    assert_eq!(gate.places.available_permits(), 1);
}

/// `with_write_bound` is taken as given, zero included: RECORDED here (a finding of the QA, INFO): a port given a zero bound turns every
/// write into a counted loss (the bound fires at the first await that is not ready). Only the composition root calls it, with a constant.
#[tokio::test]
async fn a_zero_write_bound_is_taken_as_given_and_a_huge_one_is_the_pools() {
    let mut config = crate::config::PgConfig::new("postgres://u@127.0.0.1:1/db", 1)
        .expect("a usable connection string");
    config.statement_timeout = Some(Duration::from_secs(15));
    let pool = PgPool::build(&config).expect("a lazy pool dials nothing");
    let log = PgAuditLog::new(pool.clone());
    assert_eq!(
        log.clone().with_write_bound(Duration::ZERO).write_bound(),
        Duration::ZERO
    );
    assert_eq!(
        log.clone()
            .with_write_bound(Duration::from_millis(1))
            .write_bound(),
        Duration::from_millis(1)
    );
    for huge in [Duration::MAX, Duration::from_secs(u64::MAX / 2)] {
        assert_eq!(
            log.clone().with_write_bound(huge).write_bound(),
            pool.statement_bound(),
            "a huge bound is the pool's"
        );
    }
    // the write bound of one clone is not seen by the other (a builder, not a shared cell)
    let tight = log.clone().with_write_bound(Duration::from_secs(3));
    assert_eq!(log.write_bound(), pool.statement_bound());
    assert_eq!(tight.write_bound(), Duration::from_secs(3));
}

/// The counter of the cut page statements is shared by the clones of the repository (the composition root hands out clones) and a clone's
/// count is the count.
#[tokio::test]
async fn the_counter_of_cut_page_statements_is_shared_by_the_clones() {
    let config = crate::config::PgConfig::new("postgres://u@127.0.0.1:1/db", 1)
        .expect("a usable connection string");
    let pool = PgPool::build(&config).expect("a lazy pool dials nothing");
    let log = PgAuditLog::new(pool);
    let clone = log.clone().with_write_bound(Duration::from_secs(3));
    counted(
        &log.unanswered_page_statements,
        &RepoError::Unavailable(Unavailable::Unanswered),
    );
    counted(
        &log.unanswered_page_statements,
        &RepoError::Unavailable(Unavailable::Closed),
    );
    counted(&log.unanswered_page_statements, &RepoError::Timeout);
    assert_eq!(clone.unanswered_page_statements(), 1);
    assert_eq!(log.unanswered_page_statements(), 1);
}
