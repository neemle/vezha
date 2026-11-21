//! The gate of the metrics vacuum (VEZHA-83) without a database: single flight (also under
//! concurrency, counted by what is built and what runs), the permit given back after success,
//! failure, timeout, a panic and a cancel, the minimum interval on a clock the test moves by hand,
//! and the outcome logged and counted. The same rules through the route, against a real Postgres,
//! are in `vacuum_route_tests` (the database tier).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use uuid::Uuid;

use crate::enrolment_otp_tests::{LogBuffer, capture_warnings};
use crate::vacuum_gate::{
    GateClock, Outcome, Refusal, RunError, VACUUM_GRACE, VACUUM_LOCK_WAIT_LIMIT,
    VACUUM_MIN_INTERVAL, VACUUM_RUN_LIMIT, VacuumCounts, VacuumGate, VacuumLimits, run_bounded,
};

/// A clock that only moves when the test says so.
#[derive(Clone)]
pub(crate) struct ManualClock {
    base: Instant,
    offset: Arc<Mutex<Duration>>,
}

impl ManualClock {
    pub(crate) fn new() -> Self {
        Self {
            base: Instant::now(),
            offset: Arc::new(Mutex::new(Duration::ZERO)),
        }
    }

    pub(crate) fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap() += by;
    }

    pub(crate) fn clock(&self) -> GateClock {
        let this = self.clone();
        Arc::new(move || this.base + *this.offset.lock().unwrap())
    }
}

const MIN_INTERVAL: Duration = Duration::from_secs(1800);

pub(crate) fn test_limits() -> VacuumLimits {
    VacuumLimits {
        run_limit: Duration::from_secs(60),
        lock_wait_limit: Duration::from_secs(30),
        grace: Duration::from_secs(5),
        min_interval: MIN_INTERVAL,
    }
}

fn gate(limits: VacuumLimits) -> (Arc<VacuumGate>, ManualClock) {
    let clock = ManualClock::new();
    (VacuumGate::new(limits, clock.clock()), clock)
}

/// Polls `done` (every 5 ms, at most 10 s).
async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..2000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("gave up waiting for: {what}");
}

fn counts(gate: &VacuumGate) -> VacuumCounts {
    gate.counts()
}

/// The gate admits a call (the interval has been moved past by the caller), and the probe run
/// ends as a completed one, so it does not count as an abort.
fn reopen(gate: &Arc<VacuumGate>, why: &str) {
    let mut permit = gate
        .try_begin()
        .unwrap_or_else(|refusal| panic!("open again {why}: {refusal:?}"));
    permit.finish(Outcome::Completed);
}

fn panic_now() -> Result<(), RunError> {
    panic!("planted panic of a vacuum test")
}

#[test]
fn the_documented_numbers_are_the_ones_in_force() {
    assert_eq!(VACUUM_RUN_LIMIT, Duration::from_secs(600));
    assert_eq!(VACUUM_LOCK_WAIT_LIMIT, Duration::from_secs(30));
    assert_eq!(VACUUM_GRACE, Duration::from_secs(20));
    assert_eq!(VACUUM_MIN_INTERVAL, Duration::from_secs(1800));
    let defaults = VacuumLimits::default();
    assert_eq!(defaults.run_limit, VACUUM_RUN_LIMIT);
    assert_eq!(defaults.lock_wait_limit, VACUUM_LOCK_WAIT_LIMIT);
    assert_eq!(defaults.grace, VACUUM_GRACE);
    assert_eq!(defaults.min_interval, VACUUM_MIN_INTERVAL);
    assert_eq!(VacuumGate::production().limits(), defaults);
}

#[test]
fn a_run_in_flight_refuses_the_next_call_and_counts_the_refusal() {
    let (gate, _clock) = gate(test_limits());
    let permit = gate.try_begin().expect("the first call is admitted");
    assert_eq!(gate.try_begin().err(), Some(Refusal::AlreadyRunning));
    assert_eq!(gate.try_begin().err(), Some(Refusal::AlreadyRunning));
    assert_eq!(
        counts(&gate),
        VacuumCounts {
            started: 1,
            refused_running: 2,
            ..VacuumCounts::default()
        }
    );
    drop(permit);
}

#[test]
fn simultaneous_calls_from_many_threads_admit_exactly_one() {
    let (gate, _clock) = gate(test_limits());
    let threads = 32;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let gate = gate.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                gate.try_begin()
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let admitted = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(admitted, 1, "exactly one permit");
    assert!(
        results
            .iter()
            .filter_map(|r| r.as_ref().err())
            .all(|refusal| *refusal == Refusal::AlreadyRunning)
    );
    let seen = counts(&gate);
    assert_eq!(seen.started, 1);
    assert_eq!(seen.refused_running, threads as u64 - 1);
}

/// What a refused call spawns is what counts: the work is built and run once, however many calls
/// arrive while it is in flight.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_spawns_build_and_run_exactly_one_task() {
    let (gate, _clock) = gate(test_limits());
    let built = Arc::new(AtomicUsize::new(0));
    let ran = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let callers: Vec<_> = (0..16)
        .map(|_| {
            let gate = gate.clone();
            let (built, ran, release) = (built.clone(), ran.clone(), release.clone());
            tokio::spawn(async move {
                gate.spawn(move |_| {
                    built.fetch_add(1, Ordering::SeqCst);
                    async move {
                        ran.fetch_add(1, Ordering::SeqCst);
                        release.notified().await;
                        Ok(())
                    }
                })
            })
        })
        .collect();
    let mut admitted = 0;
    for caller in callers {
        match caller.await.unwrap() {
            Ok(()) => admitted += 1,
            Err(refusal) => assert_eq!(refusal, Refusal::AlreadyRunning),
        }
    }
    assert_eq!(admitted, 1);
    until("the one task to start", || ran.load(Ordering::SeqCst) == 1).await;
    assert_eq!(
        built.load(Ordering::SeqCst),
        1,
        "a refused call builds nothing"
    );
    assert_eq!(ran.load(Ordering::SeqCst), 1);
    release.notify_one();
    until("the run to complete", || counts(&gate).completed == 1).await;
    assert_eq!(counts(&gate).started, 1);
    assert_eq!(built.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_gate_is_open_again_after_a_success_but_the_interval_holds_it_shut() {
    let (gate, clock) = gate(test_limits());
    gate.spawn(|_| async { Ok(()) }).expect("admitted");
    until("completion", || counts(&gate).completed == 1).await;
    // released (not "already running"), and refused for the interval instead
    assert_eq!(gate.try_begin().err(), Some(Refusal::TooSoon));
    clock.advance(MIN_INTERVAL);
    let permit = gate
        .try_begin()
        .expect("open again once the interval passed");
    drop(permit);
}

#[tokio::test]
async fn the_gate_is_open_again_after_a_failure_and_the_cause_is_counted() {
    let (gate, clock) = gate(test_limits());
    gate.spawn(|_| async { Err(RunError::Failed("the database said no".into())) })
        .expect("admitted");
    until("the failure", || counts(&gate).failed == 1).await;
    assert_eq!(gate.try_begin().err(), Some(Refusal::TooSoon), "released");
    clock.advance(MIN_INTERVAL);
    let seen = counts(&gate);
    assert_eq!((seen.completed, seen.failed, seen.aborted), (0, 1, 0));
    reopen(&gate, "after a failure");
}

#[tokio::test]
async fn the_gate_is_open_again_after_a_panic_in_the_work() {
    let (gate, clock) = gate(test_limits());
    gate.spawn(|_| async { panic_now() }).expect("admitted");
    until("the panic to be reported", || counts(&gate).aborted == 1).await;
    // the task died without an outcome of its own; the permit it owned was dropped by the unwind
    assert_eq!(gate.try_begin().err(), Some(Refusal::TooSoon), "released");
    clock.advance(MIN_INTERVAL);
    let seen = counts(&gate);
    assert_eq!((seen.completed, seen.failed, seen.aborted), (0, 0, 1));
    reopen(&gate, "after a panic");
}

#[tokio::test]
async fn the_gate_is_open_again_after_the_task_is_cancelled() {
    let (gate, clock) = gate(test_limits());
    let permit = gate.try_begin().expect("admitted");
    let task = tokio::spawn(run_bounded(
        permit,
        std::future::pending::<Result<(), RunError>>(),
    ));
    assert_eq!(gate.try_begin().err(), Some(Refusal::AlreadyRunning));
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(gate.try_begin().err(), Some(Refusal::TooSoon), "released");
    clock.advance(MIN_INTERVAL);
    assert_eq!(counts(&gate).aborted, 1);
    reopen(&gate, "after a cancel");
}

#[test]
fn a_permit_dropped_without_an_outcome_is_an_abort_and_opens_the_gate() {
    let (gate, clock) = gate(test_limits());
    drop(gate.try_begin().expect("admitted"));
    assert_eq!(counts(&gate).aborted, 1);
    clock.advance(MIN_INTERVAL);
    drop(gate.try_begin().expect("open"));
}

#[tokio::test]
async fn a_stuck_run_is_cut_off_at_the_bound_and_releases_the_gate() {
    let limits = VacuumLimits {
        run_limit: Duration::from_millis(40),
        grace: Duration::from_millis(40),
        ..test_limits()
    };
    let (gate, clock) = gate(limits);
    gate.spawn(|_| std::future::pending::<Result<(), RunError>>())
        .expect("admitted");
    until("the bound to fire", || counts(&gate).timed_out == 1).await;
    assert_eq!(gate.try_begin().err(), Some(Refusal::TooSoon), "released");
    clock.advance(MIN_INTERVAL);
    reopen(&gate, "after a timeout");
}

#[tokio::test]
async fn the_database_cancelling_the_statement_is_a_timeout_not_a_failure() {
    let (gate, _clock) = gate(test_limits());
    gate.spawn(|_| async { Err(RunError::TimedOut) })
        .expect("admitted");
    until("the timeout", || counts(&gate).timed_out == 1).await;
    assert_eq!(counts(&gate).failed, 0);
}

/// The interval is counted from the END of a run on the gate's clock, so two runs always have
/// that gap with no lock held between them, and a long run does not eat into it.
#[test]
fn the_minimum_interval_is_counted_from_the_end_of_the_run_on_the_injected_clock() {
    let (gate, clock) = gate(test_limits());
    let mut permit = gate.try_begin().expect("first run");
    clock.advance(Duration::from_secs(20 * 60)); // the run itself takes twenty minutes
    permit.finish(Outcome::Completed);
    drop(permit);

    assert_eq!(gate.try_begin().err(), Some(Refusal::TooSoon), "just ended");
    clock.advance(MIN_INTERVAL - Duration::from_millis(1));
    assert_eq!(gate.try_begin().err(), Some(Refusal::TooSoon), "1 ms short");
    clock.advance(Duration::from_millis(1));
    let mut second = gate.try_begin().expect("exactly at the interval");
    second.finish(Outcome::Failed("x".into()));
    drop(second);

    // a failed run starts the interval again, the same as a completed one
    assert_eq!(gate.try_begin().err(), Some(Refusal::TooSoon));
    clock.advance(MIN_INTERVAL);
    drop(gate.try_begin().expect("open"));

    let seen = counts(&gate);
    assert_eq!(seen.refused_too_soon, 3);
    assert_eq!(seen.started, 3);
}

#[test]
fn a_first_call_is_never_refused_for_the_interval() {
    let (gate, _clock) = gate(test_limits());
    assert!(
        gate.try_begin().is_ok(),
        "no run before: nothing to wait for"
    );
}

#[test]
fn an_in_flight_run_is_reported_as_running_before_the_interval_is_looked_at() {
    let (gate, clock) = gate(test_limits());
    let mut first = gate.try_begin().unwrap();
    first.finish(Outcome::Completed);
    drop(first);
    clock.advance(MIN_INTERVAL);
    let second = gate.try_begin().expect("open");
    assert_eq!(gate.try_begin().err(), Some(Refusal::AlreadyRunning));
    drop(second);
}

/// A failed run is logged at warn with its cause and the running counters, a timeout and an
/// unreported end likewise; the elapsed time comes from the gate's clock, which the test moves by
/// a number no other test uses, to find its own line in the process-wide capture.
#[test]
fn a_failure_a_timeout_and_an_abort_are_logged_with_what_is_known() {
    capture_warnings();
    let log = || capture_warnings().text();

    let (gate, clock) = gate(test_limits());
    let cause = format!("cause-{}", Uuid::new_v4());
    let mut permit = gate.try_begin().unwrap();
    clock.advance(Duration::from_millis(111_001));
    permit.finish(Outcome::Failed(cause.clone()));
    drop(permit);
    let text = log();
    let failed = text
        .lines()
        .find(|l| l.contains(&cause))
        .unwrap_or_else(|| panic!("no log line for the failure: {text}"));
    assert!(failed.contains("metrics VACUUM FULL failed"), "{failed}");
    assert!(failed.contains("elapsed_ms=111001"), "{failed}");
    assert!(failed.contains("failed=1"), "{failed}");

    clock.advance(MIN_INTERVAL);
    let mut permit = gate.try_begin().unwrap();
    clock.advance(Duration::from_millis(222_002));
    permit.finish(Outcome::TimedOut);
    drop(permit);
    let text = log();
    let timed_out = text
        .lines()
        .find(|l| l.contains("elapsed_ms=222002"))
        .unwrap_or_else(|| panic!("no log line for the timeout: {text}"));
    assert!(
        timed_out.contains("metrics VACUUM FULL timed out"),
        "{timed_out}"
    );
    assert!(timed_out.contains("run_limit_secs=60"), "{timed_out}");
    assert!(timed_out.contains("timed_out=1"), "{timed_out}");

    clock.advance(MIN_INTERVAL);
    let permit = gate.try_begin().unwrap();
    clock.advance(Duration::from_millis(333_003));
    drop(permit);
    let text = log();
    let aborted = text
        .lines()
        .find(|l| l.contains("elapsed_ms=333003"))
        .unwrap_or_else(|| panic!("no log line for the abort: {text}"));
    assert!(aborted.contains("ended without an outcome"), "{aborted}");
    assert!(aborted.contains("aborted=1"), "{aborted}");
}

/// A completed run is logged at info with the elapsed time; this reads its own scoped capture
/// (the process-wide one keeps warnings only), on the thread that finishes the permit.
#[test]
fn a_success_is_logged_with_the_elapsed_time() {
    let (gate, clock) = gate(test_limits());
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::INFO)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let mut permit = gate.try_begin().unwrap();
        clock.advance(Duration::from_millis(4_567));
        permit.finish(Outcome::Completed);
        drop(permit);
    });
    let text = buffer.text();
    assert!(text.contains("metrics VACUUM FULL completed"), "{text}");
    assert!(text.contains("elapsed_ms=4567"), "{text}");
    assert!(text.contains("completed=1"), "{text}");
    assert_eq!(counts(&gate).completed, 1);
}
