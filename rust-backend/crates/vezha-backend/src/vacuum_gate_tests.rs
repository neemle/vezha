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

// ---------------------------------------------------------------------------
// QA (VEZHA-83): the atomicity of the decision, the runtime going away, the window between the
// claim and the task
// ---------------------------------------------------------------------------

/// A gate with the test limits that has just finished one run, and its clock.
fn gate_after_one_run() -> (Arc<VacuumGate>, ManualClock) {
    let (gate, clock) = gate(test_limits());
    let mut first = gate.try_begin().expect("first run");
    first.finish(Outcome::Completed);
    drop(first);
    (gate, clock)
}

/// Two calls at the very edge of the interval: the interval check and the in-flight check are
/// ONE decision under one lock, so exactly one is admitted and the other is told a run is in
/// flight (not "too soon": by then the edge has passed).
#[test]
fn two_calls_at_the_exact_edge_of_the_interval_admit_exactly_one() {
    for _ in 0..300 {
        let (gate, clock) = gate_after_one_run();
        clock.advance(MIN_INTERVAL);
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let (gate, barrier) = (gate.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    gate.try_begin()
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let refusals: Vec<_> = results.iter().filter_map(|r| r.as_ref().err()).collect();
        assert_eq!(results.len() - refusals.len(), 1, "exactly one permit");
        assert_eq!(refusals, vec![&Refusal::AlreadyRunning]);
    }
}

/// One millisecond short of the edge, with a third thread moving the clock across the edge while
/// two calls decide: whichever way they interleave, at most one permit is ever handed out.
#[test]
fn the_clock_crossing_the_edge_during_two_calls_never_admits_both() {
    for _ in 0..300 {
        let (gate, clock) = gate_after_one_run();
        clock.advance(MIN_INTERVAL - Duration::from_millis(1));
        let barrier = Arc::new(Barrier::new(3));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let (gate, barrier) = (gate.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    gate.try_begin().ok()
                })
            })
            .collect();
        let mover = {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                clock.advance(Duration::from_millis(1));
            })
        };
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        mover.join().unwrap();
        let admitted = results.iter().filter(|r| r.is_some()).count();
        assert!(admitted <= 1, "two permits at once");
    }
}

/// Permits taken and given back by many threads with no interval at all: at no moment are two
/// live. The release (which opens the gate) and a new claim race each other all the time here.
#[test]
fn claims_racing_releases_never_overlap() {
    let limits = VacuumLimits {
        min_interval: Duration::ZERO,
        ..test_limits()
    };
    let (gate, _clock) = gate(limits);
    let live = Arc::new(AtomicUsize::new(0));
    let total = Arc::new(AtomicUsize::new(0));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (gate, live, total) = (gate.clone(), live.clone(), total.clone());
            std::thread::spawn(move || {
                for _ in 0..400 {
                    if let Ok(mut permit) = gate.try_begin() {
                        let before = live.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(before, 0, "a second permit while one is live");
                        total.fetch_add(1, Ordering::SeqCst);
                        std::thread::yield_now();
                        live.fetch_sub(1, Ordering::SeqCst);
                        permit.finish(Outcome::Completed);
                        drop(permit);
                    }
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    let admitted = total.load(Ordering::SeqCst);
    assert!(admitted > 0);
    assert_eq!(counts(&gate).started as usize, admitted);
    assert_eq!(counts(&gate).completed as usize, admitted);
}

/// Sets a flag when it is dropped: a stand-in for the connection a run owns.
struct DropFlag(Arc<std::sync::atomic::AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The runtime goes away while the task has never been polled (admitted, spawned, then the
/// runtime shut down): the task and the permit it owns are dropped with it, so the gate is not
/// "running" for the rest of the process, the run is counted as an abort and the work it would
/// have done is dropped (its connection is closed).
#[test]
fn a_task_that_never_started_gives_the_gate_back_when_the_runtime_shuts_down() {
    let (gate, clock) = gate(test_limits());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let work_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started = Arc::new(AtomicUsize::new(0));
    {
        // spawned from outside `block_on` on a current-thread runtime: nothing ever polls it
        let _entered = runtime.enter();
        let (flag, started) = (work_dropped.clone(), started.clone());
        gate.spawn(move |_| {
            let owned = DropFlag(flag);
            async move {
                let _owned = owned;
                started.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<Result<(), RunError>>().await
            }
        })
        .expect("admitted");
    }
    assert_eq!(
        gate.try_begin().err(),
        Some(Refusal::AlreadyRunning),
        "held while the runtime lives"
    );
    assert!(!work_dropped.load(Ordering::SeqCst));
    drop(runtime);
    assert_eq!(started.load(Ordering::SeqCst), 0, "it never ran");
    assert!(work_dropped.load(Ordering::SeqCst), "its work was dropped");
    let seen = counts(&gate);
    assert_eq!((seen.started, seen.aborted, seen.completed), (1, 1, 0));
    assert_eq!(gate.try_begin().err(), Some(Refusal::TooSoon), "released");
    clock.advance(MIN_INTERVAL);
    reopen(&gate, "after the runtime shut down");
}

/// The same for a run that is in flight (waiting on its database) when the runtime shuts down.
#[test]
fn a_run_in_flight_gives_the_gate_back_when_the_runtime_shuts_down() {
    let (gate, clock) = gate(test_limits());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let work_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started = Arc::new(AtomicUsize::new(0));
    {
        let (gate, flag, started) = (gate.clone(), work_dropped.clone(), started.clone());
        runtime.block_on(async move {
            gate.spawn({
                let started = started.clone();
                move |_| {
                    let owned = DropFlag(flag);
                    async move {
                        let _owned = owned;
                        started.fetch_add(1, Ordering::SeqCst);
                        std::future::pending::<Result<(), RunError>>().await
                    }
                }
            })
            .expect("admitted");
            until("the run to start", || started.load(Ordering::SeqCst) == 1).await;
        });
    }
    assert_eq!(gate.try_begin().err(), Some(Refusal::AlreadyRunning));
    drop(runtime);
    assert!(work_dropped.load(Ordering::SeqCst));
    let seen = counts(&gate);
    assert_eq!((seen.started, seen.aborted), (1, 1));
    clock.advance(MIN_INTERVAL);
    reopen(&gate, "after the runtime shut down");
}

/// There is no window between the claim and the task owning it: whatever fails after the permit
/// is taken and before the task holds it (building the work panics, there is no runtime to spawn
/// on) drops the permit during the unwind, and the gate is not wedged.
#[test]
fn a_failure_between_the_claim_and_the_task_does_not_wedge_the_gate() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let (gate, clock) = gate(test_limits());

    // building the work panics, after the permit was taken
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        gate.spawn(|_| -> std::future::Ready<Result<(), RunError>> {
            panic!("planted panic while building the work")
        })
    }));
    assert!(outcome.is_err());
    assert_eq!(counts(&gate).aborted, 1);
    assert_eq!(gate.try_begin().err(), Some(Refusal::TooSoon), "released");
    clock.advance(MIN_INTERVAL);

    // spawning panics (no runtime on this thread): the permit is in the future that was never
    // handed over
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        gate.spawn(|_| async { Ok::<(), RunError>(()) })
    }));
    assert!(outcome.is_err(), "tokio::spawn needs a runtime");
    assert_eq!(counts(&gate).aborted, 2);
    clock.advance(MIN_INTERVAL);
    reopen(&gate, "after a failed spawn");
}
