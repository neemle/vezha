//! What keeps `POST /api/platform-admin/vacuum-metrics` from being a way to hold the metrics table
//! locked (VEZHA-83).
//!
//! The route used to answer 202 and spawn `VACUUM FULL metric_samples` on the SHARED metrics
//! connection, once per call, with the result thrown away. `VACUUM FULL` rewrites the table under
//! an ACCESS EXCLUSIVE lock (the agents ingest into that table and the charts read it: both wait
//! for as long as it runs), so a loop of calls was a way to keep the lock held back to back, and a
//! failure was never seen. Four rules, all here:
//!
//! 1. **Single flight.** While a run is in flight a second call spawns nothing and is answered
//!    `409` (`0x0008003C`). The claim is a [`VacuumPermit`], an RAII value: the run owns it, and
//!    EVERY way out gives it back (success, failure, timeout, a panic that unwinds, the task being
//!    aborted or dropped by a runtime that shuts down): there is no flag that someone must reset
//!    after the fact.
//! 2. **A bound on the run.** The statement carries a server-side `statement_timeout`
//!    ([`VacuumLimits::run_limit`]) and the whole task a tokio timeout a little longer
//!    ([`VacuumLimits::run_limit`] + [`VacuumLimits::grace`]) as the backstop for a connection that
//!    stops answering; a stuck run cannot hold the permit forever.
//! 3. **A minimum interval.** After a run ends, for whatever reason, the next one is refused
//!    (`429`, `0x0008003D`) until [`VacuumLimits::min_interval`] has passed ON THE GATE'S CLOCK
//!    (measured from the end of the run, so two runs always have that gap between them with no
//!    lock held). The clock is injected: the tests move it by hand.
//! 4. **The outcome is seen.** Every run ends in exactly one outcome, logged (success with the
//!    elapsed time; failure with the cause, which is the database's or the connect error text, never
//!    a statement parameter: the statement has none) and counted in the gate's counters
//!    ([`VacuumCounts`]; the running values are in each log line). The counters are NOT in the
//!    `/metrics` scrape, on purpose: that would change the recorded snapshot of that route (the same
//!    reason as `metrics::audit_write_failures`); exposing them is an owner decision.
//!
//! The state is process memory: one replica has one gate (two replicas could run two vacuums, the
//! same limit as the login throttle's). The numbers are the constants below; the owner may change
//! them here (one place).

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tracing::{error, info, warn};

/// How long one run may take before the database cancels it (`statement_timeout`): 10 minutes.
/// The run holds an ACCESS EXCLUSIVE lock for as long as it works, so the bound is also the longest
/// the metrics table stays unavailable to ingest and reads because of one call.
pub(crate) const VACUUM_RUN_LIMIT: Duration = Duration::from_secs(10 * 60);
/// How long the database may make the statement WAIT for its lock (`lock_timeout`): 30 seconds. An
/// ACCESS EXCLUSIVE request that queues behind a long reader makes every later reader and every
/// ingest write queue behind IT; waiting is cut short instead of stalling the table for the whole
/// run limit.
pub(crate) const VACUUM_LOCK_WAIT_LIMIT: Duration = Duration::from_secs(30);
/// Slack on top of the run limit for the whole task (connect, `SET`, the cancel to travel back):
/// 20 seconds. After `run_limit + grace` the task is dropped whatever the connection does.
pub(crate) const VACUUM_GRACE: Duration = Duration::from_secs(20);
/// The least time between the END of one run and the start of the next: 30 minutes.
pub(crate) const VACUUM_MIN_INTERVAL: Duration = Duration::from_secs(30 * 60);

/// The source of time of the gate: `Instant::now` in production, a test's own clock in the tests.
pub(crate) type GateClock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// The numbers of the gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VacuumLimits {
    /// `statement_timeout` of the run (see [`VACUUM_RUN_LIMIT`]).
    pub(crate) run_limit: Duration,
    /// `lock_timeout` of the run (see [`VACUUM_LOCK_WAIT_LIMIT`]).
    pub(crate) lock_wait_limit: Duration,
    /// Slack of the tokio timeout over the run limit (see [`VACUUM_GRACE`]).
    pub(crate) grace: Duration,
    /// Minimum gap after a run (see [`VACUUM_MIN_INTERVAL`]).
    pub(crate) min_interval: Duration,
}

impl Default for VacuumLimits {
    fn default() -> Self {
        Self {
            run_limit: VACUUM_RUN_LIMIT,
            lock_wait_limit: VACUUM_LOCK_WAIT_LIMIT,
            grace: VACUUM_GRACE,
            min_interval: VACUUM_MIN_INTERVAL,
        }
    }
}

/// Why a call was refused (nothing was spawned).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A run is in flight.
    AlreadyRunning,
    /// The last run ended less than the minimum interval ago.
    TooSoon,
}

/// Why the work of a run did not complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RunError {
    /// The database cancelled the statement for its `statement_timeout`.
    TimedOut,
    /// Anything else; the text is the cause (connect or database error), never a parameter.
    Failed(String),
}

/// How a run ended. Exactly one per run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Completed,
    Failed(String),
    TimedOut,
    /// The task ended without reporting: it panicked, or it was aborted or dropped.
    Aborted,
}

/// What the gate has seen since the process started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VacuumCounts {
    pub(crate) started: u64,
    pub(crate) completed: u64,
    pub(crate) failed: u64,
    pub(crate) timed_out: u64,
    pub(crate) aborted: u64,
    pub(crate) refused_running: u64,
    pub(crate) refused_too_soon: u64,
}

#[derive(Default)]
struct Counters {
    started: AtomicU64,
    completed: AtomicU64,
    failed: AtomicU64,
    timed_out: AtomicU64,
    aborted: AtomicU64,
    refused_running: AtomicU64,
    refused_too_soon: AtomicU64,
}

#[derive(Default)]
struct GateState {
    running: bool,
    /// When the last run ended (on the gate's clock); `None` before the first.
    last_finished: Option<Instant>,
}

/// The single-flight, minimum-interval gate of the metrics vacuum.
pub(crate) struct VacuumGate {
    state: Mutex<GateState>,
    clock: GateClock,
    limits: VacuumLimits,
    counters: Counters,
}

impl VacuumGate {
    pub(crate) fn new(limits: VacuumLimits, clock: GateClock) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(GateState::default()),
            clock,
            limits,
            counters: Counters::default(),
        })
    }

    /// The gate of the process: the documented constants and the real clock.
    pub(crate) fn production() -> Arc<Self> {
        Self::new(VacuumLimits::default(), Arc::new(Instant::now))
    }

    #[cfg(test)]
    pub(crate) fn limits(&self) -> VacuumLimits {
        self.limits
    }

    pub(crate) fn counts(&self) -> VacuumCounts {
        let c = &self.counters;
        VacuumCounts {
            started: c.started.load(Ordering::SeqCst),
            completed: c.completed.load(Ordering::SeqCst),
            failed: c.failed.load(Ordering::SeqCst),
            timed_out: c.timed_out.load(Ordering::SeqCst),
            aborted: c.aborted.load(Ordering::SeqCst),
            refused_running: c.refused_running.load(Ordering::SeqCst),
            refused_too_soon: c.refused_too_soon.load(Ordering::SeqCst),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, GateState> {
        // a panic while the lock was held (it never runs user code under it) must not wedge the
        // gate for good: the state is two plain fields, valid whatever happened
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Claims the gate for one run, or says why not. Decided under one lock, so two simultaneous
    /// calls cannot both get a permit.
    pub(crate) fn try_begin(self: &Arc<Self>) -> Result<VacuumPermit, Refusal> {
        let now = (self.clock)();
        let mut state = self.lock_state();
        if state.running {
            drop(state);
            self.counters.refused_running.fetch_add(1, Ordering::SeqCst);
            return Err(Refusal::AlreadyRunning);
        }
        if let Some(finished) = state.last_finished
            && now.saturating_duration_since(finished) < self.limits.min_interval
        {
            drop(state);
            self.counters
                .refused_too_soon
                .fetch_add(1, Ordering::SeqCst);
            return Err(Refusal::TooSoon);
        }
        state.running = true;
        drop(state);
        self.counters.started.fetch_add(1, Ordering::SeqCst);
        Ok(VacuumPermit {
            gate: self.clone(),
            started: now,
            outcome: None,
        })
    }

    /// Admits one run and spawns it: `make_work` is called (with the limits) only when the call is
    /// admitted, so a refused call builds nothing and spawns nothing. The task owns the permit.
    pub(crate) fn spawn<F, W>(self: &Arc<Self>, make_work: F) -> Result<(), Refusal>
    where
        F: FnOnce(VacuumLimits) -> W,
        W: Future<Output = Result<(), RunError>> + Send + 'static,
    {
        let permit = self.try_begin()?;
        let work = make_work(self.limits);
        tokio::spawn(run_bounded(permit, work));
        Ok(())
    }
}

/// Runs `work` under the hard bound and reports how it ended through `permit`.
pub(crate) async fn run_bounded<W>(mut permit: VacuumPermit, work: W)
where
    W: Future<Output = Result<(), RunError>>,
{
    let limits = permit.gate.limits;
    let outcome = match tokio::time::timeout(limits.run_limit + limits.grace, work).await {
        Ok(Ok(())) => Outcome::Completed,
        Ok(Err(RunError::TimedOut)) | Err(_) => Outcome::TimedOut,
        Ok(Err(RunError::Failed(cause))) => Outcome::Failed(cause),
    };
    permit.finish(outcome);
}

/// One run's claim on the gate. Dropping it, however that happens, ends the run: the outcome is
/// counted and logged (an unreported end is `Aborted`) and the gate is open again, with the
/// minimum interval counted from this moment.
pub(crate) struct VacuumPermit {
    gate: Arc<VacuumGate>,
    started: Instant,
    outcome: Option<Outcome>,
}

impl VacuumPermit {
    /// Reports how the run ended; the permit is given back when it goes out of scope.
    pub(crate) fn finish(&mut self, outcome: Outcome) {
        self.outcome = Some(outcome);
    }
}

impl Drop for VacuumPermit {
    fn drop(&mut self) {
        let gate = &self.gate;
        let now = (gate.clock)();
        let elapsed_ms = now.saturating_duration_since(self.started).as_millis() as u64;
        let outcome = self.outcome.take().unwrap_or(Outcome::Aborted);
        // The gate opens FIRST, before anything that could go wrong (counting, logging), and
        // unconditionally; so whoever sees the outcome counted knows the gate is already open.
        {
            let mut state = gate.lock_state();
            state.running = false;
            state.last_finished = Some(now);
        }
        let counter = match &outcome {
            Outcome::Completed => &gate.counters.completed,
            Outcome::Failed(_) => &gate.counters.failed,
            Outcome::TimedOut => &gate.counters.timed_out,
            Outcome::Aborted => &gate.counters.aborted,
        };
        counter.fetch_add(1, Ordering::SeqCst);
        // the line carries the running values, which include this run
        let counts = gate.counts();
        match &outcome {
            Outcome::Completed => info!(
                elapsed_ms,
                completed = counts.completed,
                failed = counts.failed,
                timed_out = counts.timed_out,
                aborted = counts.aborted,
                "metrics VACUUM FULL completed"
            ),
            Outcome::Failed(cause) => warn!(
                elapsed_ms,
                cause = %cause,
                completed = counts.completed,
                failed = counts.failed,
                timed_out = counts.timed_out,
                aborted = counts.aborted,
                "metrics VACUUM FULL failed"
            ),
            Outcome::TimedOut => warn!(
                elapsed_ms,
                run_limit_secs = gate.limits.run_limit.as_secs(),
                completed = counts.completed,
                failed = counts.failed,
                timed_out = counts.timed_out,
                aborted = counts.aborted,
                "metrics VACUUM FULL timed out"
            ),
            Outcome::Aborted => error!(
                elapsed_ms,
                completed = counts.completed,
                failed = counts.failed,
                timed_out = counts.timed_out,
                aborted = counts.aborted,
                "metrics VACUUM FULL ended without an outcome (the task panicked or was cancelled)"
            ),
        }
    }
}
