//! The scheduler (VEZHA-208 S1): which collectors of a registry are due, and the run of them with a
//! timeout, a series budget and a report.
//!
//! The sampling loop ticks once a second and calls [`Scheduler::collect`]; the scheduler decides, per
//! collector, whether it is its turn:
//!
//! * **interval**: fixed rate from the first run. A collector that is late does not shift the grid;
//!   if whole periods were missed (the loop was not sampling: the ingest mode was not `Active`) the
//!   missed runs are skipped, never replayed; the next run is never more than one period after this
//!   one (so a collector of the loop's own period is due on every tick). A collector that was switched
//!   off starts afresh when it is switched on again (its first run is immediate, plus its jitter);
//! * **jitter**: the first run of a collector is delayed by a deterministic offset in `0..jitter`
//!   (a hash of its id), so that many collectors of the same period do not fire together;
//! * **timeout**: a run takes place on a worker thread (`spawn_blocking`) and the scheduler waits for
//!   it at most `timeout`. A run that is not over then is given up on: its result is dropped, the
//!   collector is reported as timed out, and it is not started again before that run has ended
//!   (reported as busy) so that a hung collector costs one thread, not one per tick. Collectors do not
//!   wait for one another: the due ones run side by side, their outputs are merged in registration
//!   order;
//! * **series budget**: a run that emits more metric points than the collector's budget is cut to
//!   the budget (the first points are kept) and reported; the native collectors have none;
//! * a collector that panics is reported as failed and the loop goes on.
//!
//! The decision part, [`Scheduler::due`], is plain bookkeeping on a [`Clock`] and is tested on a clock
//! that is moved by hand.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::clock::Clock;
use super::collector::{CollectCtx, Collector, CollectorSpec, Samples, MIN_INTERVAL};
use super::registry::CollectorRegistry;

/// How early before its grid point a collector may be started (see [`Scheduler::due`]).
const EARLY_SLACK: Duration = Duration::from_millis(250);

struct Schedule {
    next_due: Duration,
    /// The last run was over budget (a warning is logged when it becomes true, not on every run).
    over_budget: bool,
}

/// A collector that is due now.
pub struct Due {
    pub spec: CollectorSpec,
    pub collector: Arc<dyn Collector>,
}

/// What a call of [`Scheduler::collect`] did, by collector id.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RunReport {
    /// Ran and delivered.
    pub ran: Vec<String>,
    /// Was due, but its previous run had not ended.
    pub skipped_busy: Vec<String>,
    /// Did not deliver in time; its result is dropped.
    pub timed_out: Vec<String>,
    /// Panicked.
    pub failed: Vec<String>,
    /// Delivered more than its budget: (id, points dropped).
    pub capped: Vec<(String, usize)>,
}

pub struct Scheduler {
    registry: Arc<CollectorRegistry>,
    clock: Arc<dyn Clock>,
    schedules: HashMap<String, Schedule>,
    /// Per collector id: set while a run of the collector is on a worker thread (also after the
    /// scheduler gave up on it). Kept apart from the schedule, which a switched-off collector
    /// forgets: a collector that the backend switches off and on again while its old run is still
    /// going must not be started a second time beside it (QA of S1).
    busy: HashMap<String, Arc<AtomicBool>>,
}

/// Clears the busy flag when the run ends, however it ends (a panic included).
struct FreeOnDrop(Arc<AtomicBool>);

impl Drop for FreeOnDrop {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The deterministic start offset of a collector: FNV-1a of its id, modulo the jitter.
fn start_offset(spec: &CollectorSpec) -> Duration {
    let jitter = spec.jitter.as_nanos();
    if jitter == 0 {
        return Duration::ZERO;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in spec.id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let nanos = u128::from(hash) % jitter;
    Duration::new(
        (nanos / 1_000_000_000) as u64,
        (nanos % 1_000_000_000) as u32,
    )
}

/// `next_due` moved forward by whole periods until it is after `now`.
fn advance(next_due: Duration, now: Duration, interval: Duration) -> Duration {
    let step = interval.as_nanos();
    let behind = now.as_nanos().saturating_sub(next_due.as_nanos());
    let periods = behind / step + 1;
    let nanos = next_due.as_nanos() + periods * step;
    Duration::new(
        (nanos / 1_000_000_000) as u64,
        (nanos % 1_000_000_000) as u32,
    )
}

impl Scheduler {
    pub fn new(registry: Arc<CollectorRegistry>, clock: Arc<dyn Clock>) -> Self {
        Self {
            registry,
            clock,
            schedules: HashMap::new(),
            busy: HashMap::new(),
        }
    }

    /// The enabled collectors that are due at the clock's `now`, in registration order; their next
    /// run is scheduled. Nothing is run here.
    pub fn due(&mut self) -> Vec<Due> {
        let now = self.clock.now();
        let enabled = self.registry.enabled();
        // a collector that was switched off forgets its schedule
        self.schedules
            .retain(|id, _| enabled.iter().any(|(spec, _)| &spec.id == id));
        let mut due = Vec::new();
        for (spec, collector) in enabled {
            let interval = spec.interval.max(MIN_INTERVAL);
            let schedule = self
                .schedules
                .entry(spec.id.clone())
                .or_insert_with(|| Schedule {
                    next_due: now + start_offset(&spec),
                    over_budget: false,
                });
            // due up to EARLY_SLACK before its grid point: the loop ticks on its own period, a hair
            // earlier or later than the grid of a collector that started a few microseconds after it
            let horizon = now + EARLY_SLACK.min(interval / 2);
            if schedule.next_due > horizon {
                continue;
            }
            // never more than one period from this run: the grid may lead the loop by the slack at
            // most, so a collector of the loop's own period (the natives' second) is due again on
            // the very next tick whatever the phase between its grid and the loop's (without the
            // bound a tick that came a few ms early, 750 ms after a wrap of the grid, skipped the
            // collector: QA of S1, measured by `qa_probe_skipped_ticks_of_a_one_second_collector`)
            schedule.next_due = advance(schedule.next_due, horizon, interval)
                .min(now.saturating_add(interval));
            due.push(Due { spec, collector });
        }
        due
    }

    /// Run what is due and merge the outputs.
    pub async fn collect(&mut self, ctx: CollectCtx) -> (Samples, RunReport) {
        let due = self.due();
        let ctx = Arc::new(ctx);
        let mut report = RunReport::default();
        let mut running = Vec::new();
        for Due { spec, collector } in due {
            let busy = Arc::clone(self.busy.entry(spec.id.clone()).or_default());
            if busy.swap(true, Ordering::AcqRel) {
                tracing::debug!(collector = %spec.id, "still running: skipped");
                report.skipped_busy.push(spec.id);
                continue;
            }
            let deadline = tokio::time::Instant::now() + spec.timeout;
            let ctx = Arc::clone(&ctx);
            let handle = tokio::task::spawn_blocking(move || {
                let _free = FreeOnDrop(busy);
                collector.collect(&ctx)
            });
            running.push((spec, deadline, handle));
        }

        let mut out = Samples::default();
        for (spec, deadline, handle) in running {
            match tokio::time::timeout_at(deadline, handle).await {
                Ok(Ok(mut samples)) => {
                    if let Some(budget) = spec.series_budget {
                        let over = samples.metrics.len().saturating_sub(budget);
                        if over > 0 {
                            samples.metrics.truncate(budget);
                            report.capped.push((spec.id.clone(), over));
                        }
                        if let Some(schedule) = self.schedules.get_mut(&spec.id) {
                            if over > 0 && !schedule.over_budget {
                                tracing::warn!(
                                    collector = %spec.id, budget, dropped = over,
                                    "collector over its series budget: cut"
                                );
                            }
                            schedule.over_budget = over > 0;
                        }
                    }
                    report.ran.push(spec.id);
                    out.merge(samples);
                }
                Ok(Err(e)) => {
                    tracing::warn!(collector = %spec.id, error = %e, "collector failed");
                    report.failed.push(spec.id);
                }
                Err(_elapsed) => {
                    tracing::warn!(
                        collector = %spec.id, timeout = ?spec.timeout,
                        "collector timed out: result dropped"
                    );
                    report.timed_out.push(spec.id);
                }
            }
        }
        (out, report)
    }
}
