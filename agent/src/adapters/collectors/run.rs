//! The run control of a collector's background workers (VEZHA-208 S1b; finding F-1 of the S1 QA).
//!
//! The collectors that keep a worker (the host process thread and the docker task of `processes`, the
//! container task, the service thread) used to hold ONE run flag for the life of the collector. A
//! collector switched on, off and on again within the sleep of its worker (a viewer leaves and another
//! arrives) set the flag back to `true` before the old worker woke, so the old worker went on beside the
//! new one, for good: two workers, a probe asked twice as often, every restart under the period adding
//! one more (measured by the QA of S1: 6 probe calls in 25 s where 3 are expected).
//!
//! Two rules close it:
//!
//! * **a fresh flag per run**: [`RunControl::start`] makes a new flag and a new [`RunToken`]; the old
//!   token's flag was set to `false` by `stop` and nothing ever sets it back, so the old worker ends at its
//!   next look, whatever the collector did in between;
//! * **a generation on the caches**: a worker writes its result into the cache only while its own flag is
//!   up and (checked under the cache's lock, after `stop` cleared the flag and before it clears the cache)
//!   so a worker that was in the middle of a slow read when it was stopped cannot put its answer back
//!   after the clear; and on its way out it empties the cache only if no newer run has started
//!   ([`finish`]), so it cannot wipe what the new worker has written.
//!
//! No process-wide state: a [`RunControl`] is a field of its collector.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Starts and stops the runs of one collector, one at a time.
pub(super) struct RunControl {
    /// The flag of the run that is going, if one is. Held while a run starts or stops, so that a
    /// start and a stop of the same collector are one after the other.
    current: Mutex<Option<Arc<AtomicBool>>>,
    /// Counts the runs started: a token knows which one it belongs to.
    generation: Arc<AtomicU64>,
}

/// What a worker holds: its own run flag and its place in the order of runs.
#[derive(Clone)]
pub(super) struct RunToken {
    alive: Arc<AtomicBool>,
    generation: u64,
    latest: Arc<AtomicU64>,
}

impl RunControl {
    pub(super) fn new() -> Self {
        Self {
            current: Mutex::new(None),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Begin a run with a fresh flag; `None` if a run is going (switching on twice starts one worker).
    pub(super) fn start(&self) -> Option<RunToken> {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if current.is_some() {
            return None;
        }
        let alive = Arc::new(AtomicBool::new(true));
        *current = Some(Arc::clone(&alive));
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        Some(RunToken {
            alive,
            generation,
            latest: Arc::clone(&self.generation),
        })
    }

    /// End the run that is going: its flag goes down for good, then `after` runs (the cache is
    /// emptied there) while no new run can start. `false` (and `after` not run) if none was going.
    pub(super) fn stop(&self, after: impl FnOnce()) -> bool {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        let Some(alive) = current.take() else {
            return false;
        };
        alive.store(false, Ordering::Release);
        after();
        true
    }

    #[cfg(test)]
    pub(super) fn is_running(&self) -> bool {
        self.current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// The token of the run that is going (a test looks at the flag of the run).
    #[cfg(test)]
    pub(super) fn token(&self) -> Option<RunToken> {
        let current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        current.as_ref().map(|alive| RunToken {
            alive: Arc::clone(alive),
            generation: self.generation.load(Ordering::Acquire),
            latest: Arc::clone(&self.generation),
        })
    }
}

impl RunToken {
    /// The worker's run is going: its loop continues while this is `true`.
    pub(super) fn alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// A run started after this one.
    pub(super) fn superseded(&self) -> bool {
        self.latest.load(Ordering::Acquire) != self.generation
    }
}

/// Put `value` in the cache if the worker's run is still going. The flag is read under the cache's
/// lock: `stop` lowers the flag first and the owner empties the cache after, so either this write
/// comes before the emptying or it sees the flag down and writes nothing.
pub(super) fn store<T>(cache: &Mutex<Vec<T>>, token: &RunToken, value: Vec<T>) {
    if let Ok(mut c) = cache.lock() {
        if token.alive() {
            *c = value;
        }
    }
}

/// A worker's last act: empty the cache, unless a newer run has started (then the cache is its).
pub(super) fn finish<T>(cache: &Mutex<Vec<T>>, token: &RunToken) {
    if let Ok(mut c) = cache.lock() {
        if !token.superseded() {
            c.clear();
        }
    }
}

/// Empty a cache.
pub(super) fn clear<T>(cache: &Mutex<Vec<T>>) {
    if let Ok(mut c) = cache.lock() {
        c.clear();
    }
}
