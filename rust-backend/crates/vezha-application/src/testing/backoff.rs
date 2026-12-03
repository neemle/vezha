//! The doubles of the backoff ports (VEZHA-208 S9b-2): a pause that records what it was asked to sleep and returns at
//! once, and a jitter that answers from a script. No runtime, no clock, no randomness: a test reads the delays.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;

use crate::policy_backoff::{Jitter, Pause};

/// A pause that does not sleep: it keeps the delays it was asked for.
#[derive(Default)]
pub struct RecordingPause {
    delays: Mutex<Vec<Duration>>,
}

impl RecordingPause {
    /// The delays asked for so far, in order.
    pub fn delays(&self) -> Vec<Duration> {
        self.delays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The delays asked for so far, in milliseconds.
    pub fn millis(&self) -> Vec<u64> {
        let millis = self.delays().into_iter().map(|d| d.as_millis());
        millis
            .map(|ms| u64::try_from(ms).unwrap_or(u64::MAX))
            .collect()
    }
}

#[async_trait]
impl Pause for RecordingPause {
    async fn pause(&self, delay: Duration) {
        let mut delays = self.delays.lock().unwrap_or_else(PoisonError::into_inner);
        delays.push(delay);
    }
}

/// A jitter that answers from a script, round and round: the answer `n` is `script[n % len]` as it is, so a test can
/// also feed it a value above the bound and see the caller clamp it. An empty script answers 0.
pub struct ScriptedJitter {
    script: Vec<u64>,
    asked: AtomicUsize,
    bounds: Mutex<Vec<u64>>,
}

impl ScriptedJitter {
    /// A jitter that answers `script` in order, round and round.
    pub fn new(script: Vec<u64>) -> Self {
        ScriptedJitter {
            script,
            asked: AtomicUsize::new(0),
            bounds: Mutex::new(Vec::new()),
        }
    }

    /// A jitter that always answers `value`.
    pub fn always(value: u64) -> Self {
        Self::new(vec![value])
    }

    /// The bounds it was asked to draw below, in order.
    pub fn bounds(&self) -> Vec<u64> {
        self.bounds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Jitter for ScriptedJitter {
    fn below(&self, bound: u64) -> u64 {
        let mut bounds = self.bounds.lock().unwrap_or_else(PoisonError::into_inner);
        bounds.push(bound);
        let turn = self.asked.fetch_add(1, Ordering::SeqCst);
        match self.script.len() {
            0 => 0,
            len => self.script[turn % len],
        }
    }
}
