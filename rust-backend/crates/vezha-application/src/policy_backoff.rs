//! The wait between two attempts of one evaluation (VEZHA-208 S9b-2, S9b QA F-7). The store has ONE version per
//! cluster and a commit is a compare-and-set, so evaluators racing on one cluster lose to each other; read at once and
//! decided again, the loser meets the next winner (16 evaluators on 192 alerts: 588 to 612 `Busy` for 576 events). A
//! loser that waits a RANDOM time that doubles with every loss spreads the racers out.
//!
//! The wait is "full jitter": before retry `n` (0 is the wait after the first loss) a delay is drawn uniformly from
//! `0 ..= min(cap, base * 2^n)` milliseconds. The application crate has no runtime and no random source, so both are
//! ports: [`Pause`] sleeps and [`Jitter`] draws. A test passes doubles (`testing::RecordingPause`,
//! `testing::ScriptedJitter`) and reads the delays instead of waiting for them; the composition root passes a runtime
//! sleep and a random source. [`Backoff::none`] waits for nothing (the behaviour before S9b-2).
//!
//! The wait is BOUNDED whatever the [`Jitter`] answers: the draw is clamped to the ceiling of its retry. The defaults
//! (100 ms and 2 s: the ceilings of the four waits of five attempts are 100, 200, 400 and 800 ms, so a call waits 1.5 s
//! at the very most) are the ones measured against 16 evaluators on one cluster in `rust-backend/TESTING.md`,
//! `## VEZHA-208 S9b-2`: a window has to be as long as the racers times the time of one attempt to spread them, and
//! a shorter one (5 ms and 200 ms) cut the `Busy` answers by a quarter only. A caller that wants a lower latency passes
//! its own bounds ([`Backoff::with_bounds`]).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

/// The default first ceiling, in milliseconds.
pub const DEFAULT_BASE_MS: u64 = 100;

/// The default highest ceiling, in milliseconds.
pub const DEFAULT_CAP_MS: u64 = 2_000;

/// Sleeps. The one place the evaluator waits for the clock of the world.
#[async_trait]
pub trait Pause: Send + Sync {
    /// Returns after `delay`.
    async fn pause(&self, delay: Duration);
}

/// Draws the random part of a wait.
pub trait Jitter: Send + Sync {
    /// A number below `bound` (`bound` is at least 1). A value at or above it is clamped by the caller.
    fn below(&self, bound: u64) -> u64;
}

struct NoPause;

#[async_trait]
impl Pause for NoPause {
    async fn pause(&self, _delay: Duration) {}
}

struct NoJitter;

impl Jitter for NoJitter {
    fn below(&self, _bound: u64) -> u64 {
        0
    }
}

/// The schedule of the waits between the attempts of one call.
#[derive(Clone)]
pub struct Backoff {
    pause: Arc<dyn Pause>,
    jitter: Arc<dyn Jitter>,
    base_ms: u64,
    cap_ms: u64,
}

impl Backoff {
    /// A backoff that sleeps through `pause`, drawing its delays from `jitter`, with the default bounds.
    pub fn new(pause: Arc<dyn Pause>, jitter: Arc<dyn Jitter>) -> Self {
        Backoff {
            pause,
            jitter,
            base_ms: DEFAULT_BASE_MS,
            cap_ms: DEFAULT_CAP_MS,
        }
    }

    /// A backoff that never waits: the next attempt follows at once.
    pub fn none() -> Self {
        Self::new(Arc::new(NoPause), Arc::new(NoJitter))
    }

    /// The same backoff with the first ceiling `base_ms` and the highest `cap_ms` (a base above the cap is the cap).
    pub fn with_bounds(mut self, base_ms: u64, cap_ms: u64) -> Self {
        self.base_ms = base_ms;
        self.cap_ms = cap_ms;
        self
    }

    /// The highest delay of retry `retry`, in milliseconds: `min(cap, base * 2^retry)`, saturating.
    pub fn ceiling_ms(&self, retry: usize) -> u64 {
        let shift = u32::try_from(retry).unwrap_or(u32::MAX);
        let grown = 1u64
            .checked_shl(shift)
            .map_or(u64::MAX, |factor| self.base_ms.saturating_mul(factor));
        grown.min(self.cap_ms)
    }

    /// The delay drawn for retry `retry`: between 0 and [`Backoff::ceiling_ms`] included, whatever the jitter says.
    pub fn delay_ms(&self, retry: usize) -> u64 {
        let ceiling = self.ceiling_ms(retry);
        self.jitter.below(ceiling.saturating_add(1)).min(ceiling)
    }

    /// Waits before retry `retry` (nothing is slept for a delay of zero).
    pub async fn wait(&self, retry: usize) {
        let delay = self.delay_ms(retry);
        if delay > 0 {
            self.pause.pause(Duration::from_millis(delay)).await;
        }
    }
}
