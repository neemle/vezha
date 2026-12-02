//! The production `Clock` of the scheduler (VEZHA-208 S1): the runtime's monotonic clock, from the
//! moment the clock was made. It is `tokio::time::Instant`, not `std::time::Instant`, so that a test
//! that runs on virtual time (`start_paused`) moves it too.

use std::time::Duration;

use crate::ports::clock::Clock;

pub struct MonotonicClock {
    origin: tokio::time::Instant,
}

impl MonotonicClock {
    pub fn new() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
        }
    }
}

impl Clock for MonotonicClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}
