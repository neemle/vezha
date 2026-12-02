//! The clock port of the scheduler (VEZHA-208 S1): monotonic time as a `Duration` since an origin
//! the clock chooses. The scheduler reads it to decide which collector is due; a test gives it a
//! clock it moves by hand (`doubles::FakeClock`). The production clock is
//! `adapters::scheduling::MonotonicClock` (the runtime's own clock, so that a test on virtual time
//! moves it too).

use std::time::Duration;

pub trait Clock: Send + Sync {
    /// Time since the origin of this clock; never goes back.
    fn now(&self) -> Duration;
}
