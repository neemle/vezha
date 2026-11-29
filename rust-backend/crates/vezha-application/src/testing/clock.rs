//! The clock double: time that moves only when a test says so.

use std::sync::{Mutex, PoisonError};

use vezha_domain::datetime::{self, Timestamp};

use crate::clock::Clock;

/// A clock that stands still until [`ManualClock::advance_seconds`] / [`ManualClock::set`].
pub struct ManualClock {
    now: Mutex<Timestamp>,
}

impl ManualClock {
    /// A clock at `start`.
    pub fn new(start: Timestamp) -> Self {
        ManualClock {
            now: Mutex::new(start),
        }
    }

    /// A clock at `unix_seconds` since the epoch (a fixed, readable instant for a test).
    ///
    /// # Panics
    /// When `unix_seconds` is outside the range of [`Timestamp`].
    pub fn at_unix(unix_seconds: i64) -> Self {
        Self::new(datetime::from_unix(unix_seconds, 0).expect("a representable instant"))
    }

    /// Moves the clock forward (or back, for a negative number) by `seconds`.
    pub fn advance_seconds(&self, seconds: i64) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        *now = datetime::plus_seconds(*now, seconds);
    }

    /// Sets the clock to `to`.
    pub fn set(&self, to: Timestamp) {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) = to;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
