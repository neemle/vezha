//! The clock port: the one way the use cases learn what time it is.

use vezha_domain::datetime::Timestamp;

/// The current instant. The domain reads no clock (it takes `now: Timestamp` as an argument); the application takes
/// it from here, so a test moves time by hand (`testing::ManualClock`, feature `test-support`) and production reads the system clock
/// in the composition root (the backend's `datetime` facade today, `Clock` adapter later). Infallible, like the
/// facade it replaces.
pub trait Clock: Send + Sync {
    /// The current instant, UTC.
    fn now(&self) -> Timestamp;
}
