//! Windows: no per-core time counters and no block-device counters (unchanged: the old collectors
//! reported neither on Windows). Not compiled on Linux (VEZHA-208 S1): it is a stub on purpose, so
//! that the code it adds is one function.

use super::stub::NoCounters;
use super::KernelCounters;

pub(super) fn native_counters() -> Box<dyn KernelCounters> {
    Box::new(NoCounters)
}
