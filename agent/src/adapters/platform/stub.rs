//! The counters of a platform that has none: macOS, Windows and any other system answer nothing, which
//! is what the old collectors did there (no `cpu.iowait_pct` series, no `disk.*` series). Compiled on
//! every platform so that the Linux build checks the code that the other two use.

use super::KernelCounters;
use crate::ports::platform::{CoreTimes, DiskCounters};

// used by macos.rs, windows.rs and the tests; a Linux build has no other user
#[allow(dead_code)]
pub(super) struct NoCounters;

impl KernelCounters for NoCounters {
    fn cpu_times(&self) -> Vec<CoreTimes> {
        Vec::new()
    }

    fn disk_counters(&self) -> Vec<DiskCounters> {
        Vec::new()
    }
}
