//! The host probe (VEZHA-208 S1): the kernel counters are the adapter's own (here a fake), the rest is
//! read from the machine the test runs on.

use super::stub::NoCounters;
use super::{HostProbe, KernelCounters};
use crate::ports::platform::{CoreTimes, DiskCounters, PlatformProbe};

struct Fixed;

impl KernelCounters for Fixed {
    fn cpu_times(&self) -> Vec<CoreTimes> {
        vec![CoreTimes {
            core: 3,
            iowait: 5.0,
            total: 50.0,
            ..Default::default()
        }]
    }

    fn disk_counters(&self) -> Vec<DiskCounters> {
        vec![DiskCounters {
            device: "sdz".into(),
            reads_completed: 7,
            ..Default::default()
        }]
    }
}

#[test]
fn the_probe_answers_the_kernel_counters_from_the_adapter_it_was_given() {
    let probe = HostProbe::with_counters(Box::new(Fixed));
    assert_eq!(probe.cpu_times()[0].core, 3);
    assert_eq!(probe.disk_counters()[0].device, "sdz");
    assert_eq!(probe.disk_counters()[0].reads_completed, 7);
}

/// What macOS and Windows have: no per-core time counters and no block-device counters, as the old
/// collectors reported none there. (The stub is compiled on every platform; this test runs the code
/// that the other two operating systems use.)
#[test]
fn a_platform_without_counters_reports_none_and_no_sensors() {
    let probe = HostProbe::with_counters(Box::new(NoCounters));
    assert!(probe.cpu_times().is_empty());
    assert!(probe.disk_counters().is_empty());
    assert!(probe.sensors().is_empty(), "no adapter reads sensors yet");
}

#[test]
fn the_native_probe_reads_this_machine() {
    let probe = HostProbe::native();
    let usage = probe.cpu_usage();
    assert!(!usage.cores.is_empty());
    assert!(usage.cores.iter().all(|c| (0.0..=100.001).contains(c)));
    let memory = probe.memory();
    assert!(memory.total_bytes > 0 && memory.used_bytes <= memory.total_bytes);
    // the interface list and the mounts are read without a panic and are refreshed on every call
    let _ = probe.net_interfaces();
    let _ = probe.filesystems();
    let _ = probe.services();
    #[cfg(target_os = "linux")]
    {
        assert!(!probe.cpu_times().is_empty(), "/proc/stat has cores");
        assert!(probe.net_interfaces().iter().any(|n| n.name == "lo"));
    }
}
