//! QA of VEZHA-208 S1: what `HostProbe` answers, against the machine's own numbers. The golden file
//! and `tests.rs` pin the shape of the readings (a range, an identity such as free = total - used);
//! three plants on the probe survived them (the CPU total divided by one core too many, "used"
//! memory read from the free counter, "available" space read from the total).

use super::HostProbe;
use crate::ports::platform::PlatformProbe;

/// The total is the average of the cores, as the old collector computed it (an f32 sum over the
/// cores divided by their number).
#[test]
fn qa_the_cpu_total_is_the_average_of_the_cores() {
    let probe = HostProbe::native();
    // the first reading of a library handle has nothing to subtract from; the second is the real one
    let _ = probe.cpu_usage();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let usage = probe.cpu_usage();
    assert!(!usage.cores.is_empty());
    let mean = usage.cores.iter().sum::<f32>() / usage.cores.len() as f32;
    assert!(
        (usage.total - mean).abs() < 0.01,
        "total {} is not the average {} of {:?}",
        usage.total,
        mean,
        usage.cores
    );
}

/// "Used" is what the kernel does not call available: `MemTotal - MemAvailable` of `/proc/meminfo`
/// (the library's definition on Linux), not the counter of free pages.
#[cfg(target_os = "linux")]
#[test]
fn qa_used_memory_is_total_less_available() {
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap();
    let kib = |key: &str| -> u64 {
        meminfo
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
            .unwrap()
    };
    let total = kib("MemTotal:") * 1024;
    let available = kib("MemAvailable:") * 1024;
    let memory = HostProbe::native().memory();
    assert_eq!(memory.total_bytes, total);
    let used = total - available;
    let slack = total / 20; // the machine moves between the two readings
    assert!(
        memory.used_bytes.abs_diff(used) <= slack,
        "used {} is not MemTotal - MemAvailable {} (within {})",
        memory.used_bytes,
        used,
        slack
    );
}

/// The root filesystem's total and available bytes are those of `statvfs("/")`, available being the
/// blocks an unprivileged user may take.
#[cfg(unix)]
#[test]
fn qa_the_root_filesystem_reports_its_total_and_its_available_space() {
    let stat = nix::sys::statvfs::statvfs("/").unwrap();
    let frsize = stat.fragment_size() as u64;
    let total = stat.blocks() as u64 * frsize;
    let available = stat.blocks_available() as u64 * frsize;
    let mounts = HostProbe::native().filesystems();
    let Some(root) = mounts.iter().find(|m| m.mount == "/") else {
        return; // no mount at "/" in this environment
    };
    let within = |a: u64, b: u64| a.abs_diff(b) <= b / 100 + 1_048_576;
    assert!(
        within(root.total_bytes, total),
        "total {} against statvfs {}",
        root.total_bytes,
        total
    );
    assert!(
        within(root.available_bytes, available),
        "available {} against statvfs {}",
        root.available_bytes,
        available
    );
}
