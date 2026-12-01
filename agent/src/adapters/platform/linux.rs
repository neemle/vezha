//! Linux: the per-core time counters from `/proc/stat` and the block-device counters from
//! `/proc/diskstats`. The parsers are the old collectors' (`metrics/cpu.rs`, `metrics/disk.rs`) as
//! functions of the text, so that a fixture of either file is a test; the files are read from a
//! root directory (`/proc`), so that a test can give a directory of its own.

use std::path::PathBuf;

use super::KernelCounters;
use crate::ports::platform::{CoreTimes, DiskCounters};

pub(super) fn native_counters() -> Box<dyn KernelCounters> {
    Box::new(ProcfsCounters::at("/proc"))
}

/// Reads the counters from the procfs at `root`.
pub(super) struct ProcfsCounters {
    root: PathBuf,
}

impl ProcfsCounters {
    pub(super) fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

impl KernelCounters for ProcfsCounters {
    fn cpu_times(&self) -> Vec<CoreTimes> {
        match std::fs::read_to_string(self.root.join("stat")) {
            Ok(text) => parse_cpu_times(&text),
            Err(_) => Vec::new(),
        }
    }

    fn disk_counters(&self) -> Vec<DiskCounters> {
        match std::fs::read_to_string(self.root.join("diskstats")) {
            Ok(text) => parse_disk_counters(&text),
            Err(_) => Vec::new(),
        }
    }
}

/// Per-core lines of `/proc/stat`: `cpuN user nice system idle iowait irq softirq steal ...`. The
/// aggregate `cpu` line is skipped; so is a line with fewer than five numbers or all zeros (a core
/// that has not counted a tick yet). Numbers that do not parse are dropped from the line, which
/// shifts the ones after them (as the old parser did).
pub(super) fn parse_cpu_times(text: &str) -> Vec<CoreTimes> {
    let mut results = Vec::new();
    for line in text.lines() {
        // match per-core lines like "cpu0 ...", skip the aggregate "cpu "
        if !line.starts_with("cpu") {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() || fields[0] == "cpu" {
            continue;
        }
        let Some(core_id_str) = fields[0].strip_prefix("cpu") else {
            continue;
        };
        let Ok(core) = core_id_str.parse::<usize>() else {
            continue;
        };
        if fields.len() < 6 {
            continue;
        }
        let values: Vec<f64> = fields[1..]
            .iter()
            .filter_map(|f| f.parse::<f64>().ok())
            .collect();
        if values.len() < 5 {
            continue;
        }
        let total: f64 = values.iter().sum();
        if total == 0.0 {
            continue;
        }
        let at = |i: usize| values.get(i).copied().unwrap_or(0.0);
        results.push(CoreTimes {
            core,
            user: at(0),
            nice: at(1),
            system: at(2),
            idle: at(3),
            iowait: at(4),
            irq: at(5),
            softirq: at(6),
            steal: at(7),
            total,
        });
    }
    results
}

/// Whole block devices only: not a loop, ram or device-mapper entry and not a partition.
fn is_real_device(name: &str) -> bool {
    // Skip common virtual/partition entries.
    if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("dm-") {
        return false;
    }
    // Skip partitions: sda is a disk, sda1 is a partition. Heuristic, kept as it was: the suffix
    // is cut at byte 3, so `xvda1` and `mmcblk0p1` are kept. (A name shorter than 3 bytes has no
    // suffix; the old code sliced past its end and panicked.)
    if name.starts_with("sd")
        || name.starts_with("vd")
        || name.starts_with("xvd")
        || name.starts_with("hd")
    {
        let suffix = name.get(3..).unwrap_or("");
        if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
            return false; // partition like sda1
        }
    }
    if name.starts_with("nvme") && name.contains('p') {
        // nvme0n1 is a disk, nvme0n1p1 is a partition
        let after_n = name.rfind('n').map(|i| &name[i + 1..]).unwrap_or("");
        if after_n.contains('p') {
            return false;
        }
    }
    true
}

/// `/proc/diskstats`: `major minor name reads merged sectors-read ms writes merged sectors-written ...`.
/// A line with fewer than 11 fields is skipped; a counter that does not parse is 0.
pub(super) fn parse_disk_counters(text: &str) -> Vec<DiskCounters> {
    let mut devices = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 11 {
            continue;
        }
        let device = fields[2];
        if !is_real_device(device) {
            continue;
        }
        devices.push(DiskCounters {
            device: device.to_string(),
            reads_completed: fields[3].parse().unwrap_or(0),
            sectors_read: fields[5].parse().unwrap_or(0),
            writes_completed: fields[7].parse().unwrap_or(0),
            sectors_written: fields[9].parse().unwrap_or(0),
        });
    }
    devices
}

#[cfg(test)]
mod tests;
