use crate::grpc::proto::MetricPoint;

/// Collect per-device disk IOPS (reads/s, writes/s) and throughput (read KiB/s, write KiB/s).
///
/// On Linux these are derived from `/proc/diskstats`. On macOS and Windows the values are
/// stubbed to 0.0 because the kernel interfaces differ significantly.
pub fn collect_disk_metrics() -> Vec<MetricPoint> {
    read_disk_metrics()
}

// ---------------------------------------------------------------------------
// Linux implementation: parse /proc/diskstats
// ---------------------------------------------------------------------------
//
// /proc/diskstats columns (see Documentation/admin-guide/iostats.rst):
//   1  major
//   2  minor
//   3  device name
//   4  reads completed
//   5  reads merged
//   6  sectors read
//   7  time reading (ms)
//   8  writes completed
//   9  writes merged
//  10  sectors written
//  11  time writing (ms)
//  12  I/Os currently in progress
//  13  time doing I/Os (ms)
//  14  weighted time doing I/Os (ms)
//  (optional fields 15-18 for discards/flush in newer kernels)
//
// We snapshot the counters and compute deltas against the previous snapshot
// to produce per-second rates (the agent is called at 1 Hz).
// Sector size for /proc/diskstats is always 512 bytes.

#[cfg(target_os = "linux")]
mod linux {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::fs;

    use crate::grpc::proto::MetricPoint;

    #[derive(Clone, Default)]
    struct DiskSnapshot {
        reads_completed: u64,
        writes_completed: u64,
        sectors_read: u64,
        sectors_written: u64,
    }

    thread_local! {
        static PREV_SNAPSHOT: RefCell<HashMap<String, DiskSnapshot>> =
            RefCell::new(HashMap::new());
    }

    /// Returns true for real block devices we want to report (skip partitions, loop, dm, ram).
    fn is_real_device(name: &str) -> bool {
        // Skip common virtual/partition entries.
        if name.starts_with("loop")
            || name.starts_with("ram")
            || name.starts_with("dm-")
        {
            return false;
        }
        // Skip partitions: e.g. sda1, nvme0n1p1 (has digit then 'p' then digit at end).
        // Simple heuristic: if the last char is a digit AND the device base ends with a digit
        // before a 'p' separator, or for sd* devices ending with digit, skip.
        // We keep whole-disk devices: sda, nvme0n1, vda, xvda, etc.
        if name.starts_with("sd") || name.starts_with("vd") || name.starts_with("xvd") || name.starts_with("hd") {
            // sd-style: sda is disk, sda1 is partition
            let suffix = &name[3..]; // everything after "sda" / "vda" / etc.
            if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
                return false; // partition like sda1
            }
        }
        if name.starts_with("nvme") {
            // nvme0n1 is a disk, nvme0n1p1 is a partition
            if name.contains('p') {
                let after_n = name.rfind('n').map(|i| &name[i + 1..]).unwrap_or("");
                if after_n.contains('p') {
                    return false; // partition like nvme0n1p1
                }
            }
        }
        true
    }

    pub(super) fn read_disk_metrics_linux() -> Vec<MetricPoint> {
        let mut metrics = Vec::new();

        let Ok(contents) = fs::read_to_string("/proc/diskstats") else {
            return metrics;
        };

        let mut current: HashMap<String, DiskSnapshot> = HashMap::new();

        for line in contents.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 11 {
                continue;
            }

            let device = fields[2].to_string();
            if !is_real_device(&device) {
                continue;
            }

            let reads_completed: u64 = fields[3].parse().unwrap_or(0);
            let sectors_read: u64 = fields[5].parse().unwrap_or(0);
            let writes_completed: u64 = fields[7].parse().unwrap_or(0);
            let sectors_written: u64 = fields[9].parse().unwrap_or(0);

            current.insert(
                device.clone(),
                DiskSnapshot {
                    reads_completed,
                    writes_completed,
                    sectors_read,
                    sectors_written,
                },
            );
        }

        PREV_SNAPSHOT.with(|prev_cell| {
            let mut prev = prev_cell.borrow_mut();

            for (device, snap) in &current {
                if let Some(old) = prev.get(device) {
                    // Compute deltas (handle counter wraps gracefully via wrapping_sub)
                    let d_reads = snap.reads_completed.wrapping_sub(old.reads_completed);
                    let d_writes = snap.writes_completed.wrapping_sub(old.writes_completed);
                    let d_sectors_r = snap.sectors_read.wrapping_sub(old.sectors_read);
                    let d_sectors_w = snap.sectors_written.wrapping_sub(old.sectors_written);

                    let labels =
                        HashMap::from([("device".to_string(), device.clone())]);

                    // IOPS
                    metrics.push(MetricPoint {
                        metric_key: "disk.read_iops".to_string(),
                        labels: labels.clone(),
                        value: d_reads as f64,
                    });
                    metrics.push(MetricPoint {
                        metric_key: "disk.write_iops".to_string(),
                        labels: labels.clone(),
                        value: d_writes as f64,
                    });

                    // Throughput: sectors are 512 bytes, convert to KiB/s.
                    // KiB = sectors * 512 / 1024 = sectors / 2
                    metrics.push(MetricPoint {
                        metric_key: "disk.read_kib_s".to_string(),
                        labels: labels.clone(),
                        value: d_sectors_r as f64 / 2.0,
                    });
                    metrics.push(MetricPoint {
                        metric_key: "disk.write_kib_s".to_string(),
                        labels,
                        value: d_sectors_w as f64 / 2.0,
                    });
                }
                // If no previous snapshot exists for this device, skip (first sample).
            }

            // Store current as the new previous.
            *prev = current;
        });

        metrics
    }

    /// Characterization (VEZHA-208 S1): which `/proc/diskstats` names count as a device. The
    /// quirks are the old behaviour and stay (an `xvd` and an `mmcblk` partition are kept).
    #[cfg(test)]
    mod tests {
        use super::is_real_device;

        #[test]
        fn the_device_filter_keeps_whole_disks_and_drops_virtual_ones_and_partitions() {
            for kept in [
                "sda", "sdb", "vda", "xvda", "hda", "nvme0n1", "nvme1n2", "mmcblk0",
            ] {
                assert!(is_real_device(kept), "{kept} is a device");
            }
            for dropped in [
                "loop0",
                "loop12",
                "ram0",
                "dm-0",
                "dm-12",
                "sda1",
                "sdb12",
                "vda1",
                "hda3",
                "nvme0n1p1",
                "nvme0n1p12",
            ] {
                assert!(!is_real_device(dropped), "{dropped} is not a device");
            }
            // quirks of the heuristic, kept as they are: the partition suffix is cut at byte 3
            assert!(is_real_device("xvda1"));
            assert!(is_real_device("mmcblk0p1"));
        }
    }
}

#[cfg(target_os = "linux")]
fn read_disk_metrics() -> Vec<MetricPoint> {
    linux::read_disk_metrics_linux()
}

/// macOS / Windows stub: disk IOPS and throughput are not collected.
#[cfg(not(target_os = "linux"))]
fn read_disk_metrics() -> Vec<MetricPoint> {
    Vec::new()
}
