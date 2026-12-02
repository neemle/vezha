//! The block-device columns of `/proc/diskstats` beyond the four the S1 collector uses (VEZHA-208
//! S1b): merged requests, the milliseconds spent reading and writing, the requests in flight, the
//! milliseconds the device was busy and the weighted queue time; and the error count of the driver
//! (`/sys/block/<dev>/device/ioerr_cnt`) where it has one.

use std::path::Path;

use super::text::{parse_u64, read_line};
use crate::ports::platform::DiskDetail;

/// A line is `major minor name` and then the counters, 11 on a kernel before 4.18, 15 from 4.18 (discards)
/// and 17 from 5.5 (flushes). The 11 of the old layout are the ones used here; the columns are the
/// ones named in `Documentation/admin-guide/iostats.rst`. `keep` decides which names are whole disks
/// (the rule of `parse_disk_counters`); a line whose counters do not all parse is dropped, not
/// half-read.
pub(super) fn parse_disk_detail(text: &str, keep: fn(&str) -> bool) -> Vec<DiskDetail> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 14 {
            continue;
        }
        let device = fields[2];
        if !keep(device) {
            continue;
        }
        let col = |i: usize| parse_u64(fields[i]);
        let (
            Some(reads_completed),
            Some(reads_merged),
            Some(sectors_read),
            Some(read_ms),
            Some(writes_completed),
            Some(writes_merged),
            Some(sectors_written),
            Some(write_ms),
            Some(in_flight),
            Some(io_ms),
            Some(weighted_io_ms),
        ) = (
            col(3),
            col(4),
            col(5),
            col(6),
            col(7),
            col(8),
            col(9),
            col(10),
            col(11),
            col(12),
            col(13),
        )
        else {
            continue;
        };
        out.push(DiskDetail {
            device: device.to_string(),
            reads_completed,
            reads_merged,
            sectors_read,
            read_ms,
            writes_completed,
            writes_merged,
            sectors_written,
            write_ms,
            in_flight,
            io_ms,
            weighted_io_ms,
            io_errors: None,
        });
    }
    out
}

/// `ioerr_cnt` is hexadecimal (`0x0`); a device without the file (NVMe, virtio, md, a container's view)
/// has no error count.
pub(super) fn read_io_errors(sys_block: &Path, device: &str) -> Option<u64> {
    // a device name is one path component: nothing else is ever joined to the sysfs root
    if device.is_empty() || device.contains('/') || device == "." || device == ".." {
        return None;
    }
    let text = read_line(&sys_block.join(device).join("device").join("ioerr_cnt"))?;
    let hex = text.trim().trim_start_matches("0x");
    u64::from_str_radix(hex, 16).ok()
}
