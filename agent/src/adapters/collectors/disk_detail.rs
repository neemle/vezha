//! Disk utilisation, latency and queue per block device (VEZHA-208 S1b), from the columns of
//! `/proc/diskstats` (iostat's `%util`, `await`, `aqu-sz`). The four series of the `disk` collector of S1
//! (iops and KiB/s) are unchanged.
//!
//! The arithmetic is iostat's, over the time measured between two runs:
//!
//! * `disk.util_pct` = milliseconds the device had a request in flight / milliseconds elapsed;
//! * `disk.await_ms` = milliseconds spent on the requests that completed / requests that completed
//!   (0 when none completed), and the same for reads and writes alone;
//! * `disk.avg_queue` = weighted milliseconds in the queue / milliseconds elapsed.
//!
//! A counter that went backwards (the device was reset or re-added) drops the device from that run
//! (nothing is emitted from a difference that is not a number of events). At most [`MAX_DEVICES`]
//! devices, in name order.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::rate::{capped, growth, per_second, percent, Points, Previous};
use super::spec::fast;
use crate::ports::clock::Clock;
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::{DiskDetail, PlatformProbe};
use crate::wire::CollectionFeature;

/// The devices one run reports.
pub const MAX_DEVICES: usize = 32;

/// Nine series per device: 288 at the cap.
const SERIES_BUDGET: usize = 320;

pub struct DiskDetailCollector {
    probe: Arc<dyn PlatformProbe>,
    clock: Arc<dyn Clock>,
    previous: Previous<HashMap<String, DiskDetail>>,
    warned: AtomicBool,
}

impl DiskDetailCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>, clock: Arc<dyn Clock>) -> Self {
        Self {
            probe,
            clock,
            previous: Previous::new(),
            warned: AtomicBool::new(false),
        }
    }
}

/// The mean time of a request in milliseconds: the time the completed requests took over their number.
fn mean_ms(time_ms: u64, requests: u64) -> f64 {
    if requests == 0 {
        0.0
    } else {
        time_ms as f64 / requests as f64
    }
}

impl Collector for DiskDetailCollector {
    fn describe(&self) -> CollectorSpec {
        fast("disk_detail", CollectionFeature::DiskIo, SERIES_BUDGET)
    }

    /// Per device, in name order: `disk.util_pct`, `disk.await_ms`, `disk.read_await_ms`,
    /// `disk.write_await_ms`, `disk.avg_queue`, `disk.inflight`, `disk.read_merged_s`,
    /// `disk.write_merged_s` and, where the driver counts errors, `disk.io_errors_s` (`{device}`).
    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let current: HashMap<String, DiskDetail> = self
            .probe
            .disk_detail()
            .into_iter()
            .map(|d| (d.device.clone(), d))
            .collect();
        // an empty reading (no counters on this platform, the file unreadable) neither reports nor
        // forgets the baseline
        if current.is_empty() {
            return Samples::default();
        }
        let Some((seconds, before)) = self.previous.exchange(self.clock.now(), current.clone())
        else {
            return Samples::default();
        };

        let (shown, left_out) = capped(current.into_values().collect(), MAX_DEVICES, |d| &d.device);
        if left_out > 0 && !self.warned.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                left_out,
                cap = MAX_DEVICES,
                "disk_detail: more devices than the cap, the first by name are reported"
            );
        }
        let elapsed_ms = seconds * 1000.0;
        let mut out = Points::new();
        for now in shown {
            let Some(old) = before.get(&now.device) else {
                continue;
            };
            let (
                Some(reads),
                Some(writes),
                Some(read_ms),
                Some(write_ms),
                Some(busy_ms),
                Some(weighted_ms),
                Some(read_merged),
                Some(write_merged),
            ) = (
                growth(old.reads_completed, now.reads_completed),
                growth(old.writes_completed, now.writes_completed),
                growth(old.read_ms, now.read_ms),
                growth(old.write_ms, now.write_ms),
                growth(old.io_ms, now.io_ms),
                growth(old.weighted_io_ms, now.weighted_io_ms),
                growth(old.reads_merged, now.reads_merged),
                growth(old.writes_merged, now.writes_merged),
            )
            else {
                continue;
            };
            let labels = [("device", now.device.as_str())];
            out.labelled(
                "disk.util_pct",
                &labels,
                percent(busy_ms as f64, elapsed_ms),
            );
            out.labelled(
                "disk.await_ms",
                &labels,
                mean_ms(
                    read_ms.saturating_add(write_ms),
                    reads.saturating_add(writes),
                ),
            );
            out.labelled("disk.read_await_ms", &labels, mean_ms(read_ms, reads));
            out.labelled("disk.write_await_ms", &labels, mean_ms(write_ms, writes));
            out.labelled("disk.avg_queue", &labels, weighted_ms as f64 / elapsed_ms);
            out.labelled("disk.inflight", &labels, now.in_flight as f64);
            out.labelled(
                "disk.read_merged_s",
                &labels,
                per_second(read_merged, seconds),
            );
            out.labelled(
                "disk.write_merged_s",
                &labels,
                per_second(write_merged, seconds),
            );
            if let Some(errors) = old
                .io_errors
                .zip(now.io_errors)
                .and_then(|(b, n)| growth(b, n))
            {
                out.labelled("disk.io_errors_s", &labels, per_second(errors, seconds));
            }
        }
        Samples::metrics(out.into_vec())
    }
}
