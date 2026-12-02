//! Disk I/O: reads and writes per second and throughput in KiB/s per block device (VEZHA-208 S1: the
//! collector of `metrics/disk.rs`).
//!
//! The probe gives the cumulative counters; this collector keeps the previous reading and reports
//! the difference (the agent runs it once a second, so a difference is a rate). A device with no
//! previous reading (the first run, a device that just appeared) has no point. On a platform whose
//! probe has no counters (macOS, Windows) the collector reports nothing, as before.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::{DiskCounters, PlatformProbe};
use crate::wire::{CollectionFeature, MetricPoint};

pub struct DiskCollector {
    probe: Arc<dyn PlatformProbe>,
    /// The previous reading, by device.
    previous: Mutex<HashMap<String, DiskCounters>>,
}

impl DiskCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>) -> Self {
        Self {
            probe,
            previous: Mutex::new(HashMap::new()),
        }
    }
}

impl Collector for DiskCollector {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("disk", Some(CollectionFeature::DiskIo as i32))
    }

    /// Per device: `disk.read_iops`, `disk.write_iops`, `disk.read_kib_s`, `disk.write_kib_s`
    /// (`{device}`), in that order.
    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let mut metrics = Vec::new();

        let readings = self.probe.disk_counters();
        // no reading at all (no counters on this platform, or the file could not be read): the
        // previous one is kept, nothing is reported
        if readings.is_empty() {
            return Samples::metrics(metrics);
        }
        let current: HashMap<String, DiskCounters> = readings
            .into_iter()
            .map(|c| (c.device.clone(), c))
            .collect();

        let mut previous = self.previous.lock().unwrap_or_else(|e| e.into_inner());
        for (device, now) in &current {
            let Some(old) = previous.get(device) else {
                continue; // first sample of this device
            };
            // deltas; a counter that wrapped is handled by wrapping_sub
            let d_reads = now.reads_completed.wrapping_sub(old.reads_completed);
            let d_writes = now.writes_completed.wrapping_sub(old.writes_completed);
            let d_sectors_r = now.sectors_read.wrapping_sub(old.sectors_read);
            let d_sectors_w = now.sectors_written.wrapping_sub(old.sectors_written);

            let labels = HashMap::from([("device".to_string(), device.clone())]);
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
            // sectors are 512 bytes: KiB = sectors * 512 / 1024 = sectors / 2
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
        *previous = current;

        Samples::metrics(metrics)
    }
}
