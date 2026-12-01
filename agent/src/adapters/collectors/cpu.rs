//! CPU: the average usage, each core's usage and, where the platform has the counters, the iowait
//! (VEZHA-208 S1: the collector of `metrics/cpu.rs`, over the `PlatformProbe`).

use std::collections::HashMap;
use std::sync::Arc;

use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::PlatformProbe;
use crate::wire::{CollectionFeature, MetricPoint};

pub struct CpuCollector {
    probe: Arc<dyn PlatformProbe>,
}

impl CpuCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>) -> Self {
        Self { probe }
    }
}

impl Collector for CpuCollector {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("cpu", Some(CollectionFeature::Cpu as i32))
    }

    /// `cpu.total_pct`, then `cpu.core_pct{core}` per core, then (when the platform has the
    /// counters) `cpu.iowait_pct` (the average of the cores that counted time) and
    /// `cpu.core_iowait_pct{core}`.
    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let mut metrics = Vec::new();

        let usage = self.probe.cpu_usage();
        metrics.push(MetricPoint {
            metric_key: "cpu.total_pct".to_string(),
            labels: HashMap::new(),
            value: usage.total as f64,
        });
        for (i, pct) in usage.cores.iter().enumerate() {
            metrics.push(MetricPoint {
                metric_key: "cpu.core_pct".to_string(),
                labels: HashMap::from([("core".to_string(), i.to_string())]),
                value: *pct as f64,
            });
        }

        // per-core iowait + the average over the cores
        let per_core_iowait: Vec<(usize, f64)> = self
            .probe
            .cpu_times()
            .iter()
            .map(|t| (t.core, (t.iowait / t.total) * 100.0))
            .collect();
        if !per_core_iowait.is_empty() {
            let sum: f64 = per_core_iowait.iter().map(|(_, v)| v).sum();
            let avg = sum / per_core_iowait.len() as f64;
            metrics.push(MetricPoint {
                metric_key: "cpu.iowait_pct".to_string(),
                labels: HashMap::new(),
                value: avg,
            });
            for (core, iowait) in per_core_iowait {
                metrics.push(MetricPoint {
                    metric_key: "cpu.core_iowait_pct".to_string(),
                    labels: HashMap::from([("core".to_string(), core.to_string())]),
                    value: iowait,
                });
            }
        }

        Samples::metrics(metrics)
    }
}
