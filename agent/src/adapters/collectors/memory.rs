//! Memory: RAM used, total and free in MiB and the free percent (VEZHA-208 S1: the collector of
//! `metrics/memory.rs`, over the `PlatformProbe`).

use std::collections::HashMap;
use std::sync::Arc;

use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::PlatformProbe;
use crate::wire::{CollectionFeature, MetricPoint};

pub struct MemoryCollector {
    probe: Arc<dyn PlatformProbe>,
}

impl MemoryCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>) -> Self {
        Self { probe }
    }
}

impl Collector for MemoryCollector {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("memory", Some(CollectionFeature::Memory as i32))
    }

    /// `mem.ram_used_mib`, `mem.ram_total_mib`, `mem.free_mib`, `mem.free_pct`, in that order.
    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let memory = self.probe.memory();
        let used_mib = memory.used_bytes as f64 / (1024.0 * 1024.0);
        let total_mib = memory.total_bytes as f64 / (1024.0 * 1024.0);
        let free_mib = total_mib - used_mib;
        let free_pct = if total_mib > 0.0 {
            (free_mib / total_mib) * 100.0
        } else {
            0.0
        };
        let point = |key: &str, value: f64| MetricPoint {
            metric_key: key.to_string(),
            labels: HashMap::new(),
            value,
        };
        Samples::metrics(vec![
            point("mem.ram_used_mib", used_mib),
            point("mem.ram_total_mib", total_mib),
            point("mem.free_mib", free_mib),
            point("mem.free_pct", free_pct),
        ])
    }
}
