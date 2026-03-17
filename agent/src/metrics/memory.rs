use std::collections::HashMap;
use sysinfo::System;

use crate::grpc::proto::MetricPoint;

thread_local! {
    // Use System::new() — we only need memory data, not a full process snapshot.
    static SYSTEM: std::cell::RefCell<System> = std::cell::RefCell::new(System::new());
}

/// Collect RAM used and total in MiB.
pub fn collect_memory_metrics() -> Vec<MetricPoint> {
    let mut metrics = Vec::new();

    SYSTEM.with(|sys| {
        let mut sys = sys.borrow_mut();
        sys.refresh_memory();

        let used_mib = sys.used_memory() as f64 / (1024.0 * 1024.0);
        let total_mib = sys.total_memory() as f64 / (1024.0 * 1024.0);
        let free_mib = total_mib - used_mib;
        let free_pct = if total_mib > 0.0 { (free_mib / total_mib) * 100.0 } else { 0.0 };

        metrics.push(MetricPoint {
            metric_key: "mem.ram_used_mib".to_string(),
            labels: HashMap::new(),
            value: used_mib,
        });
        metrics.push(MetricPoint {
            metric_key: "mem.ram_total_mib".to_string(),
            labels: HashMap::new(),
            value: total_mib,
        });
        metrics.push(MetricPoint {
            metric_key: "mem.free_mib".to_string(),
            labels: HashMap::new(),
            value: free_mib,
        });
        metrics.push(MetricPoint {
            metric_key: "mem.free_pct".to_string(),
            labels: HashMap::new(),
            value: free_pct,
        });
    });

    metrics
}
