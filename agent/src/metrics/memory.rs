use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use sysinfo::System;

use crate::grpc::proto::MetricPoint;

// See cpu.rs for the rationale: process-global Mutex<System> instead
// of `thread_local!` to avoid the Rust 1.80+ Windows abort on
// thread_local destructors that touch the System allocator.
fn memory_system() -> &'static Mutex<System> {
    static SYSTEM: OnceLock<Mutex<System>> = OnceLock::new();
    SYSTEM.get_or_init(|| Mutex::new(System::new()))
}

/// Collect RAM used and total in MiB.
pub fn collect_memory_metrics() -> Vec<MetricPoint> {
    let mut metrics = Vec::new();

    {
        let mut sys = memory_system().lock().unwrap_or_else(|e| e.into_inner());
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
    }

    metrics
}
