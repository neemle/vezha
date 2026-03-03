use std::collections::HashMap;
use sysinfo::Disks;

use crate::grpc::proto::MetricPoint;

thread_local! {
    static DISKS: std::cell::RefCell<Disks> = std::cell::RefCell::new(Disks::new_with_refreshed_list());
}

/// Collect per-mount-point filesystem free and total space in MiB.
pub fn collect_filesystem_metrics() -> Vec<MetricPoint> {
    let mut metrics = Vec::new();

    DISKS.with(|disks| {
        let mut disks = disks.borrow_mut();
        disks.refresh();
        for disk in disks.iter() {
            let mount = disk.mount_point().to_string_lossy().to_string();
            let total_mib = disk.total_space() as f64 / (1024.0 * 1024.0);
            let free_mib = disk.available_space() as f64 / (1024.0 * 1024.0);
            let free_pct = if total_mib > 0.0 { (free_mib / total_mib) * 100.0 } else { 0.0 };

            metrics.push(MetricPoint {
                metric_key: "fs.total_mib".to_string(),
                labels: HashMap::from([("mount".to_string(), mount.clone())]),
                value: total_mib,
            });
            metrics.push(MetricPoint {
                metric_key: "fs.free_mib".to_string(),
                labels: HashMap::from([("mount".to_string(), mount.clone())]),
                value: free_mib,
            });
            metrics.push(MetricPoint {
                metric_key: "fs.free_pct".to_string(),
                labels: HashMap::from([("mount".to_string(), mount)]),
                value: free_pct,
            });
        }
    });

    metrics
}
