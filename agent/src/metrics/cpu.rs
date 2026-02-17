use std::collections::HashMap;
use sysinfo::{CpuRefreshKind, System};

use crate::grpc::proto::MetricPoint;

thread_local! {
    static SYSTEM: std::cell::RefCell<System> = std::cell::RefCell::new(System::new_all());
}

/// Collect CPU total average, per-core usage, and iowait.
pub fn collect_cpu_metrics() -> Vec<MetricPoint> {
    let mut metrics = Vec::new();

    SYSTEM.with(|sys| {
        let mut sys = sys.borrow_mut();
        sys.refresh_cpu_specifics(CpuRefreshKind::new().with_cpu_usage());

        // CPU total (average across all cores)
        let total_cpu: f32 = sys.cpus().iter().map(|c| c.cpu_usage()).sum::<f32>()
            / sys.cpus().len() as f32;
        metrics.push(MetricPoint {
            metric_key: "cpu.total_pct".to_string(),
            labels: HashMap::new(),
            value: total_cpu as f64,
        });

        // CPU per core
        for (i, cpu) in sys.cpus().iter().enumerate() {
            metrics.push(MetricPoint {
                metric_key: "cpu.core_pct".to_string(),
                labels: HashMap::from([("core".to_string(), i.to_string())]),
                value: cpu.cpu_usage() as f64,
            });
        }
    });

    // CPU iowait
    metrics.push(MetricPoint {
        metric_key: "cpu.iowait_pct".to_string(),
        labels: HashMap::new(),
        value: read_iowait(),
    });

    metrics
}

/// On Linux, parse iowait from /proc/stat.
/// The first "cpu" aggregate line has columns:
///   cpu  user nice system idle iowait irq softirq steal guest guest_nice
/// We compute iowait% = iowait / total * 100.
#[cfg(target_os = "linux")]
fn read_iowait() -> f64 {
    use std::fs;

    let Ok(contents) = fs::read_to_string("/proc/stat") else {
        return 0.0;
    };

    // Find the aggregate "cpu " line (note the trailing space to avoid "cpu0", "cpu1", ...)
    let Some(line) = contents.lines().find(|l| l.starts_with("cpu ")) else {
        return 0.0;
    };

    let fields: Vec<&str> = line.split_whitespace().collect();
    // fields[0] = "cpu", fields[1..] = user nice system idle iowait irq softirq steal ...
    if fields.len() < 6 {
        return 0.0;
    }

    let values: Vec<f64> = fields[1..]
        .iter()
        .filter_map(|f| f.parse::<f64>().ok())
        .collect();

    if values.len() < 5 {
        return 0.0;
    }

    let total: f64 = values.iter().sum();
    if total == 0.0 {
        return 0.0;
    }

    let iowait = values[4]; // index 4 = iowait (0-based after "cpu" token)
    (iowait / total) * 100.0
}

/// On macOS and Windows, iowait is not available; stub to 0.0.
#[cfg(not(target_os = "linux"))]
fn read_iowait() -> f64 {
    0.0
}
