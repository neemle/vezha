use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use sysinfo::{CpuRefreshKind, System};

use crate::grpc::proto::MetricPoint;

// Process-global persistent System (was thread_local before v1.11.24).
//
// Why this changed: Rust 1.80 tightened the System allocator on Windows
// to abort if any `thread_local!` value's Drop touches the allocator —
// and `sysinfo::System`'s internal cleanup does. The agent crashed on
// startup with "fatal runtime error: the System allocator may not use
// TLS with destructors". Moving the System to a static under a Mutex
// drops the destructor onto the main thread / process exit, where the
// allocator is still healthy.
//
// Trade-off: serialised access across all callers. Fine here — this
// collector runs once per second and the lock is held only for the
// refresh call (a few microseconds).
fn cpu_system() -> &'static Mutex<System> {
    static SYSTEM: OnceLock<Mutex<System>> = OnceLock::new();
    SYSTEM.get_or_init(|| Mutex::new(System::new()))
}

/// Collect CPU total average, per-core usage, and per-core iowait.
pub fn collect_cpu_metrics() -> Vec<MetricPoint> {
    let mut metrics = Vec::new();

    {
        let mut sys = cpu_system().lock().unwrap_or_else(|e| e.into_inner());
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
    }

    // CPU per-core iowait + aggregated average
    let per_core_iowait = read_per_core_iowait();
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

    metrics
}

/// On Linux, parse per-core iowait from /proc/stat.
/// Per-core lines have the format: cpuN user nice system idle iowait irq softirq steal ...
/// We compute iowait% = iowait / total * 100 for each core.
#[cfg(target_os = "linux")]
fn read_per_core_iowait() -> Vec<(usize, f64)> {
    use std::fs;

    let Ok(contents) = fs::read_to_string("/proc/stat") else {
        return Vec::new();
    };

    let mut results = Vec::new();
    for line in contents.lines() {
        // Match per-core lines like "cpu0 ...", "cpu1 ...", skip aggregate "cpu "
        if !line.starts_with("cpu") {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() || fields[0] == "cpu" {
            continue;
        }
        let Some(core_id_str) = fields[0].strip_prefix("cpu") else {
            continue;
        };
        let Ok(core_id) = core_id_str.parse::<usize>() else {
            continue;
        };
        if fields.len() < 6 {
            continue;
        }
        let values: Vec<f64> = fields[1..]
            .iter()
            .filter_map(|f| f.parse::<f64>().ok())
            .collect();
        if values.len() < 5 {
            continue;
        }
        let total: f64 = values.iter().sum();
        if total == 0.0 {
            continue;
        }
        let iowait = values[4];
        results.push((core_id, (iowait / total) * 100.0));
    }

    results
}

/// On macOS and Windows, per-core iowait is not available; return empty.
#[cfg(not(target_os = "linux"))]
fn read_per_core_iowait() -> Vec<(usize, f64)> {
    Vec::new()
}
