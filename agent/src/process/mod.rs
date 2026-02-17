pub mod collector;
pub mod topn;
pub mod docker;

use std::collections::HashMap;
use crate::grpc::proto::{MetricPoint, ProcessGroupKind, ProcessGroupSample};
use sysinfo::System;

pub fn collect_process_groups(sys: &System, topn: usize) -> Vec<ProcessGroupSample> {
    let mut groups: HashMap<String, ProcessGroupSample> = HashMap::new();

    for (_pid, process) in sys.processes() {
        let exe = process.exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| process.name().to_string());

        let group_id = exe.clone();

        let entry = groups.entry(group_id.clone()).or_insert_with(|| {
            ProcessGroupSample {
                group_kind: ProcessGroupKind::Host as i32,
                group_id: group_id.clone(),
                labels: HashMap::from([("exe".to_string(), exe)]),
                metrics: Vec::new(),
                is_watched: false,
            }
        });

        // Aggregate CPU and memory
        let cpu_usage = process.cpu_usage() as f64;
        let rss_mib = process.memory() as f64 / (1024.0 * 1024.0);

        // Simple accumulation - we update the metrics vec at the end
        if let Some(cpu_metric) = entry.metrics.iter_mut().find(|m| m.metric_key == "proc.cpu_pct") {
            cpu_metric.value += cpu_usage;
        } else {
            entry.metrics.push(MetricPoint {
                metric_key: "proc.cpu_pct".to_string(),
                labels: HashMap::new(),
                value: cpu_usage,
            });
        }

        if let Some(rss_metric) = entry.metrics.iter_mut().find(|m| m.metric_key == "proc.rss_mib") {
            rss_metric.value += rss_mib;
        } else {
            entry.metrics.push(MetricPoint {
                metric_key: "proc.rss_mib".to_string(),
                labels: HashMap::new(),
                value: rss_mib,
            });
        }
    }

    // Sort by CPU usage descending and take TOPN
    let mut sorted: Vec<_> = groups.into_values().collect();
    sorted.sort_by(|a, b| {
        let a_cpu = a.metrics.iter().find(|m| m.metric_key == "proc.cpu_pct")
            .map(|m| m.value).unwrap_or(0.0);
        let b_cpu = b.metrics.iter().find(|m| m.metric_key == "proc.cpu_pct")
            .map(|m| m.value).unwrap_or(0.0);
        b_cpu.partial_cmp(&a_cpu).unwrap_or(std::cmp::Ordering::Equal)
    });

    sorted.truncate(topn);
    sorted
}
