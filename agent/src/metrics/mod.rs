pub mod cpu;
pub mod memory;
pub mod network;
pub mod disk;
pub mod filesystem;

use crate::grpc::proto::TelemetrySample;

/// Collect a complete telemetry sample by calling every sub-collector and
/// merging the resulting `MetricPoint` vectors into one `TelemetrySample`.
pub fn collect_telemetry_sample(
    server_id: &str,
    session_id: &str,
    seq: u64,
) -> TelemetrySample {
    let mut metrics = Vec::new();

    metrics.extend(cpu::collect_cpu_metrics());
    metrics.extend(memory::collect_memory_metrics());
    metrics.extend(network::collect_network_metrics());
    metrics.extend(disk::collect_disk_metrics());
    metrics.extend(filesystem::collect_filesystem_metrics());

    TelemetrySample {
        server_id: server_id.to_string(),
        session_id: session_id.to_string(),
        seq,
        timestamp: Some(prost_types::Timestamp::from(std::time::SystemTime::now())),
        metrics,
        process_groups: Vec::new(),
    }
}
