pub mod cpu;
pub mod memory;
pub mod network;
pub mod disk;
pub mod filesystem;
pub mod ssl;

use std::time::Duration;
use crate::grpc::proto::{
    ContainerInfo, ProcessEntry, ProcessGroupSample, ProcessWatch, ServiceInfo, TelemetrySample,
};
use crate::process;
use sysinfo::System;
use std::sync::Mutex;

/// Cached host process groups, updated by background OS thread.
static HOST_PROCESS_CACHE: Mutex<Vec<ProcessGroupSample>> = Mutex::new(Vec::new());

/// Cached Docker container groups, updated by background async task.
static DOCKER_PROCESS_CACHE: Mutex<Vec<ProcessGroupSample>> = Mutex::new(Vec::new());

/// Cached individual process entries, updated by background OS thread.
static HOST_PROCESS_ENTRY_CACHE: Mutex<Vec<ProcessEntry>> = Mutex::new(Vec::new());

/// Cached rich container info, updated by background async task.
static CONTAINER_INFO_CACHE: Mutex<Vec<ContainerInfo>> = Mutex::new(Vec::new());

/// Cached service info (systemd/launchd), updated by background OS thread.
static SERVICE_INFO_CACHE: Mutex<Vec<ServiceInfo>> = Mutex::new(Vec::new());

/// Start background collectors for process groups. Call once.
/// Host processes refresh on a dedicated OS thread (~2 s cycle).
/// Docker containers refresh via async task (~2 s, 800 ms timeout).
pub fn start_process_collectors() {
    std::thread::spawn(|| {
        let mut sys = System::new_all();
        let users = sysinfo::Users::new_with_refreshed_list();
        let refresh_secs = 2.0_f64;
        let max_entries = 500_usize;
        loop {
            sys.refresh_all();
            let groups = process::collect_all_process_groups(&sys);
            if let Ok(mut cache) = HOST_PROCESS_CACHE.lock() {
                *cache = groups;
            }
            let entries = process::collect_all_process_entries(
                &sys, max_entries, &users, refresh_secs,
            );
            if let Ok(mut cache) = HOST_PROCESS_ENTRY_CACHE.lock() {
                *cache = entries;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });

    tokio::spawn(async {
        loop {
            let groups = match tokio::time::timeout(
                Duration::from_millis(5000),
                process::docker::collect_docker_groups(),
            )
            .await
            {
                Ok(g) => g,
                Err(_) => {
                    tracing::debug!("Docker collection timed out");
                    Vec::new()
                }
            };
            if let Ok(mut cache) = DOCKER_PROCESS_CACHE.lock() {
                *cache = groups;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    tokio::spawn(async {
        loop {
            let infos = match tokio::time::timeout(
                Duration::from_millis(5000),
                process::docker::collect_container_infos(),
            )
            .await
            {
                Ok(i) => i,
                Err(_) => {
                    tracing::debug!("Container info collection timed out");
                    Vec::new()
                }
            };
            if let Ok(mut cache) = CONTAINER_INFO_CACHE.lock() {
                *cache = infos;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    // Service info collector (systemd on Linux, launchd on macOS)
    std::thread::spawn(|| {
        loop {
            let services = process::services::collect_services();
            if let Ok(mut cache) = SERVICE_INFO_CACHE.lock() {
                *cache = services;
            }
            std::thread::sleep(Duration::from_secs(10));
        }
    });
}

/// Collect a complete telemetry sample. Fast metrics are collected
/// synchronously (<10 ms). Process groups use cached background data.
pub fn collect_telemetry_sample(
    server_id: &str,
    session_id: &str,
    seq: u64,
    topn: usize,
    watches: &[ProcessWatch],
    process_entry_limit: usize,
    favorite_cmdlines: &[String],
) -> TelemetrySample {
    let mut metrics = Vec::new();

    metrics.extend(cpu::collect_cpu_metrics());
    metrics.extend(memory::collect_memory_metrics());
    metrics.extend(network::collect_network_metrics());
    metrics.extend(disk::collect_disk_metrics());
    metrics.extend(filesystem::collect_filesystem_metrics());
    metrics.extend(ssl::collect_ssl_metrics());

    let host_groups = HOST_PROCESS_CACHE
        .lock()
        .map(|c| c.clone())
        .unwrap_or_default();
    let docker_groups = DOCKER_PROCESS_CACHE
        .lock()
        .map(|c| c.clone())
        .unwrap_or_default();

    let mut process_groups =
        process::apply_topn_and_watches(host_groups, topn, watches);
    let docker_final =
        process::apply_topn_and_watches(docker_groups, topn, watches);
    process_groups.extend(docker_final);

    // Ensure favorite cmdline groups are always included
    if !favorite_cmdlines.is_empty() {
        append_favorite_groups(
            &mut process_groups, favorite_cmdlines,
        );
    }

    let process_entries = read_process_entries(process_entry_limit);
    let containers = read_container_infos();
    let services = read_service_infos();

    TelemetrySample {
        server_id: server_id.to_string(),
        session_id: session_id.to_string(),
        seq,
        timestamp: Some(prost_types::Timestamp::from(
            std::time::SystemTime::now(),
        )),
        metrics,
        process_groups,
        process_entries,
        services,
        containers,
    }
}

/// Ensure process groups matching favorite cmdline patterns are present.
/// Re-reads the full cache and appends groups whose exe/cmdline match.
fn append_favorite_groups(
    result: &mut Vec<ProcessGroupSample>,
    favorites: &[String],
) {
    let existing_ids: std::collections::HashSet<String> = result
        .iter()
        .map(|g| g.group_id.clone())
        .collect();

    let all_groups = HOST_PROCESS_CACHE
        .lock()
        .map(|c| c.clone())
        .unwrap_or_default();

    for group in all_groups {
        if existing_ids.contains(&group.group_id) {
            continue;
        }
        let exe = group.labels.get("exe").map(|s| s.as_str())
            .unwrap_or("");
        let matches = favorites.iter().any(|pat| {
            exe.contains(pat.as_str()) || group.group_id.contains(pat.as_str())
        });
        if matches {
            let mut fav = group;
            fav.is_watched = true;
            result.push(fav);
        }
    }
}

fn read_process_entries(limit: usize) -> Vec<ProcessEntry> {
    if limit == 0 {
        return Vec::new();
    }
    let mut entries = HOST_PROCESS_ENTRY_CACHE
        .lock()
        .map(|c| c.clone())
        .unwrap_or_default();
    entries.truncate(limit);
    entries
}

fn read_container_infos() -> Vec<ContainerInfo> {
    CONTAINER_INFO_CACHE
        .lock()
        .map(|c| c.clone())
        .unwrap_or_default()
}

fn read_service_infos() -> Vec<ServiceInfo> {
    SERVICE_INFO_CACHE
        .lock()
        .map(|c| c.clone())
        .unwrap_or_default()
}
