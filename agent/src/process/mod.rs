pub mod container_sweep;
#[cfg(test)]
mod container_sweep_econt3_qa_tests;
#[cfg(test)]
mod container_sweep_econt3_tests;
#[cfg(test)]
mod container_sweep_econt4_qa_tests;
#[cfg(test)]
mod container_sweep_econt4_tests;
#[cfg(all(test, windows))]
mod container_sweep_qa2_pipe_tests;
#[cfg(all(test, unix))]
#[path = "container_sweep_qa2_sock_tests.rs"]
mod container_sweep_qa2_socket_tests;
#[cfg(test)]
mod container_sweep_qa2_tests;
#[cfg(all(test, windows))]
mod container_sweep_qa_pipe_tests;
#[cfg(all(test, unix))]
mod container_sweep_qa_socket_tests;
#[cfg(test)]
mod container_sweep_qa_tests;
#[cfg(all(test, unix))]
mod container_sweep_socket_tests;
#[cfg(test)]
mod container_sweep_tests;
pub mod docker;
#[cfg(test)]
mod docker_econt3_body_tests;
#[cfg(all(test, unix))]
mod docker_econt3_qa_socket_tests;
#[cfg(all(test, unix))]
mod docker_econt3_socket_tests;
#[cfg(test)]
mod docker_econt4_body_tests;
#[cfg(test)]
mod docker_econt4_qa_body_tests;
#[cfg(all(test, unix))]
mod docker_econt4_qa_socket_tests;
#[cfg(all(test, unix))]
mod docker_econt4_socket_tests;
#[cfg(test)]
mod docker_econt5_body_tests;
#[cfg(test)]
mod docker_econt7_tests;
#[cfg(test)]
mod docker_econt8_tests;
#[cfg(test)]
mod docker_econt9_tests;
#[cfg(test)]
mod docker_econt9_qa_tests;
pub mod docker_input;
#[cfg(all(test, unix))]
mod docker_logs_cap_tests;
#[cfg(all(test, unix))]
mod docker_tests;
pub mod services;

use std::collections::{HashMap, HashSet};
use crate::grpc::proto::{
    MetricPoint, ProcessEntry, ProcessGroupKind, ProcessGroupSample,
    ProcessWatch,
};
use sysinfo::System;

/// Parsed cgroup info for a single process, extracted from one read
/// of /proc/<pid>/cgroup. Avoids repeated filesystem reads.
#[cfg(target_os = "linux")]
struct CgroupInfo {
    is_container: bool,
    systemd_unit: String,
}

/// Read /proc/<pid>/cgroup once and extract both the container status
/// and systemd unit name. This replaces the separate is_docker_process()
/// and detect_systemd_unit() calls that each read the same file.
#[cfg(target_os = "linux")]
fn read_cgroup_info(pid: u32) -> CgroupInfo {
    let path = format!("/proc/{}/cgroup", pid);
    let Ok(content) = std::fs::read_to_string(&path) else {
        return CgroupInfo {
            is_container: false,
            systemd_unit: String::new(),
        };
    };

    let mut is_container = false;
    let mut systemd_unit = String::new();

    for line in content.lines() {
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.len() < 3 {
            continue;
        }
        let cgroup_path = parts[2];

        // Check for container markers
        if !is_container
            && (cgroup_path.contains("/docker/")
                || cgroup_path.contains("/containerd/")
                || cgroup_path.contains("/podman/"))
        {
            is_container = true;
        }

        // Extract systemd unit name
        if systemd_unit.is_empty() {
            for segment in cgroup_path.rsplit('/') {
                if segment.ends_with(".service") {
                    systemd_unit = segment.to_string();
                    break;
                }
            }
        }
    }

    CgroupInfo {
        is_container,
        systemd_unit,
    }
}

/// Build a set of container PIDs and a map of systemd units for all
/// processes in one pass. Each /proc/<pid>/cgroup is read exactly once.
#[cfg(target_os = "linux")]
pub fn build_process_metadata(
    sys: &System,
) -> (HashSet<u32>, HashMap<u32, String>) {
    let mut container_pids = HashSet::new();
    let mut systemd_units = HashMap::new();

    for pid in sys.processes().keys() {
        let pid_u32 = pid.as_u32();
        let info = read_cgroup_info(pid_u32);
        if info.is_container {
            container_pids.insert(pid_u32);
        }
        if !info.systemd_unit.is_empty() {
            systemd_units.insert(pid_u32, info.systemd_unit);
        }
    }

    (container_pids, systemd_units)
}

#[cfg(not(target_os = "linux"))]
pub fn build_process_metadata(
    _sys: &System,
) -> (HashSet<u32>, HashMap<u32, String>) {
    (HashSet::new(), HashMap::new())
}

/// Collect all host process groups without TOPN truncation.
/// Returns the full aggregated list so watches can be applied externally.
/// On Linux, filters out containerized processes (Docker/Podman).
/// Collect all host process groups and a per-PID iowait cache.
/// The iowait cache is returned so `collect_all_process_entries` can
/// reuse it without re-reading /proc/<pid>/stat for every process.
pub fn collect_all_process_groups(
    sys: &System,
    container_pids: &HashSet<u32>,
    systemd_units: &HashMap<u32, String>,
) -> (Vec<ProcessGroupSample>, HashMap<u32, u64>) {
    let mut groups: HashMap<String, ProcessGroupSample> = HashMap::new();
    let mut iowait_cache: HashMap<u32, u64> = HashMap::new();

    for (pid, process) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if container_pids.contains(&pid_u32) {
            continue;
        }
        let exe = process.exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| process.name().to_string());

        let group_id = exe.clone();

        let entry = groups.entry(group_id.clone()).or_insert_with(|| {
            let mut labels = HashMap::from([("exe".to_string(), exe)]);
            if let Some(unit) = systemd_units.get(&pid_u32) {
                labels.insert("systemd_unit".to_string(), unit.clone());
            }
            ProcessGroupSample {
                group_kind: ProcessGroupKind::Host as i32,
                group_id: group_id.clone(),
                labels,
                metrics: Vec::new(),
                is_watched: false,
            }
        });

        let cpu_usage = process.cpu_usage() as f64;
        let rss_mib = process.memory() as f64 / (1024.0 * 1024.0);
        let iowait_val = read_process_iowait_ticks(pid_u32).unwrap_or(0);
        iowait_cache.insert(pid_u32, iowait_val);

        aggregate_metric(entry, "proc.cpu_pct", cpu_usage);
        aggregate_metric(entry, "proc.rss_mib", rss_mib);
        aggregate_metric(entry, "proc.iowait_ticks", iowait_val as f64);
    }

    // Add disk I/O stub metrics (sysinfo lacks per-process I/O
    // on most platforms; Linux /proc/<pid>/io is out of scope).
    for entry in groups.values_mut() {
        ensure_metric_exists(entry, "proc.read_kib_s");
        ensure_metric_exists(entry, "proc.write_kib_s");
    }

    (groups.into_values().collect(), iowait_cache)
}

/// Sort groups by CPU descending, truncate to `topn`, then append
/// any watched groups that were not already included. Marks matching
/// groups with `is_watched = true`. Expired watches are skipped.
pub fn apply_topn_and_watches(
    mut all_groups: Vec<ProcessGroupSample>,
    topn: usize,
    watches: &[ProcessWatch],
) -> Vec<ProcessGroupSample> {
    all_groups.sort_by(|a, b| {
        let a_cpu = cpu_of(a);
        let b_cpu = cpu_of(b);
        b_cpu.partial_cmp(&a_cpu).unwrap_or(std::cmp::Ordering::Equal)
    });

    let active_watches = filter_active_watches(watches);

    // Take TOPN
    let mut result: Vec<ProcessGroupSample> = all_groups
        .iter()
        .take(topn)
        .cloned()
        .collect();

    // Mark groups already in TOPN that match a watch
    for group in &mut result {
        if matches_any_watch(group, &active_watches) {
            group.is_watched = true;
        }
    }

    // Collect group_ids already in the result set
    let existing_ids: std::collections::HashSet<String> = result
        .iter()
        .map(|g| g.group_id.clone())
        .collect();

    // Add watched groups not in TOPN
    for group in &all_groups {
        if existing_ids.contains(&group.group_id) {
            continue;
        }
        if matches_any_watch(group, &active_watches) {
            let mut watched = group.clone();
            watched.is_watched = true;
            result.push(watched);
        }
    }

    result
}

fn cpu_of(group: &ProcessGroupSample) -> f64 {
    group.metrics.iter()
        .find(|m| m.metric_key == "proc.cpu_pct")
        .map(|m| m.value)
        .unwrap_or(0.0)
}

fn filter_active_watches(watches: &[ProcessWatch]) -> Vec<&ProcessWatch> {
    let now = std::time::SystemTime::now();
    watches.iter().filter(|w| {
        match &w.expires_at {
            Some(ts) => {
                let expiry = std::time::UNIX_EPOCH
                    + std::time::Duration::new(ts.seconds as u64, ts.nanos as u32);
                expiry > now
            }
            None => true,
        }
    }).collect()
}

fn matches_any_watch(
    group: &ProcessGroupSample,
    watches: &[&ProcessWatch],
) -> bool {
    watches.iter().any(|w| {
        w.group_kind == group.group_kind && w.group_id == group.group_id
    })
}

fn aggregate_metric(entry: &mut ProcessGroupSample, key: &str, val: f64) {
    if let Some(m) = entry.metrics.iter_mut().find(|m| m.metric_key == key) {
        m.value += val;
    } else {
        entry.metrics.push(MetricPoint {
            metric_key: key.to_string(),
            labels: HashMap::new(),
            value: val,
        });
    }
}

fn ensure_metric_exists(entry: &mut ProcessGroupSample, key: &str) {
    if !entry.metrics.iter().any(|m| m.metric_key == key) {
        entry.metrics.push(MetricPoint {
            metric_key: key.to_string(),
            labels: HashMap::new(),
            value: 0.0,
        });
    }
}

/// Collect individual process entries sorted by CPU descending.
/// `refresh_secs` is the interval between sysinfo refreshes (for I/O rate).
/// On Linux, filters out containerized processes (Docker/Podman).
/// Accepts pre-computed container PIDs to avoid re-reading /proc/<pid>/cgroup.
pub fn collect_all_process_entries(
    sys: &System,
    limit: usize,
    users: &sysinfo::Users,
    refresh_secs: f64,
    container_pids: &HashSet<u32>,
    iowait_cache: &HashMap<u32, u64>,
) -> Vec<ProcessEntry> {
    let mut entries: Vec<ProcessEntry> = sys
        .processes()
        .values()
        .filter(|p| !container_pids.contains(&p.pid().as_u32()))
        .map(|p| build_process_entry(p, users, refresh_secs, iowait_cache))
        .collect();

    entries.sort_by(|a, b| {
        b.cpu_pct
            .partial_cmp(&a.cpu_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    entries.truncate(limit);
    entries
}

fn build_process_entry(
    p: &sysinfo::Process,
    users: &sysinfo::Users,
    refresh_secs: f64,
    iowait_cache: &HashMap<u32, u64>,
) -> ProcessEntry {
    let disk = p.disk_usage();
    let pid = p.pid().as_u32();
    ProcessEntry {
        pid,
        ppid: p.parent().map(|pp| pp.as_u32()).unwrap_or(0),
        name: p.name().to_string(),
        exe: p.exe()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default(),
        cmdline: p.cmd().join(" "),
        status: format!("{:?}", p.status()),
        user: resolve_user(p, users),
        cpu_pct: p.cpu_usage() as f64,
        rss_mib: p.memory() as f64 / (1024.0 * 1024.0),
        virt_mib: p.virtual_memory() as f64 / (1024.0 * 1024.0),
        read_bytes_sec: disk.read_bytes as f64 / refresh_secs,
        write_bytes_sec: disk.written_bytes as f64 / refresh_secs,
        start_time: p.start_time(),
        iowait_ticks: iowait_cache.get(&pid).copied().unwrap_or(0),
    }
}

/// Read per-process iowait (delayacct_blkio_ticks) from /proc/<pid>/stat.
/// Returns cumulative clock ticks. Linux only.
#[cfg(target_os = "linux")]
fn read_process_iowait_ticks(pid: u32) -> Option<u64> {
    let path = format!("/proc/{}/stat", pid);
    let contents = std::fs::read_to_string(&path).ok()?;
    // The command name is in parentheses and may contain spaces or parens,
    // so find the last ')' to safely split.
    let close_paren = contents.rfind(')')?;
    let fields: Vec<&str> = contents[close_paren + 2..]
        .split_whitespace()
        .collect();
    // Field index 36 after ')' is delayacct_blkio_ticks
    fields.get(39).and_then(|f| f.parse::<u64>().ok())
}

#[cfg(not(target_os = "linux"))]
fn read_process_iowait_ticks(_pid: u32) -> Option<u64> {
    None
}

fn resolve_user(p: &sysinfo::Process, users: &sysinfo::Users) -> String {
    p.user_id()
        .and_then(|uid| users.iter().find(|u| u.id() == uid))
        .map(|u| u.name().to_string())
        .unwrap_or_default()
}
