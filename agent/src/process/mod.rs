pub mod collector;
pub mod topn;
pub mod docker;
pub mod services;

use std::collections::HashMap;
use crate::grpc::proto::{
    MetricPoint, ProcessEntry, ProcessGroupKind, ProcessGroupSample,
    ProcessWatch,
};
use sysinfo::System;

/// Collect all host process groups without TOPN truncation.
/// Returns the full aggregated list so watches can be applied externally.
/// On Linux, filters out containerized processes (Docker/Podman).
pub fn collect_all_process_groups(
    sys: &System,
) -> Vec<ProcessGroupSample> {
    let mut groups: HashMap<String, ProcessGroupSample> = HashMap::new();

    for (pid, process) in sys.processes() {
        if is_docker_process(pid.as_u32()) {
            continue;
        }
        let exe = process.exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| process.name().to_string());

        let group_id = exe.clone();

        let entry = groups.entry(group_id.clone()).or_insert_with(|| {
            let mut labels = HashMap::from([("exe".to_string(), exe)]);
            let unit = detect_systemd_unit(pid.as_u32());
            if !unit.is_empty() {
                labels.insert("systemd_unit".to_string(), unit);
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
        let iowait = read_process_iowait_ticks(pid.as_u32())
            .unwrap_or(0) as f64;

        aggregate_metric(entry, "proc.cpu_pct", cpu_usage);
        aggregate_metric(entry, "proc.rss_mib", rss_mib);
        aggregate_metric(entry, "proc.iowait_ticks", iowait);
    }

    // Add disk I/O stub metrics (sysinfo lacks per-process I/O
    // on most platforms; Linux /proc/<pid>/io is out of scope).
    for entry in groups.values_mut() {
        ensure_metric_exists(entry, "proc.read_kib_s");
        ensure_metric_exists(entry, "proc.write_kib_s");
    }

    groups.into_values().collect()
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
pub fn collect_all_process_entries(
    sys: &System,
    limit: usize,
    users: &sysinfo::Users,
    refresh_secs: f64,
) -> Vec<ProcessEntry> {
    let mut entries: Vec<ProcessEntry> = sys
        .processes()
        .values()
        .filter(|p| !is_docker_process(p.pid().as_u32()))
        .map(|p| build_process_entry(p, users, refresh_secs))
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
) -> ProcessEntry {
    let disk = p.disk_usage();
    ProcessEntry {
        pid: p.pid().as_u32(),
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
        iowait_ticks: read_process_iowait_ticks(p.pid().as_u32())
            .unwrap_or(0),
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

/// Check if a process is running inside a Docker/Podman container.
/// On Linux, reads /proc/<pid>/cgroup and checks for container markers.
/// On other platforms, returns false (Docker Desktop uses a VM).
#[cfg(target_os = "linux")]
fn is_docker_process(pid: u32) -> bool {
    let path = format!("/proc/{}/cgroup", pid);
    let Ok(content) = std::fs::read_to_string(&path) else {
        return false;
    };
    for line in content.lines() {
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.len() < 3 {
            continue;
        }
        let cgroup_path = parts[2];
        if cgroup_path.contains("/docker/")
            || cgroup_path.contains("/containerd/")
            || cgroup_path.contains("/podman/")
        {
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn is_docker_process(_pid: u32) -> bool {
    false
}

fn resolve_user(p: &sysinfo::Process, users: &sysinfo::Users) -> String {
    p.user_id()
        .and_then(|uid| users.iter().find(|u| u.id() == uid))
        .map(|u| u.name().to_string())
        .unwrap_or_default()
}

/// On Linux, read /proc/<pid>/cgroup and extract the systemd service name
/// if any cgroup path contains a `*.service` entry.
#[cfg(target_os = "linux")]
fn detect_systemd_unit(pid: u32) -> String {
    let path = format!("/proc/{}/cgroup", pid);
    let Ok(content) = std::fs::read_to_string(&path) else {
        return String::new();
    };
    for line in content.lines() {
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.len() < 3 {
            continue;
        }
        let cgroup_path = parts[2];
        for segment in cgroup_path.rsplit('/') {
            if segment.ends_with(".service") {
                return segment.to_string();
            }
        }
    }
    String::new()
}

#[cfg(not(target_os = "linux"))]
fn detect_systemd_unit(_pid: u32) -> String {
    String::new()
}
