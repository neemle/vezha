pub mod cpu;
pub mod memory;
pub mod network;
pub mod disk;
pub mod filesystem;
pub mod ssl;
pub mod webstats;
pub mod streamweb;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use crate::grpc::proto::{
    CollectionFeature, ContainerInfo, MetricPoint, ProcessEntry, ProcessGroupSample,
    ProcessWatch, ServiceInfo, TelemetrySample, WebStatsEntry,
};
use crate::process;
use sysinfo::{ProcessRefreshKind, System, UpdateKind};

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

/// Manages on-demand background collectors. Each collector can be
/// independently started/stopped based on viewer presence.
pub struct CollectorManager {
    process_running: Arc<AtomicBool>,
    docker_running: Arc<AtomicBool>,
    container_running: Arc<AtomicBool>,
    service_running: Arc<AtomicBool>,
    /// The run flag of the CURRENT run of the web collectors. Every start makes a fresh flag and a
    /// stop clears the one it ends: a collector thread holds the flag of its own run, so one that
    /// is still asleep when the next run starts (Stream Web sleeps 60 s between cycles) sees its own
    /// flag false and exits, instead of seeing the new run's `true` and carrying on beside the
    /// new thread (VEZHA-155: viewers now start and stop these collectors, so they restart often).
    web_stats_running: Mutex<Arc<AtomicBool>>,
}

impl Drop for CollectorManager {
    /// Stop every collector this manager owns when it's dropped.
    ///
    /// Critical: a fresh `CollectorManager` is created in every
    /// `run_stream` call. Without this Drop, a flaky cloud — or a
    /// rejected auth token, which forces a reconnect every 5 s — leaks
    /// the entire collector set on every cycle (host-process thread,
    /// docker task, container task, service thread, web-stats threads).
    /// Each collector also takes a `sysinfo::System::new_all()`
    /// snapshot every 2 s, so the leak compounds into ~3 cores of CPU
    /// and 4 000+ tokio tasks within a few days. Setting the running
    /// flags to `false` here lets each collector exit on its next
    /// 2-second polling tick.
    fn drop(&mut self) {
        self.process_running.store(false, Ordering::Relaxed);
        self.docker_running.store(false, Ordering::Relaxed);
        self.container_running.store(false, Ordering::Relaxed);
        self.service_running.store(false, Ordering::Relaxed);
        self.web_stats_flag_guard().store(false, Ordering::Relaxed);
    }
}

impl CollectorManager {
    /// The run flag of the web collectors (a poisoned lock still holds a usable flag).
    fn web_stats_flag_guard(&self) -> std::sync::MutexGuard<'_, Arc<AtomicBool>> {
        self.web_stats_running
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn new() -> Self {
        Self {
            process_running: Arc::new(AtomicBool::new(false)),
            docker_running: Arc::new(AtomicBool::new(false)),
            container_running: Arc::new(AtomicBool::new(false)),
            service_running: Arc::new(AtomicBool::new(false)),
            web_stats_running: Mutex::new(Arc::new(AtomicBool::new(false))),
        }
    }

    /// Apply the active_collectors list from a ConfigUpdate.
    /// Empty list = start all collectors.
    /// Non-empty = start only listed, stop unlisted.
    pub fn apply_active_collectors(&self, features: &[i32]) {
        let set: HashSet<i32> = features.iter().copied().collect();
        let all = features.is_empty();

        let want_processes = all || set.contains(&(CollectionFeature::Processes as i32));
        let want_containers = all || set.contains(&(CollectionFeature::Containers as i32));
        let want_services = all || set.contains(&(CollectionFeature::Services as i32));

        // Processes (host process thread + docker group task)
        if want_processes && !self.process_running.load(Ordering::Relaxed) {
            tracing::info!("Starting process collector");
            self.process_running.store(true, Ordering::Relaxed);
            self.docker_running.store(true, Ordering::Relaxed);
            spawn_host_process_collector(self.process_running.clone());
            spawn_docker_group_collector(self.docker_running.clone());
        } else if !want_processes && self.process_running.load(Ordering::Relaxed) {
            tracing::info!("Stopping process collector");
            self.process_running.store(false, Ordering::Relaxed);
            self.docker_running.store(false, Ordering::Relaxed);
            // Clear caches immediately
            if let Ok(mut c) = HOST_PROCESS_CACHE.lock() { c.clear(); }
            if let Ok(mut c) = DOCKER_PROCESS_CACHE.lock() { c.clear(); }
            if let Ok(mut c) = HOST_PROCESS_ENTRY_CACHE.lock() { c.clear(); }
        }

        // Containers
        if want_containers && !self.container_running.load(Ordering::Relaxed) {
            tracing::info!("Starting container collector");
            self.container_running.store(true, Ordering::Relaxed);
            spawn_container_info_collector(self.container_running.clone());
        } else if !want_containers && self.container_running.load(Ordering::Relaxed) {
            tracing::info!("Stopping container collector");
            self.container_running.store(false, Ordering::Relaxed);
            if let Ok(mut c) = CONTAINER_INFO_CACHE.lock() { c.clear(); }
        }

        // Services
        if want_services && !self.service_running.load(Ordering::Relaxed) {
            tracing::info!("Starting service collector");
            self.service_running.store(true, Ordering::Relaxed);
            spawn_service_info_collector(self.service_running.clone());
        } else if !want_services && self.service_running.load(Ordering::Relaxed) {
            tracing::info!("Stopping service collector");
            self.service_running.store(false, Ordering::Relaxed);
            if let Ok(mut c) = SERVICE_INFO_CACHE.lock() { c.clear(); }
        }

        // Web Stats (nginx/apache access log parsing) — activates both the
        // file tailer (classic dashboard) and the Stream Web collector
        // (containerised stdout-only servers). The UI decides which pages
        // to render based on the discovery capability flags the agent
        // emits every telemetry sample.
        let want_web_stats = all || set.contains(&(CollectionFeature::WebStats as i32));
        let mut web_run = self.web_stats_flag_guard();
        if want_web_stats && !web_run.load(Ordering::Relaxed) {
            tracing::info!("Starting web stats + stream-web collectors");
            // a fresh flag for this run: see the field's comment
            let run = Arc::new(AtomicBool::new(true));
            *web_run = run.clone();
            webstats::spawn_web_stats_collector(run.clone());
            streamweb::spawn_stream_web_collector(run);
        } else if !want_web_stats && web_run.load(Ordering::Relaxed) {
            tracing::info!("Stopping web stats + stream-web data collectors");
            web_run.store(false, Ordering::Relaxed);
            if let Ok(mut c) = webstats::WEB_STATS_CACHE.lock() { c.clear(); }
            if let Ok(mut c) = streamweb::STREAM_WEB_SNAPSHOTS.lock() { c.clear(); }
            // `STREAM_WEB_DISCOVERY` is left alone — owned by the always-on
            // discovery loop. Clearing it here used to cause the UI sub-nav
            // links to vanish the moment the last viewer disconnected.
        }
    }

}

/// Dedicated OS thread: refreshes sysinfo processes, builds groups
/// and entries, writes to caches every 2 s. Exits when running flag is false.
fn spawn_host_process_collector(running: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut sys = System::new_all();
        let users = sysinfo::Users::new_with_refreshed_list();
        let refresh_secs = 2.0_f64;
        let max_entries = 500_usize;
        let mut cycle = 0u32;
        let refresh_kind = ProcessRefreshKind::new()
            .with_cpu()
            .with_memory()
            .with_disk_usage()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_user(UpdateKind::OnlyIfNotSet);
        while running.load(Ordering::Relaxed) {
            cycle = cycle.wrapping_add(1);

            if cycle % 30 == 0 {
                sys = System::new_all();
            } else {
                sys.refresh_processes_specifics(refresh_kind);
            }

            let (container_pids, systemd_units) =
                process::build_process_metadata(&sys);
            let (groups, iowait_cache) =
                process::collect_all_process_groups(
                    &sys, &container_pids, &systemd_units,
                );
            if let Ok(mut cache) = HOST_PROCESS_CACHE.lock() {
                *cache = groups;
            }
            let entries = process::collect_all_process_entries(
                &sys, max_entries, &users, refresh_secs,
                &container_pids, &iowait_cache,
            );
            if let Ok(mut cache) = HOST_PROCESS_ENTRY_CACHE.lock() {
                *cache = entries;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        // Clear caches on exit
        if let Ok(mut c) = HOST_PROCESS_CACHE.lock() { c.clear(); }
        if let Ok(mut c) = HOST_PROCESS_ENTRY_CACHE.lock() { c.clear(); }
        tracing::info!("Host process collector stopped");
    });
}

fn spawn_docker_group_collector(running: Arc<AtomicBool>) {
    tokio::spawn(async move {
        while running.load(Ordering::Relaxed) {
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
        if let Ok(mut c) = DOCKER_PROCESS_CACHE.lock() { c.clear(); }
        tracing::info!("Docker group collector stopped");
    });
}

fn spawn_container_info_collector(running: Arc<AtomicBool>) {
    tokio::spawn(async move {
        while running.load(Ordering::Relaxed) {
            let infos = match tokio::time::timeout(
                Duration::from_millis(5000),
                process::docker::collect_container_infos(),
            )
            .await
            {
                Ok(i) => i,
                Err(_) => {
                    tracing::debug!("Container info timed out");
                    Vec::new()
                }
            };
            if let Ok(mut cache) = CONTAINER_INFO_CACHE.lock() {
                *cache = infos;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if let Ok(mut c) = CONTAINER_INFO_CACHE.lock() { c.clear(); }
        tracing::info!("Container info collector stopped");
    });
}

fn spawn_service_info_collector(running: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        while running.load(Ordering::Relaxed) {
            let services = process::services::collect_services();
            if let Ok(mut cache) = SERVICE_INFO_CACHE.lock() {
                *cache = services;
            }
            std::thread::sleep(Duration::from_secs(10));
        }
        if let Ok(mut c) = SERVICE_INFO_CACHE.lock() { c.clear(); }
        tracing::info!("Service collector stopped");
    });
}

/// Collect a complete telemetry sample. System metrics are always collected.
/// Process/container/service data comes from cached background collectors
/// (empty when collectors are stopped).
pub fn collect_telemetry_sample(
    server_id: &str,
    session_id: &str,
    seq: u64,
    topn: usize,
    watches: &[ProcessWatch],
    process_entry_limit: usize,
    favorite_cmdlines: &[String],
    active_features: &[i32],
) -> TelemetrySample {
    let feature_set: HashSet<i32> = active_features.iter().copied().collect();
    let all = active_features.is_empty();

    let mut metrics = Vec::new();

    // System metrics — collect based on active features (or all if empty)
    if all || feature_set.contains(&(CollectionFeature::Cpu as i32)) {
        metrics.extend(cpu::collect_cpu_metrics());
    }
    if all || feature_set.contains(&(CollectionFeature::Memory as i32)) {
        metrics.extend(memory::collect_memory_metrics());
    }
    if all || feature_set.contains(&(CollectionFeature::Network as i32)) {
        metrics.extend(network::collect_network_metrics());
    }
    if all || feature_set.contains(&(CollectionFeature::DiskIo as i32)) {
        metrics.extend(disk::collect_disk_metrics());
    }
    if all || feature_set.contains(&(CollectionFeature::Filesystem as i32)) {
        metrics.extend(filesystem::collect_filesystem_metrics());
    }
    if all || feature_set.contains(&(CollectionFeature::Ssl as i32)) {
        metrics.extend(ssl::collect_ssl_metrics());
    }

    // Process data — from caches (empty when collector is stopped)
    let want_processes = all || feature_set.contains(&(CollectionFeature::Processes as i32));
    let (process_groups, process_entries) = if want_processes {
        let all_host_groups = HOST_PROCESS_CACHE
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();
        let docker_groups = DOCKER_PROCESS_CACHE
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();

        let mut groups =
            process::apply_topn_and_watches(all_host_groups.clone(), topn, watches);
        let docker_final =
            process::apply_topn_and_watches(docker_groups, topn, watches);
        groups.extend(docker_final);

        if !favorite_cmdlines.is_empty() {
            append_favorite_groups(&mut groups, favorite_cmdlines, &all_host_groups);
        }

        let entries = read_process_entries(process_entry_limit);
        (groups, entries)
    } else {
        (Vec::new(), Vec::new())
    };

    let containers = if all || feature_set.contains(&(CollectionFeature::Containers as i32)) {
        read_container_infos()
    } else {
        Vec::new()
    };

    let services = if all || feature_set.contains(&(CollectionFeature::Services as i32)) {
        read_service_infos()
    } else {
        Vec::new()
    };

    // Web stats (on-demand, license 720+)
    let web_stats = if all || feature_set.contains(&(CollectionFeature::WebStats as i32)) {
        read_web_stats()
    } else {
        Vec::new()
    };

    // Emit web stats as regular MetricPoints for alerting/historical storage
    for ws in &web_stats {
        let mut labels = HashMap::new();
        labels.insert("vhost".to_string(), ws.vhost.clone());
        labels.insert("server".to_string(), ws.server_type.clone());
        metrics.push(MetricPoint { metric_key: "web.requests_per_min".into(), labels: labels.clone(), value: ws.requests_per_min as f64 });
        metrics.push(MetricPoint { metric_key: "web.2xx_per_min".into(), labels: labels.clone(), value: ws.status_2xx as f64 });
        metrics.push(MetricPoint { metric_key: "web.3xx_per_min".into(), labels: labels.clone(), value: ws.status_3xx as f64 });
        metrics.push(MetricPoint { metric_key: "web.4xx_per_min".into(), labels: labels.clone(), value: ws.status_4xx as f64 });
        metrics.push(MetricPoint { metric_key: "web.5xx_per_min".into(), labels: labels.clone(), value: ws.status_5xx as f64 });
        let total = ws.requests_per_min.max(1) as f64;
        let error_rate = (ws.status_4xx + ws.status_5xx) as f64 / total * 100.0;
        metrics.push(MetricPoint { metric_key: "web.error_rate_pct".into(), labels: labels.clone(), value: error_rate });
        metrics.push(MetricPoint { metric_key: "web.requests_per_sec".into(), labels, value: ws.requests_per_min as f64 / 60.0 });
    }

    // Stream Web (containerised stdout-only sources) — snapshot published
    // asynchronously by the stream-web collector. Discovery flags advertise
    // to the UI which sub-nav entries to render.
    let stream_web = streamweb::STREAM_WEB_SNAPSHOTS
        .lock()
        .map(|c| c.clone())
        .unwrap_or_default();
    let web_discovery = streamweb::STREAM_WEB_DISCOVERY
        .lock()
        .map(|d| d.clone())
        .unwrap_or(None);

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
        web_stats,
        stream_web,
        web_discovery,
    }
}

/// Ensure process groups matching favorite cmdline patterns are present.
fn append_favorite_groups(
    result: &mut Vec<ProcessGroupSample>,
    favorites: &[String],
    all_groups: &[ProcessGroupSample],
) {
    let existing_ids: std::collections::HashSet<String> = result
        .iter()
        .map(|g| g.group_id.clone())
        .collect();

    let mut to_add = Vec::new();
    for group in all_groups {
        if existing_ids.contains(&group.group_id) {
            continue;
        }
        let exe = group.labels.get("exe").map(|s| s.as_str())
            .unwrap_or("");
        let matches = favorites.iter().any(|pat| {
            exe.contains(pat.as_str())
                || group.group_id.contains(pat.as_str())
        });
        if matches {
            let mut fav = group.clone();
            fav.is_watched = true;
            to_add.push(fav);
        }
    }
    result.extend(to_add);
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

fn read_web_stats() -> Vec<WebStatsEntry> {
    webstats::WEB_STATS_CACHE
        .lock()
        .map(|c| c.clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod golden_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// VEZHA-155: viewers start and stop the web collectors, so they restart often. A collector
    /// thread must hold the flag of ITS run: Stream Web sleeps 60 s between cycles, and a thread
    /// that is still asleep when the next run starts used to wake to the new run's `true` and carry
    /// on beside the thread of that run (one more duplicate for every restart under a minute).
    #[test]
    fn every_run_of_the_web_collectors_has_its_own_flag() {
        let web = CollectionFeature::WebStats as i32;
        let cpu = CollectionFeature::Cpu as i32;
        let manager = CollectorManager::new();
        assert!(!manager.web_stats_flag_guard().load(Ordering::Relaxed));

        manager.apply_active_collectors(&[cpu, web]);
        let first = manager.web_stats_flag_guard().clone();
        assert!(
            first.load(Ordering::Relaxed),
            "the collectors did not start"
        );

        // applying the same list again is not a restart
        manager.apply_active_collectors(&[cpu, web]);
        assert!(Arc::ptr_eq(&first, &manager.web_stats_flag_guard()));

        // the last viewer goes: this run's flag is cleared
        manager.apply_active_collectors(&[cpu]);
        assert!(
            !first.load(Ordering::Relaxed),
            "the collectors did not stop"
        );

        // a new viewer: a new run with a new flag, and the old run stays stopped
        manager.apply_active_collectors(&[cpu, web]);
        let second = manager.web_stats_flag_guard().clone();
        assert!(second.load(Ordering::Relaxed));
        assert!(
            !Arc::ptr_eq(&first, &second),
            "the restart reused the flag of the stopped run"
        );
        assert!(
            !first.load(Ordering::Relaxed),
            "the stopped run was revived by the next one"
        );

        // dropping the manager stops the run it owns
        manager.apply_active_collectors(&[cpu]);
        manager.apply_active_collectors(&[cpu, web]);
        let third = manager.web_stats_flag_guard().clone();
        assert!(third.load(Ordering::Relaxed));
        assert!(!second.load(Ordering::Relaxed));
        drop(manager);
        assert!(
            !third.load(Ordering::Relaxed),
            "the drop left the collectors running"
        );
    }
}
