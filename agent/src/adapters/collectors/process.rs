//! Processes: the host process groups and entries and the docker groups (VEZHA-208 S1: what
//! `metrics::CollectorManager` and `collect_telemetry_sample` did for `CollectionFeature::Processes`).
//!
//! Switching the collector on starts two background workers: a dedicated OS thread that refreshes the
//! process table every 2 s (a fresh `System` every 30th round) and builds the groups and the entries, and a
//! task that asks the container engine for its groups every 2 s (5 s budget). They write into caches
//! that this collector owns; `collect` (every second) reads the caches and applies the knobs of the
//! backend (top-N, watches, favourites, the entry limit). Switching it off stops both and empties the
//! caches.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sysinfo::{ProcessRefreshKind, System, UpdateKind};

use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::wire::{CollectionFeature, ProcessEntry, ProcessGroupSample};

/// The host process table is refreshed this often.
pub(super) const HOST_REFRESH: Duration = Duration::from_secs(2);
/// The docker groups are collected this often.
pub(super) const DOCKER_REFRESH: Duration = Duration::from_secs(2);
/// A collection of the docker groups that takes longer is dropped.
pub(super) const DOCKER_BUDGET: Duration = Duration::from_millis(5000);
/// The host entries kept (the sample is cut to the backend's entry limit afterwards).
pub(super) const MAX_ENTRIES: usize = 500;
/// A fresh `System` replaces the refreshed one every this many rounds.
pub(super) const FULL_REFRESH_EVERY: u32 = 30;

type Cache<T> = Arc<Mutex<Vec<T>>>;

fn read<T: Clone>(cache: &Cache<T>) -> Vec<T> {
    cache.lock().map(|c| c.clone()).unwrap_or_default()
}

fn clear<T>(cache: &Cache<T>) {
    if let Ok(mut c) = cache.lock() {
        c.clear();
    }
}

pub struct ProcessCollector {
    /// The run flag of the host thread; the docker task has its own and the two go together.
    process_running: Arc<AtomicBool>,
    docker_running: Arc<AtomicBool>,
    host_groups: Cache<ProcessGroupSample>,
    docker_groups: Cache<ProcessGroupSample>,
    entries: Cache<ProcessEntry>,
}

impl ProcessCollector {
    pub fn new() -> Self {
        Self {
            process_running: Arc::new(AtomicBool::new(false)),
            docker_running: Arc::new(AtomicBool::new(false)),
            host_groups: Arc::new(Mutex::new(Vec::new())),
            docker_groups: Arc::new(Mutex::new(Vec::new())),
            entries: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Both workers are meant to run.
    #[cfg(test)]
    pub fn is_running(&self) -> (bool, bool) {
        (
            self.process_running.load(Ordering::Relaxed),
            self.docker_running.load(Ordering::Relaxed),
        )
    }

    /// Test access to the caches (host groups, docker groups, entries).
    #[cfg(test)]
    pub fn caches(
        &self,
    ) -> (
        Cache<ProcessGroupSample>,
        Cache<ProcessGroupSample>,
        Cache<ProcessEntry>,
    ) {
        (
            self.host_groups.clone(),
            self.docker_groups.clone(),
            self.entries.clone(),
        )
    }
}

impl Collector for ProcessCollector {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("processes", Some(CollectionFeature::Processes as i32))
    }

    fn on_enable(&self) {
        if self.process_running.load(Ordering::Relaxed) {
            return;
        }
        tracing::info!("Starting process collector");
        self.process_running.store(true, Ordering::Relaxed);
        self.docker_running.store(true, Ordering::Relaxed);
        spawn_host_process_collector(
            self.process_running.clone(),
            self.host_groups.clone(),
            self.entries.clone(),
        );
        spawn_docker_group_collector(self.docker_running.clone(), self.docker_groups.clone());
    }

    fn on_disable(&self) {
        if !self.process_running.load(Ordering::Relaxed) {
            return;
        }
        tracing::info!("Stopping process collector");
        self.process_running.store(false, Ordering::Relaxed);
        self.docker_running.store(false, Ordering::Relaxed);
        // clear the caches at once
        clear(&self.host_groups);
        clear(&self.docker_groups);
        clear(&self.entries);
    }

    /// The groups: the host's top N (and its watched groups), then the docker top N (and its watched
    /// groups), then the favourite groups of the host that are not in yet; the entries, cut to the
    /// backend's limit (0 = none).
    fn collect(&self, ctx: &CollectCtx) -> Samples {
        let all_host_groups = read(&self.host_groups);
        let docker_groups = read(&self.docker_groups);

        let mut groups =
            crate::process::apply_topn_and_watches(all_host_groups.clone(), ctx.topn, &ctx.watches);
        let docker_final =
            crate::process::apply_topn_and_watches(docker_groups, ctx.topn, &ctx.watches);
        groups.extend(docker_final);

        if !ctx.favorites.is_empty() {
            append_favorite_groups(&mut groups, &ctx.favorites, &all_host_groups);
        }

        let entries = read_entries(&self.entries, ctx.entry_limit);
        Samples {
            process_groups: groups,
            process_entries: entries,
            ..Samples::default()
        }
    }
}

/// Ensure process groups matching favorite cmdline patterns are present.
fn append_favorite_groups(
    result: &mut Vec<ProcessGroupSample>,
    favorites: &[String],
    all_groups: &[ProcessGroupSample],
) {
    let existing_ids: std::collections::HashSet<String> =
        result.iter().map(|g| g.group_id.clone()).collect();

    let mut to_add = Vec::new();
    for group in all_groups {
        if existing_ids.contains(&group.group_id) {
            continue;
        }
        let exe = group.labels.get("exe").map(|s| s.as_str()).unwrap_or("");
        let matches = favorites
            .iter()
            .any(|pat| exe.contains(pat.as_str()) || group.group_id.contains(pat.as_str()));
        if matches {
            let mut fav = group.clone();
            fav.is_watched = true;
            to_add.push(fav);
        }
    }
    result.extend(to_add);
}

fn read_entries(cache: &Cache<ProcessEntry>, limit: usize) -> Vec<ProcessEntry> {
    if limit == 0 {
        return Vec::new();
    }
    let mut entries = read(cache);
    entries.truncate(limit);
    entries
}

/// Dedicated OS thread: refreshes sysinfo processes, builds groups and entries, writes to the caches
/// every 2 s. Exits when the running flag is false.
fn spawn_host_process_collector(
    running: Arc<AtomicBool>,
    groups_cache: Cache<ProcessGroupSample>,
    entries_cache: Cache<ProcessEntry>,
) {
    std::thread::spawn(move || {
        let mut sys = System::new_all();
        let users = sysinfo::Users::new_with_refreshed_list();
        let refresh_secs = HOST_REFRESH.as_secs_f64();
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

            if cycle.is_multiple_of(FULL_REFRESH_EVERY) {
                sys = System::new_all();
            } else {
                sys.refresh_processes_specifics(refresh_kind);
            }

            let (container_pids, systemd_units) = crate::process::build_process_metadata(&sys);
            let (groups, iowait_cache) =
                crate::process::collect_all_process_groups(&sys, &container_pids, &systemd_units);
            if let Ok(mut cache) = groups_cache.lock() {
                *cache = groups;
            }
            let entries = crate::process::collect_all_process_entries(
                &sys,
                MAX_ENTRIES,
                &users,
                refresh_secs,
                &container_pids,
                &iowait_cache,
            );
            if let Ok(mut cache) = entries_cache.lock() {
                *cache = entries;
            }
            std::thread::sleep(HOST_REFRESH);
        }
        // Clear caches on exit
        clear(&groups_cache);
        clear(&entries_cache);
        tracing::info!("Host process collector stopped");
    });
}

fn spawn_docker_group_collector(running: Arc<AtomicBool>, cache: Cache<ProcessGroupSample>) {
    tokio::spawn(async move {
        while running.load(Ordering::Relaxed) {
            let groups = match tokio::time::timeout(
                DOCKER_BUDGET,
                crate::process::docker::collect_docker_groups(),
            )
            .await
            {
                Ok(g) => g,
                Err(_) => {
                    tracing::debug!("Docker collection timed out");
                    Vec::new()
                }
            };
            if let Ok(mut c) = cache.lock() {
                *c = groups;
            }
            tokio::time::sleep(DOCKER_REFRESH).await;
        }
        clear(&cache);
        tracing::info!("Docker group collector stopped");
    });
}
