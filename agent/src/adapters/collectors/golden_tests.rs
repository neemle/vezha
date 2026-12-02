//! Characterization of the telemetry sample the agent produces (VEZHA-208 S1, written BEFORE the
//! collectors were moved behind a port, and run green on the unchanged tree of S0; it lived in
//! `metrics/golden_tests.rs` then).
//!
//! What is pinned: which metric keys a sample carries and in which order, their labels and units,
//! what each `CollectionFeature` switches on and off (in the sample and in the background
//! collectors), how the process / container / service / web data of the caches is turned into the
//! fields of the sample (top-N, watches, favourites, the entry limit, the web-stats metric points),
//! and which collectors run for which feature list (the old `apply_active_collectors`).
//!
//! The file is written against a seam of its own (`Rig`, `take`, `seed_*`): the only code here that
//! names the production API. When S1 moved the collectors behind the registry only the seam was
//! rewritten (and the one test of the background cadences, which now reads constants instead of the
//! text of the old module); every other assertion below it is the one that ran on the old tree.
//!
//! The host-dependent facts (the cores, the memory total) are read from the procfs of the machine
//! the test runs on and compared to what the agent reports: the sample is not compared to a number
//! that the test made up. The tests take `SERIAL` (the discovery flags are still process-wide).

use super::{process, services, NativeSet};
use crate::adapters::platform::HostProbe;
use crate::metrics::streamweb;
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Platform, Samples};
use crate::ports::doubles::FakeClock;
use crate::ports::registry::CollectorRegistry;
use crate::ports::scheduler::Scheduler;
use crate::sampling::assemble;
use crate::wire::{
    CollectionFeature, ContainerInfo, MetricPoint, ProcessEntry, ProcessGroupSample, ProcessWatch,
    ServiceInfo, StreamWebEntry, TelemetrySample, WebServerDiscovery, WebStatsEntry,
};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

static SERIAL: AsyncMutex<()> = AsyncMutex::const_new(());

// ---------------------------------------------------------------------------------------------
// The seam: everything that names the collectors' API.
// ---------------------------------------------------------------------------------------------

/// A collector as the registry sees it, told nothing: its background workers do not start, so a test
/// can seed the caches and read them back through the sample.
struct Quiet(Arc<dyn Collector>);

impl Collector for Quiet {
    fn describe(&self) -> CollectorSpec {
        self.0.describe()
    }

    fn collect(&self, ctx: &CollectCtx) -> Samples {
        self.0.collect(ctx)
    }
}

struct Rig {
    set: NativeSet,
    registry: Arc<CollectorRegistry>,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
struct Running {
    processes: bool,
    docker: bool,
    containers: bool,
    services: bool,
    web: bool,
}

const NONE: Running = Running {
    processes: false,
    docker: false,
    containers: false,
    services: false,
    web: false,
};
const ALL: Running = Running {
    processes: true,
    docker: true,
    containers: true,
    services: true,
    web: true,
};

impl Rig {
    /// The native collectors in a registry, told nothing (see `Quiet`).
    fn new() -> Self {
        Self::build(true)
    }

    /// The native collectors in a registry that starts their workers, as in a stream.
    fn live() -> Self {
        Self::build(false)
    }

    fn build(quiet: bool) -> Self {
        let set = NativeSet::new(Arc::new(HostProbe::native()));
        let registry = Arc::new(CollectorRegistry::new(Platform::current()));
        for collector in set.collectors() {
            if quiet {
                registry.register(Arc::new(Quiet(collector)));
            } else {
                registry.register(collector);
            }
        }
        Self { set, registry }
    }

    fn apply(&self, features: &[i32]) {
        self.registry.apply_features(features);
    }

    fn running(&self) -> Running {
        let (processes, docker) = self.set.processes.is_running();
        Running {
            processes,
            docker,
            containers: self.set.containers.is_running(),
            services: self.set.services.is_running(),
            web: self.set.web_stats.run_flag().load(Ordering::Relaxed),
        }
    }

    /// Drop the rig and say what was still running.
    fn running_after_drop(self) -> Running {
        let Rig { set, registry } = self;
        let web_flag = set.web_stats.run_flag();
        drop(registry);
        let (processes, docker) = set.processes.is_running();
        Running {
            processes,
            docker,
            containers: set.containers.is_running(),
            services: set.services.is_running(),
            web: web_flag.load(Ordering::Relaxed),
        }
    }

    /// One sample, the way the loop asks for it: the registry decides which collectors are on, the
    /// scheduler (on a clock that stands still, so every enabled collector is due) lists them, they
    /// are run in line and the outputs assembled.
    fn take_with(
        &self,
        features: &[i32],
        topn: usize,
        watches: &[ProcessWatch],
        entry_limit: usize,
        favorites: &[String],
    ) -> TelemetrySample {
        self.registry.apply_features(features);
        let mut scheduler = Scheduler::new(self.registry.clone(), Arc::new(FakeClock::new()));
        let ctx = CollectCtx {
            seq: 7,
            topn,
            entry_limit,
            watches: watches.to_vec(),
            favorites: favorites.to_vec(),
        };
        let mut samples = Samples::default();
        for due in scheduler.due() {
            samples.merge(due.collector.collect(&ctx));
        }
        assemble("srv", "sess", 7, samples)
    }

    fn take(&self, features: &[i32]) -> TelemetrySample {
        self.take_with(features, 10, &[], 200, &[])
    }

    fn seed_host_groups(&self, groups: Vec<ProcessGroupSample>) {
        *self.set.processes.caches().0.lock().unwrap() = groups;
    }
    fn seed_docker_groups(&self, groups: Vec<ProcessGroupSample>) {
        *self.set.processes.caches().1.lock().unwrap() = groups;
    }
    fn seed_entries(&self, entries: Vec<ProcessEntry>) {
        *self.set.processes.caches().2.lock().unwrap() = entries;
    }
    fn seed_containers(&self, containers: Vec<ContainerInfo>) {
        *self.set.containers.cache().lock().unwrap() = containers;
    }
    fn seed_services(&self, services: Vec<ServiceInfo>) {
        *self.set.services.cache().lock().unwrap() = services;
    }
    fn seed_web_stats(&self, entries: Vec<WebStatsEntry>) {
        *self.set.web_stats.web_stats_cache().lock().unwrap() = entries;
    }
    fn seed_stream_web(&self, entries: Vec<StreamWebEntry>) {
        *self.set.web_stats.stream_web_cache().lock().unwrap() = entries;
    }
    fn seed_discovery(&self, discovery: Option<WebServerDiscovery>) {
        *streamweb::STREAM_WEB_DISCOVERY.lock().unwrap() = discovery;
    }
    fn discovery(&self) -> Option<WebServerDiscovery> {
        streamweb::STREAM_WEB_DISCOVERY.lock().unwrap().clone()
    }

    /// Everything the caches hold, as counts: (host groups, docker groups, entries, containers,
    /// services, web stats, stream web).
    fn cache_sizes(&self) -> [usize; 7] {
        let (host, docker, entries) = self.set.processes.caches();
        let (host, docker, entries) = (
            host.lock().unwrap().len(),
            docker.lock().unwrap().len(),
            entries.lock().unwrap().len(),
        );
        let containers = self.set.containers.cache().lock().unwrap().len();
        let services = self.set.services.cache().lock().unwrap().len();
        let web = self.set.web_stats.web_stats_cache().lock().unwrap().len();
        let stream_web = self.set.web_stats.stream_web_cache().lock().unwrap().len();
        [host, docker, entries, containers, services, web, stream_web]
    }
}

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

const CPU: i32 = CollectionFeature::Cpu as i32;
const MEMORY: i32 = CollectionFeature::Memory as i32;
const NETWORK: i32 = CollectionFeature::Network as i32;
const DISK_IO: i32 = CollectionFeature::DiskIo as i32;
const FILESYSTEM: i32 = CollectionFeature::Filesystem as i32;
const SSL: i32 = CollectionFeature::Ssl as i32;
const PROCESSES: i32 = CollectionFeature::Processes as i32;
const CONTAINERS: i32 = CollectionFeature::Containers as i32;
const SERVICES: i32 = CollectionFeature::Services as i32;
const WEB_STATS: i32 = CollectionFeature::WebStats as i32;

fn group(id: &str, cpu: f64, exe: &str) -> ProcessGroupSample {
    ProcessGroupSample {
        group_id: id.to_string(),
        labels: HashMap::from([("exe".to_string(), exe.to_string())]),
        metrics: vec![MetricPoint {
            metric_key: "proc.cpu_pct".to_string(),
            labels: HashMap::new(),
            value: cpu,
        }],
        ..Default::default()
    }
}

fn ids(groups: &[ProcessGroupSample]) -> Vec<&str> {
    groups.iter().map(|g| g.group_id.as_str()).collect()
}

fn entry(pid: u32) -> ProcessEntry {
    ProcessEntry {
        pid,
        name: format!("p{pid}"),
        ..Default::default()
    }
}

fn web(vhost: &str, server: &str, req: i64, s2: i64, s3: i64, s4: i64, s5: i64) -> WebStatsEntry {
    WebStatsEntry {
        server_type: server.to_string(),
        vhost: vhost.to_string(),
        requests_per_min: req,
        status_2xx: s2,
        status_3xx: s3,
        status_4xx: s4,
        status_5xx: s5,
        ..Default::default()
    }
}

fn keys(sample: &TelemetrySample) -> Vec<&str> {
    sample
        .metrics
        .iter()
        .map(|m| m.metric_key.as_str())
        .collect()
}

fn label<'a>(point: &'a MetricPoint, name: &str) -> &'a str {
    point.labels.get(name).map(|s| s.as_str()).unwrap_or("")
}

/// The number of `cpuN` lines of /proc/stat: the cores the agent reports on Linux.
#[cfg(target_os = "linux")]
fn cores_in_procfs() -> usize {
    std::fs::read_to_string("/proc/stat")
        .unwrap()
        .lines()
        .filter(|l| {
            l.strip_prefix("cpu")
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        })
        .count()
}

// ---------------------------------------------------------------------------------------------
// The system metrics: keys, order, labels, units
// ---------------------------------------------------------------------------------------------

/// The rank of a key in the order the sample lists the families: cpu, memory, network, disk,
/// filesystem, ssl, then the web points derived from the web stats.
fn rank(key: &str) -> u8 {
    match key {
        "cpu.total_pct" => 0,
        "cpu.core_pct" => 1,
        "cpu.iowait_pct" => 2,
        "cpu.core_iowait_pct" => 3,
        "mem.ram_used_mib" => 4,
        "mem.ram_total_mib" => 5,
        "mem.free_mib" => 6,
        "mem.free_pct" => 7,
        "net.rx_kib_s" | "net.tx_kib_s" => 8,
        "disk.read_iops" | "disk.write_iops" | "disk.read_kib_s" | "disk.write_kib_s" => 9,
        "fs.total_mib" | "fs.free_mib" | "fs.free_pct" => 10,
        "ssl.days_until_expiry" => 11,
        k if k.starts_with("web.") => 12,
        other => panic!("a key the agent never emitted: {other}"),
    }
}

#[tokio::test]
async fn the_sample_carries_the_identity_and_every_family_in_a_fixed_order() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    // the disk rates need a previous reading: the second sample is the first one that has them
    let _first = rig.take(&[]);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let sample = rig.take(&[]);

    assert_eq!(sample.server_id, "srv");
    assert_eq!(sample.session_id, "sess");
    assert_eq!(sample.seq, 7);
    assert!(sample.timestamp.is_some());

    let ranks: Vec<u8> = keys(&sample).into_iter().map(rank).collect();
    assert!(!ranks.is_empty());
    assert!(
        ranks.windows(2).all(|w| w[0] <= w[1]),
        "the families are out of order: {:?}",
        keys(&sample)
    );
    assert_eq!(keys(&sample)[0], "cpu.total_pct");
    assert!(sample.metrics[0].labels.is_empty());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cpu_reports_the_total_each_core_and_the_iowait_in_percent() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    let sample = rig.take(&[CPU]);
    let cores = cores_in_procfs();
    assert!(cores > 0);

    let ks = keys(&sample);
    assert_eq!(ks.iter().filter(|k| **k == "cpu.total_pct").count(), 1);
    // total, then the cores in order, then the iowait average and the cores' iowait
    let core_points: Vec<&MetricPoint> = sample
        .metrics
        .iter()
        .filter(|m| m.metric_key == "cpu.core_pct")
        .collect();
    assert_eq!(core_points.len(), cores);
    for (i, p) in core_points.iter().enumerate() {
        assert_eq!(p.labels.len(), 1);
        assert_eq!(label(p, "core"), i.to_string());
        assert!(p.value.is_finite() && (0.0..=100.0001).contains(&p.value));
    }
    assert!(sample.metrics[0].value.is_finite());
    assert!((0.0..=100.0001).contains(&sample.metrics[0].value));

    // /proc/stat is readable here, so the iowait series are present: one average without labels
    // and one point per core that has any time counted, in core order
    assert_eq!(ks.iter().filter(|k| **k == "cpu.iowait_pct").count(), 1);
    let iowait_total = sample
        .metrics
        .iter()
        .find(|m| m.metric_key == "cpu.iowait_pct")
        .unwrap();
    assert!(iowait_total.labels.is_empty());
    let iowait_cores: Vec<&MetricPoint> = sample
        .metrics
        .iter()
        .filter(|m| m.metric_key == "cpu.core_iowait_pct")
        .collect();
    assert!(!iowait_cores.is_empty() && iowait_cores.len() <= cores);
    let mut last = -1i64;
    for p in &iowait_cores {
        let core: i64 = label(p, "core").parse().unwrap();
        assert!(core > last, "the cores' iowait is not in core order");
        last = core;
        assert!((0.0..=100.0).contains(&p.value));
    }
    let avg = iowait_cores.iter().map(|p| p.value).sum::<f64>() / iowait_cores.len() as f64;
    assert!((iowait_total.value - avg).abs() < 1e-9);
    // the average comes before the cores
    let pos = |key: &str| ks.iter().position(|k| *k == key).unwrap();
    assert!(pos("cpu.iowait_pct") < pos("cpu.core_iowait_pct"));
    assert!(ks.iter().rposition(|k| *k == "cpu.core_pct").unwrap() < pos("cpu.iowait_pct"));
}

#[tokio::test]
async fn memory_reports_used_total_free_and_free_percent_in_mib() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    let sample = rig.take(&[MEMORY]);
    assert_eq!(
        keys(&sample),
        vec![
            "mem.ram_used_mib",
            "mem.ram_total_mib",
            "mem.free_mib",
            "mem.free_pct"
        ]
    );
    assert!(sample.metrics.iter().all(|m| m.labels.is_empty()));
    let (used, total, free, pct) = (
        sample.metrics[0].value,
        sample.metrics[1].value,
        sample.metrics[2].value,
        sample.metrics[3].value,
    );
    assert!(total > 0.0 && used >= 0.0 && used <= total);
    assert_eq!(free, total - used);
    assert_eq!(pct, (free / total) * 100.0);
    #[cfg(target_os = "linux")]
    {
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap();
        let kib: f64 = meminfo
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))
            .unwrap()
            .trim()
            .trim_end_matches("kB")
            .trim()
            .parse()
            .unwrap();
        assert_eq!(total, kib / 1024.0, "the total is MemTotal in MiB");
    }
}

#[tokio::test]
async fn network_reports_rx_then_tx_per_interface_in_kib_per_second() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    let sample = rig.take(&[NETWORK]);
    assert!(!sample.metrics.is_empty());
    assert_eq!(sample.metrics.len() % 2, 0);
    for pair in sample.metrics.chunks(2) {
        assert_eq!(pair[0].metric_key, "net.rx_kib_s");
        assert_eq!(pair[1].metric_key, "net.tx_kib_s");
        assert_eq!(pair[0].labels.len(), 1);
        assert_eq!(label(&pair[0], "iface"), label(&pair[1], "iface"));
        assert!(!label(&pair[0], "iface").is_empty());
        assert!(pair.iter().all(|p| p.value.is_finite() && p.value >= 0.0));
    }
    #[cfg(target_os = "linux")]
    assert!(sample.metrics.iter().any(|m| label(m, "iface") == "lo"));
}

#[tokio::test]
async fn filesystem_reports_total_free_and_free_percent_per_real_mount() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    let sample = rig.take(&[FILESYSTEM]);
    assert_eq!(sample.metrics.len() % 3, 0);
    for triple in sample.metrics.chunks(3) {
        assert_eq!(triple[0].metric_key, "fs.total_mib");
        assert_eq!(triple[1].metric_key, "fs.free_mib");
        assert_eq!(triple[2].metric_key, "fs.free_pct");
        let mount = label(&triple[0], "mount");
        assert!(!mount.is_empty());
        assert!(triple
            .iter()
            .all(|p| p.labels.len() == 1 && label(p, "mount") == mount));
        for skipped in [
            "/boot",
            "/snap",
            "/sys",
            "/proc",
            "/dev",
            "/run",
            "/var/lib/docker",
        ] {
            assert!(
                !mount.starts_with(skipped),
                "{mount} should have been skipped"
            );
        }
        let (total, free, pct) = (triple[0].value, triple[1].value, triple[2].value);
        assert!(free <= total && (0.0..=100.0).contains(&pct));
        if total > 0.0 {
            assert_eq!(pct, ((free / total) * 100.0).min(100.0));
        } else {
            assert_eq!(pct, 0.0);
        }
    }
}

/// The first reading has nothing to subtract from: no disk point. The next one carries, per real
/// device, the four series in this order.
#[tokio::test]
async fn disk_has_no_points_on_the_first_reading_and_four_series_per_device_after_it() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    let first = rig.take(&[DISK_IO]);
    assert!(
        first.metrics.is_empty(),
        "disk rates need a previous reading"
    );
    let second = rig.take(&[DISK_IO]);
    assert_eq!(second.metrics.len() % 4, 0);
    for four in second.metrics.chunks(4) {
        let device = label(&four[0], "device");
        assert!(!device.is_empty());
        assert_eq!(
            four.iter()
                .map(|p| p.metric_key.as_str())
                .collect::<Vec<_>>(),
            vec![
                "disk.read_iops",
                "disk.write_iops",
                "disk.read_kib_s",
                "disk.write_kib_s"
            ]
        );
        assert!(four
            .iter()
            .all(|p| p.labels.len() == 1 && label(p, "device") == device));
        assert!(four.iter().all(|p| p.value.is_finite() && p.value >= 0.0));
        for virtual_device in ["loop", "ram", "dm-"] {
            assert!(!device.starts_with(virtual_device));
        }
    }
}

#[tokio::test]
async fn ssl_reports_days_until_expiry_with_a_source_label_or_nothing() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    let sample = rig.take(&[SSL]);
    for p in &sample.metrics {
        assert_eq!(p.metric_key, "ssl.days_until_expiry");
        assert!(matches!(label(p, "source"), "config" | "scan"));
        assert!(p.value.is_finite());
    }
}

// ---------------------------------------------------------------------------------------------
// What a feature list switches on
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_feature_list_selects_the_families_and_the_order_does_not_depend_on_the_list() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    let only = |features: &[i32], prefix: &str, may_be_empty: bool| {
        let sample = rig.take(features);
        assert!(
            may_be_empty || !sample.metrics.is_empty(),
            "{features:?} gave nothing"
        );
        assert!(
            keys(&sample).iter().all(|k| k.starts_with(prefix)),
            "{features:?} gave {:?}",
            keys(&sample)
        );
    };
    only(&[CPU], "cpu.", false);
    only(&[MEMORY], "mem.", false);
    only(&[NETWORK], "net.", false);
    // a host (a minimal container) may have no mount that is not skipped
    only(&[FILESYSTEM], "fs.", true);

    // the memory family listed first still comes after the cpu family
    let sample = rig.take(&[MEMORY, CPU]);
    let ranks: Vec<u8> = keys(&sample).into_iter().map(rank).collect();
    assert!(ranks.windows(2).all(|w| w[0] <= w[1]));
    assert_eq!(ranks.first(), Some(&0));
    assert_eq!(ranks.last(), Some(&7));

    // a list of features the agent has no system collector for is a list, not "everything"
    for features in [&[PROCESSES][..], &[CONTAINERS], &[SERVICES], &[999], &[0]] {
        let sample = rig.take(features);
        assert!(
            sample.metrics.is_empty(),
            "{features:?} emitted {:?}",
            keys(&sample)
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Process, container and service data: the caches into the fields of the sample
// ---------------------------------------------------------------------------------------------

fn seed_process_world(rig: &Rig) {
    rig.seed_host_groups(vec![
        group("host-a", 5.0, "/usr/bin/alpha"),
        group("host-b", 50.0, "/usr/bin/beta"),
        group("host-c", 20.0, "/usr/bin/gamma"),
    ]);
    rig.seed_docker_groups(vec![group("dock-d", 1.0, ""), group("dock-e", 9.0, "")]);
    rig.seed_entries((1..=5).map(entry).collect());
    rig.seed_containers(vec![ContainerInfo {
        container_id: "c1".into(),
        name: "web".into(),
        ..Default::default()
    }]);
    rig.seed_services(vec![ServiceInfo {
        name: "nginx.service".into(),
        ..Default::default()
    }]);
}

/// Seed the world and take a sample at once. (On the old tree the caches were process-wide and the
/// threads of a collector that had been stopped cleared them when they woke, up to a minute later, so
/// a test seeded right before it read; the caches belong to the rig now, the habit stayed.)
fn take_world(
    rig: &Rig,
    features: &[i32],
    topn: usize,
    watches: &[ProcessWatch],
    entry_limit: usize,
    favorites: &[String],
) -> TelemetrySample {
    seed_process_world(rig);
    rig.take_with(features, topn, watches, entry_limit, favorites)
}

fn clear_caches(rig: &Rig) {
    rig.seed_host_groups(vec![]);
    rig.seed_docker_groups(vec![]);
    rig.seed_entries(vec![]);
    rig.seed_containers(vec![]);
    rig.seed_services(vec![]);
    rig.seed_web_stats(vec![]);
    rig.seed_stream_web(vec![]);
    rig.seed_discovery(None);
}

#[tokio::test]
async fn process_groups_are_the_top_n_of_the_host_then_the_top_n_of_docker() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    seed_process_world(&rig);

    // each side is sorted by cpu, cut to N, host first
    let sample = take_world(&rig, &[PROCESSES], 2, &[], 200, &[]);
    assert_eq!(
        ids(&sample.process_groups),
        vec!["host-b", "host-c", "dock-e", "dock-d"]
    );
    let sample = take_world(&rig, &[PROCESSES], 1, &[], 200, &[]);
    assert_eq!(ids(&sample.process_groups), vec!["host-b", "dock-e"]);
    // the same with an empty feature list (everything on)
    let sample = take_world(&rig, &[], 1, &[], 200, &[]);
    assert_eq!(ids(&sample.process_groups), vec!["host-b", "dock-e"]);
    assert!(sample.process_groups.iter().all(|g| !g.is_watched));
    clear_caches(&rig);
}

#[tokio::test]
async fn watches_and_favourites_add_the_groups_that_the_top_n_cut_off() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    seed_process_world(&rig);

    // a watch on a group outside the top 1 appends it, marked
    let watch = |id: &str| ProcessWatch {
        group_id: id.to_string(),
        ..Default::default()
    };
    let sample = take_world(&rig, &[PROCESSES], 1, &[watch("host-a")], 200, &[]);
    // (a watched group is appended to ITS side: the host's, before the docker groups)
    assert_eq!(
        ids(&sample.process_groups),
        vec!["host-b", "host-a", "dock-e"]
    );
    assert!(sample.process_groups[1].is_watched);
    // a watch on a group that is in the top N marks it and does not duplicate it
    let sample = take_world(&rig, &[PROCESSES], 1, &[watch("host-b")], 200, &[]);
    assert_eq!(ids(&sample.process_groups), vec!["host-b", "dock-e"]);
    assert!(sample.process_groups[0].is_watched);
    assert!(!sample.process_groups[1].is_watched);
    // an expired watch is no watch
    let expired = ProcessWatch {
        group_id: "host-a".into(),
        expires_at: Some(prost_types::Timestamp {
            seconds: 1,
            nanos: 0,
        }),
        ..Default::default()
    };
    let sample = take_world(&rig, &[PROCESSES], 1, &[expired], 200, &[]);
    assert_eq!(ids(&sample.process_groups), vec!["host-b", "dock-e"]);

    // a favourite is matched against the exe label or the group id of the HOST groups, appended and
    // marked; a group that is already in is not added twice
    let sample = take_world(&rig, &[PROCESSES], 1, &[], 200, &["alpha".to_string()]);
    assert_eq!(
        ids(&sample.process_groups),
        vec!["host-b", "dock-e", "host-a"]
    );
    assert!(sample.process_groups[2].is_watched);
    let sample = take_world(&rig, &[PROCESSES], 1, &[], 200, &["host-c".to_string()]);
    assert_eq!(
        ids(&sample.process_groups),
        vec!["host-b", "dock-e", "host-c"]
    );
    let sample = take_world(&rig, &[PROCESSES], 1, &[], 200, &["beta".to_string()]);
    assert_eq!(ids(&sample.process_groups), vec!["host-b", "dock-e"]);
    // docker groups are not offered to the favourites
    let sample = take_world(&rig, &[PROCESSES], 1, &[], 200, &["dock-d".to_string()]);
    assert_eq!(ids(&sample.process_groups), vec!["host-b", "dock-e"]);
    clear_caches(&rig);
}

#[tokio::test]
async fn process_entries_are_cut_to_the_entry_limit_and_a_zero_limit_gives_none() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    seed_process_world(&rig);
    let pids = |s: &TelemetrySample| s.process_entries.iter().map(|e| e.pid).collect::<Vec<_>>();
    assert_eq!(
        pids(&take_world(&rig, &[PROCESSES], 10, &[], 3, &[])),
        vec![1, 2, 3]
    );
    assert_eq!(
        pids(&take_world(&rig, &[PROCESSES], 10, &[], 200, &[])),
        vec![1, 2, 3, 4, 5]
    );
    assert!(take_world(&rig, &[PROCESSES], 10, &[], 0, &[])
        .process_entries
        .is_empty());
    clear_caches(&rig);
}

#[tokio::test]
async fn each_feature_gates_its_own_data_in_the_sample() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    let take = |features: &[i32]| {
        seed_process_world(&rig);
        rig.seed_web_stats(vec![web("a.test", "nginx", 60, 50, 0, 6, 4)]);
        rig.take(features)
    };
    let counts = |s: &TelemetrySample| {
        (
            s.process_groups.len(),
            s.process_entries.len(),
            s.containers.len(),
            s.services.len(),
            s.web_stats.len(),
        )
    };
    // the four features that are not system collectors, together: all of their data
    assert_eq!(
        counts(&take(&[PROCESSES, CONTAINERS, SERVICES, WEB_STATS])),
        (5, 5, 1, 1, 1)
    );
    assert_eq!(counts(&take(&[PROCESSES])), (5, 5, 0, 0, 0));
    assert_eq!(counts(&take(&[CONTAINERS])), (0, 0, 1, 0, 0));
    assert_eq!(counts(&take(&[SERVICES])), (0, 0, 0, 1, 0));
    assert_eq!(counts(&take(&[WEB_STATS])), (0, 0, 0, 0, 1));
    assert_eq!(counts(&take(&[CPU])), (0, 0, 0, 0, 0));
    assert_eq!(take(&[CONTAINERS]).containers[0].container_id, "c1");
    assert_eq!(take(&[SERVICES]).services[0].name, "nginx.service");
    clear_caches(&rig);
}

// ---------------------------------------------------------------------------------------------
// Web stats: the points derived from the entries; stream web is read whatever the features are
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn web_stats_become_seven_points_per_entry_after_the_system_metrics() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    clear_caches(&rig);
    let take = |features: &[i32]| {
        rig.seed_web_stats(vec![
            web("a.test", "nginx", 120, 100, 4, 10, 6),
            web("b.test", "apache", 0, 0, 0, 3, 0),
        ]);
        rig.take(features)
    };
    let sample = take(&[WEB_STATS]);
    assert_eq!(sample.web_stats.len(), 2);
    assert_eq!(sample.metrics.len(), 14);
    let expected_keys = [
        "web.requests_per_min",
        "web.2xx_per_min",
        "web.3xx_per_min",
        "web.4xx_per_min",
        "web.5xx_per_min",
        "web.error_rate_pct",
        "web.requests_per_sec",
    ];
    let (first, second) = sample.metrics.split_at(7);
    for (block, vhost, server) in [(first, "a.test", "nginx"), (second, "b.test", "apache")] {
        assert_eq!(
            block
                .iter()
                .map(|p| p.metric_key.as_str())
                .collect::<Vec<_>>(),
            expected_keys
        );
        assert!(block.iter().all(|p| p.labels.len() == 2
            && label(p, "vhost") == vhost
            && label(p, "server") == server));
    }
    let values = |block: &[MetricPoint]| block.iter().map(|p| p.value).collect::<Vec<_>>();
    // errors are (4xx + 5xx) over the requests, as a percent; the rate per second is per minute / 60
    assert_eq!(
        values(first),
        vec![120.0, 100.0, 4.0, 10.0, 6.0, 16.0 / 120.0 * 100.0, 2.0]
    );
    // zero requests: the denominator is 1, not 0
    assert_eq!(values(second), vec![0.0, 0.0, 0.0, 3.0, 0.0, 300.0, 0.0]);

    // with a system family listed too, the web points come last
    let sample = take(&[CPU, WEB_STATS]);
    let ranks: Vec<u8> = keys(&sample).into_iter().map(rank).collect();
    assert!(ranks.windows(2).all(|w| w[0] <= w[1]));
    assert_eq!(ranks.last(), Some(&12));
    // without the feature, no web point
    assert!(take(&[CPU])
        .metrics
        .iter()
        .all(|m| !m.metric_key.starts_with("web.")));
    clear_caches(&rig);
}

#[tokio::test]
async fn stream_web_and_its_discovery_are_read_whatever_the_features_are() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::new();
    clear_caches(&rig);
    // seeded right before every read: see `take_world`
    let seed = || {
        rig.seed_stream_web(vec![StreamWebEntry {
            container_key: "shop".into(),
            requests_per_min: 9,
            ..Default::default()
        }]);
        rig.seed_discovery(Some(WebServerDiscovery {
            native_detected: true,
            ..Default::default()
        }));
    };
    for features in [&[CPU][..], &[WEB_STATS], &[999], &[PROCESSES]] {
        seed();
        let sample = rig.take(features);
        assert_eq!(sample.stream_web.len(), 1, "{features:?}");
        assert_eq!(sample.stream_web[0].container_key, "shop");
        assert!(sample
            .web_discovery
            .as_ref()
            .is_some_and(|d| d.native_detected));
    }
    rig.seed_discovery(None);
    assert!(rig.take(&[999]).web_discovery.is_none());
    clear_caches(&rig);
}

// ---------------------------------------------------------------------------------------------
// The on-demand collectors: which run for which list (the AtomicBool flags)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_collectors_run_for_the_features_in_the_list_and_an_empty_list_runs_them_all() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::live();
    assert_eq!(rig.running(), NONE);

    rig.apply(&[]);
    assert_eq!(rig.running(), ALL);

    // only the processes: the host process thread and the docker group task go together
    rig.apply(&[PROCESSES]);
    assert_eq!(
        rig.running(),
        Running {
            processes: true,
            docker: true,
            ..NONE
        }
    );
    // the same list again changes nothing
    rig.apply(&[PROCESSES]);
    assert_eq!(
        rig.running(),
        Running {
            processes: true,
            docker: true,
            ..NONE
        }
    );

    rig.apply(&[CONTAINERS, SERVICES]);
    assert_eq!(
        rig.running(),
        Running {
            containers: true,
            services: true,
            ..NONE
        }
    );
    rig.apply(&[WEB_STATS]);
    assert_eq!(rig.running(), Running { web: true, ..NONE });
    // system metric features are not collectors: nothing runs for them
    rig.apply(&[CPU, MEMORY, NETWORK, DISK_IO, FILESYSTEM, SSL]);
    assert_eq!(rig.running(), NONE);
    rig.apply(&[]);
    assert_eq!(rig.running(), ALL);
    rig.apply(&[999]);
    assert_eq!(rig.running(), NONE);
    rig.apply(&[]);
    assert_eq!(
        rig.running_after_drop(),
        NONE,
        "the drop left a collector running"
    );
}

/// Stopping a collector empties its cache at once (the viewer that asked for it is gone); the web
/// collectors empty theirs when their thread ends, and the discovery flags stay.
#[tokio::test]
async fn stopping_a_collector_empties_its_cache_and_the_discovery_stays() {
    let _serial = SERIAL.lock().await;
    let rig = Rig::live();
    clear_caches(&rig);
    rig.apply(&[]);
    // the first rounds of the live collectors are over before the caches are filled by the test
    tokio::time::sleep(Duration::from_millis(1500)).await;
    seed_process_world(&rig);
    rig.seed_web_stats(vec![web("a.test", "nginx", 1, 1, 0, 0, 0)]);
    rig.seed_stream_web(vec![StreamWebEntry::default()]);
    rig.seed_discovery(Some(WebServerDiscovery {
        native_detected: true,
        ..Default::default()
    }));

    rig.apply(&[CPU]);
    // the threads leave at their next check: wait until every cache is empty
    let mut sizes = rig.cache_sizes();
    for _ in 0..60 {
        if sizes == [0; 7] {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        sizes = rig.cache_sizes();
    }
    assert_eq!(
        sizes, [0; 7],
        "host, docker, entries, containers, services, web, stream web"
    );
    assert!(
        rig.discovery().is_some_and(|d| d.native_detected),
        "the discovery is owned by the always-on loop, a stop does not clear it"
    );
    drop(rig);
    clear_caches(&Rig::new());
}

/// The cadences and limits of the background collectors (a refresh period is not observable without
/// waiting for it): host processes every 2 s (a fresh `System` every 30th round, 500 entries), docker
/// groups and container infos every 2 s with a 5 s budget, services every 10 s. On the old tree this
/// test counted the literals in the text of `metrics/mod.rs`; the constants have names now, and
/// the values are the same.
#[test]
fn the_background_cadences_are_the_ones_of_the_old_collectors() {
    assert_eq!(
        process::HOST_REFRESH,
        Duration::from_secs(2),
        "host process period"
    );
    assert_eq!(
        process::DOCKER_REFRESH,
        Duration::from_secs(2),
        "docker period"
    );
    assert_eq!(
        process::DOCKER_BUDGET,
        Duration::from_millis(5000),
        "docker budget"
    );
    assert_eq!(
        services::SERVICES_REFRESH,
        Duration::from_secs(10),
        "service period"
    );
    assert_eq!(
        process::FULL_REFRESH_EVERY,
        30,
        "a fresh System every 30th round"
    );
    assert_eq!(process::MAX_ENTRIES, 500, "entries kept");
}
