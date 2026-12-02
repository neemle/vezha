//! VEZHA-208 S1c, characterization first: the default sample of the host collectors as it is BEFORE the
//! cadence classes and the opt-in keys, pinned over 25 simulated seconds through the real scheduler on a
//! clock the test moves by hand.
//!
//! What is pinned (`golden_summary`): for every collector of the default registry its period, jitter and
//! series budget, and for every host key it emits, the number of series and the number of seconds (of the
//! 25) the key was in the sample. The seconds are the cadence: a key of a one-second collector is in 24 of
//! 25 samples (a rate needs two readings), a key of a ten-second collector in two or three. The fixture is
//! `world` of the breadth tests (a full host: PSI, sensors, a battery, huge pages, swap, driver error counts),
//! its counters growing a step every second.
//!
//! The first commit of S1c held this file with the expectation of the unchanged tree (`GOLDEN_BEFORE`, kept
//! as it was); the commit that changes the cadences added `GOLDEN_AFTER`, so the difference of the two is the
//! change and nothing else (`the_change_only_takes_things_away_and_leaves_the_keys_of_s1_alone` states it).
//! `the_s1_keys_are_untouched` is the part that never changes: the 17 keys of S1 and their collectors, at
//! one second, in every sample.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::ports::collector::{Platform, Samples};
use crate::ports::registry::CollectorRegistry;
use crate::ports::scheduler::Scheduler;

/// The host collectors of the default registry (the process, container, service, web and certificate
/// collectors are not host metrics and need a real machine).
const NOT_HOST: [&str; 6] = [
    "ssl",
    "processes",
    "containers",
    "services",
    "web_stats",
    "stream_web",
];

const SECONDS: u64 = 25;

/// The default registry over the scripted full host, switched on as an empty feature list does.
fn registry(r: &Rig) -> Arc<CollectorRegistry> {
    let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
    for c in default_collectors(r.p(), r.c()) {
        if !NOT_HOST.contains(&c.describe().id.as_str()) {
            registry.register(c);
        }
    }
    registry.apply_features(&[]);
    registry
}

/// The samples of `SECONDS` seconds, one per second, the counters of the world growing a step each.
async fn samples(registry: Arc<CollectorRegistry>, r: &Rig) -> Vec<Samples> {
    let mut scheduler = Scheduler::new(registry, r.clock.clone() as Arc<dyn Clock>);
    let mut out = Vec::new();
    for t in 0..SECONDS {
        r.clock.set(Duration::from_secs(t));
        world(&r.probe, t + 1, true);
        let (sample, report) = scheduler.collect(CollectCtx::default()).await;
        assert!(
            report.timed_out.is_empty() && report.failed.is_empty(),
            "second {t}: {report:?}"
        );
        out.push(sample);
    }
    out
}

/// `id every Ns jitter Ns budget B` per collector, then `id key series=S seconds=M` per key.
fn summary(registry: &CollectorRegistry, samples: &[Samples]) -> Vec<String> {
    let mut lines = Vec::new();
    let mut order = Vec::new();
    for (spec, _) in registry.snapshot() {
        lines.push(format!(
            "{} every {}s jitter {}s budget {}",
            spec.id,
            spec.interval.as_secs(),
            spec.jitter.as_secs(),
            spec.series_budget
                .map_or("none".to_string(), |b| b.to_string())
        ));
        order.push(spec.id);
    }
    // (collector, key) -> (series, seconds)
    let mut keys: BTreeMap<(usize, String), (BTreeSet<String>, usize)> = BTreeMap::new();
    for sample in samples {
        let mut in_this: BTreeSet<(usize, String)> = BTreeSet::new();
        for p in &sample.metrics {
            let d = descriptor(&p.metric_key).expect("a host key has a descriptor");
            let at = order
                .iter()
                .position(|id| id == d.collector)
                .expect("the collector is registered");
            let mut labels: Vec<String> =
                p.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
            labels.sort();
            keys.entry((at, p.metric_key.clone()))
                .or_default()
                .0
                .insert(labels.join(","));
            in_this.insert((at, p.metric_key.clone()));
        }
        for k in in_this {
            keys.get_mut(&k).unwrap().1 += 1;
        }
    }
    for ((at, key), (series, seconds)) in keys {
        lines.push(format!(
            "{} {key} series={} seconds={seconds}",
            order[at],
            series.len()
        ));
    }
    let total: usize = samples.iter().map(|s| s.metrics.len()).sum();
    lines.push(format!("points in {SECONDS} seconds: {total}"));
    lines
}

/// What the unchanged tree (`e3d179fb`, S1b with its QA) sends by default.
const GOLDEN_BEFORE: &str = r"
cpu every 1s jitter 0s budget none
memory every 1s jitter 0s budget none
network every 1s jitter 0s budget none
disk every 1s jitter 0s budget none
filesystem every 1s jitter 0s budget none
cpu_detail every 1s jitter 0s budget 64
memory_detail every 1s jitter 0s budget 64
network_detail every 1s jitter 0s budget 256
disk_detail every 1s jitter 0s budget 320
network_state every 10s jitter 5s budget 160
inodes every 10s jitter 5s budget 192
system every 10s jitter 5s budget 256
cpu cpu.core_iowait_pct series=2 seconds=25
cpu cpu.core_pct series=2 seconds=25
cpu cpu.iowait_pct series=1 seconds=25
cpu cpu.total_pct series=1 seconds=25
memory mem.free_mib series=1 seconds=25
memory mem.free_pct series=1 seconds=25
memory mem.ram_total_mib series=1 seconds=25
memory mem.ram_used_mib series=1 seconds=25
network net.rx_kib_s series=2 seconds=25
network net.tx_kib_s series=2 seconds=25
disk disk.read_iops series=1 seconds=24
disk disk.read_kib_s series=1 seconds=24
disk disk.write_iops series=1 seconds=24
disk disk.write_kib_s series=1 seconds=24
filesystem fs.free_mib series=2 seconds=25
filesystem fs.free_pct series=2 seconds=25
filesystem fs.total_mib series=2 seconds=25
cpu_detail cpu.guest_pct series=1 seconds=24
cpu_detail cpu.idle_pct series=1 seconds=24
cpu_detail cpu.iowait_now_pct series=1 seconds=24
cpu_detail cpu.irq_pct series=1 seconds=24
cpu_detail cpu.nice_pct series=1 seconds=24
cpu_detail cpu.softirq_pct series=1 seconds=24
cpu_detail cpu.steal_pct series=1 seconds=24
cpu_detail cpu.system_pct series=1 seconds=24
cpu_detail cpu.user_pct series=1 seconds=24
cpu_detail load.avg_15m series=1 seconds=25
cpu_detail load.avg_1m series=1 seconds=25
cpu_detail load.avg_5m series=1 seconds=25
cpu_detail proc.blocked series=1 seconds=25
cpu_detail proc.forks_s series=1 seconds=24
cpu_detail proc.running series=1 seconds=25
cpu_detail proc.tasks_total series=1 seconds=25
cpu_detail sys.context_switches_s series=1 seconds=24
cpu_detail sys.interrupts_s series=1 seconds=24
cpu_detail sys.softirqs_s series=1 seconds=24
memory_detail mem.anon_mib series=1 seconds=25
memory_detail mem.available_mib series=1 seconds=25
memory_detail mem.available_pct series=1 seconds=25
memory_detail mem.buffers_mib series=1 seconds=25
memory_detail mem.cached_mib series=1 seconds=25
memory_detail mem.committed_mib series=1 seconds=25
memory_detail mem.dirty_mib series=1 seconds=25
memory_detail mem.hugepages_free series=1 seconds=25
memory_detail mem.hugepages_total series=1 seconds=25
memory_detail mem.hugepages_total_mib series=1 seconds=25
memory_detail mem.mapped_mib series=1 seconds=25
memory_detail mem.shmem_mib series=1 seconds=25
memory_detail mem.slab_mib series=1 seconds=25
memory_detail mem.slab_reclaimable_mib series=1 seconds=25
memory_detail mem.slab_unreclaimable_mib series=1 seconds=25
memory_detail mem.writeback_mib series=1 seconds=25
memory_detail swap.free_mib series=1 seconds=25
memory_detail swap.in_kib_s series=1 seconds=24
memory_detail swap.out_kib_s series=1 seconds=24
memory_detail swap.total_mib series=1 seconds=25
memory_detail swap.used_mib series=1 seconds=25
memory_detail swap.used_pct series=1 seconds=25
memory_detail vm.major_faults_s series=1 seconds=24
memory_detail vm.oom_kills_s series=1 seconds=24
memory_detail vm.page_faults_s series=1 seconds=24
memory_detail vm.paged_in_kib_s series=1 seconds=24
memory_detail vm.paged_out_kib_s series=1 seconds=24
network_detail net.rx_drops_s series=2 seconds=24
network_detail net.rx_errors_s series=2 seconds=24
network_detail net.rx_packets_s series=2 seconds=24
network_detail net.tx_drops_s series=2 seconds=24
network_detail net.tx_errors_s series=2 seconds=24
network_detail net.tx_packets_s series=2 seconds=24
disk_detail disk.avg_queue series=1 seconds=24
disk_detail disk.await_ms series=1 seconds=24
disk_detail disk.inflight series=1 seconds=24
disk_detail disk.io_errors_s series=1 seconds=24
disk_detail disk.read_await_ms series=1 seconds=24
disk_detail disk.read_merged_s series=1 seconds=24
disk_detail disk.util_pct series=1 seconds=24
disk_detail disk.write_await_ms series=1 seconds=24
disk_detail disk.write_merged_s series=1 seconds=24
network_state ip.in_discards_s series=1 seconds=2
network_state ip.out_discards_s series=1 seconds=2
network_state net.speed_mbit series=1 seconds=3
network_state sock.in_use series=2 seconds=3
network_state sock.tcp_allocated series=1 seconds=3
network_state sock.tcp_mem_kib series=1 seconds=3
network_state sock.tcp_orphans series=1 seconds=3
network_state sock.total series=1 seconds=3
network_state sock.udp_mem_kib series=1 seconds=3
network_state tcp.active_opens_s series=1 seconds=2
network_state tcp.attempt_fails_s series=1 seconds=2
network_state tcp.connections series=11 seconds=3
network_state tcp.estab_resets_s series=1 seconds=2
network_state tcp.in_errors_s series=1 seconds=2
network_state tcp.out_resets_s series=1 seconds=2
network_state tcp.passive_opens_s series=1 seconds=2
network_state tcp.retrans_segs_s series=1 seconds=2
network_state udp.in_datagrams_s series=1 seconds=2
network_state udp.in_errors_s series=1 seconds=2
network_state udp.no_ports_s series=1 seconds=2
network_state udp.out_datagrams_s series=1 seconds=2
network_state udp.rcvbuf_errors_s series=1 seconds=2
network_state udp.sndbuf_errors_s series=1 seconds=2
inodes fs.inodes_free series=2 seconds=3
inodes fs.inodes_total series=2 seconds=3
inodes fs.inodes_used_pct series=2 seconds=3
system power.ac_online series=1 seconds=3
system power.battery_pct series=1 seconds=3
system psi.full_pct series=9 seconds=3
system psi.some_pct series=9 seconds=3
system sensor.fan_rpm series=1 seconds=3
system sensor.temp_celsius series=1 seconds=3
system sys.entropy_bits series=1 seconds=3
system sys.fd_allocated series=1 seconds=3
system sys.fd_max series=1 seconds=3
system sys.fd_used_pct series=1 seconds=3
system sys.uptime_s series=1 seconds=3
points in 25 seconds: 2416
";

/// What the tree of S1c sends by default (no `[host_metrics]` table): the same collectors, the CPU states
/// and swapping every second, the rest every ten seconds, the 19 opt-in keys not at all.
const GOLDEN_AFTER: &str = r"
cpu every 1s jitter 0s budget none
memory every 1s jitter 0s budget none
network every 1s jitter 0s budget none
disk every 1s jitter 0s budget none
filesystem every 1s jitter 0s budget none
cpu_detail every 1s jitter 0s budget 64
memory_detail every 1s jitter 0s budget 64
network_detail every 10s jitter 5s budget 256
disk_detail every 10s jitter 5s budget 320
network_state every 10s jitter 5s budget 160
inodes every 10s jitter 5s budget 192
system every 10s jitter 5s budget 256
cpu cpu.core_iowait_pct series=2 seconds=25
cpu cpu.core_pct series=2 seconds=25
cpu cpu.iowait_pct series=1 seconds=25
cpu cpu.total_pct series=1 seconds=25
memory mem.free_mib series=1 seconds=25
memory mem.free_pct series=1 seconds=25
memory mem.ram_total_mib series=1 seconds=25
memory mem.ram_used_mib series=1 seconds=25
network net.rx_kib_s series=2 seconds=25
network net.tx_kib_s series=2 seconds=25
disk disk.read_iops series=1 seconds=24
disk disk.read_kib_s series=1 seconds=24
disk disk.write_iops series=1 seconds=24
disk disk.write_kib_s series=1 seconds=24
filesystem fs.free_mib series=2 seconds=25
filesystem fs.free_pct series=2 seconds=25
filesystem fs.total_mib series=2 seconds=25
cpu_detail cpu.guest_pct series=1 seconds=24
cpu_detail cpu.idle_pct series=1 seconds=24
cpu_detail cpu.iowait_now_pct series=1 seconds=24
cpu_detail cpu.irq_pct series=1 seconds=24
cpu_detail cpu.nice_pct series=1 seconds=24
cpu_detail cpu.softirq_pct series=1 seconds=24
cpu_detail cpu.steal_pct series=1 seconds=24
cpu_detail cpu.system_pct series=1 seconds=24
cpu_detail cpu.user_pct series=1 seconds=24
cpu_detail load.avg_15m series=1 seconds=3
cpu_detail load.avg_1m series=1 seconds=3
cpu_detail load.avg_5m series=1 seconds=3
cpu_detail proc.blocked series=1 seconds=3
cpu_detail proc.forks_s series=1 seconds=2
cpu_detail proc.running series=1 seconds=3
cpu_detail proc.tasks_total series=1 seconds=3
cpu_detail sys.context_switches_s series=1 seconds=2
cpu_detail sys.interrupts_s series=1 seconds=2
cpu_detail sys.softirqs_s series=1 seconds=2
memory_detail mem.anon_mib series=1 seconds=3
memory_detail mem.available_mib series=1 seconds=3
memory_detail mem.available_pct series=1 seconds=3
memory_detail mem.buffers_mib series=1 seconds=3
memory_detail mem.cached_mib series=1 seconds=3
memory_detail mem.committed_mib series=1 seconds=3
memory_detail mem.dirty_mib series=1 seconds=3
memory_detail mem.mapped_mib series=1 seconds=3
memory_detail mem.shmem_mib series=1 seconds=3
memory_detail mem.slab_mib series=1 seconds=3
memory_detail mem.writeback_mib series=1 seconds=3
memory_detail swap.free_mib series=1 seconds=3
memory_detail swap.in_kib_s series=1 seconds=24
memory_detail swap.out_kib_s series=1 seconds=24
memory_detail swap.total_mib series=1 seconds=3
memory_detail swap.used_mib series=1 seconds=3
memory_detail swap.used_pct series=1 seconds=3
memory_detail vm.major_faults_s series=1 seconds=24
memory_detail vm.oom_kills_s series=1 seconds=24
memory_detail vm.page_faults_s series=1 seconds=2
memory_detail vm.paged_in_kib_s series=1 seconds=2
memory_detail vm.paged_out_kib_s series=1 seconds=2
network_detail net.rx_drops_s series=2 seconds=1
network_detail net.rx_errors_s series=2 seconds=1
network_detail net.rx_packets_s series=2 seconds=1
network_detail net.tx_drops_s series=2 seconds=1
network_detail net.tx_errors_s series=2 seconds=1
network_detail net.tx_packets_s series=2 seconds=1
disk_detail disk.avg_queue series=1 seconds=2
disk_detail disk.await_ms series=1 seconds=2
disk_detail disk.inflight series=1 seconds=2
disk_detail disk.read_await_ms series=1 seconds=2
disk_detail disk.util_pct series=1 seconds=2
disk_detail disk.write_await_ms series=1 seconds=2
network_state net.speed_mbit series=1 seconds=3
network_state sock.tcp_mem_kib series=1 seconds=3
network_state sock.tcp_orphans series=1 seconds=3
network_state sock.total series=1 seconds=3
network_state tcp.active_opens_s series=1 seconds=2
network_state tcp.attempt_fails_s series=1 seconds=2
network_state tcp.connections series=11 seconds=3
network_state tcp.estab_resets_s series=1 seconds=2
network_state tcp.in_errors_s series=1 seconds=2
network_state tcp.out_resets_s series=1 seconds=2
network_state tcp.passive_opens_s series=1 seconds=2
network_state tcp.retrans_segs_s series=1 seconds=2
network_state udp.in_datagrams_s series=1 seconds=2
network_state udp.in_errors_s series=1 seconds=2
network_state udp.out_datagrams_s series=1 seconds=2
inodes fs.inodes_free series=2 seconds=3
inodes fs.inodes_total series=2 seconds=3
inodes fs.inodes_used_pct series=2 seconds=3
system power.ac_online series=1 seconds=3
system power.battery_pct series=1 seconds=3
system psi.some_pct series=9 seconds=3
system sensor.fan_rpm series=1 seconds=3
system sensor.temp_celsius series=1 seconds=3
system sys.fd_allocated series=1 seconds=3
system sys.fd_used_pct series=1 seconds=3
system sys.uptime_s series=1 seconds=3
points in 25 seconds: 1140
";

#[tokio::test(flavor = "multi_thread")]
async fn the_default_sample_of_the_host_collectors_after_s1c() {
    let r = Rig::new();
    let registry = registry(&r);
    let samples = samples(registry.clone(), &r).await;
    let got = summary(&registry, &samples).join("\n");
    assert_eq!(got.trim(), GOLDEN_AFTER.trim(), "\n{got}\n");
}

/// The part of a golden that is a key's line: `collector key series=S seconds=M`.
fn keys_of_golden(golden: &str) -> BTreeMap<(String, String), (usize, usize)> {
    golden
        .lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let number = |s: &str, name: &str| s.strip_prefix(name)?.parse::<usize>().ok();
            if w.len() == 4 {
                Some((
                    (w[0].to_string(), w[1].to_string()),
                    (number(w[2], "series=")?, number(w[3], "seconds=")?),
                ))
            } else {
                None
            }
        })
        .collect()
}

/// The change from the golden of S1b to the golden of S1c is what the decision said and nothing else: no
/// key is added, no key has more series or is in more seconds, the 17 keys of S1 are exactly as they were,
/// and the sample is smaller.
#[test]
fn the_change_only_takes_things_away_and_leaves_the_keys_of_s1_alone() {
    let (before, after) = (keys_of_golden(GOLDEN_BEFORE), keys_of_golden(GOLDEN_AFTER));
    assert_eq!(before.len(), 115);
    for (key, (series, seconds)) in &after {
        let (was_series, was_seconds) = before.get(key).unwrap_or_else(|| panic!("{key:?} is new"));
        assert!(series <= was_series && seconds <= was_seconds, "{key:?}");
    }
    let natives = ["cpu", "memory", "network", "disk", "filesystem"];
    for (key, was) in before
        .iter()
        .filter(|((c, _), _)| natives.contains(&c.as_str()))
    {
        assert_eq!(after.get(key), Some(was), "{key:?}: a key of S1 changed");
    }
    // 19 keys are gone, 96 are left
    assert_eq!(before.len() - after.len(), 19);
    let points = |g: &str| -> usize {
        g.lines()
            .find_map(|l| l.strip_prefix(&format!("points in {SECONDS} seconds: ")))
            .and_then(|n| n.parse().ok())
            .expect("the total")
    };
    assert!(points(GOLDEN_AFTER) < points(GOLDEN_BEFORE));
}

/// The 17 keys of S1: their five collectors run every second with no budget and no jitter, and every
/// key is in every sample from the second one (the first has no rates). This does not change in S1c.
#[tokio::test(flavor = "multi_thread")]
async fn the_s1_keys_are_untouched() {
    let r = Rig::new();
    let registry = registry(&r);
    let samples = samples(registry.clone(), &r).await;
    let natives = ["cpu", "memory", "network", "disk", "filesystem"];
    for (spec, _) in registry.snapshot() {
        if natives.contains(&spec.id.as_str()) {
            assert_eq!(spec.interval, Duration::from_secs(1), "{}", spec.id);
            assert_eq!(spec.jitter, Duration::ZERO, "{}", spec.id);
            assert_eq!(spec.series_budget, None, "{}", spec.id);
        }
    }
    let s1: Vec<&str> = HOST_METRICS
        .iter()
        .filter(|d| natives.contains(&d.collector))
        .map(|d| d.key)
        .collect();
    assert_eq!(s1.len(), 17);
    for key in &s1 {
        // disk rates need two readings; every other key is there from the first second
        let first = if key.starts_with("disk.") { 1 } else { 0 };
        for (t, s) in samples.iter().enumerate().skip(first) {
            assert!(
                s.metrics.iter().any(|p| &p.metric_key == key),
                "{key} is missing from second {t}"
            );
        }
    }
}
