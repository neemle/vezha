//! VEZHA-208 S1c: the classes of the host keys (`default`, `interval_s`, `extra_set`, `why` of
//! `descriptors.rs`), the cadence they give the collectors (`cadence.rs`) on a clock the test moves by
//! hand, and the opt-in table the operator writes (`host_config.rs`).
//!
//! The fixtures are those of the breadth tests (`Probe`, `Rig`, `world`, `run`): a scripted full host whose
//! counters grow a step every second, so that a rate has a known value (1 000 context switches a second
//! and so on) however long the interval it was measured over.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::adapters::collectors::cadence::keys_by_period;
use crate::adapters::collectors::descriptors::{DefaultClass, EXTRA_SETS, FAST_S, SLOW_S};
use crate::adapters::collectors::host_config::{self, HostMetricsConfig, MAX_NAMES};
use crate::adapters::collectors::{host_cadenced, native_registry_with, Cadenced, FAMILIES};
use crate::ports::collector::DEFAULT_INTERVAL;
use crate::ports::config::ConfigStore;
use crate::ports::registry::CollectorRegistry;
use crate::ports::scheduler::Scheduler;

// ── fixtures ────────────────────────────────────────────────────────────────────────────────────

fn cadenced(r: &Rig, id: &str, config: &HostMetricsConfig) -> Cadenced {
    let make = FAMILIES.iter().find(|(i, _)| *i == id).expect("a family").1;
    Cadenced::for_family(id, config, || make(r.p(), r.c()))
}

/// The family as S1b registered it: every key on every run.
fn family(r: &Rig, id: &str) -> Arc<dyn Collector> {
    let make = FAMILIES.iter().find(|(i, _)| *i == id).expect("a family").1;
    make(r.p(), r.c())
}

/// `n` calls of `c` one second apart (the world's counters grow a step a second; `setup(t)` may then
/// change the probe for second `t`).
fn calls(r: &Rig, c: &dyn Collector, n: u64, setup: impl Fn(u64, &Probe)) -> Vec<Vec<MetricPoint>> {
    (0..n)
        .map(|t| {
            world(&r.probe, t + 1, true);
            setup(t, &r.probe);
            let out = run(c);
            r.tick(1.0);
            out
        })
        .collect()
}

fn plain_calls(r: &Rig, c: &dyn Collector, n: u64) -> Vec<Vec<MetricPoint>> {
    calls(r, c, n, |_, _| {})
}

/// The numbers of the calls that carried `key`.
fn at(out: &[Vec<MetricPoint>], key: &str) -> Vec<usize> {
    out.iter()
        .enumerate()
        .filter(|(_, points)| points.iter().any(|p| p.metric_key == key))
        .map(|(i, _)| i)
        .collect()
}

fn keys_of(points: &[MetricPoint]) -> BTreeSet<String> {
    points.iter().map(|p| p.metric_key.clone()).collect()
}

fn sorted(points: &[MetricPoint]) -> Vec<String> {
    let mut lines = text(points);
    lines.sort();
    lines
}

const CPU_STATES: [&str; 9] = [
    "cpu.user_pct",
    "cpu.nice_pct",
    "cpu.system_pct",
    "cpu.idle_pct",
    "cpu.iowait_now_pct",
    "cpu.irq_pct",
    "cpu.softirq_pct",
    "cpu.steal_pct",
    "cpu.guest_pct",
];

fn range(from: usize, to: usize) -> Vec<usize> {
    (from..to).collect()
}

// ── the classes of the descriptor table ─────────────────────────────────────────────────────────

/// Every row says how its key is collected and why, and the three fields agree: `always` is the second,
/// `slow` and `opt_in` ten seconds, only an opt-in key has a group, the reason is a sentence. A row
/// cannot be added without them (the constructor of the table asks for them); this is what a row that
/// names the wrong ones fails.
#[test]
fn every_key_has_a_class_an_interval_a_group_where_it_is_opt_in_and_a_reason() {
    for d in HOST_METRICS {
        let (interval, set) = match d.default {
            DefaultClass::Always => (FAST_S, false),
            DefaultClass::Slow => (SLOW_S, false),
            DefaultClass::OptIn => (SLOW_S, true),
        };
        assert_eq!(d.interval_s, interval, "{}: the period of its class", d.key);
        assert_eq!(
            d.extra_set.is_some(),
            set,
            "{}: only opt-in has a group",
            d.key
        );
        assert!(
            d.why.len() >= 40 && d.why.ends_with('.') && d.why.starts_with(char::is_uppercase),
            "{}: the reason is a sentence: {:?}",
            d.key,
            d.why
        );
    }
}

/// The classification, key by key. A new key fails this test until its class is written here too, which
/// is what makes a class a decision: the table, the cadence and the frontend catalog all follow the row.
#[test]
fn the_classes_are_pinned_key_by_key() {
    let got: Vec<String> = HOST_METRICS
        .iter()
        .map(|d| {
            format!(
                "{} {} {}s {}",
                d.key,
                d.default.name(),
                d.interval_s,
                d.extra_set.unwrap_or("-")
            )
        })
        .collect();
    assert_eq!(
        got.join("\n").trim(),
        GOLDEN_CLASSES.trim(),
        "\n{}\n",
        got.join("\n")
    );
}

const GOLDEN_CLASSES: &str = r"
cpu.total_pct always 1s -
cpu.core_pct always 1s -
cpu.iowait_pct always 1s -
cpu.core_iowait_pct always 1s -
mem.ram_used_mib always 1s -
mem.ram_total_mib always 1s -
mem.free_mib always 1s -
mem.free_pct always 1s -
net.rx_kib_s always 1s -
net.tx_kib_s always 1s -
disk.read_iops always 1s -
disk.write_iops always 1s -
disk.read_kib_s always 1s -
disk.write_kib_s always 1s -
fs.total_mib always 1s -
fs.free_mib always 1s -
fs.free_pct always 1s -
cpu.user_pct always 1s -
cpu.nice_pct always 1s -
cpu.system_pct always 1s -
cpu.idle_pct always 1s -
cpu.iowait_now_pct always 1s -
cpu.irq_pct always 1s -
cpu.softirq_pct always 1s -
cpu.steal_pct always 1s -
cpu.guest_pct always 1s -
load.avg_1m slow 10s -
load.avg_5m slow 10s -
load.avg_15m slow 10s -
sys.context_switches_s slow 10s -
sys.interrupts_s slow 10s -
sys.softirqs_s slow 10s -
proc.running slow 10s -
proc.blocked slow 10s -
proc.tasks_total slow 10s -
proc.forks_s slow 10s -
mem.available_mib slow 10s -
mem.available_pct slow 10s -
mem.buffers_mib slow 10s -
mem.cached_mib slow 10s -
mem.slab_mib slow 10s -
mem.slab_reclaimable_mib opt_in 10s slab_detail
mem.slab_unreclaimable_mib opt_in 10s slab_detail
mem.dirty_mib slow 10s -
mem.writeback_mib slow 10s -
mem.shmem_mib slow 10s -
mem.mapped_mib slow 10s -
mem.anon_mib slow 10s -
mem.committed_mib slow 10s -
mem.hugepages_total opt_in 10s hugepages
mem.hugepages_free opt_in 10s hugepages
mem.hugepages_total_mib opt_in 10s hugepages
swap.total_mib slow 10s -
swap.free_mib slow 10s -
swap.used_mib slow 10s -
swap.used_pct slow 10s -
swap.in_kib_s always 1s -
swap.out_kib_s always 1s -
vm.page_faults_s slow 10s -
vm.major_faults_s always 1s -
vm.paged_in_kib_s slow 10s -
vm.paged_out_kib_s slow 10s -
vm.oom_kills_s always 1s -
net.rx_packets_s slow 10s -
net.tx_packets_s slow 10s -
net.rx_errors_s slow 10s -
net.tx_errors_s slow 10s -
net.rx_drops_s slow 10s -
net.tx_drops_s slow 10s -
disk.util_pct slow 10s -
disk.await_ms slow 10s -
disk.read_await_ms slow 10s -
disk.write_await_ms slow 10s -
disk.avg_queue slow 10s -
disk.inflight slow 10s -
disk.read_merged_s opt_in 10s disk_io_detail
disk.write_merged_s opt_in 10s disk_io_detail
disk.io_errors_s opt_in 10s disk_io_detail
tcp.connections slow 10s -
sock.total slow 10s -
sock.in_use opt_in 10s socket_detail
sock.tcp_orphans slow 10s -
sock.tcp_allocated opt_in 10s socket_detail
sock.tcp_mem_kib slow 10s -
sock.udp_mem_kib opt_in 10s socket_detail
tcp.retrans_segs_s slow 10s -
tcp.active_opens_s slow 10s -
tcp.passive_opens_s slow 10s -
tcp.attempt_fails_s slow 10s -
tcp.estab_resets_s slow 10s -
tcp.in_errors_s slow 10s -
tcp.out_resets_s slow 10s -
udp.in_datagrams_s slow 10s -
udp.out_datagrams_s slow 10s -
udp.in_errors_s slow 10s -
udp.no_ports_s opt_in 10s network_errors
udp.rcvbuf_errors_s opt_in 10s network_errors
udp.sndbuf_errors_s opt_in 10s network_errors
ip.in_discards_s opt_in 10s network_errors
ip.out_discards_s opt_in 10s network_errors
net.speed_mbit slow 10s -
fs.inodes_total slow 10s -
fs.inodes_free slow 10s -
fs.inodes_used_pct slow 10s -
sys.uptime_s slow 10s -
sys.entropy_bits opt_in 10s system_limits
sys.fd_allocated slow 10s -
sys.fd_max opt_in 10s system_limits
sys.fd_used_pct slow 10s -
psi.some_pct slow 10s -
psi.full_pct opt_in 10s psi_full
sensor.temp_celsius slow 10s -
sensor.fan_rpm slow 10s -
power.battery_pct slow 10s -
power.ac_online slow 10s -
";

#[test]
fn the_counts_of_each_class() {
    let count = |c: DefaultClass| HOST_METRICS.iter().filter(|d| d.default == c).count();
    assert_eq!(HOST_METRICS.len(), 115);
    assert_eq!(count(DefaultClass::Always), 30, "always");
    assert_eq!(count(DefaultClass::Slow), 66, "slow");
    assert_eq!(count(DefaultClass::OptIn), 19, "opt in");
}

/// The 17 keys of S1 are `always`: byte-identical, one second, whatever else is decided.
#[test]
fn the_keys_of_s1_are_always_at_one_second() {
    let natives = ["cpu", "memory", "network", "disk", "filesystem"];
    let s1: Vec<_> = HOST_METRICS
        .iter()
        .filter(|d| natives.contains(&d.collector))
        .collect();
    assert_eq!(s1.len(), 17);
    for d in s1 {
        assert_eq!(
            (d.default, d.interval_s),
            (DefaultClass::Always, 1),
            "{}",
            d.key
        );
    }
}

/// The periods of the classes are the constants the scheduler's specs use.
#[test]
fn the_periods_of_the_classes_are_the_periods_of_the_specs() {
    use crate::adapters::collectors::spec::{SLOW_INTERVAL, SLOW_JITTER};
    assert_eq!(Duration::from_secs(u64::from(FAST_S)), DEFAULT_INTERVAL);
    assert_eq!(Duration::from_secs(u64::from(SLOW_S)), SLOW_INTERVAL);
    assert_eq!(SLOW_JITTER, Duration::from_secs(5));
}

#[test]
fn the_groups_of_opt_in_keys_are_well_formed_and_cover_every_opt_in_key_once() {
    let mut members: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for d in HOST_METRICS
        .iter()
        .filter(|d| d.default == DefaultClass::OptIn)
    {
        members.entry(d.extra_set.unwrap()).or_default().push(d.key);
    }
    let names: Vec<&str> = EXTRA_SETS.iter().map(|(n, _)| *n).collect();
    let unique: BTreeSet<&str> = names.iter().copied().collect();
    assert_eq!(names.len(), unique.len(), "a group is listed once");
    assert_eq!(
        members.keys().copied().collect::<BTreeSet<_>>(),
        unique,
        "every group has keys and every opt-in key names a listed group"
    );
    for (name, about) in EXTRA_SETS {
        assert!(
            !name.is_empty()
                && name.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                && *name != host_config::ALL
                && HOST_METRICS.iter().all(|d| d.key != *name),
            "{name}: a group is a lower-case word that is neither `all` nor a key"
        );
        assert!(about.len() > 10, "{name}");
    }
    let total: usize = members.values().map(Vec::len).sum();
    assert_eq!(total, 19);
}

/// A family's keys fall in periods that are multiples of the shortest, or the run counter of the
/// cadence could not hit them; and every key of the table belongs to a family that exists.
#[test]
fn the_periods_of_a_family_are_multiples_of_its_shortest_and_the_families_are_the_table_s() {
    let ids: BTreeSet<&str> = FAMILIES.iter().map(|(id, _)| *id).collect();
    let r = Rig::new();
    for (id, make) in FAMILIES.iter() {
        assert_eq!(
            make(r.p(), r.c()).describe().id,
            *id,
            "the id of a family is its collector's"
        );
        for config in [HostMetricsConfig::none(), HostMetricsConfig::all()] {
            let by_period = keys_by_period(id, &config);
            let base = *by_period.keys().next().expect("a family sends something");
            for period in by_period.keys() {
                assert_eq!(period % base, 0, "{id}: {period} s against {base} s");
            }
        }
    }
    let natives = ["cpu", "memory", "network", "disk", "filesystem"];
    for d in HOST_METRICS {
        assert!(
            ids.contains(d.collector) || natives.contains(&d.collector),
            "{}: {} is no collector of the host",
            d.key,
            d.collector
        );
    }
}

// ── the cadence, on a clock the test moves ──────────────────────────────────────────────────────

/// `cpu_detail` runs every second because the nine CPU states do; its load, task counts and system rates
/// are sent every ten seconds, on the first call and then on the calls of its phase (9 modulo 10).
#[test]
fn cpu_detail_sends_the_states_every_second_and_the_rest_every_ten() {
    let r = Rig::new();
    let c = cadenced(&r, "cpu_detail", &HostMetricsConfig::none());
    let spec = c.describe();
    assert_eq!(
        (spec.interval, spec.jitter),
        (Duration::from_secs(1), Duration::ZERO)
    );
    assert_eq!(c.periods(), vec![1, 10]);
    let out = plain_calls(&r, &c, 31);
    for key in CPU_STATES {
        assert_eq!(at(&out, key), range(1, 31), "{key}");
    }
    for key in [
        "load.avg_1m",
        "load.avg_5m",
        "load.avg_15m",
        "proc.running",
        "proc.blocked",
        "proc.tasks_total",
    ] {
        assert_eq!(at(&out, key), vec![0, 9, 19, 29], "{key}");
    }
    for key in [
        "sys.context_switches_s",
        "sys.interrupts_s",
        "sys.softirqs_s",
        "proc.forks_s",
    ] {
        assert_eq!(at(&out, key), vec![9, 19, 29], "{key}");
    }
}

#[test]
fn memory_detail_sends_swapping_and_oom_kills_every_second_and_the_levels_every_ten() {
    let r = Rig::new();
    let c = cadenced(&r, "memory_detail", &HostMetricsConfig::none());
    assert_eq!(c.describe().interval, Duration::from_secs(1));
    assert_eq!(c.periods(), vec![1, 10]);
    let out = plain_calls(&r, &c, 31);
    for key in [
        "swap.in_kib_s",
        "swap.out_kib_s",
        "vm.major_faults_s",
        "vm.oom_kills_s",
    ] {
        assert_eq!(at(&out, key), range(1, 31), "{key}");
    }
    for key in [
        "mem.available_mib",
        "mem.available_pct",
        "mem.buffers_mib",
        "mem.cached_mib",
        "mem.slab_mib",
        "mem.dirty_mib",
        "mem.writeback_mib",
        "mem.shmem_mib",
        "mem.mapped_mib",
        "mem.anon_mib",
        "mem.committed_mib",
        "swap.total_mib",
        "swap.free_mib",
        "swap.used_mib",
        "swap.used_pct",
    ] {
        assert_eq!(at(&out, key), vec![0, 10, 20, 30], "{key}");
    }
    for key in [
        "vm.page_faults_s",
        "vm.paged_in_kib_s",
        "vm.paged_out_kib_s",
    ] {
        assert_eq!(at(&out, key), vec![10, 20, 30], "{key}");
    }
    // the opt-in keys of the family are off, though this host has huge pages
    for key in [
        "mem.hugepages_total",
        "mem.hugepages_free",
        "mem.hugepages_total_mib",
        "mem.slab_reclaimable_mib",
        "mem.slab_unreclaimable_mib",
    ] {
        assert!(at(&out, key).is_empty(), "{key}");
    }
}

/// The slow lanes of the two families that have both classes do not land on the same second (the phase
/// is a hash of the family id): 9 and 0 modulo 10.
#[test]
fn the_slow_lanes_of_cpu_detail_and_memory_detail_run_on_different_seconds() {
    let r = Rig::new();
    let cpu = cadenced(&r, "cpu_detail", &HostMetricsConfig::none());
    let memory = cadenced(&r, "memory_detail", &HostMetricsConfig::none());
    let (a, b) = (plain_calls(&r, &cpu, 31), plain_calls(&r, &memory, 31));
    let slow_cpu: BTreeSet<usize> = at(&a, "load.avg_1m").into_iter().collect();
    let slow_memory: BTreeSet<usize> = at(&b, "mem.cached_mib").into_iter().collect();
    assert_eq!(
        slow_cpu
            .intersection(&slow_memory)
            .copied()
            .collect::<Vec<_>>(),
        vec![0],
        "only the first call, which every collector answers whole"
    );
}

/// A rate sent every ten seconds is the growth over the ten seconds measured divided by them, from a
/// reading of its own: the counter below moves 10 000 once in every ten seconds and nothing in between,
/// so a one-second rate sampled once in ten would be 0 or 10 000, and the average is 1 000.
#[test]
fn a_ten_second_rate_is_the_average_of_the_ten_seconds_not_a_second_sampled() {
    let r = Rig::new();
    let c = cadenced(&r, "cpu_detail", &HostMetricsConfig::none());
    let out = calls(&r, &c, 31, |t, p| {
        set(
            &p.system,
            Some(SystemCounters {
                context_switches: Some(10_000 * (t / 10)),
                interrupts: Some(0),
                softirqs: Some(0),
                forks: Some(0),
                procs_running: Some(1),
                procs_blocked: Some(0),
            }),
        );
    });
    let rate = |call: usize| value(&out[call], "sys.context_switches_s");
    assert_eq!(rate(9), 0.0, "nothing grew in the first nine seconds");
    assert_eq!(rate(19), 1000.0);
    assert_eq!(rate(29), 1000.0);
}

/// The families that have no key of the second run every ten, with the first run spread over five like
/// every other slow collector; the real scheduler on a clock that is moved by hand calls them at
/// those seconds and no other.
#[tokio::test(flavor = "multi_thread")]
async fn the_families_without_a_key_of_the_second_are_due_every_ten_seconds_from_their_jittered_start(
) {
    let r = Rig::new();
    let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
    for id in [
        "network_detail",
        "disk_detail",
        "network_state",
        "inodes",
        "system",
    ] {
        let c = cadenced(&r, id, &HostMetricsConfig::none());
        let s = c.describe();
        assert_eq!(
            (s.interval, s.jitter),
            (Duration::from_secs(10), Duration::from_secs(5)),
            "{id}"
        );
        assert_eq!(c.periods(), vec![10], "{id}");
        registry.register(Arc::new(c));
    }
    registry.apply_features(&[]);
    let mut scheduler = Scheduler::new(registry, r.clock.clone() as Arc<dyn Clock>);
    let mut due: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for t in 0..36u64 {
        r.clock.set(Duration::from_secs(t));
        for d in scheduler.due() {
            due.entry(d.spec.id).or_default().push(t);
        }
    }
    for (id, seconds) in &due {
        assert!(seconds[0] <= 5, "{id}: first run {seconds:?}");
        assert!(
            seconds.windows(2).all(|w| w[1] - w[0] == 10),
            "{id}: every ten seconds: {seconds:?}"
        );
    }
    // the two the S1c decision moved from one second to ten (their start is a hash of the id)
    assert_eq!(due["network_detail"], vec![5, 15, 25, 35]);
    assert_eq!(due["disk_detail"], vec![1, 11, 21, 31]);
}

/// `cpu_detail` and `memory_detail` are still due every second.
#[tokio::test(flavor = "multi_thread")]
async fn the_two_families_with_keys_of_the_second_are_due_every_second() {
    let r = Rig::new();
    let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
    for id in ["cpu_detail", "memory_detail"] {
        registry.register(Arc::new(cadenced(&r, id, &HostMetricsConfig::none())));
    }
    registry.apply_features(&[]);
    let mut scheduler = Scheduler::new(registry, r.clock.clone() as Arc<dyn Clock>);
    for t in 0..12u64 {
        r.clock.set(Duration::from_secs(t));
        let ids: Vec<String> = scheduler.due().into_iter().map(|d| d.spec.id).collect();
        assert_eq!(ids, vec!["cpu_detail", "memory_detail"], "second {t}");
    }
}

/// An opt-in key is not sent unless named, and when named it rides the ten-second lane of its family:
/// `hugepages` is in `memory_detail` at calls 0, 10, 20, 30 and nowhere else; one named key brings
/// itself and not the others of its group.
#[test]
fn an_opt_in_key_rides_the_slow_lane_once_it_is_named() {
    let r = Rig::new();
    let (config, notes) = HostMetricsConfig::from_names(&["hugepages"]);
    assert!(notes.is_empty());
    let out = plain_calls(&r, &cadenced(&r, "memory_detail", &config), 31);
    for key in [
        "mem.hugepages_total",
        "mem.hugepages_free",
        "mem.hugepages_total_mib",
    ] {
        assert_eq!(at(&out, key), vec![0, 10, 20, 30], "{key}");
    }
    assert!(
        at(&out, "mem.slab_reclaimable_mib").is_empty(),
        "another group stays off"
    );

    let r = Rig::new();
    let (config, _) = HostMetricsConfig::from_names(&["sock.in_use"]);
    let out = plain_calls(&r, &cadenced(&r, "network_state", &config), 3);
    assert_eq!(at(&out, "sock.in_use"), vec![0, 1, 2]);
    assert!(at(&out, "sock.tcp_allocated").is_empty());
    assert!(at(&out, "sock.udp_mem_kib").is_empty());
}

#[test]
fn an_opt_in_key_that_is_not_named_is_never_sent() {
    let r = Rig::new();
    let out = plain_calls(
        &r,
        &cadenced(&r, "network_state", &HostMetricsConfig::none()),
        25,
    );
    for key in [
        "sock.in_use",
        "sock.tcp_allocated",
        "sock.udp_mem_kib",
        "udp.no_ports_s",
        "udp.rcvbuf_errors_s",
        "udp.sndbuf_errors_s",
        "ip.in_discards_s",
        "ip.out_discards_s",
    ] {
        assert!(at(&out, key).is_empty(), "{key}");
    }
    // the keys beside them are there
    assert_eq!(at(&out, "tcp.connections"), range(0, 25));
    assert_eq!(at(&out, "udp.in_errors_s"), range(1, 25));
}

/// A collector that is switched off and on again starts afresh, as the scheduler starts it: the first call
/// after the switch carries the levels of the slow lane at once.
#[test]
fn switching_off_and_on_again_starts_the_count_afresh() {
    let r = Rig::new();
    let c = cadenced(&r, "cpu_detail", &HostMetricsConfig::none());
    let first = plain_calls(&r, &c, 4);
    assert_eq!(at(&first, "load.avg_1m"), vec![0]);
    c.on_disable();
    c.on_enable();
    let second = plain_calls(&r, &c, 4);
    assert_eq!(
        at(&second, "load.avg_1m"),
        vec![0],
        "the first call after a switch is a first call"
    );
    // without the switch the fourth call would have been the fifth: no slow lane run
    let third = plain_calls(&r, &c, 2);
    assert!(at(&third, "load.avg_1m").is_empty());
}

/// The backend's feature list switches families, never keys: whatever list a `ConfigUpdate` carries, the
/// opt-in keys that are on stay on and the ones that are off stay off, and no breadth collector is
/// `local_only` (the families follow their features, as in S1b).
#[test]
fn the_backends_feature_list_cannot_change_which_opt_in_keys_are_sent() {
    use crate::wire::CollectionFeature as F;
    for named in [vec![], vec!["psi_full"]] {
        let r = Rig::new();
        world(&r.probe, 1, true);
        let (config, _) = HostMetricsConfig::from_names(&named);
        let registry = CollectorRegistry::new(Platform::Linux);
        for c in host_cadenced(r.p(), r.c(), &config) {
            assert!(!c.describe().local_only);
            registry.register(c);
        }
        for list in [
            vec![],
            vec![F::Cpu as i32],
            vec![F::Memory as i32, F::Network as i32],
            vec![F::Ssl as i32],
            vec![],
        ] {
            registry.apply_features(&list);
            // `system` has no feature: always on, whatever the list
            let system = registry
                .enabled()
                .into_iter()
                .find(|(s, _)| s.id == "system")
                .expect("system is always on")
                .1;
            let sent = keys_of(&system.collect(&CollectCtx::default()).metrics);
            assert_eq!(
                sent.contains("psi.full_pct"),
                !named.is_empty(),
                "{list:?} {named:?}"
            );
            assert!(sent.contains("psi.some_pct"));
        }
    }
}

/// The union of what the seven families send over 31 calls of a full host: with no table, every key of the
/// breadth but the 19 opt-in ones; with `all`, every key of the table. No key of the class `opt_in` is ever
/// sent unless asked.
#[test]
fn a_default_registry_sends_no_opt_in_key_and_a_registry_with_all_sends_every_key() {
    let breadth = |config: &HostMetricsConfig| {
        let r = Rig::new();
        let mut keys = BTreeSet::new();
        for id in FAMILIES.iter().map(|(id, _)| *id) {
            for call in plain_calls(&r, &cadenced(&r, id, config), 31) {
                keys.extend(keys_of(&call));
            }
        }
        keys
    };
    let natives = ["cpu", "memory", "network", "disk", "filesystem"];
    let all_breadth: BTreeSet<String> = HOST_METRICS
        .iter()
        .filter(|d| !natives.contains(&d.collector))
        .map(|d| d.key.to_string())
        .collect();
    let opt_in: BTreeSet<String> = HOST_METRICS
        .iter()
        .filter(|d| d.default == DefaultClass::OptIn)
        .map(|d| d.key.to_string())
        .collect();
    assert_eq!(all_breadth.len(), 98);
    assert_eq!(opt_in.len(), 19);
    let default = breadth(&HostMetricsConfig::none());
    assert!(
        default.is_disjoint(&opt_in),
        "{:?}",
        default.intersection(&opt_in)
    );
    assert_eq!(default, all_breadth.difference(&opt_in).cloned().collect());
    assert_eq!(breadth(&HostMetricsConfig::all()), all_breadth);
}

/// A lane sends what its family sends, cut to its keys: on the first call every key the family sends
/// (with `all`) or every one but the opt-in keys (without), and on every later call the keys of the
/// second with the values the family has.
#[test]
fn a_cadenced_collector_sends_what_its_family_sends_cut_to_its_keys() {
    for id in FAMILIES.iter().map(|(id, _)| *id) {
        for config in [HostMetricsConfig::none(), HostMetricsConfig::all()] {
            let r = Rig::new();
            let family = family(&r, id);
            let cadenced = cadenced(&r, id, &config);
            let fast: BTreeSet<&str> = HOST_METRICS
                .iter()
                .filter(|d| d.collector == id && d.interval_s == FAST_S)
                .map(|d| d.key)
                .collect();
            for t in 0..6u64 {
                world(&r.probe, t + 1, true);
                let (from_family, from_cadence) = (run(family.as_ref()), run(&cadenced));
                if t == 0 {
                    let wanted: Vec<MetricPoint> = from_family
                        .iter()
                        .filter(|p| {
                            config.enables(&p.metric_key)
                                || descriptor(&p.metric_key).unwrap().default != DefaultClass::OptIn
                        })
                        .cloned()
                        .collect();
                    assert_eq!(sorted(&from_cadence), sorted(&wanted), "{id} call 0");
                } else {
                    let only_fast = |points: &[MetricPoint]| -> Vec<MetricPoint> {
                        points
                            .iter()
                            .filter(|p| fast.contains(p.metric_key.as_str()))
                            .cloned()
                            .collect()
                    };
                    assert_eq!(
                        sorted(&only_fast(&from_cadence)),
                        sorted(&only_fast(&from_family)),
                        "{id} call {t}"
                    );
                }
                r.tick(1.0);
            }
        }
    }
}

/// A collector of a family that sends a key nobody classified (a new key with no row): nothing leaves
/// that has no row, so a key without a classification is not sent at all, and the tests above fail for
/// the missing row long before this matters.
#[test]
fn a_key_with_no_row_in_the_table_is_not_sent() {
    use crate::ports::collector::{CollectorSpec, Samples};
    struct Stray;
    impl Collector for Stray {
        fn describe(&self) -> CollectorSpec {
            CollectorSpec::native("cpu_detail", None)
        }
        fn collect(&self, _: &CollectCtx) -> Samples {
            let point = |key: &str| MetricPoint {
                metric_key: key.to_string(),
                labels: Default::default(),
                value: 1.0,
            };
            Samples::metrics(vec![
                point("cpu.user_pct"),
                point("x.unclassified"),
                point("load.avg_1m"),
                point("psi.full_pct"),
            ])
        }
    }
    let c = Cadenced::for_family("cpu_detail", &HostMetricsConfig::none(), || {
        Arc::new(Stray) as Arc<dyn Collector>
    });
    // the first call (both lanes run): its own keys that have a row and are on, and nothing else
    let sent = keys_of(&c.collect(&CollectCtx::default()).metrics);
    assert_eq!(
        sent,
        ["cpu.user_pct", "load.avg_1m"]
            .iter()
            .map(|s| s.to_string())
            .collect::<BTreeSet<_>>(),
        "psi.full_pct is a key of another family and opt-in; x.unclassified has no row"
    );
}

/// What a stream registers: the same 18 collectors under the same ids in the same order as in S1b, the
/// breadth with its new periods.
#[test]
fn the_registry_of_a_stream_has_the_s1b_collectors_with_the_periods_of_the_classes() {
    let r = Rig::new();
    let registry = native_registry_with(r.p(), &HostMetricsConfig::none());
    let snapshot = registry.snapshot();
    assert_eq!(snapshot.len(), 18);
    let table: Vec<(String, u64, u64)> = snapshot
        .iter()
        .skip(5)
        .take(7)
        .map(|(s, _)| (s.id.clone(), s.interval.as_secs(), s.jitter.as_secs()))
        .collect();
    let row = |id: &str, i, j| (id.to_string(), i, j);
    assert_eq!(
        table,
        vec![
            row("cpu_detail", 1, 0),
            row("memory_detail", 1, 0),
            row("network_detail", 10, 5),
            row("disk_detail", 10, 5),
            row("network_state", 10, 5),
            row("inodes", 10, 5),
            row("system", 10, 5),
        ]
    );
    // the budgets, the timeout and the features are the family's own
    let f = |x: CollectionFeature| Some(x as i32);
    let features: Vec<Option<i32>> = snapshot
        .iter()
        .skip(5)
        .take(7)
        .map(|(s, _)| s.feature)
        .collect();
    assert_eq!(
        features,
        vec![
            f(CollectionFeature::Cpu),
            f(CollectionFeature::Memory),
            f(CollectionFeature::Network),
            f(CollectionFeature::DiskIo),
            f(CollectionFeature::Network),
            f(CollectionFeature::Filesystem),
            None
        ]
    );
    for (s, _) in snapshot.iter().skip(5).take(7) {
        assert_eq!(s.timeout, Duration::from_secs(5), "{}", s.id);
    }
    // the natives are as they were: one second, no budget, no jitter
    for (s, _) in snapshot.iter().take(5) {
        assert_eq!(
            (s.interval, s.jitter, s.series_budget),
            (Duration::from_secs(1), Duration::ZERO, None),
            "{}",
            s.id
        );
    }
}

/// The registry a stream builds reads the operator's `[host_metrics]` table from the active `agent.toml`
/// (the file store of the process), not from nowhere: with the table `system` sends `psi.full_pct`, without
/// it (or with a table that names nothing known) it does not.
#[test]
fn the_registry_of_a_stream_reads_the_table_of_the_active_agent_toml() {
    let _serial = crate::integrity::test_root::TestRoot::new(); // owns the process-wide config path
    let path = crate::config::AgentConfig::active_config_path();
    let sends_full_pressure = || {
        let r = Rig::new();
        world(&r.probe, 1, true);
        let registry = crate::adapters::collectors::native_registry(r.p());
        // only `system`: the registry's other collectors start threads and tasks of their own
        assert!(registry.set_enabled("system", true));
        let system = registry
            .enabled()
            .into_iter()
            .find(|(s, _)| s.id == "system")
            .expect("system is on")
            .1;
        keys_of(&system.collect(&CollectCtx::default()).metrics).contains("psi.full_pct")
    };
    std::fs::write(&path, table(&["psi_full"])).unwrap();
    assert!(sends_full_pressure(), "named in the table");
    std::fs::write(&path, table(&["no_such_group"])).unwrap();
    assert!(!sends_full_pressure(), "a table that names nothing known");
    std::fs::write(&path, "").unwrap();
    assert!(!sends_full_pressure(), "no table");
}

// ── the operator's table ────────────────────────────────────────────────────────────────────────

fn parse(text: &str) -> host_config::Parsed {
    host_config::parse_table(text)
}

#[test]
fn a_table_with_names_gives_the_names() {
    let p = parse("[host_metrics]\nextra = [\"psi_full\", \"hugepages\"]\n");
    assert_eq!(p.names, vec!["psi_full", "hugepages"]);
    assert!(p.notes.is_empty());
    for nothing in [
        "",
        "# a comment\n",
        "[other]\nextra = [\"psi_full\"]\n",
        "[host_metrics]\n",
        "[host_metrics]\nextra = []\n",
    ] {
        assert_eq!(
            parse(nothing),
            host_config::Parsed::default(),
            "{nothing:?}"
        );
    }
}

#[test]
fn a_table_that_is_not_a_table_and_keys_that_are_not_extra_are_noted_and_ignored() {
    for bad in [
        "host_metrics = 5\n",
        "host_metrics = \"psi_full\"\n",
        "host_metrics = [\"psi_full\"]\n",
        "host_metrics = true\n",
    ] {
        let p = parse(bad);
        assert!(p.names.is_empty(), "{bad}");
        assert_eq!(
            p.notes,
            vec!["`host_metrics` is not a table: ignored"],
            "{bad}"
        );
    }
    let p =
        parse("[host_metrics]\nextra = [\"psi_full\"]\nextras = [\"hugepages\"]\nenabled = true\n");
    assert_eq!(p.names, vec!["psi_full"], "the good key is taken");
    assert_eq!(p.notes.len(), 2);
    assert!(
        p.notes.iter().any(|n| n.contains("`extras`"))
            && p.notes.iter().any(|n| n.contains("`enabled`"))
    );
    // a note names the key, never what it holds
    assert!(p.notes.iter().all(|n| !n.contains("hugepages")));
}

#[test]
fn an_extra_of_the_wrong_type_is_noted_and_an_entry_of_the_wrong_type_costs_only_itself() {
    for bad in [
        "\"psi_full\"",
        "5",
        "true",
        "1.5",
        "{ a = 1 }",
        "1979-05-27T07:32:00Z",
    ] {
        let p = parse(&format!("[host_metrics]\nextra = {bad}\n"));
        assert!(p.names.is_empty(), "{bad}");
        assert_eq!(
            p.notes,
            vec!["`extra` must be a list of names: ignored"],
            "{bad}"
        );
    }
    let p = parse(
        "[host_metrics]\nextra = [1, \"psi_full\", true, [\"x\"], { a = 1 }, 2.5, \"hugepages\"]\n",
    );
    assert_eq!(p.names, vec!["psi_full", "hugepages"]);
    assert_eq!(p.notes, vec!["5 entries of `extra` are not text: ignored"]);
}

#[test]
fn a_file_that_does_not_parse_gives_a_line_number_and_never_a_value() {
    let p = parse("# comment\n[host_metrics]\nextra = [\"hunter2\n");
    assert!(p.names.is_empty());
    assert_eq!(p.notes.len(), 1);
    assert!(
        p.notes[0].starts_with("not valid TOML: a syntax error at line "),
        "{:?}",
        p.notes
    );
    assert!(!p.notes[0].contains("hunter2"));
}

#[test]
fn duplicates_case_and_blanks_are_one_name() {
    let (config, notes) = HostMetricsConfig::from_names(&[
        " PSI_FULL ",
        "psi_full",
        "psi.full_pct",
        "Psi.Full_Pct",
        "\tpsi_full\n",
    ]);
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(config.keys(), vec!["psi.full_pct"]);
}

#[test]
fn a_group_a_key_and_all_each_switch_on_what_they_name() {
    let keys = |names: &[&str]| HostMetricsConfig::from_names(names).0.keys();
    assert_eq!(keys(&[]), Vec::<&str>::new());
    assert_eq!(keys(&["psi_full"]), vec!["psi.full_pct"]);
    assert_eq!(
        keys(&["disk_io_detail"]),
        vec![
            "disk.io_errors_s",
            "disk.read_merged_s",
            "disk.write_merged_s"
        ]
    );
    assert_eq!(keys(&["disk.io_errors_s"]), vec!["disk.io_errors_s"]);
    assert_eq!(keys(&["all"]).len(), 19);
    assert_eq!(keys(&["ALL"]), keys(&["all"]));
    assert_eq!(
        HostMetricsConfig::from_names(&["all"]).0,
        HostMetricsConfig::all()
    );
    // every group and every opt-in key is accepted, with no note, and the groups together are everything
    let mut together = BTreeSet::new();
    for (name, _) in EXTRA_SETS {
        let (c, notes) = HostMetricsConfig::from_names(&[*name]);
        assert!(notes.is_empty() && !c.keys().is_empty(), "{name}");
        together.extend(c.keys());
    }
    assert_eq!(together.len(), 19);
    for d in HOST_METRICS
        .iter()
        .filter(|d| d.default == DefaultClass::OptIn)
    {
        let (c, notes) = HostMetricsConfig::from_names(&[d.key]);
        assert!(notes.is_empty() && c.keys() == vec![d.key], "{}", d.key);
    }
}

#[test]
fn unknown_names_and_keys_that_are_collected_anyway_are_noted_and_the_good_ones_are_kept() {
    let (config, notes) = HostMetricsConfig::from_names(&[
        "psi_ful",
        "hugepages",
        "cpu.total_pct",
        "load.avg_1m",
        "",
        "псі",
        "psi_full\u{200b}",
        "disk.read_iops",
    ]);
    assert_eq!(
        config.keys(),
        vec![
            "mem.hugepages_free",
            "mem.hugepages_total",
            "mem.hugepages_total_mib"
        ]
    );
    assert_eq!(notes.len(), 7, "{notes:#?}");
    assert!(
        notes
            .iter()
            .filter(|n| n.contains("is collected by default"))
            .count()
            == 3
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("`psi_ful`") && n.contains("psi_full")),
        "an unknown name quotes itself and the groups"
    );
}

#[test]
fn a_hostile_name_is_cut_and_cleaned_in_the_note_and_cannot_break_anything() {
    let huge = "x".repeat(1 << 20);
    let (config, notes) = HostMetricsConfig::from_names(&[
        huge.as_str(),
        "psi\u{1b}[31m_full\n\0\r",
        &"y".repeat(MAX_NAMES),
        "a name of more than sixty-four characters is too long to be anything at all, really",
    ]);
    assert!(config.keys().is_empty());
    assert_eq!(notes.len(), 4);
    for n in &notes {
        assert!(n.chars().count() < 400, "{} characters", n.chars().count());
        assert!(!n.chars().any(char::is_control), "{n:?}");
    }
    let (_, notes) = HostMetricsConfig::from_names(&["a".repeat(41), "b".repeat(40)]);
    assert!(
        notes[0].contains(&format!("{}…", "a".repeat(40))),
        "{notes:?}"
    );
    assert!(notes[1].contains(&"b".repeat(40)) && !notes[1].contains('…'));
}

/// The length limit is 64 characters: a name of 64 is looked at (and is unknown), one of 65 is refused
/// for its length, and the characters are counted, not the bytes.
#[test]
fn a_name_of_64_characters_is_read_and_one_of_65_is_refused() {
    let note = |name: String| HostMetricsConfig::from_names(&[name]).1.remove(0);
    assert!(note("a".repeat(64)).starts_with("unknown name"));
    assert!(note("a".repeat(65)).starts_with("a name of more than 64 characters"));
    assert!(
        note("é".repeat(64)).starts_with("unknown name"),
        "64 characters of 2 bytes"
    );
    assert!(note("é".repeat(65)).starts_with("a name of more than 64 characters"));
}

#[test]
fn a_huge_list_is_read_up_to_256_names_with_one_note_and_no_delay() {
    let start = std::time::Instant::now();
    // a million names: the first 256 are looked at
    let names: Vec<&str> = std::iter::repeat("nope").take(1_000_000).collect();
    let (config, notes) = HostMetricsConfig::from_names(&names);
    assert!(config.keys().is_empty());
    assert!(notes.len() <= 10, "{} notes", notes.len());
    assert!(notes.iter().any(|n| n.contains("more than 256 names")));
    // good names after the 256th are not read
    let mut late: Vec<&str> = std::iter::repeat("nope").take(MAX_NAMES).collect();
    late.push("psi_full");
    assert!(HostMetricsConfig::from_names(&late).0.keys().is_empty());
    // and the same through a file text of a hundred thousand entries
    let text = format!(
        "[host_metrics]\nextra = [{}]\n",
        "\"nope\",".repeat(100_000)
    );
    let p = parse(&text);
    assert!(p.names.len() <= MAX_NAMES + 1, "{}", p.names.len());
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "took {:?}",
        start.elapsed()
    );
}

// the files

struct Store {
    dir: PathBuf,
}

impl ConfigStore for Store {
    fn data_dir(&self) -> PathBuf {
        self.dir.clone()
    }
    fn config_path(&self) -> PathBuf {
        self.dir.join("agent.toml")
    }
}

fn table(names: &[&str]) -> String {
    let list: Vec<String> = names.iter().map(|n| format!("\"{n}\"")).collect();
    format!("[host_metrics]\nextra = [{}]\n", list.join(", "))
}

#[test]
fn with_no_files_the_choice_is_none_and_nothing_is_wrong() {
    let dir = tempfile::tempdir().unwrap();
    let (config, problems) = host_config::read(&Store {
        dir: dir.path().to_path_buf(),
    });
    assert_eq!(config, HostMetricsConfig::none());
    assert!(problems.is_empty(), "{problems:?}");
    // a directory that is not there at all
    let (config, problems) = host_config::read(&Store {
        dir: dir.path().join("nowhere"),
    });
    assert_eq!((config, problems.len()), (HostMetricsConfig::none(), 0));
}

#[test]
fn agent_toml_and_the_files_of_conf_d_are_read_together() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("agent.toml"),
        format!("server_id = \"x\"\n{}", table(&["psi_full"])),
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("conf.d")).unwrap();
    std::fs::write(
        dir.path().join("conf.d/10-memory.toml"),
        table(&["hugepages", "psi_full"]),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("conf.d/20-disk.toml"),
        table(&["disk.io_errors_s"]),
    )
    .unwrap();
    // not read: a hidden file, another extension, a file with a table of something else
    std::fs::write(
        dir.path().join("conf.d/.hidden.toml"),
        table(&["slab_detail"]),
    )
    .unwrap();
    std::fs::write(dir.path().join("conf.d/notes.txt"), table(&["slab_detail"])).unwrap();
    std::fs::write(
        dir.path().join("conf.d/30-other.toml"),
        "[collectors.x]\nenabled = true\n",
    )
    .unwrap();
    let (config, problems) = host_config::read(&Store {
        dir: dir.path().to_path_buf(),
    });
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(
        config.keys(),
        vec![
            "disk.io_errors_s",
            "mem.hugepages_free",
            "mem.hugepages_total",
            "mem.hugepages_total_mib",
            "psi.full_pct"
        ]
    );
}

#[test]
fn a_file_that_cannot_be_used_costs_itself_and_the_rest_is_read() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("agent.toml"), "this is = not [ toml").unwrap();
    std::fs::create_dir(dir.path().join("conf.d")).unwrap();
    std::fs::write(
        dir.path().join("conf.d/a-bad-text.toml"),
        [0xffu8, 0xfe, 0x00, 0x41],
    )
    .unwrap();
    std::fs::write(dir.path().join("conf.d/b-bad-toml.toml"), "[host_metrics\n").unwrap();
    std::fs::create_dir(dir.path().join("conf.d/c-a-directory.toml")).unwrap();
    std::fs::write(
        dir.path().join("conf.d/d-big.toml"),
        " ".repeat(256 * 1024 + 1),
    )
    .unwrap();
    std::fs::write(dir.path().join("conf.d/e-good.toml"), table(&["psi_full"])).unwrap();
    let (config, problems) = host_config::read(&Store {
        dir: dir.path().to_path_buf(),
    });
    assert_eq!(config.keys(), vec!["psi.full_pct"]);
    let by_file: BTreeMap<&str, &str> = problems
        .iter()
        .map(|(f, p)| (f.as_str(), p.as_str()))
        .collect();
    assert!(by_file["agent.toml"].starts_with("not valid TOML"));
    assert_eq!(by_file["conf.d/a-bad-text.toml"], "is not UTF-8 text");
    assert!(by_file["conf.d/b-bad-toml.toml"].starts_with("not valid TOML"));
    assert_eq!(
        by_file["conf.d/c-a-directory.toml"],
        "is not a regular file"
    );
    assert_eq!(by_file["conf.d/d-big.toml"], "is larger than 256 KiB");
    assert_eq!(problems.len(), 5, "{problems:?}");
}

#[test]
fn an_agent_toml_over_a_mebibyte_is_not_read_and_conf_d_still_is() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("agent.toml"),
        format!("{}{}", " ".repeat(1024 * 1024), table(&["psi_full"])),
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("conf.d")).unwrap();
    std::fs::write(dir.path().join("conf.d/a.toml"), table(&["hugepages"])).unwrap();
    let (config, problems) = host_config::read(&Store {
        dir: dir.path().to_path_buf(),
    });
    assert_eq!(config.keys().len(), 3);
    assert_eq!(
        problems,
        vec![(
            "agent.toml".to_string(),
            "is larger than 1024 KiB".to_string()
        )]
    );
}

#[test]
fn more_than_256_files_in_conf_d_are_not_all_read() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("conf.d")).unwrap();
    for i in 0..300 {
        std::fs::write(dir.path().join(format!("conf.d/f{i:03}.toml")), "").unwrap();
    }
    // sorted by name: the 300th is past the limit
    std::fs::write(dir.path().join("conf.d/g-last.toml"), table(&["psi_full"])).unwrap();
    let (config, problems) = host_config::read(&Store {
        dir: dir.path().to_path_buf(),
    });
    assert!(config.keys().is_empty(), "the file past the limit was read");
    assert_eq!(
        problems,
        vec![(
            "conf.d".to_string(),
            "more than 256 files: the rest are ignored".to_string()
        )]
    );
}

#[test]
fn conf_d_that_is_a_file_is_one_problem_and_not_a_stop() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("agent.toml"), table(&["psi_full"])).unwrap();
    std::fs::write(dir.path().join("conf.d"), "x").unwrap();
    let (config, problems) = host_config::read(&Store {
        dir: dir.path().to_path_buf(),
    });
    assert_eq!(config.keys(), vec!["psi.full_pct"]);
    assert_eq!(problems.len(), 1);
    assert!(
        problems[0].1.starts_with("the directory cannot be read"),
        "{problems:?}"
    );
}

/// A link in `conf.d` is not followed (a file of another place could be named there); `agent.toml` is the
/// operator's own and may be a link, as in S2.
#[cfg(unix)]
#[test]
fn a_link_in_conf_d_is_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("conf.d")).unwrap();
    std::fs::write(dir.path().join("target.toml"), table(&["psi_full"])).unwrap();
    std::os::unix::fs::symlink(
        dir.path().join("target.toml"),
        dir.path().join("conf.d/link.toml"),
    )
    .unwrap();
    let (config, problems) = host_config::read(&Store {
        dir: dir.path().to_path_buf(),
    });
    assert!(config.keys().is_empty());
    assert_eq!(
        problems,
        vec![(
            "conf.d/link.toml".to_string(),
            "is not a regular file".to_string()
        )]
    );
    // agent.toml itself as a link is read
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("real.toml"), table(&["psi_full"])).unwrap();
    std::os::unix::fs::symlink(dir.path().join("real.toml"), dir.path().join("agent.toml"))
        .unwrap();
    let (config, _) = host_config::read(&Store {
        dir: dir.path().to_path_buf(),
    });
    assert_eq!(config.keys(), vec!["psi.full_pct"]);
}

/// The names of all the files together are bounded by 256, not 256 each.
#[test]
fn the_256_names_are_a_bound_over_all_the_files() {
    let dir = tempfile::tempdir().unwrap();
    let nope: Vec<&str> = std::iter::repeat("nope").take(MAX_NAMES).collect();
    std::fs::write(dir.path().join("agent.toml"), table(&nope)).unwrap();
    std::fs::create_dir(dir.path().join("conf.d")).unwrap();
    std::fs::write(dir.path().join("conf.d/a.toml"), table(&["psi_full"])).unwrap();
    let (config, problems) = host_config::read(&Store {
        dir: dir.path().to_path_buf(),
    });
    assert!(config.keys().is_empty());
    assert!(
        problems
            .iter()
            .any(|(_, p)| p.contains("more than 256 names")),
        "{problems:?}"
    );
}

#[test]
fn the_logged_load_returns_what_the_read_returns() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("agent.toml"), table(&["psi_full", "nope"])).unwrap();
    let store = Store {
        dir: dir.path().to_path_buf(),
    };
    assert_eq!(host_config::load(&store), host_config::read(&store).0);
    assert_eq!(host_config::load(&store).keys(), vec!["psi.full_pct"]);
}

// ── probes (run by hand: `cargo test s1c_probe -- --ignored --nocapture`) ───────────────────────

/// What THIS machine sends by default, per class, over a window of real seconds: the real registry (the
/// natives and the breadth), the real scheduler, the real probe. `S1C_EXTRA` (comma separated names) switches
/// opt-in keys on, `S1C_SECS` (default 75) is the length, the first 15 seconds are not counted (the first runs
/// of the slow collectors are spread over five). Prints the points a second, the distinct series, the points a
/// second by class and the estimate of the rows of a day.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a probe: measures this machine, run by hand"]
async fn s1c_probe_volume() {
    use crate::adapters::platform::HostProbe;
    use crate::adapters::scheduling::MonotonicClock;
    let extra: Vec<String> = std::env::var("S1C_EXTRA")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let secs: u64 = std::env::var("S1C_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(75);
    let (config, notes) = HostMetricsConfig::from_names(&extra);
    assert!(notes.is_empty(), "{notes:?}");
    let registry = native_registry_with(Arc::new(HostProbe::native()), &config);
    registry.apply_features(&[]);
    let mut scheduler = Scheduler::new(registry.clone(), Arc::new(MonotonicClock::new()));
    let mut counted = 0u64;
    let mut points = 0usize;
    let mut by_class: BTreeMap<&str, usize> = BTreeMap::new();
    let mut series: BTreeSet<String> = BTreeSet::new();
    for n in 0..secs {
        let (samples, _) = scheduler.collect(CollectCtx::default()).await;
        if n >= 15 {
            counted += 1;
            points += samples.metrics.len();
            for p in &samples.metrics {
                let class = descriptor(&p.metric_key).map_or("other", |d| d.default.name());
                *by_class.entry(class).or_default() += 1;
                let mut l: Vec<String> = p.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
                l.sort();
                series.insert(format!("{}{{{}}}", p.metric_key, l.join(",")));
            }
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
    let per_s = points as f64 / counted as f64;
    println!(
        "S1C-VOLUME extra={extra:?} counted_seconds={counted} points_per_second={per_s:.1} points_in_window={points} distinct_series={}",
        series.len()
    );
    for (class, n) in &by_class {
        println!(
            "S1C-VOLUME class {class}: {:.1} points per second",
            *n as f64 / counted as f64
        );
    }
    println!(
        "S1C-VOLUME rows_per_day={:.0} rollup_rows_per_day={}",
        per_s * 86_400.0,
        series.len() * 1_440
    );
    registry.disable_all();
}

/// The descriptor table with its classes as JSON lines, for the generator of the frontend catalog
/// (`cargo test s1c_probe_catalog -- --ignored --nocapture`): the line of `qa_probe_catalog` plus `default`
/// (`always`, `slow`, `opt_in`), `interval_s`, `extra_set` (the name an operator writes in `extra`) and `why`.
#[test]
#[ignore = "a probe: prints the descriptor table with its classes as JSON lines"]
fn s1c_probe_catalog() {
    for d in HOST_METRICS {
        println!(
            "CATALOG2 {}",
            serde_json::json!({
                "key": d.key,
                "unit": d.unit,
                "kind": format!("{:?}", d.kind).to_lowercase(),
                "group": d.group,
                "labels": d.labels,
                "description": d.description,
                "collector": d.collector,
                "default": d.default.name(),
                "interval_s": d.interval_s,
                "extra_set": d.extra_set,
                "why": d.why,
            })
        );
    }
}
