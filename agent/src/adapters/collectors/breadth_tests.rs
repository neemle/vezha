//! The collectors of the host-metric breadth (VEZHA-208 S1b) over a probe the test scripts and a clock
//! it moves by hand: what each reports from round numbers a reader can check, the rates over the
//! MEASURED time (not the interval), counters that go backwards, the caps and the budgets, and a
//! probe that knows nothing (macOS, Windows, a container without the files).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{
    default_collectors, host_breadth, CpuDetailCollector, DiskDetailCollector, InodeCollector,
    MemoryDetailCollector, NetworkDetailCollector, NetworkStateCollector, SystemCollector,
};
use crate::ports::clock::Clock;
use crate::ports::collector::{CollectCtx, Collector, Platform, Platforms};
use crate::ports::doubles::{FakeClock, ScriptedProbe};
use crate::ports::platform::*;
use crate::wire::{CollectionFeature, MetricPoint};

/// A probe whose every reading a test sets. Whatever is not set is what a platform without the source
/// answers: nothing.
#[derive(Default)]
struct Probe {
    base: ScriptedProbe,
    load: Mutex<Option<LoadAverage>>,
    uptime: Mutex<Option<Uptime>>,
    memory: Mutex<Option<MemoryDetail>>,
    system: Mutex<Option<SystemCounters>>,
    vm: Mutex<Option<VmCounters>>,
    disks: Mutex<Vec<DiskDetail>>,
    nets: Mutex<Vec<NetCounters>>,
    links: Mutex<Vec<NetLink>>,
    tcp: Mutex<Option<TcpStates>>,
    sock: Mutex<Option<SocketStats>>,
    snmp: Mutex<Option<SnmpCounters>>,
    psi: Mutex<Vec<PressureReading>>,
    entropy: Mutex<Option<u64>>,
    handles: Mutex<Option<FileHandles>>,
    temps: Mutex<Vec<SensorReading>>,
    fans: Mutex<Vec<FanReading>>,
    supplies: Mutex<Vec<PowerSupply>>,
    inodes: Mutex<HashMap<String, InodeUsage>>,
}

fn get<T: Clone>(m: &Mutex<T>) -> T {
    m.lock().unwrap().clone()
}

fn set<T>(m: &Mutex<T>, v: T) {
    *m.lock().unwrap() = v;
}

impl PlatformProbe for Probe {
    fn cpu_usage(&self) -> CpuUsage {
        self.base.cpu_usage()
    }
    fn cpu_times(&self) -> Vec<CoreTimes> {
        self.base.cpu_times()
    }
    fn memory(&self) -> MemoryUsage {
        self.base.memory()
    }
    fn net_interfaces(&self) -> Vec<NetInterface> {
        self.base.net_interfaces()
    }
    fn filesystems(&self) -> Vec<FilesystemUsage> {
        self.base.filesystems()
    }
    fn disk_counters(&self) -> Vec<DiskCounters> {
        self.base.disk_counters()
    }
    fn services(&self) -> Vec<crate::wire::ServiceInfo> {
        Vec::new()
    }
    fn sensors(&self) -> Vec<SensorReading> {
        get(&self.temps)
    }
    fn load_average(&self) -> Option<LoadAverage> {
        get(&self.load)
    }
    fn uptime(&self) -> Option<Uptime> {
        get(&self.uptime)
    }
    fn memory_detail(&self) -> Option<MemoryDetail> {
        get(&self.memory)
    }
    fn system_counters(&self) -> Option<SystemCounters> {
        get(&self.system)
    }
    fn vm_counters(&self) -> Option<VmCounters> {
        get(&self.vm)
    }
    fn disk_detail(&self) -> Vec<DiskDetail> {
        get(&self.disks)
    }
    fn net_counters(&self) -> Vec<NetCounters> {
        get(&self.nets)
    }
    fn net_links(&self) -> Vec<NetLink> {
        get(&self.links)
    }
    fn tcp_states(&self) -> Option<TcpStates> {
        get(&self.tcp)
    }
    fn socket_stats(&self) -> Option<SocketStats> {
        get(&self.sock)
    }
    fn snmp_counters(&self) -> Option<SnmpCounters> {
        get(&self.snmp)
    }
    fn pressure(&self) -> Vec<PressureReading> {
        get(&self.psi)
    }
    fn entropy_bits(&self) -> Option<u64> {
        get(&self.entropy)
    }
    fn file_handles(&self) -> Option<FileHandles> {
        get(&self.handles)
    }
    fn fans(&self) -> Vec<FanReading> {
        get(&self.fans)
    }
    fn power_supplies(&self) -> Vec<PowerSupply> {
        get(&self.supplies)
    }
    fn inode_usage(&self, mount: &str) -> Option<InodeUsage> {
        self.inodes.lock().unwrap().get(mount).copied()
    }
}

struct Rig {
    probe: Arc<Probe>,
    clock: Arc<FakeClock>,
}

impl Rig {
    fn new() -> Self {
        Self {
            probe: Arc::new(Probe::default()),
            clock: Arc::new(FakeClock::new()),
        }
    }
    fn p(&self) -> Arc<dyn PlatformProbe> {
        self.probe.clone()
    }
    fn c(&self) -> Arc<dyn Clock> {
        self.clock.clone()
    }
    fn tick(&self, secs: f64) {
        self.clock.advance(Duration::from_secs_f64(secs));
    }
}

fn run(c: &dyn Collector) -> Vec<MetricPoint> {
    c.collect(&CollectCtx::default()).metrics
}

/// `key{labels} value` per point, labels sorted.
fn text(points: &[MetricPoint]) -> Vec<String> {
    points
        .iter()
        .map(|p| {
            let mut labels: Vec<String> =
                p.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
            labels.sort();
            format!("{}{{{}}} {}", p.metric_key, labels.join(","), p.value)
        })
        .collect()
}

fn value(points: &[MetricPoint], key: &str) -> f64 {
    points
        .iter()
        .find(|p| p.metric_key == key)
        .unwrap_or_else(|| panic!("no point {key}"))
        .value
}

fn has(points: &[MetricPoint], key: &str) -> bool {
    points.iter().any(|p| p.metric_key == key)
}

// ── cpu_detail ──────────────────────────────────────────────────────────────────────────────────

fn core(n: usize, t: [f64; 10]) -> CoreTimes {
    CoreTimes {
        core: n,
        user: t[0],
        nice: t[1],
        system: t[2],
        idle: t[3],
        iowait: t[4],
        irq: t[5],
        softirq: t[6],
        steal: t[7],
        guest: t[8],
        guest_nice: t[9],
        total: t.iter().sum(),
    }
}

#[test]
fn cpu_states_are_the_share_of_the_cpu_time_of_the_interval() {
    let r = Rig::new();
    let c = CpuDetailCollector::new(r.p(), r.c());
    set(
        &r.probe.base.times,
        vec![
            core(
                0,
                [1000.0, 0.0, 500.0, 8000.0, 500.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            ),
            core(
                1,
                [2000.0, 100.0, 500.0, 7000.0, 400.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            ),
        ],
    );
    // the first run has nothing to compare with
    assert!(!has(&run(&c), "cpu.user_pct"));

    // 2 s later; per core the sum of the counters that count is 100
    r.tick(2.0);
    set(
        &r.probe.base.times,
        vec![
            // user +40 (10 of it guest), system +10, idle +40, iowait +5, irq +1, softirq +2, steal +2
            core(
                0,
                [1040.0, 0.0, 510.0, 8040.0, 505.0, 1.0, 2.0, 2.0, 10.0, 0.0],
            ),
            // user +20, nice +10 (4 of it guest_nice), system +10, idle +50, iowait +10
            core(
                1,
                [2020.0, 110.0, 510.0, 7050.0, 410.0, 0.0, 0.0, 0.0, 0.0, 4.0],
            ),
        ],
    );
    let p = run(&c);
    // the whole is 200: user 60 - guest 10, nice 10 - guest_nice 4, system 20, idle 90, iowait 15, ...
    assert_eq!(value(&p, "cpu.user_pct"), 25.0);
    assert_eq!(value(&p, "cpu.nice_pct"), 3.0);
    assert_eq!(value(&p, "cpu.system_pct"), 10.0);
    assert_eq!(value(&p, "cpu.idle_pct"), 45.0);
    assert_eq!(value(&p, "cpu.iowait_now_pct"), 7.5);
    assert_eq!(value(&p, "cpu.irq_pct"), 0.5);
    assert_eq!(value(&p, "cpu.softirq_pct"), 1.0);
    assert_eq!(value(&p, "cpu.steal_pct"), 1.0);
    assert_eq!(value(&p, "cpu.guest_pct"), 7.0);
    let sum: f64 = [
        "cpu.user_pct",
        "cpu.nice_pct",
        "cpu.system_pct",
        "cpu.idle_pct",
        "cpu.iowait_now_pct",
        "cpu.irq_pct",
        "cpu.softirq_pct",
        "cpu.steal_pct",
        "cpu.guest_pct",
    ]
    .iter()
    .map(|k| value(&p, k))
    .sum();
    // the nine shares add up to the whole: user and nice are shown without the guest time, which the
    // ninth shows
    assert_eq!(sum, 100.0);
}

#[test]
fn cpu_counters_that_go_backwards_or_cores_that_come_and_go_add_nothing() {
    let r = Rig::new();
    let c = CpuDetailCollector::new(r.p(), r.c());
    let busy = |user: f64| [user, 0.0, 0.0, 100.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    set(
        &r.probe.base.times,
        vec![core(0, busy(1000.0)), core(1, busy(1000.0))],
    );
    run(&c);
    r.tick(1.0);
    // core 0 was reset (its counters are lower), core 1 counted 50 user and 0 idle; core 2 is new
    set(
        &r.probe.base.times,
        vec![
            core(0, busy(5.0)),
            core(1, [1050.0, 0.0, 0.0, 100.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
            core(2, busy(9.0)),
        ],
    );
    let p = run(&c);
    assert_eq!(
        value(&p, "cpu.user_pct"),
        100.0,
        "only core 1 counted: 50 user, 0 idle"
    );
    assert_eq!(value(&p, "cpu.idle_pct"), 0.0);

    // every core went backwards: no states, and no panic
    r.tick(1.0);
    set(
        &r.probe.base.times,
        vec![core(0, busy(1.0)), core(1, busy(1.0))],
    );
    assert!(!has(&run(&c), "cpu.user_pct"));
    // a counter that is not a number is a core left out
    r.tick(1.0);
    set(
        &r.probe.base.times,
        vec![core(0, busy(f64::NAN)), core(1, busy(f64::INFINITY))],
    );
    assert!(!has(&run(&c), "cpu.user_pct"));
}

#[test]
fn load_and_task_counts_need_no_previous_reading() {
    let r = Rig::new();
    let c = CpuDetailCollector::new(r.p(), r.c());
    set(
        &r.probe.load,
        Some(LoadAverage {
            one: 0.5,
            five: 1.5,
            fifteen: 2.5,
            running: 3,
            tasks: 600,
        }),
    );
    set(
        &r.probe.system,
        Some(SystemCounters {
            procs_running: Some(2),
            procs_blocked: Some(1),
            ..Default::default()
        }),
    );
    let p = run(&c);
    assert_eq!(
        text(&p),
        vec![
            "load.avg_1m{} 0.5",
            "load.avg_5m{} 1.5",
            "load.avg_15m{} 2.5",
            "proc.running{} 2",
            "proc.blocked{} 1",
            "proc.tasks_total{} 600",
        ]
    );
    // without /proc/stat the running count is the scheduler's from loadavg
    set(&r.probe.system, None);
    assert_eq!(value(&run(&c), "proc.running"), 3.0);
}

/// The rates are per MEASURED second: 2 000 context switches over 2.5 s are 800 a second whatever the
/// interval of the collector says (finding F-10 of the S1 QA).
#[test]
fn system_rates_divide_by_the_time_between_the_readings() {
    let r = Rig::new();
    let c = CpuDetailCollector::new(r.p(), r.c());
    let counters = |ctxt, intr, soft, forks| {
        Some(SystemCounters {
            context_switches: Some(ctxt),
            interrupts: Some(intr),
            softirqs: Some(soft),
            forks: Some(forks),
            ..Default::default()
        })
    };
    set(&r.probe.system, counters(1_000, 500, 100, 10));
    run(&c);
    r.tick(2.5);
    set(&r.probe.system, counters(3_000, 1_000, 350, 15));
    let p = run(&c);
    assert_eq!(value(&p, "sys.context_switches_s"), 800.0);
    assert_eq!(value(&p, "sys.interrupts_s"), 200.0);
    assert_eq!(value(&p, "sys.softirqs_s"), 100.0);
    assert_eq!(value(&p, "proc.forks_s"), 2.0);
    // the counters went backwards (a reset): no rate this run, and the next one is from the new baseline
    r.tick(1.0);
    set(&r.probe.system, counters(10, 20, 30, 1));
    let p = run(&c);
    assert!(!has(&p, "sys.context_switches_s") && !has(&p, "proc.forks_s"));
    r.tick(1.0);
    set(&r.probe.system, counters(110, 20, 30, 1));
    assert_eq!(value(&run(&c), "sys.context_switches_s"), 100.0);
}

#[test]
fn two_readings_closer_than_a_tenth_of_a_second_are_one_and_a_gap_over_five_minutes_is_a_new_start()
{
    let r = Rig::new();
    let c = CpuDetailCollector::new(r.p(), r.c());
    let ctxt = |n| {
        Some(SystemCounters {
            context_switches: Some(n),
            ..Default::default()
        })
    };
    set(&r.probe.system, ctxt(0));
    run(&c);
    // the clock did not move (a collector asked twice at one instant): no rate, no division by zero
    set(&r.probe.system, ctxt(50));
    assert!(!has(&run(&c), "sys.context_switches_s"));
    // the baseline is still the first reading: 100 events over 1 s
    r.tick(1.0);
    set(&r.probe.system, ctxt(100));
    assert_eq!(value(&run(&c), "sys.context_switches_s"), 100.0);
    // 301 s later (switched off in between, a suspended laptop): not a rate of now
    r.tick(301.0);
    set(&r.probe.system, ctxt(10_000_000));
    assert!(!has(&run(&c), "sys.context_switches_s"));
    r.tick(1.0);
    set(&r.probe.system, ctxt(10_000_100));
    assert_eq!(value(&run(&c), "sys.context_switches_s"), 100.0);
}

// ── memory_detail ───────────────────────────────────────────────────────────────────────────────

const MIB: u64 = 1024 * 1024;

fn meminfo() -> MemoryDetail {
    MemoryDetail {
        mem_total: Some(8192 * MIB),
        mem_free: Some(1024 * MIB),
        mem_available: Some(2048 * MIB),
        buffers: Some(100 * MIB),
        cached: Some(1500 * MIB),
        swap_total: Some(4096 * MIB),
        swap_free: Some(3072 * MIB),
        dirty: Some(MIB / 2),
        writeback: Some(0),
        anon_pages: Some(3000 * MIB),
        mapped: Some(400 * MIB),
        shmem: Some(200 * MIB),
        slab: Some(300 * MIB),
        sreclaimable: Some(200 * MIB),
        sunreclaimable: Some(100 * MIB),
        committed_as: Some(9000 * MIB),
        hugepages_total: Some(0),
        hugepages_free: Some(0),
        hugepage_size: Some(2 * MIB),
    }
}

#[test]
fn memory_breakdown_and_swap_in_mib() {
    let r = Rig::new();
    let c = MemoryDetailCollector::new(r.p(), r.c());
    set(&r.probe.memory, Some(meminfo()));
    let p = run(&c);
    assert_eq!(
        text(&p),
        vec![
            "mem.available_mib{} 2048",
            "mem.available_pct{} 25",
            "mem.buffers_mib{} 100",
            "mem.cached_mib{} 1500",
            "mem.slab_mib{} 300",
            "mem.slab_reclaimable_mib{} 200",
            "mem.slab_unreclaimable_mib{} 100",
            "mem.dirty_mib{} 0.5",
            "mem.writeback_mib{} 0",
            "mem.shmem_mib{} 200",
            "mem.mapped_mib{} 400",
            "mem.anon_mib{} 3000",
            "mem.committed_mib{} 9000",
            "swap.total_mib{} 4096",
            "swap.free_mib{} 3072",
            "swap.used_mib{} 1024",
            "swap.used_pct{} 25",
        ],
        "no huge pages reserved: no huge-page series"
    );
    // huge pages reserved
    let mut m = meminfo();
    m.hugepages_total = Some(512);
    m.hugepages_free = Some(500);
    set(&r.probe.memory, Some(m));
    let p = run(&c);
    assert_eq!(value(&p, "mem.hugepages_total"), 512.0);
    assert_eq!(value(&p, "mem.hugepages_free"), 500.0);
    assert_eq!(value(&p, "mem.hugepages_total_mib"), 1024.0);
}

#[test]
fn a_host_without_swap_reports_zeros_and_a_kernel_without_memavailable_reports_none_of_it() {
    let r = Rig::new();
    let c = MemoryDetailCollector::new(r.p(), r.c());
    let mut m = meminfo();
    m.swap_total = Some(0);
    m.swap_free = Some(0);
    m.mem_available = None;
    set(&r.probe.memory, Some(m));
    let p = run(&c);
    assert_eq!(value(&p, "swap.total_mib"), 0.0);
    assert_eq!(
        value(&p, "swap.used_pct"),
        0.0,
        "no division by a zero swap"
    );
    assert!(!has(&p, "mem.available_mib") && !has(&p, "mem.available_pct"));
    // a free count above the total (the kernel mid-update) is not a negative swap
    let mut m = meminfo();
    m.swap_free = Some(5000 * MIB);
    set(&r.probe.memory, Some(m));
    assert_eq!(value(&run(&c), "swap.used_mib"), 0.0);
}

#[test]
fn swap_traffic_and_paging_are_rates_in_kib_at_the_page_size_of_the_kernel() {
    let r = Rig::new();
    let c = MemoryDetailCollector::new(r.p(), r.c());
    let vm = |swap_in, swap_out, faults, major, pgin, pgout, oom| {
        Some(VmCounters {
            swap_in_pages: Some(swap_in),
            swap_out_pages: Some(swap_out),
            page_faults: Some(faults),
            major_faults: Some(major),
            pgpgin_kib: Some(pgin),
            pgpgout_kib: Some(pgout),
            oom_kills: Some(oom),
            page_size_kib: 16,
        })
    };
    set(&r.probe.vm, vm(100, 200, 1000, 10, 4000, 8000, 0));
    assert!(
        run(&c).is_empty(),
        "no meminfo and a first vmstat reading: nothing"
    );
    r.tick(2.0);
    set(&r.probe.vm, vm(110, 240, 3000, 14, 4400, 9000, 2));
    let p = run(&c);
    // pages of 16 KiB: 10 pages in 2 s = 80 KiB/s, 40 pages = 320 KiB/s
    assert_eq!(value(&p, "swap.in_kib_s"), 80.0);
    assert_eq!(value(&p, "swap.out_kib_s"), 320.0);
    assert_eq!(value(&p, "vm.page_faults_s"), 1000.0);
    assert_eq!(value(&p, "vm.major_faults_s"), 2.0);
    assert_eq!(value(&p, "vm.paged_in_kib_s"), 200.0);
    assert_eq!(value(&p, "vm.paged_out_kib_s"), 500.0);
    assert_eq!(value(&p, "vm.oom_kills_s"), 1.0);
}

// ── network_detail ──────────────────────────────────────────────────────────────────────────────

fn nic(name: &str, n: u64) -> NetCounters {
    NetCounters {
        name: name.to_string(),
        rx_packets: n,
        rx_errors: n / 100,
        rx_drops: n / 50,
        tx_packets: n * 2,
        tx_errors: n / 200,
        tx_drops: n / 25,
    }
}

#[test]
fn network_packets_errors_and_drops_per_interface_per_measured_second() {
    let r = Rig::new();
    let c = NetworkDetailCollector::new(r.p(), r.c());
    set(&r.probe.nets, vec![nic("lo", 1000), nic("eth0", 10_000)]);
    assert!(run(&c).is_empty(), "the first run has no previous reading");
    r.tick(4.0);
    set(&r.probe.nets, vec![nic("lo", 1000), nic("eth0", 18_000)]);
    let p = run(&c);
    // name order, six series each; lo did not move
    assert_eq!(
        text(&p),
        vec![
            "net.rx_packets_s{iface=eth0} 2000",
            "net.tx_packets_s{iface=eth0} 4000",
            "net.rx_errors_s{iface=eth0} 20",
            "net.tx_errors_s{iface=eth0} 10",
            "net.rx_drops_s{iface=eth0} 40",
            "net.tx_drops_s{iface=eth0} 80",
            "net.rx_packets_s{iface=lo} 0",
            "net.tx_packets_s{iface=lo} 0",
            "net.rx_errors_s{iface=lo} 0",
            "net.tx_errors_s{iface=lo} 0",
            "net.rx_drops_s{iface=lo} 0",
            "net.tx_drops_s{iface=lo} 0",
        ]
    );
}

#[test]
fn an_interface_that_was_recreated_or_just_appeared_has_no_point_that_run() {
    let r = Rig::new();
    let c = NetworkDetailCollector::new(r.p(), r.c());
    set(&r.probe.nets, vec![nic("eth0", 10_000)]);
    run(&c);
    r.tick(1.0);
    // eth0's counters are lower (a veth that was recreated under the same name); br0 is new
    set(&r.probe.nets, vec![nic("eth0", 50), nic("br0", 5000)]);
    assert!(run(&c).is_empty());
    r.tick(1.0);
    set(&r.probe.nets, vec![nic("eth0", 150), nic("br0", 5100)]);
    let p = run(&c);
    assert_eq!(value(&p, "net.rx_packets_s"), 100.0);
    assert_eq!(p.len(), 12, "both interfaces now");
}

#[test]
fn network_detail_reports_at_most_32_interfaces_in_name_order() {
    let r = Rig::new();
    let c = NetworkDetailCollector::new(r.p(), r.c());
    let nics = |n: u64| {
        (0..200)
            .map(|i| nic(&format!("veth{i:03}"), n))
            .collect::<Vec<_>>()
    };
    set(&r.probe.nets, nics(0));
    run(&c);
    r.tick(1.0);
    set(&r.probe.nets, nics(100));
    let p = run(&c);
    assert_eq!(p.len(), 32 * 6);
    let mut names: Vec<&str> = p.iter().map(|m| m.labels["iface"].as_str()).collect();
    names.dedup();
    assert_eq!(names.first(), Some(&"veth000"));
    assert_eq!(names.last(), Some(&"veth031"));
    assert!(p.len() <= c.describe().series_budget.unwrap());
}

// ── disk_detail ─────────────────────────────────────────────────────────────────────────────────

fn disk(name: &str, k: u64) -> DiskDetail {
    DiskDetail {
        device: name.to_string(),
        reads_completed: 100 * k,
        reads_merged: 10 * k,
        sectors_read: 1000 * k,
        read_ms: 500 * k,
        writes_completed: 300 * k,
        writes_merged: 30 * k,
        sectors_written: 3000 * k,
        write_ms: 900 * k,
        in_flight: 2,
        io_ms: 1000 * k,
        weighted_io_ms: 4000 * k,
        io_errors: None,
    }
}

/// iostat's arithmetic over 2 s: the device was busy 1000 ms of 2000, 10 reads took 50 ms and 30 writes
/// 90 ms, and the queue held 4000 ms of requests.
#[test]
fn disk_utilisation_await_and_queue_are_iostats_arithmetic() {
    let r = Rig::new();
    let c = DiskDetailCollector::new(r.p(), r.c());
    let mut before = disk("sda", 0);
    before.in_flight = 0;
    set(&r.probe.disks, vec![before]);
    assert!(run(&c).is_empty());
    r.tick(2.0);
    let mut now = disk("sda", 0);
    now.reads_completed += 10;
    now.reads_merged += 4;
    now.read_ms += 50;
    now.writes_completed += 30;
    now.writes_merged += 6;
    now.write_ms += 90;
    now.io_ms += 1000;
    now.weighted_io_ms += 4000;
    now.in_flight = 3;
    set(&r.probe.disks, vec![now]);
    let p = run(&c);
    assert_eq!(
        text(&p),
        vec![
            "disk.util_pct{device=sda} 50",
            "disk.await_ms{device=sda} 3.5",
            "disk.read_await_ms{device=sda} 5",
            "disk.write_await_ms{device=sda} 3",
            "disk.avg_queue{device=sda} 2",
            "disk.inflight{device=sda} 3",
            "disk.read_merged_s{device=sda} 2",
            "disk.write_merged_s{device=sda} 3",
        ]
    );
}

#[test]
fn an_idle_disk_has_zero_await_and_a_busy_one_never_exceeds_a_hundred_percent() {
    let r = Rig::new();
    let c = DiskDetailCollector::new(r.p(), r.c());
    set(&r.probe.disks, vec![disk("sda", 1)]);
    run(&c);
    r.tick(1.0);
    // nothing completed
    let p = run(&c);
    assert_eq!(value(&p, "disk.await_ms"), 0.0);
    assert_eq!(value(&p, "disk.util_pct"), 0.0);
    // the device reports 5 s of busy time in one second (a rounding of the kernel's ticks)
    r.tick(1.0);
    let mut d = disk("sda", 1);
    d.io_ms += 5000;
    set(&r.probe.disks, vec![d]);
    assert_eq!(value(&run(&c), "disk.util_pct"), 100.0);
}

#[test]
fn a_disk_whose_counters_went_backwards_is_left_out_that_run_and_io_errors_are_a_rate() {
    let r = Rig::new();
    let c = DiskDetailCollector::new(r.p(), r.c());
    let mut a = disk("sda", 10);
    a.io_errors = Some(5);
    set(&r.probe.disks, vec![a, disk("sdb", 10)]);
    run(&c);
    r.tick(2.0);
    // sdb was reset; sda grew and counted 4 more errors
    let mut a = disk("sda", 11);
    a.io_errors = Some(9);
    set(&r.probe.disks, vec![a, disk("sdb", 1)]);
    let p = run(&c);
    assert!(
        p.iter().all(|m| m.labels["device"] == "sda"),
        "{:?}",
        text(&p)
    );
    assert_eq!(value(&p, "disk.io_errors_s"), 2.0);
    // a driver with no error count has no such series
    r.tick(1.0);
    set(&r.probe.disks, vec![disk("sda", 12), disk("sdb", 2)]);
    let p = run(&c);
    assert!(!has(&p, "disk.io_errors_s"));
    assert_eq!(
        p.iter().filter(|m| m.metric_key == "disk.util_pct").count(),
        2
    );
}

#[test]
fn an_empty_disk_list_keeps_the_baseline_and_a_flood_of_devices_is_capped() {
    let r = Rig::new();
    let c = DiskDetailCollector::new(r.p(), r.c());
    set(&r.probe.disks, vec![disk("sda", 1)]);
    run(&c);
    r.tick(1.0);
    set(&r.probe.disks, vec![]); // the file could not be read once
    assert!(run(&c).is_empty());
    r.tick(1.0);
    set(&r.probe.disks, vec![disk("sda", 2)]);
    assert!(
        has(&run(&c), "disk.util_pct"),
        "the baseline of the first reading was kept"
    );

    let many = |k| {
        (0..100)
            .map(|i| disk(&format!("sd{i:03}"), k))
            .collect::<Vec<_>>()
    };
    set(&r.probe.disks, many(1));
    r.tick(1.0);
    run(&c); // the baseline becomes the hundred devices
    r.tick(1.0);
    set(&r.probe.disks, many(2));
    let p = run(&c);
    assert_eq!(
        p.len(),
        32 * 8,
        "eight series a device (no error counts here), 32 devices"
    );
    assert!(
        p.len() + 32 <= c.describe().series_budget.unwrap(),
        "the budget has room for the error series too"
    );
}

/// ONE counter that went backwards is enough to leave its device or interface out of the run: a reset of
/// the driver resets all of its counters, and a difference that is not a number of events is not a
/// point (plant P39 of S1b: a saturating difference on one counter survived the test that lowered them
/// all at once).
#[test]
fn any_one_counter_that_goes_backwards_drops_the_device_and_the_interface() {
    type DiskBreak = (&'static str, fn(&mut DiskDetail));
    let disk_breaks: [DiskBreak; 8] = [
        ("reads_completed", |d| d.reads_completed = 1),
        ("reads_merged", |d| d.reads_merged = 1),
        ("read_ms", |d| d.read_ms = 1),
        ("writes_completed", |d| d.writes_completed = 1),
        ("writes_merged", |d| d.writes_merged = 1),
        ("write_ms", |d| d.write_ms = 1),
        ("io_ms", |d| d.io_ms = 1),
        ("weighted_io_ms", |d| d.weighted_io_ms = 1),
    ];
    for (name, lower) in disk_breaks {
        let r = Rig::new();
        let c = DiskDetailCollector::new(r.p(), r.c());
        set(&r.probe.disks, vec![disk("sda", 10), disk("sdb", 10)]);
        run(&c);
        r.tick(1.0);
        let mut sda = disk("sda", 11);
        lower(&mut sda);
        set(&r.probe.disks, vec![sda, disk("sdb", 11)]);
        let p = run(&c);
        assert!(
            p.iter().all(|m| m.labels["device"] == "sdb") && !p.is_empty(),
            "{name} went backwards on sda: {:?}",
            text(&p)
        );
    }

    type NetBreak = (&'static str, fn(&mut NetCounters));
    let net_breaks: [NetBreak; 6] = [
        ("rx_packets", |n| n.rx_packets = 1),
        ("rx_errors", |n| n.rx_errors = 0),
        ("rx_drops", |n| n.rx_drops = 0),
        ("tx_packets", |n| n.tx_packets = 1),
        ("tx_errors", |n| n.tx_errors = 0),
        ("tx_drops", |n| n.tx_drops = 0),
    ];
    for (name, lower) in net_breaks {
        let r = Rig::new();
        let c = NetworkDetailCollector::new(r.p(), r.c());
        set(&r.probe.nets, vec![nic("a0", 10_000), nic("b0", 10_000)]);
        run(&c);
        r.tick(1.0);
        let mut a0 = nic("a0", 11_000);
        lower(&mut a0);
        set(&r.probe.nets, vec![a0, nic("b0", 11_000)]);
        let p = run(&c);
        assert!(
            p.iter().all(|m| m.labels["iface"] == "b0") && !p.is_empty(),
            "{name} went backwards on a0: {:?}",
            text(&p)
        );
    }
}

/// The cap on link speeds counts the interfaces that HAVE a speed: forty virtual interfaces with none,
/// sorted before the one real one, must not take its place (plant P32 of S1b).
#[test]
fn the_links_without_a_speed_do_not_take_the_places_of_the_ones_with_one() {
    let r = Rig::new();
    let c = NetworkStateCollector::new(r.p(), r.c());
    let mut links: Vec<NetLink> = (0..40)
        .map(|i| NetLink {
            name: format!("aveth{i:02}"),
            speed_mbit: None,
        })
        .collect();
    links.push(NetLink {
        name: "zeth0".into(),
        speed_mbit: Some(1000),
    });
    set(&r.probe.links, links);
    assert_eq!(text(&run(&c)), vec!["net.speed_mbit{iface=zeth0} 1000"]);
}

// ── network_state ───────────────────────────────────────────────────────────────────────────────

#[test]
fn tcp_states_are_all_eleven_every_time_zeros_included() {
    let r = Rig::new();
    let c = NetworkStateCollector::new(r.p(), r.c());
    set(
        &r.probe.tcp,
        Some(TcpStates {
            counts: [4, 0, 0, 0, 0, 7, 0, 1, 0, 2, 0],
        }),
    );
    let p = run(&c);
    let states: Vec<String> = text(&p);
    assert_eq!(states.len(), 11);
    assert_eq!(states[0], "tcp.connections{state=established} 4");
    assert_eq!(states[1], "tcp.connections{state=syn_sent} 0");
    assert_eq!(states[5], "tcp.connections{state=time_wait} 7");
    assert_eq!(states[7], "tcp.connections{state=close_wait} 1");
    assert_eq!(states[9], "tcp.connections{state=listen} 2");
    assert_eq!(states[10], "tcp.connections{state=closing} 0");
}

#[test]
fn socket_counts_protocol_rates_and_link_speeds() {
    let r = Rig::new();
    let c = NetworkStateCollector::new(r.p(), r.c());
    set(
        &r.probe.sock,
        Some(SocketStats {
            sockets_used: Some(247),
            in_use: vec![("tcp".into(), 12), ("udp".into(), 4)],
            tcp_orphans: Some(1),
            tcp_allocated: Some(20),
            tcp_mem_kib: Some(12),
            udp_mem_kib: Some(8),
        }),
    );
    set(
        &r.probe.links,
        vec![
            NetLink {
                name: "veth9".into(),
                speed_mbit: None,
            },
            NetLink {
                name: "eth0".into(),
                speed_mbit: Some(10_000),
            },
        ],
    );
    let snmp = |retrans, udp_in, ip_disc| {
        Some(SnmpCounters {
            tcp_retrans_segs: Some(retrans),
            udp_in_datagrams: Some(udp_in),
            ip_in_discards: Some(ip_disc),
            ..Default::default()
        })
    };
    set(&r.probe.snmp, snmp(100, 5000, 7));
    let first = run(&c);
    assert_eq!(
        text(&first),
        vec![
            "sock.total{} 247",
            "sock.in_use{proto=tcp} 12",
            "sock.in_use{proto=udp} 4",
            "sock.tcp_orphans{} 1",
            "sock.tcp_allocated{} 20",
            "sock.tcp_mem_kib{} 12",
            "sock.udp_mem_kib{} 8",
            "net.speed_mbit{iface=eth0} 10000",
        ],
        "an interface with no speed has no series; no protocol rate on the first run"
    );
    r.tick(10.0);
    set(&r.probe.snmp, snmp(150, 6000, 7));
    let p = run(&c);
    assert_eq!(value(&p, "tcp.retrans_segs_s"), 5.0);
    assert_eq!(value(&p, "udp.in_datagrams_s"), 100.0);
    assert_eq!(value(&p, "ip.in_discards_s"), 0.0);
    assert!(
        !has(&p, "tcp.active_opens_s"),
        "a counter the kernel did not print is no rate"
    );
}

// ── inodes ──────────────────────────────────────────────────────────────────────────────────────

fn mount(path: &str, fs: &str) -> FilesystemUsage {
    FilesystemUsage {
        mount: path.to_string(),
        fs_type: fs.to_string(),
        total_bytes: MIB,
        available_bytes: MIB,
    }
}

#[test]
fn inodes_per_real_mount_once_in_mount_order() {
    let r = Rig::new();
    let c = InodeCollector::new(r.p());
    set(
        &r.probe.base.filesystems,
        vec![
            mount("/data", "xfs"),
            mount("/", "ext4"),
            mount("/", "ext4"), // a bind mount of the same path: once
            mount("/run", "tmpfs"),
            mount("/boot", "ext4"),
            mount("/btrfs", "btrfs"),
        ],
    );
    r.probe.inodes.lock().unwrap().insert(
        "/".into(),
        InodeUsage {
            total: 1000,
            free: 750,
        },
    );
    r.probe.inodes.lock().unwrap().insert(
        "/data".into(),
        InodeUsage {
            total: 200,
            free: 500,
        },
    ); // free > total
    r.probe
        .inodes
        .lock()
        .unwrap()
        .insert("/run".into(), InodeUsage { total: 5, free: 5 });
    // /btrfs has no inode table: the probe answers None
    assert_eq!(
        text(&run(&c)),
        vec![
            "fs.inodes_total{mount=/} 1000",
            "fs.inodes_free{mount=/} 750",
            "fs.inodes_used_pct{mount=/} 25",
            "fs.inodes_total{mount=/data} 200",
            "fs.inodes_free{mount=/data} 200",
            "fs.inodes_used_pct{mount=/data} 0",
        ]
    );
}

#[test]
fn inodes_are_capped_at_64_mounts() {
    let r = Rig::new();
    let c = InodeCollector::new(r.p());
    let mounts: Vec<FilesystemUsage> = (0..200)
        .map(|i| mount(&format!("/m{i:03}"), "ext4"))
        .collect();
    for m in &mounts {
        r.probe
            .inodes
            .lock()
            .unwrap()
            .insert(m.mount.clone(), InodeUsage { total: 10, free: 5 });
    }
    set(&r.probe.base.filesystems, mounts);
    let p = run(&c);
    assert_eq!(p.len(), 64 * 3);
    assert!(p.len() <= c.describe().series_budget.unwrap());
}

// ── system ──────────────────────────────────────────────────────────────────────────────────────

#[test]
fn uptime_entropy_file_handles_pressure_sensors_and_supplies() {
    let r = Rig::new();
    let c = SystemCollector::new(r.p());
    set(
        &r.probe.uptime,
        Some(Uptime {
            up_seconds: 3600.5,
            idle_seconds: 100.0,
        }),
    );
    set(&r.probe.entropy, Some(256));
    set(
        &r.probe.handles,
        Some(FileHandles {
            allocated: 2_500,
            max: 10_000,
        }),
    );
    let line = |a, b, c| PressureLine {
        avg10: a,
        avg60: b,
        avg300: c,
    };
    set(
        &r.probe.psi,
        vec![
            PressureReading {
                resource: "cpu".into(),
                some: line(1.0, 2.0, 3.0),
                full: None,
            },
            PressureReading {
                resource: "memory".into(),
                some: line(4.0, 5.0, 6.0),
                full: Some(line(0.5, 0.25, 0.1)),
            },
        ],
    );
    set(
        &r.probe.temps,
        vec![SensorReading {
            chip: "coretemp".into(),
            label: "Package id 0".into(),
            celsius: 45.5,
        }],
    );
    set(
        &r.probe.fans,
        vec![FanReading {
            chip: "nct6775".into(),
            label: "fan1".into(),
            rpm: 1200.0,
        }],
    );
    set(
        &r.probe.supplies,
        vec![
            PowerSupply {
                name: "BAT0".into(),
                kind: "Battery".into(),
                capacity_pct: Some(87.0),
                online: None,
            },
            PowerSupply {
                name: "AC".into(),
                kind: "Mains".into(),
                capacity_pct: None,
                online: Some(false),
            },
        ],
    );
    let p = text(&run(&c));
    assert_eq!(
        p,
        vec![
            "sys.uptime_s{} 3600.5",
            "sys.entropy_bits{} 256",
            "sys.fd_allocated{} 2500",
            "sys.fd_max{} 10000",
            "sys.fd_used_pct{} 25",
            "psi.some_pct{resource=cpu,window=10s} 1",
            "psi.some_pct{resource=cpu,window=60s} 2",
            "psi.some_pct{resource=cpu,window=300s} 3",
            "psi.some_pct{resource=memory,window=10s} 4",
            "psi.some_pct{resource=memory,window=60s} 5",
            "psi.some_pct{resource=memory,window=300s} 6",
            "psi.full_pct{resource=memory,window=10s} 0.5",
            "psi.full_pct{resource=memory,window=60s} 0.25",
            "psi.full_pct{resource=memory,window=300s} 0.1",
            "sensor.temp_celsius{chip=coretemp,label=Package id 0} 45.5",
            "sensor.fan_rpm{chip=nct6775,label=fan1} 1200",
            "power.ac_online{supply=AC} 0",
            "power.battery_pct{supply=BAT0} 87",
        ]
    );
}

#[test]
fn the_host_state_caps_its_sensors_fans_and_supplies() {
    let r = Rig::new();
    let c = SystemCollector::new(r.p());
    set(
        &r.probe.temps,
        (0..500)
            .map(|i| SensorReading {
                chip: format!("chip{i:03}"),
                label: "t".into(),
                celsius: 40.0,
            })
            .collect(),
    );
    set(
        &r.probe.fans,
        (0..500)
            .map(|i| FanReading {
                chip: format!("chip{i:03}"),
                label: "f".into(),
                rpm: 900.0,
            })
            .collect(),
    );
    set(
        &r.probe.supplies,
        (0..50)
            .map(|i| PowerSupply {
                name: format!("BAT{i:02}"),
                kind: "Battery".into(),
                capacity_pct: Some(50.0),
                online: Some(true),
            })
            .collect(),
    );
    let p = run(&c);
    let count = |key: &str| p.iter().filter(|m| m.metric_key == key).count();
    assert_eq!(count("sensor.temp_celsius"), 64);
    assert_eq!(count("sensor.fan_rpm"), 32);
    assert_eq!(count("power.battery_pct") + count("power.ac_online"), 16);
    assert!(p.len() <= c.describe().series_budget.unwrap());
}

// ── what every collector must do ────────────────────────────────────────────────────────────────

/// macOS, Windows, a container without the files: the probe answers nothing and the collectors say
/// nothing, run after run, with no panic.
#[test]
fn a_probe_that_knows_nothing_gives_silent_collectors() {
    let r = Rig::new();
    for c in host_breadth(r.p(), r.c()) {
        for _ in 0..3 {
            let out = c.collect(&CollectCtx::default());
            assert!(
                out.metrics.is_empty(),
                "{} reported {:?}",
                c.describe().id,
                text(&out.metrics)
            );
            r.tick(1.0);
        }
    }
}

/// A float that is NaN or infinite never leaves a collector (the backend would count the point as
/// malformed and drop it).
#[test]
fn no_collector_emits_a_value_that_is_not_finite() {
    let r = Rig::new();
    set(
        &r.probe.load,
        Some(LoadAverage {
            one: f64::NAN,
            five: f64::INFINITY,
            fifteen: 1.0,
            running: 1,
            tasks: 1,
        }),
    );
    set(
        &r.probe.uptime,
        Some(Uptime {
            up_seconds: f64::NAN,
            idle_seconds: 0.0,
        }),
    );
    set(
        &r.probe.temps,
        vec![SensorReading {
            chip: "c".into(),
            label: "l".into(),
            celsius: f64::NEG_INFINITY,
        }],
    );
    set(
        &r.probe.fans,
        vec![FanReading {
            chip: "c".into(),
            label: "l".into(),
            rpm: f64::NAN,
        }],
    );
    let line = PressureLine {
        avg10: f64::NAN,
        avg60: 1.0,
        avg300: f64::INFINITY,
    };
    set(
        &r.probe.psi,
        vec![PressureReading {
            resource: "io".into(),
            some: line,
            full: None,
        }],
    );
    for c in host_breadth(r.p(), r.c()) {
        for p in run(c.as_ref()) {
            assert!(p.value.is_finite(), "{} {}", c.describe().id, p.metric_key);
        }
    }
    let p = run(&CpuDetailCollector::new(r.p(), r.c()));
    assert_eq!(
        text(&p),
        vec![
            "load.avg_15m{} 1",
            "proc.running{} 1",
            "proc.tasks_total{} 1"
        ]
    );
}

#[test]
fn a_label_value_is_bounded_and_a_non_ascii_name_is_carried() {
    let r = Rig::new();
    let c = NetworkDetailCollector::new(r.p(), r.c());
    let long = "и".repeat(500);
    set(&r.probe.nets, vec![nic(&long, 0), nic("线路0", 0)]);
    run(&c);
    r.tick(1.0);
    set(&r.probe.nets, vec![nic(&long, 10), nic("线路0", 10)]);
    let p = run(&c);
    let names: std::collections::BTreeSet<&str> =
        p.iter().map(|m| m.labels["iface"].as_str()).collect();
    assert!(names.contains("线路0"));
    assert!(
        names.iter().all(|n| n.chars().count() <= 128),
        "{:?}",
        names.iter().map(|n| n.len()).collect::<Vec<_>>()
    );
}

/// The cadence, timeout, budget and gating of each collector of the breadth.
#[test]
fn the_breadth_collectors_have_their_cadence_budget_and_feature() {
    let r = Rig::new();
    let f = |x: CollectionFeature| Some(x as i32);
    // (id, interval in seconds, series budget, feature, jitter in seconds)
    type Row = (String, u64, Option<usize>, Option<i32>, u64);
    let table: Vec<Row> = host_breadth(r.p(), r.c())
        .iter()
        .map(|c| {
            let s = c.describe();
            assert_eq!(s.timeout, Duration::from_secs(5), "{}", s.id);
            assert_eq!(s.platforms, Platforms::ALL, "{}", s.id);
            (
                s.id,
                s.interval.as_secs(),
                s.series_budget,
                s.feature,
                s.jitter.as_secs(),
            )
        })
        .collect();
    assert_eq!(
        table,
        vec![
            (
                "cpu_detail".to_string(),
                1,
                Some(64),
                f(CollectionFeature::Cpu),
                0
            ),
            (
                "memory_detail".to_string(),
                1,
                Some(64),
                f(CollectionFeature::Memory),
                0
            ),
            (
                "network_detail".to_string(),
                1,
                Some(256),
                f(CollectionFeature::Network),
                0
            ),
            (
                "disk_detail".to_string(),
                1,
                Some(320),
                f(CollectionFeature::DiskIo),
                0
            ),
            (
                "network_state".to_string(),
                10,
                Some(160),
                f(CollectionFeature::Network),
                5
            ),
            (
                "inodes".to_string(),
                10,
                Some(192),
                f(CollectionFeature::Filesystem),
                5
            ),
            ("system".to_string(), 10, Some(256), None, 5),
        ]
    );
}

#[test]
fn the_default_collectors_put_the_breadth_after_the_host_five_and_before_the_rest() {
    let r = Rig::new();
    let ids: Vec<String> = default_collectors(r.p(), r.c())
        .iter()
        .map(|c| c.describe().id)
        .collect();
    assert_eq!(ids.len(), 18);
    assert_eq!(
        &ids[..5],
        ["cpu", "memory", "network", "disk", "filesystem"]
    );
    assert_eq!(
        &ids[5..12],
        [
            "cpu_detail",
            "memory_detail",
            "network_detail",
            "disk_detail",
            "network_state",
            "inodes",
            "system"
        ]
    );
    assert_eq!(ids[12], "ssl");
    assert_eq!(ids[17], "stream_web");
}

/// A feature list that holds only `Cpu` switches on the CPU detail and not the memory one: the breadth
/// follows the family it extends.
#[test]
fn the_backend_feature_list_switches_the_breadth_with_its_family() {
    let r = Rig::new();
    let registry = crate::ports::registry::CollectorRegistry::new(Platform::Linux);
    for c in host_breadth(r.p(), r.c()) {
        registry.register(c);
    }
    registry.apply_features(&[CollectionFeature::Cpu as i32]);
    let on: Vec<String> = registry.enabled().into_iter().map(|(s, _)| s.id).collect();
    // "system" has no feature: always on
    assert_eq!(on, vec!["cpu_detail", "system"]);
    registry.apply_features(&[]);
    assert_eq!(registry.enabled().len(), 7, "an empty list is everything");
}

// ── the descriptors, and the number of keys ─────────────────────────────────────────────────────

use super::descriptors::{descriptor, MetricKind, GROUPS, HOST_METRICS, UNITS};
use super::{CpuCollector, DiskCollector, FilesystemCollector, MemoryCollector, NetworkCollector};

const GIB: u64 = 1024 * MIB;

/// Every source filled, at step `k` (counters are `k` times their base; gauges do not move). `full` =
/// a bare-metal host with PSI, sensors, fans, a battery, huge pages, swap in use and driver error counts;
/// not `full` = a typical container: no PSI, no sensors, no fans, no supplies, no huge pages, no swap and
/// no error counts, links without a speed.
fn world(p: &Probe, k: u64, full: bool) {
    set(
        &p.base.cpu,
        CpuUsage {
            total: 20.0,
            cores: vec![10.0, 30.0],
        },
    );
    set(
        &p.base.times,
        vec![
            core(
                0,
                [
                    1000.0 * k as f64,
                    10.0 * k as f64,
                    500.0 * k as f64,
                    8000.0 * k as f64,
                    100.0 * k as f64,
                    5.0 * k as f64,
                    5.0 * k as f64,
                    2.0 * k as f64,
                    3.0 * k as f64,
                    1.0 * k as f64,
                ],
            ),
            core(
                1,
                [
                    2000.0 * k as f64,
                    20.0 * k as f64,
                    600.0 * k as f64,
                    7000.0 * k as f64,
                    200.0 * k as f64,
                    6.0 * k as f64,
                    6.0 * k as f64,
                    3.0 * k as f64,
                    4.0 * k as f64,
                    2.0 * k as f64,
                ],
            ),
        ],
    );
    set(
        &p.base.memory,
        MemoryUsage {
            used_bytes: 4 * GIB,
            total_bytes: 8 * GIB,
        },
    );
    set(
        &p.base.nets,
        vec![
            NetInterface {
                name: "eth0".into(),
                rx_bytes: 2048,
                tx_bytes: 1024,
            },
            NetInterface {
                name: "lo".into(),
                rx_bytes: 512,
                tx_bytes: 512,
            },
        ],
    );
    set(
        &p.base.filesystems,
        vec![mount("/", "ext4"), mount("/data", "xfs")],
    );
    set(
        &p.base.disks,
        vec![DiskCounters {
            device: "sda".into(),
            reads_completed: 100 * k,
            writes_completed: 50 * k,
            sectors_read: 1000 * k,
            sectors_written: 400 * k,
        }],
    );

    set(
        &p.load,
        Some(LoadAverage {
            one: 1.0,
            five: 2.0,
            fifteen: 3.0,
            running: 2,
            tasks: 500,
        }),
    );
    set(
        &p.uptime,
        Some(Uptime {
            up_seconds: 1000.0 * k as f64,
            idle_seconds: 500.0,
        }),
    );
    let mut m = meminfo();
    if full {
        m.hugepages_total = Some(64);
        m.hugepages_free = Some(60);
    } else {
        m.swap_total = Some(0);
        m.swap_free = Some(0);
        m.hugepages_total = Some(0);
    }
    set(&p.memory, Some(m));
    set(
        &p.system,
        Some(SystemCounters {
            context_switches: Some(1000 * k),
            interrupts: Some(500 * k),
            softirqs: Some(300 * k),
            forks: Some(10 * k),
            procs_running: Some(2),
            procs_blocked: Some(1),
        }),
    );
    set(
        &p.vm,
        Some(VmCounters {
            swap_in_pages: Some(10 * k),
            swap_out_pages: Some(20 * k),
            pgpgin_kib: Some(100 * k),
            pgpgout_kib: Some(200 * k),
            page_faults: Some(1000 * k),
            major_faults: Some(10 * k),
            oom_kills: Some(k),
            page_size_kib: 4,
        }),
    );
    let mut d = disk("sda", k);
    d.io_errors = full.then_some(k);
    set(&p.disks, vec![d]);
    set(&p.nets, vec![nic("eth0", 1000 * k), nic("lo", 100 * k)]);
    set(
        &p.links,
        vec![
            NetLink {
                name: "eth0".into(),
                speed_mbit: full.then_some(1000),
            },
            NetLink {
                name: "lo".into(),
                speed_mbit: None,
            },
        ],
    );
    set(
        &p.tcp,
        Some(TcpStates {
            counts: [3, 1, 0, 0, 0, 5, 0, 1, 0, 4, 0],
        }),
    );
    set(
        &p.sock,
        Some(SocketStats {
            sockets_used: Some(100),
            in_use: vec![("tcp".into(), 10), ("udp".into(), 3)],
            tcp_orphans: Some(0),
            tcp_allocated: Some(12),
            tcp_mem_kib: Some(40),
            udp_mem_kib: Some(8),
        }),
    );
    set(
        &p.snmp,
        Some(SnmpCounters {
            tcp_active_opens: Some(10 * k),
            tcp_passive_opens: Some(20 * k),
            tcp_attempt_fails: Some(k),
            tcp_estab_resets: Some(k),
            tcp_retrans_segs: Some(5 * k),
            tcp_in_errors: Some(k),
            tcp_out_resets: Some(k),
            udp_in_datagrams: Some(100 * k),
            udp_out_datagrams: Some(90 * k),
            udp_in_errors: Some(k),
            udp_no_ports: Some(k),
            udp_rcvbuf_errors: Some(k),
            udp_sndbuf_errors: Some(k),
            ip_in_discards: Some(k),
            ip_out_discards: Some(k),
        }),
    );
    let line = PressureLine {
        avg10: 1.0,
        avg60: 2.0,
        avg300: 3.0,
    };
    set(
        &p.psi,
        if full {
            vec![
                PressureReading {
                    resource: "cpu".into(),
                    some: line,
                    full: Some(line),
                },
                PressureReading {
                    resource: "memory".into(),
                    some: line,
                    full: Some(line),
                },
                PressureReading {
                    resource: "io".into(),
                    some: line,
                    full: Some(line),
                },
            ]
        } else {
            vec![]
        },
    );
    set(&p.entropy, Some(256));
    set(
        &p.handles,
        Some(FileHandles {
            allocated: 100,
            max: 1000,
        }),
    );
    if full {
        set(
            &p.temps,
            vec![SensorReading {
                chip: "coretemp".into(),
                label: "Core 0".into(),
                celsius: 50.0,
            }],
        );
        set(
            &p.fans,
            vec![FanReading {
                chip: "nct".into(),
                label: "fan1".into(),
                rpm: 900.0,
            }],
        );
        set(
            &p.supplies,
            vec![
                PowerSupply {
                    name: "BAT0".into(),
                    kind: "Battery".into(),
                    capacity_pct: Some(80.0),
                    online: None,
                },
                PowerSupply {
                    name: "AC".into(),
                    kind: "Mains".into(),
                    capacity_pct: None,
                    online: Some(true),
                },
            ],
        );
    }
    let mut inodes = p.inodes.lock().unwrap();
    inodes.insert(
        "/".into(),
        InodeUsage {
            total: 1000,
            free: 600,
        },
    );
    inodes.insert(
        "/data".into(),
        InodeUsage {
            total: 500,
            free: 100,
        },
    );
}

/// What the host collectors (the five of S1 and the seven of S1b) emit over two runs of `world`.
fn emitted(full: bool) -> Vec<(String, MetricPoint)> {
    let r = Rig::new();
    let mut collectors: Vec<(String, Arc<dyn Collector>)> = vec![
        ("cpu".into(), Arc::new(CpuCollector::new(r.p()))),
        ("memory".into(), Arc::new(MemoryCollector::new(r.p()))),
        ("network".into(), Arc::new(NetworkCollector::new(r.p()))),
        ("disk".into(), Arc::new(DiskCollector::new(r.p()))),
        (
            "filesystem".into(),
            Arc::new(FilesystemCollector::new(r.p())),
        ),
    ];
    for c in host_breadth(r.p(), r.c()) {
        collectors.push((c.describe().id, c));
    }
    let mut out = Vec::new();
    for step in 1..=3u64 {
        world(&r.probe, step, full);
        for (id, c) in &collectors {
            for point in run(c.as_ref()) {
                out.push((id.clone(), point));
            }
        }
        r.tick(2.0);
    }
    out
}

fn label_names(p: &MetricPoint) -> Vec<String> {
    let mut names: Vec<String> = p.labels.keys().cloned().collect();
    names.sort();
    names
}

#[test]
fn every_emitted_key_has_a_descriptor_with_its_labels_and_its_collector() {
    for full in [true, false] {
        for (collector, point) in emitted(full) {
            let d = descriptor(&point.metric_key)
                .unwrap_or_else(|| panic!("{} ({collector}) has no descriptor", point.metric_key));
            assert_eq!(d.collector, collector, "{}", point.metric_key);
            assert_eq!(
                d.labels.iter().map(|l| l.to_string()).collect::<Vec<_>>(),
                label_names(&point),
                "{}",
                point.metric_key
            );
        }
    }
}

#[test]
fn every_descriptor_is_emitted_by_a_full_host() {
    let seen: std::collections::HashSet<String> = emitted(true)
        .into_iter()
        .map(|(_, p)| p.metric_key)
        .collect();
    for d in HOST_METRICS {
        assert!(
            seen.contains(d.key),
            "{} is described and nothing emits it",
            d.key
        );
    }
}

#[test]
fn the_table_is_well_formed() {
    let mut keys = std::collections::HashSet::new();
    for d in HOST_METRICS {
        assert!(keys.insert(d.key), "duplicate key {}", d.key);
        // namespace.name, lower case, digits and underscores
        let (ns, name) = d
            .key
            .split_once('.')
            .unwrap_or_else(|| panic!("{} has no namespace", d.key));
        for part in [ns, name] {
            assert!(
                !part.is_empty()
                    && part
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{}",
                d.key
            );
        }
        assert!(d.key.len() <= 64, "{}", d.key);
        assert!(UNITS.contains(&d.unit), "{}: unit {}", d.key, d.unit);
        assert!(GROUPS.contains(&d.group), "{}: group {}", d.key, d.group);
        let mut sorted = d.labels.to_vec();
        sorted.sort_unstable();
        assert_eq!(d.labels, sorted.as_slice(), "{}: labels are sorted", d.key);
        assert!(
            d.description.ends_with('.') && d.description.len() > 5,
            "{}",
            d.key
        );
        // the name of a rate says so: `_s` for per second (the KiB/s keys of S1 are `_kib_s`, the
        // request counts of S1 `_iops`)
        if d.kind == MetricKind::Rate {
            assert!(
                d.key.ends_with("_s") || d.key.ends_with("_iops"),
                "{} is a rate",
                d.key
            );
        }
    }
    // the keys of S1 are in the table exactly as the characterization pinned them (17 of them)
    let s1: Vec<&str> = HOST_METRICS
        .iter()
        .filter(|d| ["cpu", "memory", "network", "disk", "filesystem"].contains(&d.collector))
        .map(|d| d.key)
        .collect();
    assert_eq!(s1.len(), 17);
}

/// The criterion of the ticket: at least 60 default host keys. Counted as DISTINCT metric keys in the
/// samples of a typical container (nothing of PSI, sensors, a battery, huge pages, swap, a link speed or
/// driver error counts) and of a full host.
#[test]
fn a_typical_container_reports_at_least_sixty_distinct_host_keys_and_a_full_host_more() {
    let keys = |full| -> std::collections::BTreeSet<String> {
        emitted(full)
            .into_iter()
            .map(|(_, p)| p.metric_key)
            .collect()
    };
    let container = keys(false);
    let host = keys(true);
    assert!(
        container.len() >= 60,
        "{} keys in a container: {container:?}",
        container.len()
    );
    assert!(host.len() > container.len());
    assert_eq!(
        host.len(),
        HOST_METRICS.len(),
        "a full host emits every described key"
    );
    // the S1 keys are all still there
    for k in [
        "cpu.total_pct",
        "mem.ram_used_mib",
        "net.rx_kib_s",
        "disk.read_iops",
        "fs.free_pct",
    ] {
        assert!(container.contains(k), "{k}");
    }
}

/// How many distinct metric keys the default collectors send on THIS machine: the real registry, the real
/// scheduler and the real probe for `QA_KEYS_SECS` seconds (default 25: a slow collector runs every 10 s
/// with its first run spread over 5). Prints the distinct keys per sample (the fast ones are in every
/// sample, the slow ones in one of ten) and in all, with their series. A probe: it asserts nothing about
/// the machine (`cargo test qa_probe_key_count -- --ignored --nocapture`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a probe: measures this machine, run by hand"]
async fn qa_probe_key_count() {
    use crate::adapters::platform::HostProbe;
    use crate::adapters::scheduling::MonotonicClock;
    use crate::ports::scheduler::Scheduler;
    use std::collections::{BTreeMap, BTreeSet};

    let registry = super::native_registry(Arc::new(HostProbe::native()));
    registry.apply_features(&[]);
    let mut scheduler = Scheduler::new(registry.clone(), Arc::new(MonotonicClock::new()));
    let secs: u64 = std::env::var("QA_KEYS_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(25);
    let mut all: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut per_sample = Vec::new();
    for n in 0..secs {
        let (samples, report) = scheduler.collect(CollectCtx::default()).await;
        let keys: BTreeSet<&str> = samples
            .metrics
            .iter()
            .map(|p| p.metric_key.as_str())
            .collect();
        per_sample.push((keys.len(), samples.metrics.len()));
        for p in &samples.metrics {
            let mut labels: Vec<String> =
                p.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
            labels.sort();
            all.entry(p.metric_key.clone())
                .or_default()
                .insert(labels.join(","));
        }
        if n == 0 || !report.timed_out.is_empty() || !report.failed.is_empty() {
            println!(
                "QA-KEYS sample {n}: ran {:?} timed_out {:?} failed {:?}",
                report.ran, report.timed_out, report.failed
            );
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
    let series: usize = all.values().map(|s| s.len()).sum();
    println!(
        "QA-KEYS distinct keys in {secs} s: {}, distinct series: {series}",
        all.len()
    );
    println!("QA-KEYS per sample (distinct keys, points): {per_sample:?}");
    for (key, labels) in &all {
        println!("QA-KEYS {key} series={}", labels.len());
    }
    registry.disable_all();
}

/// What one run of each host collector costs on THIS machine, in microseconds of wall time, over the real
/// probe: 500 runs after 20 of warm-up, the mean and the 99th percentile. (`cargo test qa_probe_collect_cost
/// -- --ignored --nocapture`; a debug build, like the footprint probe.)
#[test]
#[ignore = "a probe: measures this machine, run by hand"]
fn qa_probe_collect_cost() {
    use crate::adapters::platform::HostProbe;
    let probe: Arc<dyn PlatformProbe> = Arc::new(HostProbe::native());
    let clock = Arc::new(FakeClock::new());
    let mut collectors: Vec<Arc<dyn Collector>> = vec![
        Arc::new(CpuCollector::new(probe.clone())),
        Arc::new(MemoryCollector::new(probe.clone())),
        Arc::new(NetworkCollector::new(probe.clone())),
        Arc::new(DiskCollector::new(probe.clone())),
        Arc::new(FilesystemCollector::new(probe.clone())),
    ];
    collectors.extend(host_breadth(probe, clock.clone()));
    for c in &collectors {
        let mut micros = Vec::new();
        let mut points = 0;
        for i in 0..520 {
            clock.advance(Duration::from_secs(1));
            let t = std::time::Instant::now();
            let out = c.collect(&CollectCtx::default());
            if i >= 20 {
                micros.push(t.elapsed().as_micros() as u64);
                points = out.metrics.len();
            }
        }
        micros.sort_unstable();
        let mean = micros.iter().sum::<u64>() as f64 / micros.len() as f64;
        println!(
            "QA-COST {:<16} mean {:>8.1} us  p99 {:>7} us  points {}",
            c.describe().id,
            mean,
            micros[micros.len() * 99 / 100],
            points
        );
    }
}

/// The table as JSON lines, for the frontend's catalog (`cargo test qa_probe_catalog -- --ignored
/// --nocapture`): one object per key with its unit, kind, group, labels, description and collector.
#[test]
#[ignore = "a probe: prints the descriptor table as JSON lines"]
fn qa_probe_catalog() {
    for d in HOST_METRICS {
        println!(
            "CATALOG {}",
            serde_json::json!({
                "key": d.key,
                "unit": d.unit,
                "kind": format!("{:?}", d.kind).to_lowercase(),
                "group": d.group,
                "labels": d.labels,
                "description": d.description,
                "collector": d.collector,
            })
        );
    }
}

/// The series of every collector stay inside its budget on a host with a lot of everything, so the
/// scheduler's cut is a guard and never the rule.
#[test]
fn the_largest_run_of_each_collector_is_inside_its_budget() {
    let r = Rig::new();
    world(&r.probe, 1, true);
    let nics = |k: u64| {
        (0..300)
            .map(|i| nic(&format!("veth{i:03}"), 100 * k))
            .collect::<Vec<_>>()
    };
    let disks = |k: u64| {
        (0..300)
            .map(|i| {
                let mut d = disk(&format!("sd{i:03}"), k);
                d.io_errors = Some(k);
                d
            })
            .collect::<Vec<_>>()
    };
    let mounts: Vec<FilesystemUsage> = (0..300)
        .map(|i| mount(&format!("/m{i:03}"), "ext4"))
        .collect();
    for m in &mounts {
        r.probe
            .inodes
            .lock()
            .unwrap()
            .insert(m.mount.clone(), InodeUsage { total: 10, free: 5 });
    }
    set(&r.probe.base.filesystems, mounts);
    set(
        &r.probe.links,
        (0..300)
            .map(|i| NetLink {
                name: format!("nic{i:03}"),
                speed_mbit: Some(1000),
            })
            .collect(),
    );
    set(
        &r.probe.temps,
        (0..300)
            .map(|i| SensorReading {
                chip: format!("c{i:03}"),
                label: "t".into(),
                celsius: 30.0,
            })
            .collect(),
    );
    set(
        &r.probe.fans,
        (0..300)
            .map(|i| FanReading {
                chip: format!("c{i:03}"),
                label: "f".into(),
                rpm: 1.0,
            })
            .collect(),
    );
    set(
        &r.probe.supplies,
        (0..300)
            .map(|i| PowerSupply {
                name: format!("S{i:03}"),
                kind: "Battery".into(),
                capacity_pct: Some(1.0),
                online: Some(true),
            })
            .collect(),
    );
    set(
        &r.probe.sock,
        Some(SocketStats {
            sockets_used: Some(1),
            in_use: (0..16).map(|i| (format!("p{i}"), 1)).collect(),
            tcp_orphans: Some(0),
            tcp_allocated: Some(0),
            tcp_mem_kib: Some(0),
            udp_mem_kib: Some(0),
        }),
    );
    let collectors = host_breadth(r.p(), r.c());
    for step in 1..=3u64 {
        set(&r.probe.nets, nics(step));
        set(&r.probe.disks, disks(step));
        // the counters of `world` move with the step too
        let snmp = get(&r.probe.snmp).map(|mut s| {
            s.tcp_retrans_segs = s.tcp_retrans_segs.map(|v| v + step * 10);
            s
        });
        set(&r.probe.snmp, snmp);
        for c in &collectors {
            let spec = c.describe();
            let n = run(c.as_ref()).len();
            assert!(
                n <= spec.series_budget.unwrap(),
                "{} emitted {n} over its budget {:?}",
                spec.id,
                spec.series_budget
            );
        }
        r.tick(2.0);
    }
}

#[cfg(test)]
mod s1c_golden_tests;

#[cfg(test)]
mod s1c_tests;

#[cfg(test)]
mod s1c_qa_probe;

#[cfg(test)]
mod s1c_qa_tests;
