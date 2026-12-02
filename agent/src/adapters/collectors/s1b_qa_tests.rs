//! QA of VEZHA-208 S1b, written by the reviewer and not by the author: a seeded fuzz of the seven
//! breadth collectors over a probe whose every reading is hostile (counters that go backwards, wrap,
//! stand still, sit at `u64::MAX`; floats that are NaN, infinite or enormous; names that are empty,
//! not ASCII, 300 characters long; a clock that stands still, jumps by a day or goes backwards), the
//! caps and the size of a sample on a big host (128 cores, 300 mounts, 500 interfaces, 400 disks),
//! the determinism of the caps, and the duplicate series of a host with two chips of one name.
//!
//! Every test here asserts on the OUTPUT of a collector: the finite value, the key and label names of
//! the descriptor table, the bounds of the backend's ingest (key 256 bytes, 32 labels, label value 128
//! characters), the percentages inside 0 to 100, no negative rate, no series twice in one run, and
//! the series budget of the collector.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prost::Message;

use super::descriptors::HOST_METRICS;
use super::{default_collectors, host_breadth};
use crate::ports::clock::Clock;
use crate::ports::collector::{CollectCtx, Collector};
use crate::ports::doubles::{FakeClock, ScriptedProbe};
use crate::ports::platform::*;
use crate::wire::MetricPoint;

// ── a small seeded generator (xorshift64*): no dependency, the same numbers on every machine ──

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for _ in 0..4 {
            r.next();
        }
        r
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
}

const HOSTILE: [u64; 12] = [
    0,
    1,
    2,
    100,
    u32::MAX as u64,
    u32::MAX as u64 + 1,
    1 << 53,
    (1 << 53) + 1,
    u64::MAX / 2,
    u64::MAX - 1,
    u64::MAX,
    1_000_000,
];

fn num(r: &mut Rng) -> u64 {
    match r.below(4) {
        0 => HOSTILE[r.below(HOSTILE.len() as u64) as usize],
        1 => r.next(),
        2 => r.below(1000),
        _ => r.below(1 << 40),
    }
}

/// The next reading of a cumulative counter: unchanged, a bit more, a lot more, a bit less (a reset),
/// zero, anything, a wrap.
fn evolve(r: &mut Rng, v: u64) -> u64 {
    match r.below(10) {
        0 => 0,
        1 => v,
        2..=5 => v.saturating_add(r.below(10_000)),
        6 => v.saturating_sub(r.below(10_000)),
        7 => num(r),
        8 => v.wrapping_add(r.next()),
        _ => v.saturating_add(r.below(1 << 30)),
    }
}

fn fnum(r: &mut Rng) -> f64 {
    match r.below(14) {
        0 => 0.0,
        1 => 1.0,
        2 => 1e-300,
        3 => 1e300,
        4 => f64::MAX,
        5 => -1.0,
        6 => f64::NAN,
        7 => f64::INFINITY,
        8 => f64::NEG_INFINITY,
        9 => 12345.678,
        10 => -1e300,
        11 => 55.5,
        12 => (r.next() >> 11) as f64,
        _ => r.below(1000) as f64 / 7.0,
    }
}

/// What an adapter may hand over for a quantity that cannot be negative: any finite magnitude, or a
/// number that is not finite (the collector must drop that one). The Linux parsers clamp the sign.
fn fpos(r: &mut Rng) -> f64 {
    let v = fnum(r);
    if v.is_finite() {
        v.abs()
    } else {
        v
    }
}

/// A percentage as the parsers hand it over (0 to 100), or a number that is not finite.
fn fpct(r: &mut Rng) -> f64 {
    let v = fnum(r);
    if v.is_finite() {
        v.abs() % 100.0
    } else {
        v
    }
}

fn opt(r: &mut Rng, v: u64) -> Option<u64> {
    if r.chance(1, 6) {
        None
    } else {
        Some(v)
    }
}

/// A name: plain, not ASCII, empty, long, with the characters a label could be confused by.
fn name(r: &mut Rng, stem: &str, i: usize) -> String {
    match r.below(12) {
        0 => String::new(),
        1 => format!("{stem}é€{i}"),
        2 => format!("线路{i}"),
        3 => "x".repeat(300) + &i.to_string(),
        4 => format!("{stem}{i},a=b\"{{}}"),
        5 => format!("{stem}\n{i}\0"),
        _ => format!("{stem}{i}"),
    }
}

// ── the probe: every reading is set by the test ──

#[derive(Default, Clone)]
struct St {
    times: Vec<CoreTimes>,
    load: Option<LoadAverage>,
    uptime: Option<Uptime>,
    memory: Option<MemoryDetail>,
    system: Option<SystemCounters>,
    vm: Option<VmCounters>,
    disks: Vec<DiskDetail>,
    nets: Vec<NetCounters>,
    links: Vec<NetLink>,
    tcp: Option<TcpStates>,
    sock: Option<SocketStats>,
    snmp: Option<SnmpCounters>,
    psi: Vec<PressureReading>,
    entropy: Option<u64>,
    handles: Option<FileHandles>,
    temps: Vec<SensorReading>,
    fans: Vec<FanReading>,
    supplies: Vec<PowerSupply>,
    inodes: HashMap<String, InodeUsage>,
    filesystems: Vec<FilesystemUsage>,
}

#[derive(Default)]
struct P {
    base: ScriptedProbe,
    st: Mutex<St>,
}

impl P {
    fn put(&self, st: St) {
        *self.base.nets.lock().unwrap() = st
            .nets
            .iter()
            .map(|n| NetInterface {
                name: n.name.clone(),
                rx_bytes: n.rx_packets,
                tx_bytes: n.tx_packets,
            })
            .collect();
        *self.base.disks.lock().unwrap() = st
            .disks
            .iter()
            .map(|d| DiskCounters {
                device: d.device.clone(),
                reads_completed: d.reads_completed,
                writes_completed: d.writes_completed,
                sectors_read: d.sectors_read,
                sectors_written: d.sectors_written,
            })
            .collect();
        *self.base.times.lock().unwrap() = st.times.clone();
        *self.base.filesystems.lock().unwrap() = st.filesystems.clone();
        *self.st.lock().unwrap() = st;
    }
    fn get<T>(&self, f: impl Fn(&St) -> T) -> T {
        f(&self.st.lock().unwrap())
    }
}

impl PlatformProbe for P {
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
        self.get(|s| s.temps.clone())
    }
    fn load_average(&self) -> Option<LoadAverage> {
        self.get(|s| s.load)
    }
    fn uptime(&self) -> Option<Uptime> {
        self.get(|s| s.uptime)
    }
    fn memory_detail(&self) -> Option<MemoryDetail> {
        self.get(|s| s.memory)
    }
    fn system_counters(&self) -> Option<SystemCounters> {
        self.get(|s| s.system)
    }
    fn vm_counters(&self) -> Option<VmCounters> {
        self.get(|s| s.vm)
    }
    fn disk_detail(&self) -> Vec<DiskDetail> {
        self.get(|s| s.disks.clone())
    }
    fn net_counters(&self) -> Vec<NetCounters> {
        self.get(|s| s.nets.clone())
    }
    fn net_links(&self) -> Vec<NetLink> {
        self.get(|s| s.links.clone())
    }
    fn tcp_states(&self) -> Option<TcpStates> {
        self.get(|s| s.tcp)
    }
    fn socket_stats(&self) -> Option<SocketStats> {
        self.get(|s| s.sock.clone())
    }
    fn snmp_counters(&self) -> Option<SnmpCounters> {
        self.get(|s| s.snmp)
    }
    fn pressure(&self) -> Vec<PressureReading> {
        self.get(|s| s.psi.clone())
    }
    fn entropy_bits(&self) -> Option<u64> {
        self.get(|s| s.entropy)
    }
    fn file_handles(&self) -> Option<FileHandles> {
        self.get(|s| s.handles)
    }
    fn fans(&self) -> Vec<FanReading> {
        self.get(|s| s.fans.clone())
    }
    fn power_supplies(&self) -> Vec<PowerSupply> {
        self.get(|s| s.supplies.clone())
    }
    fn inode_usage(&self, mount: &str) -> Option<InodeUsage> {
        self.get(|s| s.inodes.get(mount).copied())
    }
}

// ── a hostile state, and the next one ──

fn gen_state(r: &mut Rng) -> St {
    let scale = match r.below(5) {
        0 => 3,
        1 | 2 => 40,
        3 => 120,
        _ => 700,
    };
    let count = |r: &mut Rng| r.below(scale + 1) as usize;
    let mut st = St::default();

    for core in 0..count(r).min(300) {
        let mut t = [0.0f64; 10];
        for x in &mut t {
            *x = if r.chance(1, 10) {
                fnum(r)
            } else {
                r.below(1 << 30) as f64
            };
        }
        st.times.push(CoreTimes {
            core,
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
        });
    }
    if r.chance(5, 6) {
        st.load = Some(LoadAverage {
            one: fpos(r),
            five: fpos(r),
            fifteen: fpos(r),
            running: num(r),
            tasks: num(r),
        });
    }
    if r.chance(5, 6) {
        st.uptime = Some(Uptime {
            up_seconds: fpos(r),
            idle_seconds: fpos(r),
        });
    }
    if r.chance(5, 6) {
        let mut m = MemoryDetail::default();
        for slot in [
            &mut m.mem_total,
            &mut m.mem_free,
            &mut m.mem_available,
            &mut m.buffers,
            &mut m.cached,
            &mut m.swap_total,
            &mut m.swap_free,
            &mut m.dirty,
            &mut m.writeback,
            &mut m.anon_pages,
            &mut m.mapped,
            &mut m.shmem,
            &mut m.slab,
            &mut m.sreclaimable,
            &mut m.sunreclaimable,
            &mut m.committed_as,
            &mut m.hugepages_total,
            &mut m.hugepages_free,
            &mut m.hugepage_size,
        ] {
            let v = num(r);
            *slot = opt(r, v);
        }
        st.memory = Some(m);
    }
    if r.chance(5, 6) {
        let mut s = SystemCounters::default();
        for slot in [
            &mut s.context_switches,
            &mut s.interrupts,
            &mut s.softirqs,
            &mut s.forks,
            &mut s.procs_running,
            &mut s.procs_blocked,
        ] {
            let v = num(r);
            *slot = opt(r, v);
        }
        st.system = Some(s);
    }
    if r.chance(5, 6) {
        let mut v = VmCounters {
            page_size_kib: [0, 1, 4, 16, 64, u64::MAX][r.below(6) as usize],
            ..VmCounters::default()
        };
        for slot in [
            &mut v.swap_in_pages,
            &mut v.swap_out_pages,
            &mut v.pgpgin_kib,
            &mut v.pgpgout_kib,
            &mut v.page_faults,
            &mut v.major_faults,
            &mut v.oom_kills,
        ] {
            let x = num(r);
            *slot = opt(r, x);
        }
        st.vm = Some(v);
    }
    let mut seen = HashSet::new();
    for i in 0..count(r) {
        let n = name(r, "sd", i);
        if !seen.insert(n.clone()) {
            continue;
        }
        let io_errors = if r.chance(1, 2) { Some(num(r)) } else { None };
        st.disks.push(DiskDetail {
            device: n,
            reads_completed: num(r),
            reads_merged: num(r),
            sectors_read: num(r),
            read_ms: num(r),
            writes_completed: num(r),
            writes_merged: num(r),
            sectors_written: num(r),
            write_ms: num(r),
            in_flight: num(r),
            io_ms: num(r),
            weighted_io_ms: num(r),
            io_errors,
        });
    }
    let mut seen = HashSet::new();
    for i in 0..count(r) {
        let n = name(r, "eth", i);
        if !seen.insert(n.clone()) {
            continue;
        }
        st.nets.push(NetCounters {
            name: n.clone(),
            rx_packets: num(r),
            rx_errors: num(r),
            rx_drops: num(r),
            tx_packets: num(r),
            tx_errors: num(r),
            tx_drops: num(r),
        });
        st.links.push(NetLink {
            name: n,
            speed_mbit: if r.chance(1, 2) { Some(num(r)) } else { None },
        });
    }
    if r.chance(5, 6) {
        let mut c = [0u64; 11];
        for x in &mut c {
            *x = num(r);
        }
        st.tcp = Some(TcpStates { counts: c });
    }
    if r.chance(5, 6) {
        let mut vals = [None; 5];
        for v in &mut vals {
            let x = num(r);
            *v = opt(r, x);
        }
        let mut s = SocketStats {
            sockets_used: vals[0],
            tcp_orphans: vals[1],
            tcp_allocated: vals[2],
            tcp_mem_kib: vals[3],
            udp_mem_kib: vals[4],
            ..SocketStats::default()
        };
        let mut seen_protos = HashSet::new();
        for i in 0..r.below(20) {
            let n = name(r, "proto", i as usize);
            if seen_protos.insert(n.clone()) {
                s.in_use.push((n, num(r)));
            }
        }
        st.sock = Some(s);
    }
    if r.chance(5, 6) {
        let mut s = SnmpCounters::default();
        for slot in [
            &mut s.tcp_active_opens,
            &mut s.tcp_passive_opens,
            &mut s.tcp_attempt_fails,
            &mut s.tcp_estab_resets,
            &mut s.tcp_retrans_segs,
            &mut s.tcp_in_errors,
            &mut s.tcp_out_resets,
            &mut s.udp_in_datagrams,
            &mut s.udp_out_datagrams,
            &mut s.udp_in_errors,
            &mut s.udp_no_ports,
            &mut s.udp_rcvbuf_errors,
            &mut s.udp_sndbuf_errors,
            &mut s.ip_in_discards,
            &mut s.ip_out_discards,
        ] {
            let v = num(r);
            *slot = opt(r, v);
        }
        st.snmp = Some(s);
    }
    for res in ["cpu", "memory", "io"] {
        if r.chance(2, 3) {
            let line = |r: &mut Rng| PressureLine {
                avg10: fpct(r),
                avg60: fpct(r),
                avg300: fpct(r),
            };
            st.psi.push(PressureReading {
                resource: res.to_string(),
                some: line(r),
                full: if r.chance(1, 2) { Some(line(r)) } else { None },
            });
        }
    }
    if r.chance(2, 3) {
        st.entropy = Some(num(r));
    }
    if r.chance(2, 3) {
        st.handles = Some(FileHandles {
            allocated: num(r),
            max: num(r),
        });
    }
    // sensors: a unique (chip, label) per reading (the duplicates have a test of their own)
    for i in 0..count(r) {
        st.temps.push(SensorReading {
            chip: name(r, "chip", i / 8),
            label: format!("temp{i}"),
            celsius: fnum(r),
        });
    }
    for i in 0..count(r) / 2 {
        st.fans.push(FanReading {
            chip: name(r, "fan", i / 4),
            label: format!("fan{i}"),
            rpm: fpos(r),
        });
    }
    for i in 0..r.below(20) {
        st.supplies.push(PowerSupply {
            name: format!("BAT{i}"),
            kind: "Battery".into(),
            capacity_pct: if r.chance(1, 2) { Some(fpct(r)) } else { None },
            online: if r.chance(1, 2) {
                Some(r.chance(1, 2))
            } else {
                None
            },
        });
    }
    let mut seen = HashSet::new();
    for i in 0..count(r) {
        let mount = name(r, "/mnt/m", i);
        if !seen.insert(mount.clone()) {
            continue;
        }
        st.filesystems.push(FilesystemUsage {
            mount: mount.clone(),
            fs_type: "ext4".into(),
            total_bytes: num(r),
            available_bytes: num(r),
        });
        if r.chance(5, 6) {
            st.inodes.insert(
                mount,
                InodeUsage {
                    total: num(r),
                    free: num(r),
                },
            );
        }
    }
    st
}

fn next_state(r: &mut Rng, mut st: St) -> St {
    for c in &mut st.times {
        for x in [
            &mut c.user,
            &mut c.nice,
            &mut c.system,
            &mut c.idle,
            &mut c.iowait,
            &mut c.irq,
            &mut c.softirq,
            &mut c.steal,
            &mut c.guest,
            &mut c.guest_nice,
        ] {
            *x = match r.below(8) {
                0 => *x - r.below(1000) as f64,
                1 => *x,
                2 => fnum(r),
                _ => *x + r.below(500) as f64,
            };
        }
    }
    if let Some(s) = &mut st.system {
        for slot in [
            &mut s.context_switches,
            &mut s.interrupts,
            &mut s.softirqs,
            &mut s.forks,
        ] {
            *slot = slot.map(|v| evolve(r, v));
        }
    }
    if let Some(v) = &mut st.vm {
        for slot in [
            &mut v.swap_in_pages,
            &mut v.swap_out_pages,
            &mut v.pgpgin_kib,
            &mut v.pgpgout_kib,
            &mut v.page_faults,
            &mut v.major_faults,
            &mut v.oom_kills,
        ] {
            *slot = slot.map(|x| evolve(r, x));
        }
    }
    for d in &mut st.disks {
        for x in [
            &mut d.reads_completed,
            &mut d.reads_merged,
            &mut d.sectors_read,
            &mut d.read_ms,
            &mut d.writes_completed,
            &mut d.writes_merged,
            &mut d.sectors_written,
            &mut d.write_ms,
            &mut d.in_flight,
            &mut d.io_ms,
            &mut d.weighted_io_ms,
        ] {
            *x = evolve(r, *x);
        }
        d.io_errors = d.io_errors.map(|v| evolve(r, v));
    }
    for n in &mut st.nets {
        for x in [
            &mut n.rx_packets,
            &mut n.rx_errors,
            &mut n.rx_drops,
            &mut n.tx_packets,
            &mut n.tx_errors,
            &mut n.tx_drops,
        ] {
            *x = evolve(r, *x);
        }
    }
    if let Some(s) = &mut st.snmp {
        for slot in [
            &mut s.tcp_active_opens,
            &mut s.tcp_passive_opens,
            &mut s.tcp_attempt_fails,
            &mut s.tcp_estab_resets,
            &mut s.tcp_retrans_segs,
            &mut s.tcp_in_errors,
            &mut s.tcp_out_resets,
            &mut s.udp_in_datagrams,
            &mut s.udp_out_datagrams,
            &mut s.udp_in_errors,
            &mut s.udp_no_ports,
            &mut s.udp_rcvbuf_errors,
            &mut s.udp_sndbuf_errors,
            &mut s.ip_in_discards,
            &mut s.ip_out_discards,
        ] {
            *slot = slot.map(|v| evolve(r, v));
        }
    }
    // entities come and go
    if r.chance(1, 4) && !st.disks.is_empty() {
        st.disks.remove(r.below(st.disks.len() as u64) as usize);
    }
    if r.chance(1, 4) && !st.nets.is_empty() {
        let i = r.below(st.nets.len() as u64) as usize;
        st.nets.remove(i);
    }
    if r.chance(1, 5) {
        st.times
            .truncate(r.below(st.times.len() as u64 + 1) as usize);
    }
    if r.chance(1, 4) {
        st.memory = None;
    }
    st
}

fn step(r: &mut Rng) -> Duration {
    const SECS: [f64; 13] = [
        0.0, 0.001, 0.099, 0.1, 1.0, 1.0, 1.0, 2.5, 10.0, 299.9, 300.0, 301.0, 86_400.0,
    ];
    Duration::from_secs_f64(SECS[r.below(SECS.len() as u64) as usize])
}

// ── what a point must be ──

fn known() -> HashMap<&'static str, (&'static [&'static str], &'static str, &'static str)> {
    HOST_METRICS
        .iter()
        .map(|d| (d.key, (d.labels, d.unit, d.collector)))
        .collect()
}

fn series_id(p: &MetricPoint) -> String {
    let mut l: Vec<String> = p.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
    l.sort();
    format!("{}{{{}}}", p.metric_key, l.join(","))
}

/// The checks a point must pass to be stored; `who` names the collector for the message.
fn check(who: &str, budget: Option<usize>, points: &[MetricPoint], ctx: &str) {
    let known = known();
    let mut ids = HashSet::new();
    if let Some(b) = budget {
        assert!(
            points.len() <= b,
            "{ctx}: {who} sent {} points over its budget {b}",
            points.len()
        );
    }
    for p in points {
        let id = series_id(p);
        assert!(p.value.is_finite(), "{ctx}: {who}: {id} is {}", p.value);
        assert!(p.metric_key.len() <= 256, "{ctx}: key too long");
        assert!(!p.metric_key.starts_with("license."), "{ctx}: reserved key");
        assert!(p.labels.len() <= 32, "{ctx}: {who}: {id}: too many labels");
        for (k, v) in &p.labels {
            assert!(k.len() <= 128, "{ctx}: label key too long");
            assert!(
                v.chars().count() <= 128,
                "{ctx}: {who}: {id}: label value over 128 characters"
            );
        }
        let (labels, unit, owner) = known
            .get(p.metric_key.as_str())
            .unwrap_or_else(|| panic!("{ctx}: {who} sent {id}, which has no descriptor"));
        let mut have: Vec<&str> = p.labels.keys().map(String::as_str).collect();
        have.sort();
        assert_eq!(
            have.as_slice(),
            *labels,
            "{ctx}: {who}: label names of {id}"
        );
        // the natives of S1 are `cpu` etc.; the breadth ones carry their own id
        if who != "natives" {
            assert_eq!(*owner, who, "{ctx}: {id} belongs to another collector");
        }
        if *unit == "percent" {
            assert!(
                (0.0..=100.0).contains(&p.value),
                "{ctx}: {who}: {id} = {} is not a percentage",
                p.value
            );
        }
        if *unit != "celsius" {
            assert!(
                p.value >= 0.0,
                "{ctx}: {who}: {id} = {} is negative",
                p.value
            );
        }
        assert!(
            ids.insert(id.clone()),
            "{ctx}: {who}: {id} sent twice in one run"
        );
    }
}

fn fuzz(seed_from: u64, seed_to: u64, rounds: usize) -> usize {
    let mut runs = 0;
    for seed in seed_from..seed_to {
        let mut r = Rng::new(seed);
        let probe = Arc::new(P::default());
        let clock = Arc::new(FakeClock::new());
        let collectors = host_breadth(probe.clone(), clock.clone());
        let specs: Vec<_> = collectors.iter().map(|c| c.describe()).collect();
        let mut st = gen_state(&mut r);
        clock.set(Duration::from_secs(1000));
        for round in 0..rounds {
            probe.put(st.clone());
            for (c, spec) in collectors.iter().zip(&specs) {
                let out = c.collect(&CollectCtx::default()).metrics;
                check(
                    &spec.id,
                    spec.series_budget,
                    &out,
                    &format!("seed {seed} round {round}"),
                );
                runs += 1;
            }
            // time: forward by a hostile step, now and then backwards
            if r.chance(1, 12) {
                let back = clock
                    .now()
                    .saturating_sub(Duration::from_secs(r.below(500)));
                clock.set(back);
            } else {
                clock.advance(step(&mut r));
            }
            st = if r.chance(1, 8) {
                gen_state(&mut r)
            } else {
                next_state(&mut r, st)
            };
        }
    }
    runs
}

#[test]
fn qa_fuzz_the_breadth_collectors_never_emit_what_the_backend_would_drop() {
    let iters: u64 = std::env::var("QA_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    let runs = fuzz(0, iters, 5);
    println!("QA-FUZZ collectors: {iters} seeds, {runs} collector runs");
}

/// The heavy version (`QA_FUZZ_ITERS`, default 40 000 seeds of 5 rounds over 7 collectors).
#[test]
#[ignore = "a long fuzz: run by hand"]
fn qa_fuzz_the_breadth_collectors_long() {
    let iters: u64 = std::env::var("QA_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(40_000);
    let first: u64 = std::env::var("QA_FUZZ_FIRST")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);
    let runs = fuzz(first, first + iters, 5);
    println!("QA-FUZZ long: {iters} seeds from {first}, {runs} collector runs");
}

// ── the big host ──

/// 128 cores, 300 mounts, 500 interfaces, 400 disks, 200 sensors in 3 chips, 50 fans, 12 supplies.
fn big_state(round: u64, order: u64) -> St {
    let mut st = St::default();
    let grow = |base: u64| base + round * 1000;
    for core in 0..128usize {
        let t = |x: f64| x + round as f64 * 100.0;
        st.times.push(CoreTimes {
            core,
            user: t(1000.0),
            nice: t(10.0),
            system: t(500.0),
            idle: t(8000.0),
            iowait: t(50.0),
            irq: t(1.0),
            softirq: t(2.0),
            steal: t(0.0),
            guest: 0.0,
            guest_nice: 0.0,
            total: 0.0,
        });
    }
    st.load = Some(LoadAverage {
        one: 1.0,
        five: 1.0,
        fifteen: 1.0,
        running: 2,
        tasks: 900,
    });
    st.uptime = Some(Uptime {
        up_seconds: 1e6,
        idle_seconds: 1e7,
    });
    st.memory = Some(MemoryDetail {
        mem_total: Some(1 << 36),
        mem_available: Some(1 << 35),
        swap_total: Some(1 << 30),
        swap_free: Some(1 << 30),
        buffers: Some(1 << 20),
        cached: Some(1 << 30),
        ..MemoryDetail::default()
    });
    st.system = Some(SystemCounters {
        context_switches: Some(grow(10)),
        interrupts: Some(grow(20)),
        softirqs: Some(grow(30)),
        forks: Some(grow(40)),
        procs_running: Some(2),
        procs_blocked: Some(0),
    });
    st.vm = Some(VmCounters {
        swap_in_pages: Some(grow(1)),
        swap_out_pages: Some(grow(2)),
        pgpgin_kib: Some(grow(3)),
        pgpgout_kib: Some(grow(4)),
        page_faults: Some(grow(5)),
        major_faults: Some(grow(6)),
        oom_kills: Some(grow(0)),
        page_size_kib: 4,
    });
    let mut names: Vec<usize> = (0..500).collect();
    let mut dnames: Vec<usize> = (0..400).collect();
    let mut mnames: Vec<usize> = (0..300).collect();
    if order == 1 {
        names.reverse();
        dnames.reverse();
        mnames.reverse();
    }
    for i in dnames {
        st.disks.push(DiskDetail {
            device: format!("sd{i:03}"),
            reads_completed: grow(100),
            reads_merged: grow(1),
            sectors_read: grow(2000),
            read_ms: grow(300),
            writes_completed: grow(200),
            writes_merged: grow(2),
            sectors_written: grow(4000),
            write_ms: grow(600),
            in_flight: 1,
            io_ms: grow(500),
            weighted_io_ms: grow(900),
            io_errors: Some(grow(0)),
        });
    }
    for i in names {
        let n = format!("veth{i:03}");
        st.nets.push(NetCounters {
            name: n.clone(),
            rx_packets: grow(10),
            rx_errors: grow(0),
            rx_drops: grow(1),
            tx_packets: grow(10),
            tx_errors: grow(0),
            tx_drops: grow(1),
        });
        st.links.push(NetLink {
            name: n,
            speed_mbit: Some(10_000),
        });
    }
    st.tcp = Some(TcpStates { counts: [5; 11] });
    st.sock = Some(SocketStats {
        sockets_used: Some(1000),
        in_use: (0..16).map(|i| (format!("p{i}"), 1)).collect(),
        tcp_orphans: Some(0),
        tcp_allocated: Some(3),
        tcp_mem_kib: Some(3),
        udp_mem_kib: Some(3),
    });
    st.snmp = Some(SnmpCounters {
        tcp_active_opens: Some(grow(1)),
        tcp_passive_opens: Some(grow(1)),
        tcp_attempt_fails: Some(grow(1)),
        tcp_estab_resets: Some(grow(1)),
        tcp_retrans_segs: Some(grow(1)),
        tcp_in_errors: Some(grow(1)),
        tcp_out_resets: Some(grow(1)),
        udp_in_datagrams: Some(grow(1)),
        udp_out_datagrams: Some(grow(1)),
        udp_in_errors: Some(grow(1)),
        udp_no_ports: Some(grow(1)),
        udp_rcvbuf_errors: Some(grow(1)),
        udp_sndbuf_errors: Some(grow(1)),
        ip_in_discards: Some(grow(1)),
        ip_out_discards: Some(grow(1)),
    });
    let line = PressureLine {
        avg10: 1.0,
        avg60: 1.0,
        avg300: 1.0,
    };
    for res in ["cpu", "memory", "io"] {
        st.psi.push(PressureReading {
            resource: res.into(),
            some: line,
            full: Some(line),
        });
    }
    st.entropy = Some(256);
    st.handles = Some(FileHandles {
        allocated: 1000,
        max: 100_000,
    });
    for i in 0..200 {
        st.temps.push(SensorReading {
            chip: format!("chip{}", i / 70),
            label: format!("temp{i}"),
            celsius: 40.0,
        });
    }
    for i in 0..50 {
        st.fans.push(FanReading {
            chip: format!("chip{}", i / 20),
            label: format!("fan{i}"),
            rpm: 3000.0,
        });
    }
    for i in 0..12 {
        st.supplies.push(PowerSupply {
            name: format!("BAT{i}"),
            kind: "Battery".into(),
            capacity_pct: Some(50.0),
            online: Some(true),
        });
    }
    for i in mnames {
        let mount = format!("/mnt/m{i:03}");
        st.filesystems.push(FilesystemUsage {
            mount: mount.clone(),
            fs_type: "ext4".into(),
            total_bytes: 1 << 40,
            available_bytes: 1 << 39,
        });
        st.inodes.insert(
            mount,
            InodeUsage {
                total: 1_000_000,
                free: 900_000,
            },
        );
    }
    st
}

/// Per breadth collector, on the big host, the points of one run and the distinct series over 25
/// rounds, in two orders of the same entities: the caps are real, the same entities win.
#[test]
fn qa_the_caps_hold_on_a_big_host_and_the_same_entities_win_in_any_order() {
    let mut per_order: Vec<BTreeSet<String>> = Vec::new();
    for order in [0u64, 1] {
        let probe = Arc::new(P::default());
        let clock = Arc::new(FakeClock::new());
        let collectors = host_breadth(probe.clone(), clock.clone());
        let mut series = BTreeSet::new();
        let mut worst: HashMap<String, usize> = HashMap::new();
        clock.set(Duration::from_secs(1000));
        for round in 0..4u64 {
            probe.put(big_state(round, order));
            for c in &collectors {
                let spec = c.describe();
                let out = c.collect(&CollectCtx::default()).metrics;
                check(&spec.id, spec.series_budget, &out, "big host");
                let w = worst.entry(spec.id.clone()).or_default();
                *w = (*w).max(out.len());
                series.extend(out.iter().map(series_id));
            }
            clock.advance(Duration::from_secs(1));
        }
        if order == 0 {
            let mut keys: Vec<_> = worst.iter().collect();
            keys.sort();
            println!("QA-CAPS worst points of one run, per breadth collector: {keys:?}");
            // the natives are not capped: count them as well
            let mut native_points = 0;
            for c in super::native(probe.clone()) {
                let id = c.describe().id;
                if ["cpu", "memory", "network", "disk", "filesystem"].contains(&id.as_str()) {
                    let n = c.collect(&CollectCtx::default()).metrics.len();
                    println!("QA-CAPS native {id}: {n} points");
                    native_points += n;
                }
            }
            println!("QA-CAPS natives total (no cap): {native_points}");
        }
        per_order.push(series);
    }
    assert_eq!(
        per_order[0], per_order[1],
        "the entities a cap keeps depend on the order the kernel listed them in"
    );
    // the caps themselves
    let s = &per_order[0];
    let count_of = |prefix: &str| {
        s.iter()
            .filter(|x| x.starts_with(prefix))
            .map(|x| {
                x.split_once('{')
                    .map(|(_, l)| l.to_string())
                    .unwrap_or_default()
            })
            .collect::<BTreeSet<_>>()
            .len()
    };
    assert_eq!(count_of("net.rx_packets_s{"), 32);
    assert_eq!(count_of("disk.util_pct{"), 32);
    assert_eq!(count_of("fs.inodes_total{"), 64);
    assert_eq!(count_of("net.speed_mbit{"), 32);
    assert_eq!(count_of("sensor.temp_celsius{"), 64);
    assert_eq!(count_of("sensor.fan_rpm{"), 32);
    assert_eq!(count_of("power.battery_pct{"), 8);
}

/// The whole sample of the big host through the real scheduler (the budgets cut), its protobuf size,
/// and the per-second cost over a ten-second cycle. The limit of the stream is 4 MiB a message.
#[tokio::test(flavor = "multi_thread")]
async fn qa_the_sample_of_a_big_host_is_far_inside_the_message_limit() {
    use crate::ports::registry::CollectorRegistry;
    use crate::ports::scheduler::Scheduler;

    let probe = Arc::new(P::default());
    let clock = Arc::new(FakeClock::new());
    clock.set(Duration::from_secs(1000));
    let registry = Arc::new(CollectorRegistry::new(
        crate::ports::collector::Platform::current(),
    ));
    for c in default_collectors(probe.clone(), clock.clone()) {
        let id = c.describe().id;
        // the process, container, service and web collectors are not part of this
        if [
            "ssl",
            "processes",
            "containers",
            "services",
            "web_stats",
            "stream_web",
        ]
        .contains(&id.as_str())
        {
            continue;
        }
        registry.register(c);
    }
    registry.apply_features(&[]);
    let mut scheduler = Scheduler::new(registry, clock.clone() as Arc<dyn Clock>);
    let mut sizes = Vec::new();
    for round in 0..40u64 {
        probe.put(big_state(round, 0));
        let (samples, report) = scheduler.collect(CollectCtx::default()).await;
        assert!(
            report.capped.is_empty(),
            "a budget cut: {:?}",
            report.capped
        );
        assert!(report.timed_out.is_empty() && report.failed.is_empty());
        let n = samples.metrics.len();
        let bytes = crate::sampling::assemble("srv", "sess", 1, samples).encoded_len();
        sizes.push((n, bytes));
        clock.advance(Duration::from_secs(1));
    }
    let max_points = sizes.iter().map(|s| s.0).max().unwrap();
    let max_bytes = sizes.iter().map(|s| s.1).max().unwrap();
    let min_bytes = sizes.iter().map(|s| s.1).min().unwrap();
    let mean_bytes = sizes.iter().map(|s| s.1).sum::<usize>() / sizes.len();
    println!(
        "QA-SIZE big host over 40 s: points per sample max {max_points}, bytes min {min_bytes} mean {mean_bytes} max {max_bytes}, \
         the gRPC limit is {} bytes; backend caps: 10000 points, 900000 bytes",
        4 * 1024 * 1024
    );
    assert!(max_bytes < 4 * 1024 * 1024);
}

// ── duplicates: two chips of one name ──

/// (The two chips of one name are the adapter's to tell apart: `linux/qa_tests.rs`.) The cap keeps the
/// first N of a chip in the ORDER THE PROBE LISTED THEM, because the sort is by chip name only (the
/// comment of `system.rs` says "chip-and-label order"): sixty-eight sensors of one chip, whichever 64
/// the probe listed first. The Linux probe lists in file-name order, so the same 64 win every run; a
/// probe that lists in another order keeps other sensors. Pinned as it is.
#[test]
fn qa_the_sensor_cap_orders_by_chip_only_so_one_big_chip_keeps_the_probe_order() {
    let probe = Arc::new(P::default());
    let clock = Arc::new(FakeClock::new());
    let c = host_breadth(probe.clone(), clock)
        .into_iter()
        .find(|c| c.describe().id == "system")
        .unwrap();
    let temps: Vec<SensorReading> = (0..68)
        .map(|i| SensorReading {
            chip: "coretemp".into(),
            label: format!("Core {i}"),
            celsius: 40.0,
        })
        .collect();
    let mut reversed = temps.clone();
    reversed.reverse();
    let kept = |t: Vec<SensorReading>| {
        probe.put(St {
            temps: t,
            ..St::default()
        });
        c.collect(&CollectCtx::default())
            .metrics
            .iter()
            .map(series_id)
            .collect::<BTreeSet<_>>()
    };
    let a = kept(temps.clone());
    let b = kept(reversed);
    assert_eq!(a.len(), 64);
    assert_eq!(b.len(), 64);
    assert_ne!(
        a, b,
        "the kept set follows the probe's order (see the comment)"
    );
    let first_64: BTreeSet<String> = temps[..64]
        .iter()
        .map(|t| format!("sensor.temp_celsius{{chip=coretemp,label={}}}", t.label))
        .collect();
    assert_eq!(a, first_64);
}

/// Two mounts whose paths share their first 128 characters are bounded to ONE label value: one series,
/// sent once (S1b QA, F-2; before it was the same series twice in one sample).
#[test]
fn qa_two_entities_with_one_bounded_name_are_one_series_in_a_run() {
    let probe = Arc::new(P::default());
    let clock = Arc::new(FakeClock::new());
    let c = host_breadth(probe.clone(), clock)
        .into_iter()
        .find(|c| c.describe().id == "inodes")
        .unwrap();
    let mut st = St::default();
    for tail in ["a", "b"] {
        let mount = format!("/mnt/{}{tail}", "x".repeat(200));
        st.filesystems.push(FilesystemUsage {
            mount: mount.clone(),
            fs_type: "ext4".into(),
            total_bytes: 1 << 30,
            available_bytes: 1 << 29,
        });
        st.inodes.insert(
            mount,
            InodeUsage {
                total: 1000,
                free: 500,
            },
        );
    }
    probe.put(st);
    let ids: Vec<String> = c
        .collect(&CollectCtx::default())
        .metrics
        .iter()
        .map(series_id)
        .collect();
    let unique: HashSet<&String> = ids.iter().collect();
    assert_eq!(
        ids.len(),
        unique.len(),
        "a series twice in one run: {ids:?}"
    );
    assert_eq!(ids.len(), 3, "one mount, three series: {ids:?}");
}

/// The wire size of the sample of THIS machine, second by second, over the real registry and probe,
/// with the 17 keys of S1 apart from the rest: points and protobuf bytes per sample, and the series
/// per key family (what the database stores a row per point of).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a probe: measures this machine, run by hand"]
async fn qa_probe_sample_bytes() {
    use crate::adapters::platform::HostProbe;
    use crate::adapters::scheduling::MonotonicClock;
    use crate::ports::scheduler::Scheduler;
    use std::collections::BTreeMap;
    let old: HashSet<&str> = HOST_METRICS
        .iter()
        .filter(|d| ["cpu", "memory", "network", "disk", "filesystem"].contains(&d.collector))
        .map(|d| d.key)
        .collect();
    let registry = super::native_registry(Arc::new(HostProbe::native()));
    registry.apply_features(&[]);
    let mut scheduler = Scheduler::new(registry.clone(), Arc::new(MonotonicClock::new()));
    let secs: u64 = std::env::var("QA_BYTES_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(35);
    let (mut all_pts, mut all_bytes, mut old_pts, mut old_bytes) = (0usize, 0usize, 0usize, 0usize);
    let mut series: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut counted = 0usize;
    for n in 0..secs {
        let (samples, _) = scheduler.collect(CollectCtx::default()).await;
        let only_old: Vec<MetricPoint> = samples
            .metrics
            .iter()
            .filter(|p| old.contains(p.metric_key.as_str()))
            .cloned()
            .collect();
        for p in &samples.metrics {
            series
                .entry(p.metric_key.clone())
                .or_default()
                .insert(series_id(p));
        }
        if n >= 12 {
            // after the first runs of the slow collectors (spread over five seconds) and a full cycle
            counted += 1;
            all_pts += samples.metrics.len();
            old_pts += only_old.len();
            old_bytes += crate::sampling::assemble(
                "srv",
                "sess",
                n,
                crate::ports::collector::Samples::metrics(only_old),
            )
            .encoded_len();
            all_bytes += crate::sampling::assemble("srv", "sess", n, samples).encoded_len();
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
    println!(
        "QA-BYTES over {counted} samples after the first {}: S1 keys {:.1} points {:.0} bytes per sample; all keys {:.1} points {:.0} bytes per sample",
        12,
        old_pts as f64 / counted as f64,
        old_bytes as f64 / counted as f64,
        all_pts as f64 / counted as f64,
        all_bytes as f64 / counted as f64
    );
    for (key, ids) in &series {
        println!("QA-SERIES {key} {}", ids.len());
    }
    registry.disable_all();
}

// ── the plants of the QA that the delivered tests did not see ──

/// Q03 and Q04: exactly 100 ms is a span, exactly 300 s is a span, a nanosecond more is not.
#[test]
fn qa_the_span_bounds_are_inclusive_at_both_ends() {
    use super::rate::{Previous, MAX_SPAN, MIN_SPAN};
    let p: Previous<u32> = Previous::new();
    let t0 = Duration::from_secs(10);
    assert!(p.exchange(t0, 1).is_none());
    let (secs, before) = p
        .exchange(t0 + MIN_SPAN, 2)
        .expect("exactly the minimum span is a span");
    assert_eq!(before, 1);
    assert!((secs - 0.1).abs() < 1e-9);
    let t1 = t0 + MIN_SPAN;
    let (secs, before) = p
        .exchange(t1 + MAX_SPAN, 3)
        .expect("exactly the maximum span is still a rate");
    assert_eq!(before, 2);
    assert!((secs - 300.0).abs() < 1e-9);
    // one nanosecond past it: a new baseline and no rate
    let t2 = t1 + MAX_SPAN;
    assert!(p
        .exchange(t2 + MAX_SPAN + Duration::from_nanos(1), 4)
        .is_none());
    // and 99.999999 ms after that: too close, no rate (the baseline stays)
    assert!(p.exchange(t2 + MAX_SPAN + MIN_SPAN, 5).is_none());
}

/// Q15: a kernel that prints SwapTotal and no SwapFree has all of its swap free (nothing is used).
#[test]
fn qa_a_missing_swap_free_line_is_no_swap_in_use() {
    let probe = Arc::new(P::default());
    let clock = Arc::new(FakeClock::new());
    let c = host_breadth(probe.clone(), clock)
        .into_iter()
        .find(|c| c.describe().id == "memory_detail")
        .unwrap();
    probe.put(St {
        memory: Some(MemoryDetail {
            swap_total: Some(1 << 30),
            swap_free: None,
            ..MemoryDetail::default()
        }),
        ..St::default()
    });
    let out = c.collect(&CollectCtx::default()).metrics;
    let v = |key: &str| out.iter().find(|p| p.metric_key == key).unwrap().value;
    assert_eq!(v("swap.total_mib"), 1024.0);
    assert_eq!(v("swap.free_mib"), 1024.0);
    assert_eq!(v("swap.used_mib"), 0.0);
    assert_eq!(v("swap.used_pct"), 0.0);
}

/// Q27 and the rest of the protocol counters: every one of the 15 grows by a number of its own, so a
/// key read from another counter shows.
#[test]
fn qa_each_protocol_rate_is_read_from_its_own_counter() {
    let probe = Arc::new(P::default());
    let clock = Arc::new(FakeClock::new());
    clock.set(Duration::from_secs(100));
    let c = host_breadth(probe.clone(), clock.clone())
        .into_iter()
        .find(|c| c.describe().id == "network_state")
        .unwrap();
    let counters = |k: u64| SnmpCounters {
        tcp_active_opens: Some(1000 + k),
        tcp_passive_opens: Some(1000 + 2 * k),
        tcp_attempt_fails: Some(1000 + 3 * k),
        tcp_estab_resets: Some(1000 + 4 * k),
        tcp_retrans_segs: Some(1000 + 5 * k),
        tcp_in_errors: Some(1000 + 6 * k),
        tcp_out_resets: Some(1000 + 7 * k),
        udp_in_datagrams: Some(1000 + 8 * k),
        udp_out_datagrams: Some(1000 + 9 * k),
        udp_in_errors: Some(1000 + 10 * k),
        udp_no_ports: Some(1000 + 11 * k),
        udp_rcvbuf_errors: Some(1000 + 12 * k),
        udp_sndbuf_errors: Some(1000 + 13 * k),
        ip_in_discards: Some(1000 + 14 * k),
        ip_out_discards: Some(1000 + 15 * k),
    };
    probe.put(St {
        snmp: Some(counters(0)),
        ..St::default()
    });
    c.collect(&CollectCtx::default());
    clock.advance(Duration::from_secs(1));
    probe.put(St {
        snmp: Some(counters(1)),
        ..St::default()
    });
    let out = c.collect(&CollectCtx::default()).metrics;
    let got: HashMap<&str, f64> = out
        .iter()
        .map(|p| (p.metric_key.as_str(), p.value))
        .collect();
    for (i, key) in [
        "tcp.active_opens_s",
        "tcp.passive_opens_s",
        "tcp.attempt_fails_s",
        "tcp.estab_resets_s",
        "tcp.retrans_segs_s",
        "tcp.in_errors_s",
        "tcp.out_resets_s",
        "udp.in_datagrams_s",
        "udp.out_datagrams_s",
        "udp.in_errors_s",
        "udp.no_ports_s",
        "udp.rcvbuf_errors_s",
        "udp.sndbuf_errors_s",
        "ip.in_discards_s",
        "ip.out_discards_s",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(got[key], (i + 1) as f64, "{key}");
    }
}

/// Q25: the names of the 11 states in the order of the kernel's `tcp_states.h`, which is the code of the
/// column in `/proc/net/tcp`.
#[test]
fn qa_the_tcp_state_names_are_in_the_order_of_the_kernels_codes() {
    assert_eq!(
        TCP_STATES,
        [
            "established",
            "syn_sent",
            "syn_recv",
            "fin_wait1",
            "fin_wait2",
            "time_wait",
            "close",
            "close_wait",
            "last_ack",
            "listen",
            "closing"
        ]
    );
}

/// Q59 to Q61: the unit and the kind of a descriptor follow the suffix of its key (the frontend's
/// catalog is fed from this table; a unit that does not match the number is a chart that lies).
#[test]
fn qa_the_unit_and_the_kind_of_every_descriptor_follow_the_suffix_of_its_key() {
    use super::descriptors::MetricKind;
    for d in HOST_METRICS {
        let k = d.key;
        let expect_unit = if k == "sys.uptime_s" {
            Some("seconds")
        } else if k.ends_with("_kib_s") {
            Some("kib_s")
        } else if k.ends_with("_mib") {
            Some("mib")
        } else if k.ends_with("_kib") {
            Some("kib")
        } else if k.ends_with("_pct") {
            Some("percent")
        } else if k.ends_with("_ms") {
            Some("milliseconds")
        } else if k.ends_with("_iops") || k.ends_with("_s") {
            Some("per_second")
        } else {
            None
        };
        if let Some(u) = expect_unit {
            assert_eq!(d.unit, u, "{k}");
        }
        let rate = k.ends_with("_s") && k != "sys.uptime_s" || k.ends_with("_iops");
        assert_eq!(
            d.kind == MetricKind::Rate,
            rate,
            "{k} is a {:?}, its name says {}",
            d.kind,
            if rate { "a rate" } else { "a level" }
        );
    }
}

/// Q62: the flag of a run is down BEFORE the cache is emptied (a worker that is writing sees it down
/// under the cache's lock; the other order lets its answer back after the clear).
#[test]
fn qa_stop_lowers_the_flag_before_it_runs_the_clear() {
    use super::run::RunControl;
    let control = RunControl::new();
    let token = control.start().unwrap();
    let mut alive_during_clear = None;
    assert!(control.stop(|| alive_during_clear = Some(token.alive())));
    assert_eq!(alive_during_clear, Some(false));
}

// ── correctness against this machine: a probe, run by hand, with a script that recomputes ──

/// Copies the files the collectors read into `dir`, so that a script outside the agent can compute
/// the same numbers by its own arithmetic.
fn snapshot(dir: &std::path::Path) {
    let files = [
        "stat",
        "meminfo",
        "vmstat",
        "diskstats",
        "net/dev",
        "net/snmp",
        "net/sockstat",
        "net/sockstat6",
        "net/tcp",
        "net/tcp6",
        "loadavg",
        "uptime",
        "pressure/cpu",
        "pressure/memory",
        "pressure/io",
        "sys/fs/file-nr",
        "sys/kernel/random/entropy_avail",
        "mounts",
    ];
    for f in files {
        let dest = dir.join(f.replace('/', "_"));
        if let Ok(bytes) = std::fs::read(format!("/proc/{f}")) {
            let _ = std::fs::write(dest, bytes);
        }
    }
}

/// `QA_SNAP` (a directory): `a` and `b` get the files at the two readings, and every point of the second
/// run is printed as `CORR<TAB>collector<TAB>series<TAB>value`, with the span the collectors' clock measured.
#[test]
#[ignore = "a probe: reads this machine, run by hand with a script that recomputes"]
fn qa_probe_correctness() {
    use crate::adapters::platform::HostProbe;
    let root = std::path::PathBuf::from(std::env::var("QA_SNAP").unwrap_or("/tmp/qa-snap".into()));
    let (a, b) = (root.join("a"), root.join("b"));
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    let secs: u64 = std::env::var("QA_CORR_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    let probe: Arc<dyn PlatformProbe> = Arc::new(HostProbe::native());
    let clock = Arc::new(crate::adapters::scheduling::MonotonicClock::new());
    let collectors: Vec<Arc<dyn Collector>> = default_collectors(probe, clock.clone())
        .into_iter()
        .filter(|c| {
            ![
                "ssl",
                "processes",
                "containers",
                "services",
                "web_stats",
                "stream_web",
            ]
            .contains(&c.describe().id.as_str())
        })
        .collect();
    snapshot(&a);
    let ta = clock.now();
    for c in &collectors {
        let _ = c.collect(&CollectCtx::default());
    }
    std::thread::sleep(Duration::from_secs(secs));
    snapshot(&b);
    let tb = clock.now();
    for c in &collectors {
        let id = c.describe().id;
        for p in c.collect(&CollectCtx::default()).metrics {
            println!("CORR\t{id}\t{}\t{}", series_id(&p), p.value);
        }
    }
    println!("SPAN\t{}", (tb - ta).as_secs_f64());
}
