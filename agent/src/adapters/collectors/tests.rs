//! The native collectors as adapters of the `Collector` port (VEZHA-208 S1): what each says about
//! itself, and what each computes from the readings of a `PlatformProbe` that a test scripts. (What the
//! whole sample looks like on the real machine, and which collector runs for which feature, is
//! `golden_tests.rs`.) The expectations are written from the formulas of the old collectors
//! (`metrics/cpu.rs` and the others), with round numbers a reader can check.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use super::{
    native, native_registry, web_collectors, CpuCollector, DiskCollector, FilesystemCollector,
    MemoryCollector, NativeSet, NetworkCollector, ServiceCollector,
};
use crate::ports::collector::{CollectCtx, Collector, Platform, Platforms};
use crate::ports::doubles::ScriptedProbe;
use crate::ports::platform::{
    CoreTimes, CpuUsage, DiskCounters, FilesystemUsage, MemoryUsage, NetInterface, PlatformProbe,
};
use crate::ports::registry::CollectorRegistry;
use crate::wire::{CollectionFeature, MetricPoint, ServiceInfo};

fn probe() -> Arc<ScriptedProbe> {
    Arc::new(ScriptedProbe::default())
}

fn run(c: &dyn Collector) -> Vec<MetricPoint> {
    c.collect(&CollectCtx::default()).metrics
}

/// A metric point as a test compares it: key, labels (sorted), value.
type Row = (String, Vec<(String, String)>, f64);

fn rows(points: &[MetricPoint]) -> Vec<Row> {
    points
        .iter()
        .map(|p| {
            let mut labels: Vec<(String, String)> = p
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            labels.sort();
            (p.metric_key.clone(), labels, p.value)
        })
        .collect()
}

fn l(name: &str, value: &str) -> Vec<(String, String)> {
    vec![(name.to_string(), value.to_string())]
}

// ── what each collector says about itself ───────────────────────────────────────────────────────

#[test]
fn the_native_collectors_are_listed_in_the_order_of_the_sample_with_their_features() {
    let specs: Vec<_> = native(probe()).iter().map(|c| c.describe()).collect();
    let table: Vec<(&str, Option<i32>)> =
        specs.iter().map(|s| (s.id.as_str(), s.feature)).collect();
    let f = |x: CollectionFeature| Some(x as i32);
    assert_eq!(
        table,
        vec![
            ("cpu", f(CollectionFeature::Cpu)),
            ("memory", f(CollectionFeature::Memory)),
            ("network", f(CollectionFeature::Network)),
            ("disk", f(CollectionFeature::DiskIo)),
            ("filesystem", f(CollectionFeature::Filesystem)),
            ("ssl", f(CollectionFeature::Ssl)),
            ("processes", f(CollectionFeature::Processes)),
            ("containers", f(CollectionFeature::Containers)),
            ("services", f(CollectionFeature::Services)),
            ("web_stats", f(CollectionFeature::WebStats)),
            // read whatever the feature list says (the sub-navigation of a viewer's page)
            ("stream_web", None),
        ]
    );
}

/// The natives keep the output of the old sample: one run a second, no jitter, no series budget (so
/// nothing is ever cut), every platform. The volume rule for application collectors (10 s or slower,
/// a budget each) is for the collectors of S2 onwards, not for these.
#[test]
fn the_natives_run_every_second_with_no_budget_and_no_jitter_on_every_platform() {
    for c in native(probe()) {
        let s = c.describe();
        assert_eq!(s.interval, Duration::from_secs(1), "{}", s.id);
        assert_eq!(s.jitter, Duration::ZERO, "{}", s.id);
        assert_eq!(s.series_budget, None, "{}", s.id);
        assert_eq!(s.platforms, Platforms::ALL, "{}", s.id);
        // the scan of the certificates runs a program: it has a minute, the others ten seconds
        let timeout = if s.id == "ssl" { 60 } else { 10 };
        assert_eq!(s.timeout, Duration::from_secs(timeout), "{}", s.id);
    }
}

/// S1b: the registry of a stream holds the 11 natives of S1 and the 7 collectors of the host-metric
/// breadth (18). The natives keep their order, and the breadth sits after the five host collectors and
/// before the ssl scan, so the system metrics stay first in the sample and the web points last.
#[test]
fn the_native_registry_holds_every_default_collector_switched_off() {
    let registry = native_registry(probe());
    let snapshot = registry.snapshot();
    assert_eq!(snapshot.len(), 18);
    assert!(snapshot.iter().all(|(_, on)| !on));
    let ids: Vec<&str> = snapshot.iter().map(|(s, _)| s.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "cpu",
            "memory",
            "network",
            "disk",
            "filesystem",
            // the breadth of S1b
            "cpu_detail",
            "memory_detail",
            "network_detail",
            "disk_detail",
            "network_state",
            "inodes",
            "system",
            "ssl",
            "processes",
            "containers",
            "services",
            "web_stats",
            "stream_web",
        ]
    );
}

// ── cpu ─────────────────────────────────────────────────────────────────────────────────────────

fn core(core: usize, iowait: f64, total: f64) -> CoreTimes {
    CoreTimes {
        core,
        iowait,
        total,
        ..Default::default()
    }
}

#[test]
fn cpu_reports_total_cores_then_the_iowait_average_and_each_core() {
    let p = probe();
    *p.cpu.lock().unwrap() = CpuUsage {
        total: 50.0,
        cores: vec![25.0, 75.0],
    };
    *p.times.lock().unwrap() = vec![core(0, 10.0, 100.0), core(1, 40.0, 200.0)];
    let c = CpuCollector::new(p.clone());
    assert_eq!(
        rows(&run(&c)),
        vec![
            ("cpu.total_pct".to_string(), vec![], 50.0),
            ("cpu.core_pct".to_string(), l("core", "0"), 25.0),
            ("cpu.core_pct".to_string(), l("core", "1"), 75.0),
            // the average of the cores' percents: (10 / 100 * 100 + 40 / 200 * 100) / 2
            ("cpu.iowait_pct".to_string(), vec![], 15.0),
            ("cpu.core_iowait_pct".to_string(), l("core", "0"), 10.0),
            ("cpu.core_iowait_pct".to_string(), l("core", "1"), 20.0),
        ]
    );
}

/// macOS and Windows have no per-core time counters: no iowait series, the rest as on Linux.
#[test]
fn cpu_without_time_counters_reports_no_iowait() {
    let p = probe();
    *p.cpu.lock().unwrap() = CpuUsage {
        total: 12.5,
        cores: vec![12.5],
    };
    let c = CpuCollector::new(p);
    assert_eq!(
        rows(&run(&c)),
        vec![
            ("cpu.total_pct".to_string(), vec![], 12.5),
            ("cpu.core_pct".to_string(), l("core", "0"), 12.5),
        ]
    );
}

// ── memory ──────────────────────────────────────────────────────────────────────────────────────

#[test]
fn memory_reports_used_total_free_and_free_percent_in_mib() {
    let p = probe();
    let mib = 1024 * 1024;
    *p.memory.lock().unwrap() = MemoryUsage {
        used_bytes: 512 * mib,
        total_bytes: 2048 * mib,
    };
    let c = MemoryCollector::new(p.clone());
    assert_eq!(
        rows(&run(&c)),
        vec![
            ("mem.ram_used_mib".to_string(), vec![], 512.0),
            ("mem.ram_total_mib".to_string(), vec![], 2048.0),
            ("mem.free_mib".to_string(), vec![], 1536.0),
            ("mem.free_pct".to_string(), vec![], 75.0),
        ]
    );
    // a machine that reports no memory: no division by zero
    *p.memory.lock().unwrap() = MemoryUsage::default();
    assert_eq!(
        rows(&run(&c)).iter().map(|r| r.2).collect::<Vec<_>>(),
        vec![0.0, 0.0, 0.0, 0.0]
    );
}

// ── network ─────────────────────────────────────────────────────────────────────────────────────

#[test]
fn network_reports_rx_then_tx_per_interface_in_kib() {
    let p = probe();
    *p.nets.lock().unwrap() = vec![
        NetInterface {
            name: "eth0".into(),
            rx_bytes: 2048,
            tx_bytes: 512,
        },
        NetInterface {
            name: "lo".into(),
            rx_bytes: 0,
            tx_bytes: 1024,
        },
    ];
    let c = NetworkCollector::new(p);
    assert_eq!(
        rows(&run(&c)),
        vec![
            ("net.rx_kib_s".to_string(), l("iface", "eth0"), 2.0),
            ("net.tx_kib_s".to_string(), l("iface", "eth0"), 0.5),
            ("net.rx_kib_s".to_string(), l("iface", "lo"), 0.0),
            ("net.tx_kib_s".to_string(), l("iface", "lo"), 1.0),
        ]
    );
}

// ── filesystem ──────────────────────────────────────────────────────────────────────────────────

fn fs(mount: &str, fs_type: &str, total_mib: u64, available_mib: u64) -> FilesystemUsage {
    FilesystemUsage {
        mount: mount.into(),
        fs_type: fs_type.into(),
        total_bytes: total_mib * 1024 * 1024,
        available_bytes: available_mib * 1024 * 1024,
    }
}

#[test]
fn filesystem_reports_total_free_and_percent_per_mount_and_skips_the_virtual_ones() {
    let p = probe();
    *p.filesystems.lock().unwrap() = vec![
        fs("/", "ext4", 1000, 250),
        fs("/run", "tmpfs", 10, 10),
        fs("/data", "xfs", 400, 400),
        fs("/boot/efi", "vfat", 100, 50),
        fs("/mnt/x", "overlay", 100, 50),
        // reserved blocks: more available than total is cut to the total
        fs("/odd", "ext4", 100, 120),
        // an empty filesystem: 0 %, not a division by zero
        fs("/empty", "ext4", 0, 0),
    ];
    let c = FilesystemCollector::new(p);
    let got = rows(&run(&c));
    let expected: Vec<Row> = [
        ("/", 1000.0, 250.0, 25.0),
        ("/data", 400.0, 400.0, 100.0),
        ("/odd", 100.0, 100.0, 100.0),
        ("/empty", 0.0, 0.0, 0.0),
    ]
    .iter()
    .flat_map(|(mount, total, free, pct)| {
        [
            ("fs.total_mib".to_string(), l("mount", mount), *total),
            ("fs.free_mib".to_string(), l("mount", mount), *free),
            ("fs.free_pct".to_string(), l("mount", mount), *pct),
        ]
    })
    .collect();
    assert_eq!(got, expected);
}

// ── disk ────────────────────────────────────────────────────────────────────────────────────────

fn disk(device: &str, reads: u64, writes: u64, sectors_r: u64, sectors_w: u64) -> DiskCounters {
    DiskCounters {
        device: device.into(),
        reads_completed: reads,
        writes_completed: writes,
        sectors_read: sectors_r,
        sectors_written: sectors_w,
    }
}

#[test]
fn disk_reports_the_difference_of_two_readings_as_iops_and_kib() {
    let p = probe();
    *p.disks.lock().unwrap() = vec![disk("sda", 100, 200, 1000, 2000)];
    let c = DiskCollector::new(p.clone());
    assert!(
        run(&c).is_empty(),
        "the first reading has nothing to subtract"
    );

    *p.disks.lock().unwrap() = vec![disk("sda", 110, 230, 1400, 2600)];
    assert_eq!(
        rows(&run(&c)),
        vec![
            ("disk.read_iops".to_string(), l("device", "sda"), 10.0),
            ("disk.write_iops".to_string(), l("device", "sda"), 30.0),
            // 512-byte sectors: 400 sectors are 200 KiB, 600 sectors are 300 KiB
            ("disk.read_kib_s".to_string(), l("device", "sda"), 200.0),
            ("disk.write_kib_s".to_string(), l("device", "sda"), 300.0),
        ]
    );
    // the third run is against the second reading, not the first
    *p.disks.lock().unwrap() = vec![disk("sda", 111, 230, 1402, 2600)];
    let third = rows(&run(&c));
    assert_eq!(third[0].2, 1.0);
    assert_eq!(third[1].2, 0.0);
    assert_eq!(third[2].2, 1.0);
}

#[test]
fn a_device_that_appears_has_no_point_until_its_second_reading_and_one_that_goes_is_forgotten() {
    let p = probe();
    *p.disks.lock().unwrap() = vec![disk("sda", 1, 1, 2, 2)];
    let c = DiskCollector::new(p.clone());
    run(&c);
    *p.disks.lock().unwrap() = vec![disk("sda", 2, 2, 4, 4), disk("sdb", 50, 50, 100, 100)];
    let got = rows(&run(&c));
    assert_eq!(got.len(), 4, "only sda has a previous reading");
    assert!(got.iter().all(|r| r.1 == l("device", "sda")));
    // sda goes away, then comes back: it starts over, no point against its old reading
    *p.disks.lock().unwrap() = vec![disk("sdb", 60, 60, 120, 120)];
    assert_eq!(rows(&run(&c)).len(), 4);
    *p.disks.lock().unwrap() = vec![disk("sdb", 60, 60, 120, 120), disk("sda", 9, 9, 9, 9)];
    let back = rows(&run(&c));
    assert!(back.iter().all(|r| r.1 == l("device", "sdb")));
}

/// A counter that wrapped (or was reset) is a difference modulo 2^64, as before: no panic, and a
/// huge number where a reset happened.
#[test]
fn a_counter_that_wraps_is_a_difference_modulo_two_to_the_64() {
    let p = probe();
    *p.disks.lock().unwrap() = vec![disk("sda", u64::MAX, 0, 0, 0)];
    let c = DiskCollector::new(p.clone());
    run(&c);
    *p.disks.lock().unwrap() = vec![disk("sda", 4, 0, 0, 0)];
    assert_eq!(rows(&run(&c))[0].2, 5.0, "MAX -> 4 is five operations");
}

/// No reading at all (macOS and Windows have none, or the file was unreadable once): nothing is
/// reported and the previous reading is kept, so the next real reading still has a baseline.
#[test]
fn an_empty_reading_reports_nothing_and_keeps_the_previous_one() {
    let p = probe();
    *p.disks.lock().unwrap() = vec![disk("sda", 10, 10, 10, 10)];
    let c = DiskCollector::new(p.clone());
    run(&c);
    *p.disks.lock().unwrap() = vec![];
    assert!(run(&c).is_empty());
    *p.disks.lock().unwrap() = vec![disk("sda", 12, 10, 10, 10)];
    let got = rows(&run(&c));
    assert_eq!(got.len(), 4, "the baseline survived the empty reading");
    assert_eq!(got[0].2, 2.0);
}

// ── services, and the hooks of the on-demand collectors ─────────────────────────────────────────

#[test]
fn the_service_collector_fills_its_cache_while_on_and_empties_it_when_off() {
    let p = probe();
    *p.services.lock().unwrap() = vec![ServiceInfo {
        name: "nginx.service".into(),
        ..Default::default()
    }];
    let c = ServiceCollector::new(p.clone());
    assert!(
        c.collect(&CollectCtx::default()).services.is_empty(),
        "off: nothing"
    );
    c.on_enable();
    c.on_enable(); // idempotent: one thread
    assert!(c.is_running());
    let mut got = Vec::new();
    for _ in 0..100 {
        got = c.collect(&CollectCtx::default()).services;
        if !got.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].name, "nginx.service");
    c.on_disable();
    assert!(!c.is_running());
    assert!(
        c.collect(&CollectCtx::default()).services.is_empty(),
        "emptied at once"
    );
    c.on_disable(); // idempotent
}

#[tokio::test]
async fn the_process_and_container_collectors_start_and_stop_their_workers_once() {
    let set = NativeSet::new(probe());
    set.processes.on_enable();
    set.processes.on_enable();
    assert_eq!(set.processes.is_running(), (true, true));
    set.containers.on_enable();
    assert!(set.containers.is_running());
    set.processes.on_disable();
    set.containers.on_disable();
    assert_eq!(set.processes.is_running(), (false, false));
    assert!(!set.containers.is_running());
    // (a worker may write once more before it sees its flag; the golden test waits for the caches
    // to be empty)
    set.processes.on_disable(); // idempotent
}

/// VEZHA-155 (the test of `metrics/mod.rs` that came with the old manager): viewers start and stop the
/// web collectors, so they restart often. A worker must hold the flag of ITS run: Stream Web sleeps
/// 60 s between cycles, and a worker that is still asleep when the next run starts used to wake to
/// the new run's `true` and carry on beside the worker of that run.
#[tokio::test]
async fn every_run_of_the_web_collectors_has_its_own_flag() {
    let web = CollectionFeature::WebStats as i32;
    let cpu = CollectionFeature::Cpu as i32;
    let registry = CollectorRegistry::new(Platform::current());
    let (web_stats, stream_web) = web_collectors();
    registry.register(web_stats.clone());
    registry.register(stream_web);
    assert!(!web_stats.run_flag().load(Ordering::Relaxed));

    registry.apply_features(&[cpu, web]);
    let first = web_stats.run_flag();
    assert!(
        first.load(Ordering::Relaxed),
        "the collectors did not start"
    );

    // applying the same list again is not a restart
    registry.apply_features(&[cpu, web]);
    assert!(Arc::ptr_eq(&first, &web_stats.run_flag()));

    // the last viewer goes: this run's flag is cleared
    registry.apply_features(&[cpu]);
    assert!(
        !first.load(Ordering::Relaxed),
        "the collectors did not stop"
    );

    // a new viewer: a new run with a new flag, and the old run stays stopped
    registry.apply_features(&[cpu, web]);
    let second = web_stats.run_flag();
    assert!(second.load(Ordering::Relaxed));
    assert!(
        !Arc::ptr_eq(&first, &second),
        "the restart reused the flag of the stopped run"
    );
    assert!(
        !first.load(Ordering::Relaxed),
        "the stopped run was revived by the next one"
    );

    // dropping the registry stops the run it owns
    registry.apply_features(&[cpu]);
    registry.apply_features(&[cpu, web]);
    let third = web_stats.run_flag();
    assert!(third.load(Ordering::Relaxed));
    assert!(!second.load(Ordering::Relaxed));
    drop(registry);
    assert!(
        !third.load(Ordering::Relaxed),
        "the drop left the collectors running"
    );
}

/// The probe the collectors are given is read through the trait: the same collector over a fake and
/// over the host gives the same shape (a smoke test of the real wiring, `HostProbe`).
#[test]
fn a_collector_over_the_host_probe_reports_the_shape_of_the_scripted_one() {
    let host: Arc<dyn PlatformProbe> = Arc::new(crate::adapters::platform::HostProbe::native());
    let memory = MemoryCollector::new(host);
    let keys: Vec<String> = run(&memory).into_iter().map(|p| p.metric_key).collect();
    assert_eq!(
        keys,
        vec![
            "mem.ram_used_mib",
            "mem.ram_total_mib",
            "mem.free_mib",
            "mem.free_pct"
        ]
    );
}
