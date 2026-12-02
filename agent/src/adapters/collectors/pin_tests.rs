//! Characterization of the host points the agent sent BEFORE the host-metric breadth of VEZHA-208 S1b
//! (written first and run green on the unchanged tree of S1 QA, `77fb4eba`; the breadth collectors
//! came after it and these assertions have not moved).
//!
//! The golden tests (`golden_tests.rs`) pin the shape of a whole sample against the real machine and
//! `tests.rs` pins each formula with round numbers; this file pins what a consumer of the points
//! sees, in one place and as TEXT: the exact key, the exact labels and the exact value of every point
//! of the five host collectors over one scripted machine, and the inventory of the keys the natives
//! can emit (a rename, a new label, a changed unit or a changed order shows as a diff of the text).
//! The ssl and web keys are pinned by the golden tests (`ssl.days_until_expiry`, seven web points per
//! virtual host).

use std::sync::Arc;

use super::{
    CpuCollector, DiskCollector, FilesystemCollector, MemoryCollector, NativeSet, NetworkCollector,
};
use crate::ports::collector::{CollectCtx, Collector};
use crate::ports::doubles::ScriptedProbe;
use crate::ports::platform::{
    CoreTimes, CpuUsage, DiskCounters, FilesystemUsage, MemoryUsage, NetInterface,
};
use crate::wire::MetricPoint;

const MIB: u64 = 1024 * 1024;

/// `key{label=value,...} value`, labels sorted by name, one point a line.
fn text(points: &[MetricPoint]) -> String {
    let mut out = String::new();
    for p in points {
        let mut labels: Vec<String> = p.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
        labels.sort();
        out.push_str(&format!(
            "{}{{{}}} {}\n",
            p.metric_key,
            labels.join(","),
            p.value
        ));
    }
    out
}

fn machine() -> Arc<ScriptedProbe> {
    let p = Arc::new(ScriptedProbe::default());
    *p.cpu.lock().unwrap() = CpuUsage {
        total: 50.0,
        cores: vec![25.0, 75.0],
    };
    *p.times.lock().unwrap() = vec![
        CoreTimes {
            core: 0,
            iowait: 10.0,
            total: 100.0,
            ..Default::default()
        },
        CoreTimes {
            core: 1,
            iowait: 40.0,
            total: 200.0,
            ..Default::default()
        },
    ];
    *p.memory.lock().unwrap() = MemoryUsage {
        used_bytes: 512 * MIB,
        total_bytes: 2048 * MIB,
    };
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
    let fs = |mount: &str, fs_type: &str, total: u64, avail: u64| FilesystemUsage {
        mount: mount.into(),
        fs_type: fs_type.into(),
        total_bytes: total * MIB,
        available_bytes: avail * MIB,
    };
    *p.filesystems.lock().unwrap() = vec![
        fs("/", "ext4", 100, 25),
        // more available than total (reserved blocks): capped
        fs("/data", "xfs", 200, 300),
        // left out: a virtual type and a system mount
        fs("/run", "tmpfs", 10, 10),
        fs("/boot", "ext4", 10, 10),
    ];
    p
}

fn disk(reads: u64, writes: u64, sectors_read: u64, sectors_written: u64) -> Vec<DiskCounters> {
    vec![DiskCounters {
        device: "sda".into(),
        reads_completed: reads,
        writes_completed: writes,
        sectors_read,
        sectors_written,
    }]
}

#[test]
fn pin_the_exact_points_of_the_five_host_collectors() {
    let p = machine();
    let ctx = CollectCtx::default();
    let run = |c: &dyn Collector| text(&c.collect(&ctx).metrics);

    assert_eq!(
        run(&CpuCollector::new(p.clone())),
        "cpu.total_pct{} 50\n\
         cpu.core_pct{core=0} 25\n\
         cpu.core_pct{core=1} 75\n\
         cpu.iowait_pct{} 15\n\
         cpu.core_iowait_pct{core=0} 10\n\
         cpu.core_iowait_pct{core=1} 20\n"
    );
    assert_eq!(
        run(&MemoryCollector::new(p.clone())),
        "mem.ram_used_mib{} 512\n\
         mem.ram_total_mib{} 2048\n\
         mem.free_mib{} 1536\n\
         mem.free_pct{} 75\n"
    );
    assert_eq!(
        run(&NetworkCollector::new(p.clone())),
        "net.rx_kib_s{iface=eth0} 2\n\
         net.tx_kib_s{iface=eth0} 0.5\n\
         net.rx_kib_s{iface=lo} 0\n\
         net.tx_kib_s{iface=lo} 1\n"
    );
    assert_eq!(
        run(&FilesystemCollector::new(p.clone())),
        "fs.total_mib{mount=/} 100\n\
         fs.free_mib{mount=/} 25\n\
         fs.free_pct{mount=/} 25\n\
         fs.total_mib{mount=/data} 200\n\
         fs.free_mib{mount=/data} 200\n\
         fs.free_pct{mount=/data} 100\n"
    );

    // disk: nothing on the first reading, four series per device after it
    let d = DiskCollector::new(p.clone());
    *p.disks.lock().unwrap() = disk(100, 50, 1000, 400);
    assert_eq!(run(&d), "");
    *p.disks.lock().unwrap() = disk(130, 70, 1600, 1000);
    assert_eq!(
        run(&d),
        "disk.read_iops{device=sda} 30\n\
         disk.write_iops{device=sda} 20\n\
         disk.read_kib_s{device=sda} 300\n\
         disk.write_kib_s{device=sda} 300\n"
    );
}

/// The keys the five host collectors can emit, in the order of the sample, and the label names of
/// each. A key of the natives that is not in this list is a change of what the agent has always sent.
#[test]
fn pin_the_inventory_of_the_native_host_keys() {
    let p = machine();
    let set = NativeSet::new(p.clone());
    let ctx = CollectCtx::default();
    // the disk collector needs two readings
    *p.disks.lock().unwrap() = disk(1, 1, 1, 1);
    let _ = set.disk.collect(&ctx);
    *p.disks.lock().unwrap() = disk(2, 2, 2, 2);

    let mut seen: Vec<(String, Vec<String>)> = Vec::new();
    for collector in [
        set.cpu.clone() as Arc<dyn Collector>,
        set.memory.clone(),
        set.network.clone(),
        set.disk.clone(),
        set.filesystem.clone(),
    ] {
        for point in collector.collect(&ctx).metrics {
            let mut names: Vec<String> = point.labels.keys().cloned().collect();
            names.sort();
            let entry = (point.metric_key, names);
            if !seen.contains(&entry) {
                seen.push(entry);
            }
        }
    }
    let table: Vec<String> = seen
        .iter()
        .map(|(key, labels)| format!("{key}[{}]", labels.join(",")))
        .collect();
    assert_eq!(
        table,
        vec![
            "cpu.total_pct[]",
            "cpu.core_pct[core]",
            "cpu.iowait_pct[]",
            "cpu.core_iowait_pct[core]",
            "mem.ram_used_mib[]",
            "mem.ram_total_mib[]",
            "mem.free_mib[]",
            "mem.free_pct[]",
            "net.rx_kib_s[iface]",
            "net.tx_kib_s[iface]",
            "disk.read_iops[device]",
            "disk.write_iops[device]",
            "disk.read_kib_s[device]",
            "disk.write_kib_s[device]",
            "fs.total_mib[mount]",
            "fs.free_mib[mount]",
            "fs.free_pct[mount]",
        ]
    );
}
