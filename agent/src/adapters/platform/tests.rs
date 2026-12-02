//! The host probe (VEZHA-208 S1): the kernel counters are the adapter's own (here a fake), the rest is
//! read from the machine the test runs on.

use super::stub::NoCounters;
use super::{HostProbe, KernelCounters};
use crate::ports::platform::{
    CoreTimes, DiskCounters, DiskDetail, FanReading, FileHandles, InodeUsage, LoadAverage,
    MemoryDetail, NetCounters, NetLink, PlatformProbe, PowerSupply, PressureReading, SensorReading,
    SnmpCounters, SocketStats, SystemCounters, TcpStates, Uptime, VmCounters,
};

struct Fixed;

impl KernelCounters for Fixed {
    fn cpu_times(&self) -> Vec<CoreTimes> {
        vec![CoreTimes {
            core: 3,
            iowait: 5.0,
            total: 50.0,
            ..Default::default()
        }]
    }

    fn disk_counters(&self) -> Vec<DiskCounters> {
        vec![DiskCounters {
            device: "sdz".into(),
            reads_completed: 7,
            ..Default::default()
        }]
    }
}

#[test]
fn the_probe_answers_the_kernel_counters_from_the_adapter_it_was_given() {
    let probe = HostProbe::with_counters(Box::new(Fixed));
    assert_eq!(probe.cpu_times()[0].core, 3);
    assert_eq!(probe.disk_counters()[0].device, "sdz");
    assert_eq!(probe.disk_counters()[0].reads_completed, 7);
}

/// What macOS and Windows have: no per-core time counters and no block-device counters, as the old
/// collectors reported none there. (The stub is compiled on every platform; this test runs the code
/// that the other two operating systems use.)
#[test]
fn a_platform_without_counters_reports_none_and_no_sensors() {
    let probe = HostProbe::with_counters(Box::new(NoCounters));
    assert!(probe.cpu_times().is_empty());
    assert!(probe.disk_counters().is_empty());
    assert!(probe.sensors().is_empty(), "no adapter reads sensors yet");
}

/// S1b: a platform adapter with an answer for every source of the breadth. The probe must forward each
/// one (a method the probe forgot to forward would answer the trait's default, "nothing", and no
/// collector would ever see the reading: the one failure this test exists for).
struct Rich;

impl KernelCounters for Rich {
    fn cpu_times(&self) -> Vec<CoreTimes> {
        Vec::new()
    }
    fn disk_counters(&self) -> Vec<DiskCounters> {
        Vec::new()
    }
    fn load_average(&self) -> Option<LoadAverage> {
        Some(LoadAverage {
            one: 1.5,
            ..Default::default()
        })
    }
    fn uptime(&self) -> Option<Uptime> {
        Some(Uptime {
            up_seconds: 2.5,
            idle_seconds: 0.0,
        })
    }
    fn memory_detail(&self) -> Option<MemoryDetail> {
        Some(MemoryDetail {
            mem_total: Some(3),
            ..Default::default()
        })
    }
    fn system_counters(&self) -> Option<SystemCounters> {
        Some(SystemCounters {
            forks: Some(4),
            ..Default::default()
        })
    }
    fn vm_counters(&self) -> Option<VmCounters> {
        Some(VmCounters {
            page_faults: Some(5),
            ..Default::default()
        })
    }
    fn disk_detail(&self) -> Vec<DiskDetail> {
        vec![DiskDetail {
            device: "sdq".into(),
            ..Default::default()
        }]
    }
    fn net_counters(&self) -> Vec<NetCounters> {
        vec![NetCounters {
            name: "eq0".into(),
            ..Default::default()
        }]
    }
    fn net_links(&self) -> Vec<NetLink> {
        vec![NetLink {
            name: "eq0".into(),
            speed_mbit: Some(6),
        }]
    }
    fn tcp_states(&self) -> Option<TcpStates> {
        Some(TcpStates { counts: [7; 11] })
    }
    fn socket_stats(&self) -> Option<SocketStats> {
        Some(SocketStats {
            sockets_used: Some(8),
            ..Default::default()
        })
    }
    fn snmp_counters(&self) -> Option<SnmpCounters> {
        Some(SnmpCounters {
            tcp_retrans_segs: Some(9),
            ..Default::default()
        })
    }
    fn pressure(&self) -> Vec<PressureReading> {
        vec![PressureReading {
            resource: "io".into(),
            ..Default::default()
        }]
    }
    fn entropy_bits(&self) -> Option<u64> {
        Some(10)
    }
    fn file_handles(&self) -> Option<FileHandles> {
        Some(FileHandles {
            allocated: 11,
            max: 12,
        })
    }
    fn sensors(&self) -> Vec<SensorReading> {
        vec![SensorReading {
            chip: "t".into(),
            label: "l".into(),
            celsius: 13.0,
        }]
    }
    fn fans(&self) -> Vec<FanReading> {
        vec![FanReading {
            chip: "f".into(),
            label: "l".into(),
            rpm: 14.0,
        }]
    }
    fn power_supplies(&self) -> Vec<PowerSupply> {
        vec![PowerSupply {
            name: "BAT9".into(),
            ..Default::default()
        }]
    }
    fn inode_usage(&self, mount: &str) -> Option<InodeUsage> {
        (mount == "/m").then_some(InodeUsage { total: 15, free: 1 })
    }
}

#[test]
fn the_probe_forwards_every_source_of_the_breadth_to_the_adapter() {
    let p = HostProbe::with_counters(Box::new(Rich));
    assert_eq!(p.load_average().unwrap().one, 1.5);
    assert_eq!(p.uptime().unwrap().up_seconds, 2.5);
    assert_eq!(p.memory_detail().unwrap().mem_total, Some(3));
    assert_eq!(p.system_counters().unwrap().forks, Some(4));
    assert_eq!(p.vm_counters().unwrap().page_faults, Some(5));
    assert_eq!(p.disk_detail()[0].device, "sdq");
    assert_eq!(p.net_counters()[0].name, "eq0");
    assert_eq!(p.net_links()[0].speed_mbit, Some(6));
    assert_eq!(p.tcp_states().unwrap().counts, [7; 11]);
    assert_eq!(p.socket_stats().unwrap().sockets_used, Some(8));
    assert_eq!(p.snmp_counters().unwrap().tcp_retrans_segs, Some(9));
    assert_eq!(p.pressure()[0].resource, "io");
    assert_eq!(p.entropy_bits(), Some(10));
    assert_eq!(p.file_handles().unwrap().max, 12);
    assert_eq!(p.sensors()[0].celsius, 13.0);
    assert_eq!(p.fans()[0].rpm, 14.0);
    assert_eq!(p.power_supplies()[0].name, "BAT9");
    assert_eq!(p.inode_usage("/m"), Some(InodeUsage { total: 15, free: 1 }));
    assert_eq!(p.inode_usage("/other"), None);
}

/// macOS, Windows and any platform without an adapter: every source of the breadth answers nothing.
#[test]
fn a_platform_without_counters_is_silent_about_the_whole_breadth() {
    let p = HostProbe::with_counters(Box::new(NoCounters));
    assert!(p.load_average().is_none() && p.uptime().is_none() && p.memory_detail().is_none());
    assert!(p.system_counters().is_none() && p.vm_counters().is_none());
    assert!(p.disk_detail().is_empty() && p.net_counters().is_empty() && p.net_links().is_empty());
    assert!(p.tcp_states().is_none() && p.socket_stats().is_none() && p.snmp_counters().is_none());
    assert!(p.pressure().is_empty() && p.entropy_bits().is_none() && p.file_handles().is_none());
    assert!(p.fans().is_empty() && p.power_supplies().is_empty());
    assert!(p.inode_usage("/").is_none());
}

#[test]
fn the_native_probe_reads_this_machine() {
    let probe = HostProbe::native();
    let usage = probe.cpu_usage();
    assert!(!usage.cores.is_empty());
    assert!(usage.cores.iter().all(|c| (0.0..=100.001).contains(c)));
    let memory = probe.memory();
    assert!(memory.total_bytes > 0 && memory.used_bytes <= memory.total_bytes);
    // the interface list and the mounts are read without a panic and are refreshed on every call
    let _ = probe.net_interfaces();
    let _ = probe.filesystems();
    let _ = probe.services();
    #[cfg(target_os = "linux")]
    {
        assert!(!probe.cpu_times().is_empty(), "/proc/stat has cores");
        assert!(probe.net_interfaces().iter().any(|n| n.name == "lo"));
    }
}
