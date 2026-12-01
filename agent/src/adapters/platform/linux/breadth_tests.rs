//! The Linux files of the host-metric breadth (VEZHA-208 S1b): fixtures of `/proc` and `/sys` with
//! the expectations written out by hand from the layout of each file, a tree of both in a temporary
//! directory for the adapter, and the hostile cases: truncated lines, numbers that do not fit in 64
//! bits, signs and `nan`, bytes that are not UTF-8, names that are not ASCII, files that are not
//! there, and a seeded mutation fuzz over every fixture (no parser may panic, none may let a
//! non-finite number out).

use super::diskstat::{parse_disk_detail, read_io_errors};
use super::network::{
    count_tcp_states, parse_net_dev, parse_snmp, parse_sockstat, MAX_SOCKET_PROTOCOLS,
};
use super::sensors::{parse_pressure, read_hwmon, read_power_supplies};
use super::system::{
    parse_file_nr, parse_loadavg, parse_meminfo, parse_single_u64, parse_system_counters,
    parse_uptime, parse_vmstat,
};
use super::{is_real_device, ProcfsCounters};
use crate::adapters::platform::KernelCounters;
use crate::ports::platform::TcpStates;

const LOADAVG: &str = "0.52 0.58 0.59 3/602 12345\n";
const UPTIME: &str = "350735.47 234388.90\n";

const STAT: &str = "\
cpu  10132153 290696 3084719 46828483 16683 0 25195 0 0 0
cpu0 1393280 32966 572056 13343292 6130 0 17875 0 0 0
intr 3283409 0 12 0 0
ctxt 1990473
btime 1694000000
processes 26442
procs_running 2
procs_blocked 1
softirq 8000 1 2 3
";

const MEMINFO: &str = "\
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    8192000 kB
Buffers:          102400 kB
Cached:          4096000 kB
SwapCached:            0 kB
SwapTotal:       2097152 kB
SwapFree:        1048576 kB
Dirty:               512 kB
Writeback:             0 kB
AnonPages:       3000000 kB
Mapped:           400000 kB
Shmem:            200000 kB
Slab:             300000 kB
SReclaimable:     200000 kB
SUnreclaim:       100000 kB
Committed_AS:    9000000 kB
HugePages_Total:       8
HugePages_Free:        6
Hugepagesize:       2048 kB
";

const VMSTAT: &str = "\
nr_free_pages 512000
pgpgin 1000
pgpgout 2000
pswpin 10
pswpout 20
pgfault 300000
pgmajfault 400
oom_kill 1
";

const NETDEV: &str = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1234567    1000    0    0    0     0          0         0  1234567    1000    0    0    0     0       0          0
  eth0: 98765432  80000    3    7    0     0          0       100  1234567890  70000    1    2    0     0       0          0
";

const TCP: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1F90 0100007F:D2A0 01 00000000:00000000 00:00000000 00000000     0        0 12346 1 0000000000000000 100 0 0 10 0
   2: 0100007F:D2A0 0100007F:1F90 01 00000000:00000000 00:00000000 00000000     0        0 12347 1 0000000000000000 100 0 0 10 0
   3: 0100007F:D2A1 0100007F:1F90 06 00000000:00000000 03:00000000 00000000     0        0 0 3 0000000000000000
   4: 0100007F:D2A2 0100007F:1F90 08 00000000:00000000 00:00000000 00000000     0        0 12348 1 0000000000000000 100 0 0 10 0
";

const SOCKSTAT: &str = "\
sockets: used 247
TCP: inuse 12 orphan 1 tw 5 alloc 20 mem 3
UDP: inuse 4 mem 2
UDPLITE: inuse 0
RAW: inuse 1
FRAG: inuse 0 memory 0
";
const SOCKSTAT6: &str = "\
TCP6: inuse 6
UDP6: inuse 2
UDPLITE6: inuse 0
RAW6: inuse 0
FRAG6: inuse 0 memory 0
";

const SNMP: &str = "\
Ip: Forwarding DefaultTTL InReceives InHdrErrors InDiscards OutDiscards
Ip: 1 64 5000 0 7 9
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts
Tcp: 1 200 120000 -1 100 200 3 4 12 5000 6000 77 2 8
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors
Udp: 900 11 1 800 5 6
";

const DISKSTATS: &str = "\
 259       0 nvme0n1 120 5 4000 30 80 3 2400 20 0 50 60 0 0 0 0 0 0
 259       1 nvme0n1p1 100 0 3000 20 50 0 1000 10 0 30 40 0 0 0 0 0 0
   8       0 sda 1000 20 80000 500 2000 40 160000 900 4 1200 1400 0 0 0 0 0 0
   7       0 loop0 5 0 10 0 0 0 0 0 0 0 0 0 0
   8      16 sdb 1 2 3
";

const PSI_MEMORY: &str = "\
some avg10=1.50 avg60=0.75 avg300=0.25 total=12345
full avg10=0.50 avg60=0.20 avg300=0.10 total=555
";

// ── fixtures, by hand ───────────────────────────────────────────────────────────────────────────

#[test]
fn loadavg_and_uptime() {
    let l = parse_loadavg(LOADAVG).unwrap();
    assert_eq!((l.one, l.five, l.fifteen), (0.52, 0.58, 0.59));
    assert_eq!((l.running, l.tasks), (3, 602));
    let u = parse_uptime(UPTIME).unwrap();
    assert_eq!((u.up_seconds, u.idle_seconds), (350735.47, 234388.90));
    // the idle time is optional, the uptime is not
    assert_eq!(parse_uptime("12.5").unwrap().idle_seconds, 0.0);
    assert!(parse_uptime("").is_none());
}

#[test]
fn the_system_counters_of_proc_stat() {
    let c = parse_system_counters(STAT).unwrap();
    assert_eq!(c.context_switches, Some(1990473));
    assert_eq!(c.interrupts, Some(3283409));
    assert_eq!(c.softirqs, Some(8000));
    assert_eq!(c.forks, Some(26442));
    assert_eq!((c.procs_running, c.procs_blocked), (Some(2), Some(1)));
    assert!(
        parse_system_counters("cpu0 1 2 3\nbtime 5\n").is_none(),
        "none of the lines"
    );
}

#[test]
fn meminfo_is_in_bytes_and_the_huge_page_counts_are_not() {
    let m = parse_meminfo(MEMINFO).unwrap();
    assert_eq!(m.mem_total, Some(16384000 * 1024));
    assert_eq!(m.mem_available, Some(8192000 * 1024));
    assert_eq!(
        (m.swap_total, m.swap_free),
        (Some(2097152 * 1024), Some(1048576 * 1024))
    );
    assert_eq!(m.sreclaimable, Some(200000 * 1024));
    assert_eq!(m.committed_as, Some(9000000 * 1024));
    assert_eq!(m.hugepages_total, Some(8), "a count of pages, not kB");
    assert_eq!(m.hugepages_free, Some(6));
    assert_eq!(m.hugepage_size, Some(2048 * 1024));
    // a line that is cut keeps the ones before it
    let cut = parse_meminfo("MemTotal:       16384000 kB\nMemFre").unwrap();
    assert_eq!((cut.mem_total, cut.mem_free), (Some(16384000 * 1024), None));
    assert!(parse_meminfo("nothing: here\n").is_none());
}

#[test]
fn vmstat_counters_and_the_page_size() {
    let v = parse_vmstat(VMSTAT, 16).unwrap();
    assert_eq!((v.swap_in_pages, v.swap_out_pages), (Some(10), Some(20)));
    assert_eq!((v.pgpgin_kib, v.pgpgout_kib), (Some(1000), Some(2000)));
    assert_eq!(
        (v.page_faults, v.major_faults, v.oom_kills),
        (Some(300000), Some(400), Some(1))
    );
    assert_eq!(v.page_size_kib, 16);
    // an old kernel has no oom_kill
    assert_eq!(parse_vmstat("pgfault 5\n", 4).unwrap().oom_kills, None);
}

#[test]
fn entropy_and_file_handles() {
    assert_eq!(parse_single_u64("3712\n"), Some(3712));
    assert_eq!(parse_single_u64(""), None);
    let fh = parse_file_nr("9376\t0\t9223372036854775807\n").unwrap();
    assert_eq!((fh.allocated, fh.max), (9376, 9223372036854775807));
    assert!(parse_file_nr("9376 0").is_none());
}

#[test]
fn packet_counters_of_proc_net_dev() {
    let nets = parse_net_dev(NETDEV);
    assert_eq!(
        nets.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        vec!["lo", "eth0"]
    );
    let eth0 = &nets[1];
    assert_eq!(
        (eth0.rx_packets, eth0.rx_errors, eth0.rx_drops),
        (80000, 3, 7)
    );
    assert_eq!(
        (eth0.tx_packets, eth0.tx_errors, eth0.tx_drops),
        (70000, 1, 2)
    );
    // the name glued to the first counter, a short line and a line with a word for a number
    let odd = parse_net_dev(
        "eth1:1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\nshort: 1 2 3\nbad: 1 x 3 4 5 6 7 8 9 10 11 12\n",
    );
    assert_eq!(
        odd.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        vec!["eth1"]
    );
    assert_eq!((odd[0].rx_packets, odd[0].tx_packets), (2, 10));
}

#[test]
fn tcp_states_are_counted_from_the_state_column() {
    let mut states = TcpStates::default();
    let lines = count_tcp_states(TCP.as_bytes(), &mut states, 1_000_000);
    assert_eq!(lines, 6, "the header and five sockets");
    // 0A listen, 01 established twice, 06 time_wait, 08 close_wait
    assert_eq!(states.counts, [2, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0]);
    // the six of IPv6 are added to the same counts
    count_tcp_states(TCP.as_bytes(), &mut states, 1_000_000);
    assert_eq!(states.counts[0], 4);
    // the line limit
    let mut limited = TcpStates::default();
    assert_eq!(count_tcp_states(TCP.as_bytes(), &mut limited, 3), 3);
    assert_eq!(
        limited.counts.iter().sum::<u64>(),
        2,
        "the header and two sockets"
    );
}

#[test]
fn tcp_lines_that_are_not_sockets_count_nothing() {
    let mut states = TcpStates::default();
    let junk = b"   9: 0:0 0:0 FF 0 0\n  10: 0:0 0:0 00 0\n  11: 0:0 0:0 0 0\n  12: a b\n\n\xff\xfe\x00 \xff \xfe \xff0A\n  14: 0:0 0:0 123 0\n  13: 0:0 0:0 0A\n";
    count_tcp_states(&junk[..], &mut states, 100);
    // FF is not a state, 00 is not, `0` is state 0, a state of three characters is none, the bytes that
    // are not text are skipped; only the last line is a listen socket
    assert_eq!(states.counts, [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
}

#[test]
fn socket_counts_of_sockstat_and_sockstat6() {
    let s = parse_sockstat(SOCKSTAT, SOCKSTAT6, 4).unwrap();
    assert_eq!(s.sockets_used, Some(247));
    assert_eq!((s.tcp_orphans, s.tcp_allocated), (Some(1), Some(20)));
    assert_eq!(
        (s.tcp_mem_kib, s.udp_mem_kib),
        (Some(12), Some(8)),
        "pages of 4 KiB"
    );
    let protos: Vec<(&str, u64)> = s.in_use.iter().map(|(p, n)| (p.as_str(), *n)).collect();
    assert_eq!(
        protos,
        vec![
            ("tcp", 12),
            ("udp", 4),
            ("udplite", 0),
            ("raw", 1),
            ("frag", 0),
            ("tcp6", 6),
            ("udp6", 2),
            ("udplite6", 0),
            ("raw6", 0),
            ("frag6", 0),
        ]
    );
    // IPv4 only (no sockstat6 file)
    assert_eq!(parse_sockstat(SOCKSTAT, "", 4).unwrap().in_use.len(), 5);
    assert!(parse_sockstat("", "", 4).is_none());
}

#[test]
fn a_file_that_lists_too_many_protocols_is_cut() {
    let many: String = (0..1000).map(|i| format!("P{i}: inuse {i}\n")).collect();
    let s = parse_sockstat(&many, "", 4).unwrap();
    assert_eq!(s.in_use.len(), MAX_SOCKET_PROTOCOLS);
}

#[test]
fn protocol_counters_of_proc_net_snmp() {
    let s = parse_snmp(SNMP).unwrap();
    assert_eq!(
        (s.tcp_active_opens, s.tcp_passive_opens),
        (Some(100), Some(200))
    );
    assert_eq!(
        (s.tcp_attempt_fails, s.tcp_estab_resets),
        (Some(3), Some(4))
    );
    assert_eq!(
        (s.tcp_retrans_segs, s.tcp_in_errors, s.tcp_out_resets),
        (Some(77), Some(2), Some(8))
    );
    assert_eq!(
        (s.udp_in_datagrams, s.udp_out_datagrams),
        (Some(900), Some(800))
    );
    assert_eq!((s.udp_no_ports, s.udp_in_errors), (Some(11), Some(1)));
    assert_eq!(
        (s.udp_rcvbuf_errors, s.udp_sndbuf_errors),
        (Some(5), Some(6))
    );
    assert_eq!((s.ip_in_discards, s.ip_out_discards), (Some(7), Some(9)));
    // MaxConn is -1 and is not a counter we read; a header with no values line is nothing
    assert!(parse_snmp("Tcp: ActiveOpens\n").is_none());
    assert!(parse_snmp("").is_none());
}

#[test]
fn disk_detail_has_every_column_and_keeps_the_whole_disks_in_file_order() {
    let disks = parse_disk_detail(DISKSTATS, is_real_device);
    // the partition, the loop device and the line with three counters are left out
    assert_eq!(
        disks.iter().map(|d| d.device.as_str()).collect::<Vec<_>>(),
        vec!["nvme0n1", "sda"]
    );
    let sda = &disks[1];
    assert_eq!(
        (
            sda.reads_completed,
            sda.reads_merged,
            sda.sectors_read,
            sda.read_ms
        ),
        (1000, 20, 80000, 500)
    );
    assert_eq!(
        (
            sda.writes_completed,
            sda.writes_merged,
            sda.sectors_written,
            sda.write_ms
        ),
        (2000, 40, 160000, 900)
    );
    assert_eq!(
        (sda.in_flight, sda.io_ms, sda.weighted_io_ms),
        (4, 1200, 1400)
    );
    assert_eq!(sda.io_errors, None);
    // a counter that is not a number drops the whole line (the collector must not divide by a 0 it invented)
    let bad = "8 0 sda 1 2 3 4 5 6 7 8 9 x 11 12 13";
    assert!(parse_disk_detail(bad, is_real_device).is_empty());
}

#[test]
fn pressure_lines() {
    let p = parse_pressure("memory", PSI_MEMORY).unwrap();
    assert_eq!(p.resource, "memory");
    assert_eq!(
        (p.some.avg10, p.some.avg60, p.some.avg300),
        (1.5, 0.75, 0.25)
    );
    let full = p.full.unwrap();
    assert_eq!((full.avg10, full.avg60, full.avg300), (0.5, 0.2, 0.1));
    // the CPU of an older kernel has no `full` line; a line with a missing average is no reading
    let cpu = parse_pressure("cpu", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n").unwrap();
    assert!(cpu.full.is_none());
    assert!(parse_pressure("io", "some avg10=1 avg60=2\n").is_none());
    // out of range is clamped, not trusted
    let wild = parse_pressure("io", "some avg10=250 avg60=-5 avg300=1e9 total=0\n").unwrap();
    assert_eq!(
        (wild.some.avg10, wild.some.avg60, wild.some.avg300),
        (100.0, 0.0, 100.0)
    );
    assert!(parse_pressure("io", "some avg10=nan avg60=0 avg300=0\n").is_none());
}

// ── the adapter over a tree of files ────────────────────────────────────────────────────────────

fn write(root: &std::path::Path, relative: &str, text: &str) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A procfs and a sysfs as a small Linux machine has them.
fn machine() -> (tempfile::TempDir, tempfile::TempDir) {
    let proc = tempfile::tempdir().unwrap();
    let sys = tempfile::tempdir().unwrap();
    let p = proc.path();
    write(p, "loadavg", LOADAVG);
    write(p, "uptime", UPTIME);
    write(p, "stat", STAT);
    write(p, "meminfo", MEMINFO);
    write(p, "vmstat", VMSTAT);
    write(p, "diskstats", DISKSTATS);
    write(p, "net/dev", NETDEV);
    write(p, "net/tcp", TCP);
    write(p, "net/tcp6", TCP);
    write(p, "net/sockstat", SOCKSTAT);
    write(p, "net/sockstat6", SOCKSTAT6);
    write(p, "net/snmp", SNMP);
    write(p, "pressure/memory", PSI_MEMORY);
    write(p, "pressure/io", "some avg10=2.00 avg60=1.00 avg300=0.50 total=1\nfull avg10=1.00 avg60=0.50 avg300=0.25 total=1\n");
    write(p, "sys/kernel/random/entropy_avail", "256\n");
    write(p, "sys/fs/file-nr", "1000\t0\t100000\n");

    let s = sys.path();
    write(s, "class/hwmon/hwmon0/name", "coretemp\n");
    write(s, "class/hwmon/hwmon0/temp1_input", "45000\n");
    write(s, "class/hwmon/hwmon0/temp1_label", "Package id 0\n");
    write(s, "class/hwmon/hwmon0/temp2_input", "-273150\n");
    write(s, "class/hwmon/hwmon0/temp3_input", "not a number\n");
    write(s, "class/hwmon/hwmon0/fan1_input", "1200\n");
    write(s, "class/hwmon/hwmon1/temp1_input", "30500\n");
    write(s, "class/hwmon/hwmon1/temp_input", "99000\n");
    write(s, "class/power_supply/BAT0/type", "Battery\n");
    write(s, "class/power_supply/BAT0/capacity", "87\n");
    write(s, "class/power_supply/AC/type", "Mains\n");
    write(s, "class/power_supply/AC/online", "1\n");
    write(s, "class/power_supply/usb0/type", "USB\n");
    write(s, "class/power_supply/usb0/online", "1\n");
    write(s, "class/net/eth0/speed", "1000\n");
    write(s, "class/net/lo/speed", "-1\n");
    write(s, "class/net/veth1/speed", "Invalid argument\n");
    write(s, "block/sda/device/ioerr_cnt", "0x3\n");
    (proc, sys)
}

#[test]
fn the_adapter_reads_every_file_of_the_roots_it_is_given() {
    let (proc, sys) = machine();
    let k = ProcfsCounters::with_roots(proc.path(), sys.path()).with_page_size_kib(4);

    assert_eq!(k.load_average().unwrap().tasks, 602);
    assert_eq!(k.uptime().unwrap().up_seconds, 350735.47);
    assert_eq!(k.memory_detail().unwrap().mem_total, Some(16384000 * 1024));
    assert_eq!(k.system_counters().unwrap().context_switches, Some(1990473));
    assert_eq!(k.vm_counters().unwrap().page_size_kib, 4);
    let disks = k.disk_detail();
    assert_eq!(disks.len(), 2);
    assert_eq!(
        disks.iter().find(|d| d.device == "sda").unwrap().io_errors,
        Some(3),
        "ioerr_cnt is hexadecimal"
    );
    assert_eq!(
        disks
            .iter()
            .find(|d| d.device == "nvme0n1")
            .unwrap()
            .io_errors,
        None
    );
    assert_eq!(k.net_counters().len(), 2);
    let links = k.net_links();
    assert_eq!(
        links
            .iter()
            .map(|l| (l.name.as_str(), l.speed_mbit))
            .collect::<Vec<_>>(),
        vec![("eth0", Some(1000)), ("lo", None), ("veth1", None)],
        "-1 and text are no speed"
    );
    // IPv4 and IPv6 tables are added together: two of each
    assert_eq!(k.tcp_states().unwrap().counts[0], 4);
    assert_eq!(k.socket_stats().unwrap().sockets_used, Some(247));
    assert_eq!(k.snmp_counters().unwrap().tcp_retrans_segs, Some(77));
    let psi = k.pressure();
    assert_eq!(
        psi.iter().map(|p| p.resource.as_str()).collect::<Vec<_>>(),
        vec!["memory", "io"],
        "cpu has no file here"
    );
    assert_eq!(k.entropy_bits(), Some(256));
    let fh = k.file_handles().unwrap();
    assert_eq!((fh.allocated, fh.max), (1000, 100000));

    let temps = k.sensors();
    assert_eq!(
        temps
            .iter()
            .map(|t| (t.chip.as_str(), t.label.as_str(), t.celsius))
            .collect::<Vec<_>>(),
        vec![
            ("coretemp", "Package id 0", 45.0),
            ("hwmon1", "temp1", 30.5)
        ],
        "-273 degrees and text are no sensor, `temp_input` is not temp<N>"
    );
    let fans = k.fans();
    assert_eq!(
        (fans[0].chip.as_str(), fans[0].label.as_str(), fans[0].rpm),
        ("coretemp", "fan1", 1200.0)
    );
    let supplies = k.power_supplies();
    assert_eq!(
        supplies
            .iter()
            .map(|s| (s.name.as_str(), s.kind.as_str(), s.capacity_pct, s.online))
            .collect::<Vec<_>>(),
        vec![
            ("AC", "Mains", None, Some(true)),
            ("BAT0", "Battery", Some(87.0), None)
        ],
        "the USB supply is left out"
    );
}

/// A container without PSI, hwmon or power supplies, a hidepid mount, a procfs that is not there: every
/// source that is missing is silence.
#[test]
fn missing_sources_answer_nothing_and_do_not_fail() {
    let empty_proc = tempfile::tempdir().unwrap();
    let empty_sys = tempfile::tempdir().unwrap();
    let k = ProcfsCounters::with_roots(empty_proc.path(), empty_sys.path());
    assert!(k.load_average().is_none() && k.uptime().is_none() && k.memory_detail().is_none());
    assert!(k.system_counters().is_none() && k.vm_counters().is_none());
    assert!(k.disk_detail().is_empty() && k.net_counters().is_empty() && k.net_links().is_empty());
    assert!(k.tcp_states().is_none() && k.socket_stats().is_none() && k.snmp_counters().is_none());
    assert!(k.pressure().is_empty());
    assert!(k.entropy_bits().is_none() && k.file_handles().is_none());
    assert!(k.sensors().is_empty() && k.fans().is_empty() && k.power_supplies().is_empty());
    assert!(k.inode_usage("/definitely/not/a/mount").is_none());

    // roots that are not directories at all
    let k = ProcfsCounters::with_roots("/definitely/not/proc", "/definitely/not/sys");
    assert!(k.load_average().is_none() && k.disk_detail().is_empty() && k.sensors().is_empty());
}

#[test]
fn a_file_that_is_not_utf8_is_read_not_refused() {
    let proc = tempfile::tempdir().unwrap();
    let mut bytes = b"MemTotal:       1000 kB\n".to_vec();
    bytes.extend_from_slice(b"\xff\xfe garbage line\nMemFree:        500 kB\n");
    std::fs::write(proc.path().join("meminfo"), bytes).unwrap();
    let m = ProcfsCounters::at(proc.path()).memory_detail().unwrap();
    assert_eq!(
        (m.mem_total, m.mem_free),
        (Some(1000 * 1024), Some(500 * 1024))
    );
}

#[test]
fn the_inodes_of_a_real_directory_are_a_total_and_a_free_count() {
    let dir = tempfile::tempdir().unwrap();
    let k = ProcfsCounters::at("/proc");
    // some filesystems (tmpfs on a small limit, btrfs) answer 0 inodes: then there is nothing to say
    if let Some(i) = k.inode_usage(dir.path().to_str().unwrap()) {
        assert!(i.total > 0 && i.free <= i.total, "{i:?}");
    }
    // procfs has no inode table of its own to count
    assert!(
        k.inode_usage("/proc").is_none()
            || k.inode_usage("/proc").is_some_and(|i| i.free <= i.total)
    );
}

// ── the real machine ────────────────────────────────────────────────────────────────────────────

/// What this machine's own `/proc` gives, with the one assertion each reading can bear on any Linux:
/// a sanity range, no more (a container has no PSI, a VM no sensors, a CI host no swap).
#[test]
fn the_real_procfs_gives_plausible_readings_where_it_has_the_file() {
    let k = ProcfsCounters::at("/proc");
    if let Some(l) = k.load_average() {
        assert!(l.one >= 0.0 && l.tasks >= 1);
    }
    let up = k.uptime().expect("/proc/uptime");
    assert!(up.up_seconds > 0.0);
    let m = k.memory_detail().expect("/proc/meminfo");
    assert!(m.mem_total.unwrap() > 0);
    assert!(m.mem_available.unwrap_or(0) <= m.mem_total.unwrap());
    let s = k.system_counters().expect("/proc/stat");
    assert!(s.context_switches.unwrap() > 0);
    assert!(k.vm_counters().is_some());
    assert!(k.net_counters().iter().any(|n| n.name == "lo"));
    let tcp = k.tcp_states().expect("/proc/net/tcp");
    assert!(tcp.counts.iter().sum::<u64>() < 100_000_000);
    assert!(k.socket_stats().is_some());
    assert!(k.snmp_counters().is_some());
    for p in k.pressure() {
        assert!((0.0..=100.0).contains(&p.some.avg10));
    }
    assert!(k.entropy_bits().is_some());
    let fh = k.file_handles().expect("file-nr");
    assert!(fh.max > 0);
    for d in k.disk_detail() {
        assert!(!d.device.is_empty());
    }
    // present on some machines and absent on others: read without a panic
    let _ = (k.sensors(), k.fans(), k.power_supplies(), k.net_links());
}

// ── hostile input ───────────────────────────────────────────────────────────────────────────────

/// The numbers a kernel never prints but a damaged file, a FUSE procfs or a hostile mount can.
const HOSTILE_NUMBERS: [&str; 8] = [
    "18446744073709551615",
    "18446744073709551616",
    "99999999999999999999999999999999",
    "-1",
    "+5",
    "1e999",
    "nan",
    "inf",
];

/// A fixture with the first number of each line replaced by `n`, then every number.
fn with_every_number(text: &str, n: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let swapped: Vec<String> = line
            .split(' ')
            .map(|tok| {
                if tok.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                    n.to_string()
                } else {
                    tok.to_string()
                }
            })
            .collect();
        out.push_str(&swapped.join(" "));
        out.push('\n');
    }
    out
}

fn all_parsers(text: &str) {
    let _ = parse_loadavg(text);
    let _ = parse_uptime(text);
    let _ = parse_system_counters(text);
    let _ = parse_vmstat(text, 4);
    let _ = parse_meminfo(text);
    let _ = parse_single_u64(text);
    let _ = parse_file_nr(text);
    let _ = parse_net_dev(text);
    let _ = parse_sockstat(text, text, 4);
    let _ = parse_snmp(text);
    let _ = parse_disk_detail(text, is_real_device);
    let _ = parse_pressure("cpu", text);
    let mut states = TcpStates::default();
    count_tcp_states(text.as_bytes(), &mut states, 10_000);
}

fn corpus() -> Vec<&'static str> {
    vec![
        LOADAVG, UPTIME, STAT, MEMINFO, VMSTAT, NETDEV, TCP, SOCKSTAT, SOCKSTAT6, SNMP, DISKSTATS,
        PSI_MEMORY,
    ]
}

#[test]
fn no_parser_panics_on_a_hostile_number_in_any_fixture() {
    for text in corpus() {
        for n in HOSTILE_NUMBERS {
            all_parsers(&with_every_number(text, n));
        }
    }
}

#[test]
fn a_number_that_does_not_fit_is_a_missing_field_not_a_wrapped_one() {
    // u64::MAX parses and is carried (saturating arithmetic downstream); one more is not a number
    let max = format!("MemTotal: {} kB\n", u64::MAX);
    assert_eq!(
        parse_meminfo(&max).unwrap().mem_total,
        Some(u64::MAX),
        "kB * 1024 saturates"
    );
    assert!(parse_meminfo("MemTotal: 18446744073709551616 kB\n").is_none());
    assert!(parse_system_counters("ctxt 18446744073709551616\n").is_none());
    assert!(parse_loadavg("nan 0 0 1/2 3\n").is_none());
    assert!(parse_loadavg("inf 0 0 1/2 3\n").is_none());
    assert_eq!(
        parse_loadavg("-1 0 0 1/2 3\n").unwrap().one,
        0.0,
        "a negative load is clamped"
    );
    assert!(parse_uptime("1e999 0").is_none());
    assert!(parse_single_u64("-5").is_none());
}

/// The mutation fuzz: a fixed seed, 4000 damaged copies of every fixture (a cut, a deleted range, a
/// duplicated line, a flipped byte, an inserted hostile token, a number swapped for a huge one), each
/// given to every parser. A parser that panics fails the test; the numbers that come out are all
/// finite where they are floats.
#[test]
fn seeded_mutation_fuzz_over_every_fixture() {
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: usize) -> usize {
            if n == 0 {
                0
            } else {
                (self.next() % n as u64) as usize
            }
        }
    }
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let tokens: [&[u8]; 8] = [
        b"nan",
        b"-1",
        b"inf",
        b"\0",
        b"99999999999999999999",
        b":",
        b"\xff\xfe",
        b"\n\n",
    ];
    for text in corpus() {
        for _ in 0..4000 {
            let mut bytes = text.as_bytes().to_vec();
            for _ in 0..1 + rng.below(4) {
                match rng.below(6) {
                    0 => bytes.truncate(rng.below(bytes.len() + 1)),
                    1 => {
                        let a = rng.below(bytes.len() + 1);
                        let b = (a + rng.below(40)).min(bytes.len());
                        bytes.drain(a..b);
                    }
                    2 => {
                        let a = rng.below(bytes.len().max(1));
                        let line: Vec<u8> = bytes[a..]
                            .split(|b| *b == b'\n')
                            .next()
                            .unwrap_or(&[])
                            .to_vec();
                        let at = rng.below(bytes.len() + 1);
                        drop(bytes.splice(at..at, line.into_iter().chain(std::iter::once(b'\n'))));
                    }
                    3 => {
                        if !bytes.is_empty() {
                            let at = rng.below(bytes.len());
                            bytes[at] = rng.next() as u8;
                        }
                    }
                    4 => {
                        let at = rng.below(bytes.len() + 1);
                        let token = tokens[rng.below(tokens.len())];
                        drop(bytes.splice(at..at, token.iter().copied()));
                    }
                    _ => {
                        // swap the first run of digits at or after a random place for a huge number
                        let from = rng.below(bytes.len() + 1);
                        if let Some(start) =
                            (from..bytes.len()).find(|i| bytes[*i].is_ascii_digit())
                        {
                            let end = (start..bytes.len())
                                .find(|i| !bytes[*i].is_ascii_digit())
                                .unwrap_or(bytes.len());
                            drop(
                                bytes
                                    .splice(start..end, b"18446744073709551616999".iter().copied()),
                            );
                        }
                    }
                }
            }
            let damaged = String::from_utf8_lossy(&bytes).into_owned();
            all_parsers(&damaged);
            // the floats that come out are finite
            if let Some(l) = parse_loadavg(&damaged) {
                assert!(l.one.is_finite() && l.five.is_finite() && l.fifteen.is_finite());
            }
            if let Some(u) = parse_uptime(&damaged) {
                assert!(u.up_seconds.is_finite() && u.idle_seconds.is_finite());
            }
            if let Some(p) = parse_pressure("memory", &damaged) {
                assert!(p.some.avg10.is_finite() && (0.0..=100.0).contains(&p.some.avg300));
            }
        }
    }
}

/// Unicode in a device or interface name is a name, not a crash (a device-mapper alias, a renamed
/// interface, a hwmon label in any language).
#[test]
fn names_that_are_not_ascii_are_carried_whole() {
    let disks = parse_disk_detail(
        "8 0 sdé€ 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15",
        is_real_device,
    );
    assert_eq!(disks[0].device, "sdé€");
    // `sd` + a multi-byte character: the partition rule must not slice inside it
    assert!(is_real_device("sdé"));
    assert!(is_real_device("nvmeé0n1"));
    assert!(!is_real_device("loopé"));
    let nets =
        parse_net_dev("  ёth0: 1 2 3 4 5 6 7 8 9 10 11 12\n  线路: 1 2 3 4 5 6 7 8 9 10 11 12\n");
    assert_eq!(
        nets.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        vec!["ёth0", "线路"]
    );
}

#[test]
fn a_device_name_is_never_a_path_into_the_sysfs() {
    let sys = tempfile::tempdir().unwrap();
    write(sys.path(), "block/sda/device/ioerr_cnt", "0x1\n");
    assert_eq!(read_io_errors(&sys.path().join("block"), "sda"), Some(1));
    for name in ["", ".", "..", "../sda", "sda/../sda", "/etc"] {
        assert_eq!(
            read_io_errors(&sys.path().join("block"), name),
            None,
            "{name:?}"
        );
    }
    // a value that is not hex
    write(sys.path(), "block/sdb/device/ioerr_cnt", "zz\n");
    assert_eq!(read_io_errors(&sys.path().join("block"), "sdb"), None);
    // the count is HEXADECIMAL: `0x1f` is 31 and `0xA` is 10 (a digit-only value reads the same in
    // either base, which is why the fixtures above could not tell them apart: plant P36 of S1b)
    for (text, want) in [
        ("0x1f", Some(31)),
        ("0xA", Some(10)),
        ("0x10", Some(16)),
        ("0x0", Some(0)),
        ("0xffffffff", Some(0xffff_ffff)),
        ("0x10000000000000000", None),
    ] {
        write(
            sys.path(),
            "block/sdc/device/ioerr_cnt",
            &format!("{text}\n"),
        );
        assert_eq!(
            read_io_errors(&sys.path().join("block"), "sdc"),
            want,
            "{text}"
        );
    }
}

#[test]
fn a_hwmon_tree_with_odd_files_is_read_without_a_panic() {
    let sys = tempfile::tempdir().unwrap();
    write(
        sys.path(),
        "hwmon/hwmon0/temp1_input",
        "999999999999999999999999\n",
    );
    write(sys.path(), "hwmon/hwmon0/temp2_input", "nan\n");
    write(sys.path(), "hwmon/hwmon0/fan1_input", "-5\n");
    write(sys.path(), "hwmon/hwmon0/temp3_input", "1e9\n");
    write(sys.path(), "hwmon/hwmonX/temp1_input", "20000\n");
    write(sys.path(), "hwmon/notahwmon/temp1_input", "20000\n");
    let (temps, fans) = read_hwmon(sys.path());
    assert_eq!(
        temps
            .iter()
            .map(|t| (t.chip.as_str(), t.celsius))
            .collect::<Vec<_>>(),
        vec![("hwmonX", 20.0)]
    );
    assert!(fans.is_empty());
    let supplies_root = tempfile::tempdir().unwrap();
    write(supplies_root.path(), "power_supply/BAT0/type", "Battery\n");
    write(supplies_root.path(), "power_supply/BAT0/capacity", "250\n");
    write(supplies_root.path(), "power_supply/BAT0/online", "maybe\n");
    let s = read_power_supplies(supplies_root.path());
    assert_eq!((s[0].capacity_pct, s[0].online), (None, None));
}
