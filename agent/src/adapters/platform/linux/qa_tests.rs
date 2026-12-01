//! QA of VEZHA-208 S1b, written by the reviewer and not by the author: a second fuzz of the Linux
//! parsers with a generator of its own (template of a real file, then damage at the level of the
//! token and of the line, with a pool of hostile tokens that includes the digits of other scripts,
//! `0x` forms, a sign, `_`, `1e999`, `nan`; CRLF; a 1 MB line), a fuzz of the FILES (non-UTF-8, a
//! directory where a file is expected, empty, a hwmon tree with symlink loops and giant labels) and
//! the probes of the cost of a huge file (run by hand, they print).
//!
//! What every case asserts: no panic (debug build: no arithmetic overflow either), every float that
//! comes out is finite, pressure and percentages are in range, load and uptime are not negative, and a
//! per-core counter of a parser that is meant to be bounded is bounded.

use std::io::Cursor;
use std::path::PathBuf;

use super::diskstat::parse_disk_detail;
use super::network::{
    count_tcp_states, parse_net_dev, parse_snmp, parse_sockstat, MAX_SOCKET_PROTOCOLS,
};
use super::sensors::{parse_pressure, read_hwmon, read_power_supplies};
use super::system::{
    parse_file_nr, parse_loadavg, parse_meminfo, parse_single_u64, parse_system_counters,
    parse_uptime, parse_vmstat,
};
use super::{is_real_device, parse_cpu_times, parse_disk_counters, ProcfsCounters};
use crate::adapters::platform::KernelCounters;
use crate::ports::platform::TcpStates;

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
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

const HOSTILE_TOKENS: [&str; 30] = [
    "",
    "0",
    "-1",
    "+1",
    "18446744073709551615",
    "18446744073709551616",
    "99999999999999999999999999999999",
    "1e999",
    "-1e999",
    "nan",
    "NaN",
    "inf",
    "-inf",
    "0x10",
    "1.5",
    ".",
    "-",
    "٣٣",
    "１２",
    "\u{0}",
    "é€",
    "1_000",
    "0000000000000000000005",
    "\u{3000}",
    "4294967296",
    "2147483648",
    "9223372036854775808",
    "1e308",
    "0.0000000000000000000001",
    "∞",
];

const STAT: &str = "cpu  10132153 290696 3084719 46828483 16683 0 25195 0 0 0\ncpu0 1393280 32966 572056 13343292 6130 0 17875 0 5 6\ncpu1 1393280 32966 572056 13343292 6130 0 17875 0 0 0\nintr 3283409 0 12 0 0\nctxt 1990473\nbtime 1694000000\nprocesses 26442\nprocs_running 2\nprocs_blocked 1\nsoftirq 8000 1 2 3\n";
const MEMINFO: &str = "MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    8192000 kB\nBuffers:          102400 kB\nCached:          4096000 kB\nSwapCached:            0 kB\nSwapTotal:       2097152 kB\nSwapFree:        1048576 kB\nDirty:               512 kB\nWriteback:             0 kB\nAnonPages:       3000000 kB\nMapped:           400000 kB\nShmem:            200000 kB\nSlab:             300000 kB\nSReclaimable:     200000 kB\nSUnreclaim:       100000 kB\nCommitted_AS:    9000000 kB\nHugePages_Total:       8\nHugePages_Free:        6\nHugepagesize:       2048 kB\n";
const VMSTAT: &str = "nr_free_pages 512000\npgpgin 1000\npgpgout 2000\npswpin 10\npswpout 20\npgfault 300000\npgmajfault 400\noom_kill 1\n";
const NETDEV: &str = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 1234567    1000    0    0    0     0          0         0  1234567    1000    0    0    0     0       0          0\n  eth0: 98765432  80000    3    7    0     0          0       100  1234567890  70000    1    2    0     0       0          0\neth1:1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n";
const DISKSTATS: &str = "   8       0 sda 100 1 2000 300 200 2 4000 600 0 500 900 0 0 0 0 0 0\n   8       1 sda1 10 0 20 3 20 0 40 6 0 5 9 0 0 0 0 0 0\n 259       0 nvme0n1 5 0 8 1 6 0 8 1 0 3 4\n   7       0 loop0 0 0 0 0 0 0 0 0 0 0 0\n";
const SNMP: &str = "Ip: Forwarding DefaultTTL InReceives InDiscards OutDiscards\nIp: 1 64 100 5 6\nTcp: RtoAlgorithm ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts\nTcp: 1 10 20 3 4 5 600 700 8 9 10\nUdp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\nUdp: 50 1 2 60 3 4\n";
const SOCKSTAT: &str = "sockets: used 1088\nTCP: inuse 28 orphan 0 tw 3 alloc 31 mem 5\nUDP: inuse 5 mem 7\nUDPLITE: inuse 0\nRAW: inuse 0\nFRAG: inuse 0 memory 0\n";
const SOCKSTAT6: &str =
    "TCP6: inuse 12\nUDP6: inuse 2\nUDPLITE6: inuse 0\nRAW6: inuse 0\nFRAG6: inuse 0 memory 0\n";
const PRESSURE: &str = "some avg10=0.00 avg60=1.50 avg300=2.25 total=12345\nfull avg10=0.00 avg60=0.10 avg300=0.20 total=99\n";
const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n   1: 0100007F:1F90 0100007F:D2A0 01 00000000:00000000 00:00000000 00000000     0        0 12346 1 0000000000000000 100 0 0 10 0\n";
const SMALL: [&str; 5] = [
    "0.52 0.58 0.59 3/602 12345\n",
    "350735.47 234388.90\n",
    "1234\n",
    "1234 0 9223372036854775807\n",
    "1024 4 200\n",
];

/// Damage `text`: tokens replaced by hostile ones, lines deleted, duplicated, swapped; a random cut;
/// CRLF; one very long line; a byte flipped. One to five of them.
fn damage(r: &mut Rng, text: &str) -> Vec<u8> {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    for _ in 0..1 + r.below(5) {
        match r.below(9) {
            0 | 1 | 2 => {
                if !lines.is_empty() {
                    let i = r.below(lines.len());
                    let mut toks: Vec<String> =
                        lines[i].split_whitespace().map(str::to_string).collect();
                    if !toks.is_empty() {
                        let t = r.below(toks.len());
                        toks[t] = HOSTILE_TOKENS[r.below(HOSTILE_TOKENS.len())].to_string();
                    }
                    lines[i] = toks.join(" ");
                }
            }
            3 => {
                if !lines.is_empty() {
                    lines.remove(r.below(lines.len()));
                }
            }
            4 => {
                if !lines.is_empty() {
                    let l = lines[r.below(lines.len())].clone();
                    lines.insert(r.below(lines.len() + 1), l);
                }
            }
            5 => {
                if lines.len() > 1 {
                    let (a, b) = (r.below(lines.len()), r.below(lines.len()));
                    lines.swap(a, b);
                }
            }
            6 => {
                // a very long line, a megabyte now and then
                let len = if r.below(25) == 0 { 1 << 20 } else { 4096 };
                lines.push("x".repeat(len))
            }
            7 => {
                for l in &mut lines {
                    l.push('\r');
                }
            }
            _ => {
                if !lines.is_empty() {
                    let i = r.below(lines.len());
                    let l = &mut lines[i];
                    let cut = r.below(l.len() + 1);
                    // a cut at a byte, not a character
                    let bytes = l.as_bytes()[..cut].to_vec();
                    *l = String::from_utf8_lossy(&bytes).into_owned();
                }
            }
        }
    }
    let mut out = lines.join("\n").into_bytes();
    if r.below(3) == 0 && !out.is_empty() {
        let at = r.below(out.len());
        out[at] ^= 1 << r.below(8);
    }
    if r.below(4) == 0 {
        let at = r.below(out.len() + 1);
        out.truncate(at);
    }
    out
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn run_all_parsers(r: &mut Rng) -> usize {
    let mut calls = 0;
    // the stat file, both readers
    let stat = lossy(&damage(r, STAT));
    for c in parse_cpu_times(&stat) {
        let _ = c;
    }
    if let Some(s) = parse_system_counters(&stat) {
        let _ = s;
    }
    let mem = lossy(&damage(r, MEMINFO));
    let _ = parse_meminfo(&mem);
    let vm = lossy(&damage(r, VMSTAT));
    if let Some(v) = parse_vmstat(&vm, 4) {
        assert!(v.page_size_kib == 4);
    }
    let nd = lossy(&damage(r, NETDEV));
    let _ = parse_net_dev(&nd);
    let ds = lossy(&damage(r, DISKSTATS));
    let _ = parse_disk_detail(&ds, is_real_device);
    let _ = parse_disk_counters(&ds);
    let snmp = lossy(&damage(r, SNMP));
    let _ = parse_snmp(&snmp);
    let s4 = lossy(&damage(r, SOCKSTAT));
    let s6 = lossy(&damage(r, SOCKSTAT6));
    if let Some(s) = parse_sockstat(&s4, &s6, u64::MAX) {
        assert!(s.in_use.len() <= MAX_SOCKET_PROTOCOLS);
    }
    let psi = lossy(&damage(r, PRESSURE));
    if let Some(p) = parse_pressure("cpu", &psi) {
        let mut lines = vec![p.some];
        lines.extend(p.full);
        for l in lines {
            for v in [l.avg10, l.avg60, l.avg300] {
                assert!(v.is_finite() && (0.0..=100.0).contains(&v), "psi {v}");
            }
        }
    }
    let tcp = damage(r, TCP);
    let mut states = TcpStates::default();
    count_tcp_states(Cursor::new(&tcp), &mut states, 1_000_000);
    for text in SMALL {
        let t = lossy(&damage(r, text));
        if let Some(l) = parse_loadavg(&t) {
            for v in [l.one, l.five, l.fifteen] {
                assert!(v.is_finite() && v >= 0.0, "load {v}");
            }
        }
        if let Some(u) = parse_uptime(&t) {
            assert!(u.up_seconds.is_finite() && u.up_seconds >= 0.0);
            assert!(u.idle_seconds.is_finite() && u.idle_seconds >= 0.0);
        }
        let _ = parse_single_u64(&t);
        let _ = parse_file_nr(&t);
        calls += 4;
    }
    calls + 12
}

#[test]
fn qa_parser_fuzz_with_a_second_generator() {
    let iters: u64 = std::env::var("QA_PARSER_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600);
    let mut calls = 0;
    for seed in 0..iters {
        let mut r = Rng::new(seed + 7_000_000);
        calls += run_all_parsers(&mut r);
    }
    println!("QA-PARSER-FUZZ {iters} cases, {calls} parser calls");
}

#[test]
#[ignore = "a long fuzz: run by hand"]
fn qa_parser_fuzz_long() {
    let iters: u64 = std::env::var("QA_PARSER_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000);
    let mut calls = 0;
    for seed in 0..iters {
        let mut r = Rng::new(seed + 9_000_000);
        calls += run_all_parsers(&mut r);
    }
    println!("QA-PARSER-FUZZ long: {iters} cases, {calls} parser calls");
}

/// Every token position of every fixture replaced, one at a time, by every hostile token.
#[test]
fn qa_every_token_of_every_fixture_replaced_by_every_hostile_token() {
    let fixtures: [(&str, &str); 9] = [
        ("stat", STAT),
        ("meminfo", MEMINFO),
        ("vmstat", VMSTAT),
        ("netdev", NETDEV),
        ("diskstats", DISKSTATS),
        ("snmp", SNMP),
        ("sockstat", SOCKSTAT),
        ("pressure", PRESSURE),
        ("tcp", TCP),
    ];
    let mut cases = 0;
    for (which, text) in fixtures {
        let toks: Vec<(usize, usize, String)> = text
            .lines()
            .enumerate()
            .flat_map(|(i, l)| {
                l.split_whitespace()
                    .enumerate()
                    .map(move |(j, t)| (i, j, t.to_string()))
            })
            .collect();
        for (li, ti, _) in &toks {
            for hostile in HOSTILE_TOKENS {
                let mut out = Vec::new();
                for (i, l) in text.lines().enumerate() {
                    if i == *li {
                        let mut t: Vec<&str> = l.split_whitespace().collect();
                        t[*ti] = hostile;
                        out.push(t.join(" "));
                    } else {
                        out.push(l.to_string());
                    }
                }
                let t = out.join("\n");
                match which {
                    "stat" => {
                        let _ = parse_cpu_times(&t);
                        let _ = parse_system_counters(&t);
                    }
                    "meminfo" => {
                        let _ = parse_meminfo(&t);
                    }
                    "vmstat" => {
                        let _ = parse_vmstat(&t, 4);
                    }
                    "netdev" => {
                        let _ = parse_net_dev(&t);
                    }
                    "diskstats" => {
                        let _ = parse_disk_detail(&t, is_real_device);
                        let _ = parse_disk_counters(&t);
                    }
                    "snmp" => {
                        let _ = parse_snmp(&t);
                    }
                    "sockstat" => {
                        let _ = parse_sockstat(&t, &t, 4);
                    }
                    "pressure" => {
                        if let Some(p) = parse_pressure("io", &t) {
                            assert!(p.some.avg10.is_finite());
                        }
                    }
                    _ => {
                        let mut s = TcpStates::default();
                        count_tcp_states(Cursor::new(t.as_bytes()), &mut s, 1000);
                    }
                }
                cases += 1;
            }
        }
    }
    println!("QA-TOKENS {cases} single-token replacements");
}

// ── files ──

struct Dir(PathBuf);
impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("qa-s1b-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn put(root: &std::path::Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

const PROC_FILES: [(&str, &str); 14] = [
    ("stat", STAT),
    ("meminfo", MEMINFO),
    ("vmstat", VMSTAT),
    ("net/dev", NETDEV),
    ("diskstats", DISKSTATS),
    ("net/snmp", SNMP),
    ("net/sockstat", SOCKSTAT),
    ("net/sockstat6", SOCKSTAT6),
    ("net/tcp", TCP),
    ("net/tcp6", TCP),
    ("pressure/cpu", PRESSURE),
    ("pressure/memory", PRESSURE),
    ("pressure/io", PRESSURE),
    ("loadavg", SMALL[0]),
];

fn call_everything(c: &ProcfsCounters) {
    let _ = c.load_average();
    let _ = c.uptime();
    let _ = c.memory_detail();
    let _ = c.system_counters();
    let _ = c.vm_counters();
    let _ = c.disk_detail();
    let _ = c.net_counters();
    let _ = c.net_links();
    let _ = c.tcp_states();
    let _ = c.socket_stats();
    let _ = c.snmp_counters();
    let _ = c.pressure();
    let _ = c.entropy_bits();
    let _ = c.file_handles();
    let _ = c.sensors();
    let _ = c.fans();
    let _ = c.power_supplies();
    for mount in [
        "",
        "/",
        "/nonexistent",
        "/proc",
        "/etc/hostname",
        "a\0b",
        "\u{1F600}",
    ] {
        let _ = c.inode_usage(mount);
    }
    let _ = c.cpu_times();
    let _ = c.disk_counters();
}

/// A procfs of bytes that are not text, of a directory where a file belongs, of empty files, and a
/// tree that has none of it.
#[test]
fn qa_the_adapter_survives_files_that_are_not_what_the_kernel_writes() {
    let proc_dir = Dir::new("proc");
    let sys_dir = Dir::new("sys");
    let c = ProcfsCounters::with_roots(&proc_dir.0, &sys_dir.0);
    call_everything(&c); // nothing there

    for seed in 0..300u64 {
        let mut r = Rng::new(seed);
        for (rel, text) in PROC_FILES {
            let mut bytes = damage(&mut r, text);
            match r.below(6) {
                0 => bytes.clear(),
                1 => bytes = (0..r.below(200)).map(|_| r.next() as u8).collect(),
                2 => bytes.extend_from_slice(&[0xff, 0xfe, 0x00, 0xc0, 0x80]),
                _ => {}
            }
            put(&proc_dir.0, rel, &bytes);
        }
        put(&proc_dir.0, "uptime", b"\xff\xfe 12.5\n");
        put(&proc_dir.0, "sys/kernel/random/entropy_avail", b"\x00\x00");
        put(&proc_dir.0, "sys/fs/file-nr", b"1\t0\n");
        call_everything(&c);
    }
    // a directory where each file belongs
    let d2 = Dir::new("proc-dirs");
    for (rel, _) in PROC_FILES {
        std::fs::create_dir_all(d2.0.join(rel)).unwrap();
    }
    std::fs::create_dir_all(d2.0.join("uptime")).unwrap();
    let c2 = ProcfsCounters::with_roots(&d2.0, &sys_dir.0);
    call_everything(&c2);
    assert!(c2.load_average().is_none() && c2.memory_detail().is_none());
    // NOTE (not asserted): `tcp_states` opens a DIRECTORY (open succeeds on Linux), the read fails, and
    // the answer is `Some` with 11 zeros: a table that cannot be read is reported as no connections.
    // Pinned here as what it does today, so that a change of it is seen.
    let zeros = c2.tcp_states();
    assert!(zeros.is_none() || zeros == Some(TcpStates::default()));
}

/// Two chips of one name must come out as two series: a dual-socket board has two `coretemp` (labels
/// `Core 0` on both), two NVMe drives are two `nvme` with a `Composite` each (S1b QA, F-2).
#[cfg(unix)]
#[test]
fn qa_chips_of_one_name_are_told_apart_by_their_device() {
    use std::os::unix::fs::symlink;
    let sys = Dir::new("hwmon-dup");
    let class = sys.0.join("class");
    let hw = class.join("hwmon");
    let devices = sys.0.join("devices");
    for (i, (name, dev)) in [
        ("nvme", "0000:01:00.0"),
        ("nvme", "0000:02:00.0"),
        ("coretemp", "coretemp.0"),
        ("coretemp", "coretemp.1"),
        ("acpitz", "LNXTHERM:00"),
    ]
    .iter()
    .enumerate()
    {
        let d = hw.join(format!("hwmon{i}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::create_dir_all(devices.join(dev)).unwrap();
        symlink(format!("../../../devices/{dev}"), d.join("device")).unwrap();
        std::fs::write(d.join("name"), format!("{name}\n")).unwrap();
        std::fs::write(d.join("temp1_input"), format!("{}000\n", 40 + i)).unwrap();
        std::fs::write(
            d.join("temp1_label"),
            if *name == "nvme" {
                "Composite\n"
            } else {
                "Core 0\n"
            },
        )
        .unwrap();
    }
    let (temps, _) = read_hwmon(&class);
    let ids: Vec<(String, String)> = temps
        .iter()
        .map(|t| (t.chip.clone(), t.label.clone()))
        .collect();
    let unique: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len(), "the same series twice: {ids:?}");
    assert_eq!(ids.len(), 5);
    let chips: Vec<&str> = ids.iter().map(|(c, _)| c.as_str()).collect();
    assert!(
        chips.contains(&"acpitz"),
        "a chip with a name of its own keeps it: {chips:?}"
    );
    assert!(chips.contains(&"nvme-0000:01:00.0") && chips.contains(&"nvme-0000:02:00.0"));
    assert!(chips.contains(&"coretemp-coretemp.0") && chips.contains(&"coretemp-coretemp.1"));

    // no `device` link at all: the directory tells them apart
    let sys2 = Dir::new("hwmon-dup2");
    let class2 = sys2.0.join("class");
    for i in 0..2 {
        let d = class2.join("hwmon").join(format!("hwmon{i}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("name"), "nvme\n").unwrap();
        std::fs::write(d.join("temp1_input"), "40000\n").unwrap();
        std::fs::write(d.join("temp1_label"), "Composite\n").unwrap();
    }
    let (temps2, _) = read_hwmon(&class2);
    let c2: Vec<&str> = temps2.iter().map(|t| t.chip.as_str()).collect();
    assert_eq!(c2, vec!["nvme-hwmon0", "nvme-hwmon1"]);
}

#[cfg(unix)]
#[test]
fn qa_a_hwmon_tree_with_loops_directories_and_giant_labels_is_read_without_a_panic() {
    use std::os::unix::fs::symlink;
    let sys = Dir::new("hwmon");
    let hw = sys.0.join("class/hwmon");
    for i in 0..30 {
        let d = hw.join(format!("hwmon{i}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("name"),
            if i % 3 == 0 {
                "\u{0}\u{ff}".as_bytes()
            } else {
                b"coretemp\n"
            },
        )
        .unwrap();
        for t in 1..40 {
            std::fs::write(
                d.join(format!("temp{t}_input")),
                format!("{}\n", t * 1000 + i),
            )
            .unwrap();
            let label: Vec<u8> = match t % 4 {
                0 => vec![b'L'; 2_000_000],
                1 => vec![0xff, 0xfe, b'a'],
                2 => Vec::new(),
                _ => b"Core 0\n".to_vec(),
            };
            std::fs::write(d.join(format!("temp{t}_label")), label).unwrap();
        }
        // a directory named like an input, a symlink to itself, a number that is not one
        std::fs::create_dir_all(d.join("temp99_input")).unwrap();
        let _ = symlink(d.join("loop_input"), d.join("loop_input"));
        let _ = symlink(&d, d.join("temp98_input"));
        std::fs::write(d.join("fan1_input"), "-5\n").unwrap();
        std::fs::write(d.join("fan2_input"), "1e999\n").unwrap();
        std::fs::write(d.join("temp97_input"), "nan\n").unwrap();
        std::fs::write(d.join("temp96_input"), "99999999999999999999999999\n").unwrap();
    }
    let ps = sys.0.join("class/power_supply");
    for i in 0..20 {
        let d = ps.join(format!("BAT{i}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("type"), "Battery\n").unwrap();
        std::fs::write(d.join("capacity"), ["101", "-1", "nan", "50", "5e1"][i % 5]).unwrap();
        std::fs::write(d.join("online"), ["2", "0", "1", "", "yes"][i % 5]).unwrap();
    }
    let (temps, fans) = read_hwmon(&sys.0.join("class"));
    for t in &temps {
        assert!(t.celsius.is_finite() && (-100.0..=300.0).contains(&t.celsius));
    }
    for f in &fans {
        assert!(f.rpm.is_finite() && f.rpm >= 0.0);
    }
    let supplies = read_power_supplies(&sys.0.join("class"));
    for s in &supplies {
        if let Some(c) = s.capacity_pct {
            assert!((0.0..=100.0).contains(&c));
        }
    }
    println!(
        "QA-HWMON temps {} fans {} supplies {} (30 chips of 39 sensors, labels up to 2 MB)",
        temps.len(),
        fans.len(),
        supplies.len()
    );
}

// ── the plants of the QA that the delivered tests did not see ──

/// Q39: every field of `/proc/meminfo` has a value of its own, so a key read into another one shows.
#[test]
fn qa_each_meminfo_key_lands_in_its_own_field() {
    let keys = [
        "MemTotal",
        "MemFree",
        "MemAvailable",
        "Buffers",
        "Cached",
        "SwapTotal",
        "SwapFree",
        "Dirty",
        "Writeback",
        "AnonPages",
        "Mapped",
        "Shmem",
        "Slab",
        "SReclaimable",
        "SUnreclaim",
        "Committed_AS",
    ];
    let mut text = String::new();
    for (i, k) in keys.iter().enumerate() {
        text.push_str(&format!("{k}:  {} kB\n", (i + 1) * 100));
    }
    text.push_str("HugePages_Total:  7\nHugePages_Free:  5\nHugepagesize:  2048 kB\n");
    let m = parse_meminfo(&text).unwrap();
    let kb = |i: usize| Some((i as u64) * 100 * 1024);
    assert_eq!(m.mem_total, kb(1));
    assert_eq!(m.mem_free, kb(2));
    assert_eq!(m.mem_available, kb(3));
    assert_eq!(m.buffers, kb(4));
    assert_eq!(m.cached, kb(5));
    assert_eq!(m.swap_total, kb(6));
    assert_eq!(m.swap_free, kb(7));
    assert_eq!(m.dirty, kb(8));
    assert_eq!(m.writeback, kb(9));
    assert_eq!(m.anon_pages, kb(10));
    assert_eq!(m.mapped, kb(11));
    assert_eq!(m.shmem, kb(12));
    assert_eq!(m.slab, kb(13));
    assert_eq!(m.sreclaimable, kb(14));
    assert_eq!(m.sunreclaimable, kb(15));
    assert_eq!(m.committed_as, kb(16));
    assert_eq!(m.hugepages_total, Some(7));
    assert_eq!(m.hugepages_free, Some(5));
    assert_eq!(m.hugepage_size, Some(2048 * 1024));
}

/// Q42: every state code from 1 to 11 lands in its own slot, and 0, 12 and `FF` in none.
#[test]
fn qa_every_tcp_state_code_lands_in_its_own_slot() {
    let mut text = String::from("  sl  local_address rem_address   st\n");
    for code in 1..=11u32 {
        for _ in 0..code {
            text.push_str(&format!("   0: 00000000:0000 00000000:0000 {code:02X} 0\n"));
        }
    }
    for code in ["00", "0C", "FF", "1"] {
        text.push_str(&format!("   0: 00000000:0000 00000000:0000 {code} 0\n"));
    }
    let mut s = TcpStates::default();
    count_tcp_states(Cursor::new(text.as_bytes()), &mut s, 1_000_000);
    // the code 1 written as `1` is a socket too (state 1); the others are none
    assert_eq!(s.counts, [2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
}

/// Q45 and Q46: the bounds are what they are documented to be, and they are applied.
#[test]
fn qa_the_tcp_line_limit_and_the_socket_protocol_cap_are_applied() {
    use super::network::{MAX_SOCKET_PROTOCOLS, TCP_LINE_LIMIT};
    assert_eq!(TCP_LINE_LIMIT, 1_000_000);
    assert_eq!(MAX_SOCKET_PROTOCOLS, 16);
    let proc_dir = Dir::new("limit");
    std::fs::create_dir_all(proc_dir.0.join("net")).unwrap();
    let line = "0: 00000000:0000 00000000:0000 0A\n";
    let mut text = String::with_capacity((TCP_LINE_LIMIT + 100) * line.len());
    for _ in 0..TCP_LINE_LIMIT + 100 {
        text.push_str(line);
    }
    std::fs::write(proc_dir.0.join("net/tcp"), text).unwrap();
    let c = ProcfsCounters::with_roots(&proc_dir.0, "/nonexistent-sys");
    let states = c.tcp_states().unwrap();
    assert_eq!(states.counts.iter().sum::<u64>(), TCP_LINE_LIMIT as u64);

    let many: String = (0..40).map(|i| format!("P{i}: inuse {i}\n")).collect();
    let s = parse_sockstat(&many, "", 4).unwrap();
    assert_eq!(s.in_use.len(), MAX_SOCKET_PROTOCOLS);
}

/// Q49 and Q53: a fan that has stopped (0 rpm) is a reading; a link speed of 0 is no speed.
#[test]
fn qa_a_stopped_fan_is_a_reading_and_a_speed_of_zero_is_none() {
    let sys = Dir::new("fan0");
    let hw = sys.0.join("class/hwmon/hwmon0");
    std::fs::create_dir_all(&hw).unwrap();
    std::fs::write(hw.join("name"), "fan\n").unwrap();
    std::fs::write(hw.join("fan1_input"), "0\n").unwrap();
    let (_, fans) = read_hwmon(&sys.0.join("class"));
    assert_eq!(fans.len(), 1);
    assert_eq!(fans[0].rpm, 0.0);

    let net = sys.0.join("class/net");
    for (name, speed) in [("e0", "0\n"), ("e1", "1000\n"), ("e2", "-1\n")] {
        std::fs::create_dir_all(net.join(name)).unwrap();
        std::fs::write(net.join(name).join("speed"), speed).unwrap();
    }
    let speeds: Vec<Option<u64>> = ["e0", "e1", "e2"]
        .iter()
        .map(|n| super::network::read_link(&net, n).speed_mbit)
        .collect();
    assert_eq!(speeds, vec![None, Some(1000), None]);
}

/// Q52: a device named `..` is not joined to the sysfs root (it would read `<sys>/device/ioerr_cnt`).
#[test]
fn qa_a_device_called_dot_dot_reads_no_error_count_from_the_parent() {
    let sys = Dir::new("ioerr");
    std::fs::create_dir_all(sys.0.join("block")).unwrap();
    std::fs::create_dir_all(sys.0.join("device")).unwrap();
    std::fs::write(sys.0.join("device/ioerr_cnt"), "0x7\n").unwrap();
    assert_eq!(
        super::diskstat::read_io_errors(&sys.0.join("block"), ".."),
        None
    );
}

// ── cost of a huge file: probes, run by hand ──

fn status_kb(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn big_tcp(path: &std::path::Path, lines: usize) {
    use std::io::Write;
    let f = std::fs::File::create(path).unwrap();
    let mut w = std::io::BufWriter::new(f);
    writeln!(w, "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode").unwrap();
    for i in 0..lines {
        let st = [1, 6, 10, 8][i % 4];
        writeln!(w, "{i:>4}: 0100007F:1F90 0100007F:D2A0 {st:02X} 00000000:00000000 00:00000000 00000000     0        0 {i} 1 0000000000000000 100 0 0 10 0").unwrap();
    }
}

/// `QA_BIG_LINES` lines (default 700 000 = about 100 MB) of tcp: time and memory of one reading, and the
/// bound of 1 000 000 lines on a table of two million.
#[test]
#[ignore = "a probe: writes a file of 100 MB and more, run by hand"]
fn qa_probe_a_huge_proc_net_tcp() {
    let lines: usize = std::env::var("QA_BIG_LINES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(700_000);
    let proc_dir = Dir::new("bigtcp");
    std::fs::create_dir_all(proc_dir.0.join("net")).unwrap();
    big_tcp(&proc_dir.0.join("net/tcp"), lines);
    let size = std::fs::metadata(proc_dir.0.join("net/tcp")).unwrap().len();
    let c = ProcfsCounters::with_roots(&proc_dir.0, "/nonexistent-sys");
    let hwm0 = status_kb("VmHWM:");
    let cpu0 = cpu_ticks();
    let t0 = std::time::Instant::now();
    let states = c.tcp_states().unwrap();
    let wall = t0.elapsed();
    let cpu = cpu_ticks() - cpu0;
    let total: u64 = states.counts.iter().sum();
    println!(
        "QA-BIGTCP file {} MB, {lines} lines: counted {total} sockets, wall {:.3} s, cpu {:.2} s, VmHWM {} kB -> {} kB",
        size / 1_000_000,
        wall.as_secs_f64(),
        cpu as f64 / 100.0,
        hwm0,
        status_kb("VmHWM:")
    );
    assert!(total as usize <= 1_000_000 + 1);
}

fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after = stat.rsplit(')').next().unwrap_or("");
    let f: Vec<&str> = after.split_whitespace().collect();
    f.get(11).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
        + f.get(12).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
}

/// One line of 100 MB with no newline: `read_until` has no bound on a line.
#[test]
#[ignore = "a probe: writes a file of 100 MB, run by hand"]
fn qa_probe_one_huge_line_in_proc_net_tcp() {
    let proc_dir = Dir::new("bigline");
    std::fs::create_dir_all(proc_dir.0.join("net")).unwrap();
    std::fs::write(proc_dir.0.join("net/tcp"), vec![b'7'; 100_000_000]).unwrap();
    let c = ProcfsCounters::with_roots(&proc_dir.0, "/nonexistent-sys");
    let hwm0 = status_kb("VmHWM:");
    let t0 = std::time::Instant::now();
    let _ = c.tcp_states();
    println!(
        "QA-BIGLINE 100 MB line: wall {:.3} s, VmHWM {} kB -> {} kB",
        t0.elapsed().as_secs_f64(),
        hwm0,
        status_kb("VmHWM:")
    );
}

/// A 100 MB `meminfo`, `net/dev` of 200 000 interfaces and a `diskstats` of 200 000 devices (a procfs
/// does not do this; a bind mount or a bug does): `read_lossy` reads the whole file.
#[test]
#[ignore = "a probe: writes files of 100 MB, run by hand"]
fn qa_probe_huge_text_files() {
    let proc_dir = Dir::new("bigtext");
    std::fs::create_dir_all(proc_dir.0.join("net")).unwrap();
    let mut mem = String::new();
    while mem.len() < 100_000_000 {
        mem.push_str(MEMINFO);
    }
    std::fs::write(proc_dir.0.join("meminfo"), &mem).unwrap();
    let mut nd = String::from(NETDEV);
    for i in 0..200_000 {
        nd.push_str(&format!(
            "veth{i}: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n"
        ));
    }
    std::fs::write(proc_dir.0.join("net/dev"), &nd).unwrap();
    let mut ds = String::new();
    for i in 0..200_000 {
        ds.push_str(&format!(
            "   8 0 sd{i} 100 1 2000 300 200 2 4000 600 0 500 900\n"
        ));
    }
    std::fs::write(proc_dir.0.join("diskstats"), &ds).unwrap();
    let c = ProcfsCounters::with_roots(&proc_dir.0, "/nonexistent-sys");
    for (what, f) in [
        (
            "meminfo 100 MB",
            Box::new(|| {
                let _ = c.memory_detail();
            }) as Box<dyn Fn()>,
        ),
        (
            "net/dev 200k interfaces",
            Box::new(|| {
                let _ = c.net_counters();
            }),
        ),
        (
            "diskstats 200k devices",
            Box::new(|| {
                let _ = c.disk_detail();
            }),
        ),
    ] {
        let hwm0 = status_kb("VmHWM:");
        let t0 = std::time::Instant::now();
        f();
        println!(
            "QA-BIGTEXT {what}: wall {:.3} s, VmHWM {} kB -> {} kB",
            t0.elapsed().as_secs_f64(),
            hwm0,
            status_kb("VmHWM:")
        );
    }
}
