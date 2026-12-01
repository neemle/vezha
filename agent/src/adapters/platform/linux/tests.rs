//! The Linux counters (VEZHA-208 S1): fixtures of `/proc/stat` and `/proc/diskstats`, and a procfs
//! root in a temporary directory. The expectations are what the old collectors (`metrics/cpu.rs`,
//! `metrics/disk.rs`) computed from the same lines, written out by hand from the column layout of the
//! two files, not by running the parser.

use super::{is_real_device, parse_cpu_times, parse_disk_counters, ProcfsCounters};
use crate::adapters::platform::KernelCounters;

const STAT: &str = "\
cpu  10132153 290696 3084719 46828483 16683 0 25195 0 0 0
cpu0 1393280 32966 572056 13343292 6130 0 17875 0 0 0
cpu1 1335456 77060 623190 13327250 5900 0 4328 0 0 0
cpu9 0 0 0 0 0 0 0 0 0 0
cpuX 1 2 3 4 5 6 7 8
cpu5 1 2 3
cpu6 1 x 3 4 5 6 7
intr 3283409 0 12 0 0
ctxt 1990473
btime 1694000000
cpufreq_policy 1 2 3 4 5 6 7
";

#[test]
fn a_per_core_line_gives_its_counters_and_the_sum_of_all_of_them() {
    let cores = parse_cpu_times(STAT);
    // cpu0, cpu1 and cpu6 only: the aggregate line, an all-zero core, a bad id, a short line and the
    // lines that are not a core are skipped
    assert_eq!(
        cores.iter().map(|c| c.core).collect::<Vec<_>>(),
        vec![0, 1, 6]
    );
    let c0 = &cores[0];
    assert_eq!(
        (c0.user, c0.nice, c0.system, c0.idle, c0.iowait),
        (1393280.0, 32966.0, 572056.0, 13343292.0, 6130.0)
    );
    assert_eq!((c0.irq, c0.softirq, c0.steal), (0.0, 17875.0, 0.0));
    // 1393280 + 32966 + 572056 + 13343292 + 6130 + 0 + 17875 + 0 + 0 + 0
    assert_eq!(c0.total, 15365599.0);
    // the iowait percent the collector reports for it
    assert!((c0.iowait / c0.total * 100.0 - 0.039893).abs() < 1e-5);
    let c1 = &cores[1];
    assert_eq!(c1.iowait, 5900.0);
    assert_eq!(
        c1.total,
        1335456.0 + 77060.0 + 623190.0 + 13327250.0 + 5900.0 + 4328.0
    );
}

/// A number that does not parse is dropped from the line and the ones after it move up one place (the
/// old parser filtered the fields, then indexed them): `cpu6 1 x 3 4 5 6 7` is 1, 3, 4, 5, 6, 7.
#[test]
fn an_unparsable_counter_shifts_the_ones_after_it_as_before() {
    let c6 = parse_cpu_times(STAT)
        .into_iter()
        .find(|c| c.core == 6)
        .unwrap();
    assert_eq!((c6.user, c6.nice, c6.system, c6.idle), (1.0, 3.0, 4.0, 5.0));
    assert_eq!(c6.iowait, 6.0, "the fifth number that parsed");
    assert_eq!((c6.irq, c6.softirq, c6.steal), (7.0, 0.0, 0.0));
    assert_eq!(c6.total, 26.0);
}

#[test]
fn a_core_line_needs_six_fields_five_numbers_and_a_nonzero_total() {
    assert!(parse_cpu_times("cpu0 1 2 3 4").is_empty(), "five fields");
    assert!(
        parse_cpu_times("cpu0 1 2 3 4 a b").is_empty(),
        "four numbers"
    );
    assert!(
        parse_cpu_times("cpu0 0 0 0 0 0 0").is_empty(),
        "no time counted"
    );
    // five numbers with some time counted is enough (the old kernels list five)
    let five = parse_cpu_times("cpu0 0 0 0 0 1");
    assert_eq!((five.len(), five[0].iowait, five[0].total), (1, 1.0, 1.0));
    assert_eq!(parse_cpu_times("cpu12 1 0 0 0 0 0")[0].core, 12);
    assert!(parse_cpu_times("").is_empty());
}

const DISKSTATS: &str = "\
 259       0 nvme0n1 120 5 4000 30 80 3 2400 20 0 50 60 0 0 0 0
 259       1 nvme0n1p1 100 0 3000 20 50 0 1000 10 0 30 40 0 0 0 0
   8       0 sda 1000 20 80000 500 2000 40 160000 900 0 1200 1400
   8       1 sda1 900 10 70000 400 1900 30 150000 800 0 1100 1300
   7       0 loop0 5 0 10 0 0 0 0 0 0 0 0
 253       0 dm-0 300 0 2400 10 400 0 3200 20 0 30 40
   1       0 ram0 0 0 0 0 0 0 0 0 0 0 0
   8      16 sdb 1 2 3
  11       0 sr0 abc 0 xyz 0 0 0 0 0 0 0 0
";

#[test]
fn diskstats_gives_the_whole_disks_in_file_order_with_the_four_counters_the_collector_uses() {
    let disks = parse_disk_counters(DISKSTATS);
    assert_eq!(
        disks.iter().map(|d| d.device.as_str()).collect::<Vec<_>>(),
        vec!["nvme0n1", "sda", "sr0"],
        "partitions, loop, ram and device-mapper entries and the short line are skipped"
    );
    let nvme = &disks[0];
    assert_eq!(
        (
            nvme.reads_completed,
            nvme.sectors_read,
            nvme.writes_completed,
            nvme.sectors_written
        ),
        (120, 4000, 80, 2400)
    );
    let sda = &disks[1];
    assert_eq!(
        (
            sda.reads_completed,
            sda.sectors_read,
            sda.writes_completed,
            sda.sectors_written
        ),
        (1000, 80000, 2000, 160000)
    );
    // a counter that does not parse is 0
    let sr0 = &disks[2];
    assert_eq!(
        (
            sr0.reads_completed,
            sr0.sectors_read,
            sr0.writes_completed,
            sr0.sectors_written
        ),
        (0, 0, 0, 0)
    );
}

#[test]
fn the_device_filter_keeps_whole_disks_and_drops_virtual_ones_and_partitions() {
    for kept in [
        "sda", "sdb", "vda", "xvda", "hda", "nvme0n1", "nvme1n2", "mmcblk0",
    ] {
        assert!(is_real_device(kept), "{kept} is a device");
    }
    for dropped in [
        "loop0",
        "loop12",
        "ram0",
        "dm-0",
        "dm-12",
        "sda1",
        "sdb12",
        "vda1",
        "hda3",
        "nvme0n1p1",
        "nvme0n1p12",
    ] {
        assert!(!is_real_device(dropped), "{dropped} is not a device");
    }
    // quirks of the heuristic, kept as they are: the partition suffix is cut at byte 3
    assert!(is_real_device("xvda1"));
    assert!(is_real_device("mmcblk0p1"));
}

/// The old filter sliced `name[3..]` and panicked on a name of two letters; the adapter does not.
#[test]
fn a_very_short_device_name_is_not_a_panic() {
    for name in ["sd", "hd", "vd", "xv", "s"] {
        assert!(is_real_device(name), "{name}");
    }
    assert_eq!(
        parse_disk_counters("8 0 sd 1 2 3 4 5 6 7 8 9 10 11")
            .iter()
            .map(|d| d.device.as_str())
            .collect::<Vec<_>>(),
        vec!["sd"]
    );
}

#[test]
fn the_counters_are_read_from_the_files_of_the_root_it_is_given() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("stat"), STAT).unwrap();
    std::fs::write(root.path().join("diskstats"), DISKSTATS).unwrap();
    let counters = ProcfsCounters::at(root.path());
    assert_eq!(counters.cpu_times().len(), 3);
    assert_eq!(counters.disk_counters().len(), 3);

    // a root with no such files (a procfs that is not there) answers nothing, not an error
    let empty = tempfile::tempdir().unwrap();
    let none = ProcfsCounters::at(empty.path());
    assert!(none.cpu_times().is_empty());
    assert!(none.disk_counters().is_empty());
}
