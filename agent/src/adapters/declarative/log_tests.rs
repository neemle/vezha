//! The `log_parse` and `file_parse` sources (VEZHA-208 S2): tailing, rotation, bounds, and the
//! patterns under hostile input.

use std::io::Write;
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::file_parse::FileSource;
use super::sources::log_parse::LogSource;
use super::sources::Source;
use super::testkit::*;

fn log_def(metrics: &str) -> String {
    format!("schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 50\n[source]\nkind = \"log_parse\"\n{metrics}")
}

const COUNT_DEF: &str = "[metrics.errors]\nkind = \"counter\"\nexpr = 'ERROR'\n[metrics.by_status]\nkind = \"counter\"\nexpr = 'status=(?P<status>\\d{3})'\nlabels = [\"status\"]\n[metrics.last]\nexpr = 'took (?P<value>\\d+) ms'\n";

struct Log {
    dir: tempfile::TempDir,
    src: LogSource,
    t0: Instant,
    n: u32,
}

impl Log {
    fn new(def_metrics: &str, extra: &str) -> Log {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.log");
        std::fs::write(&path, "").unwrap();
        let binding = format!(
            "file = \"{}\"\n{extra}",
            path.to_string_lossy().replace('\\', "/")
        );
        let src = LogSource::new(&plan(&log_def(def_metrics), &binding)).unwrap();
        Log {
            dir,
            src,
            t0: Instant::now(),
            n: 0,
        }
    }

    fn path(&self) -> std::path::PathBuf {
        self.dir.path().join("app.log")
    }

    fn append(&self, text: &str) {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(self.path())
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    /// One run, `secs` after the previous one in the test's clock.
    fn run(&mut self, secs: u64) -> Vec<(String, String, f64)> {
        self.n += 1;
        let mut em = Emitter::new("lg", "inst", 50);
        let at = self.t0 + Duration::from_secs(secs);
        self.src
            .run(&mut em, at)
            .unwrap_or_else(|e| panic!("run: {}", e.0));
        let mut rows: Vec<_> = em.into_points().iter().map(row).collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        rows
    }
}

#[test]
fn the_first_run_starts_at_the_end_and_later_runs_read_what_was_appended() {
    let mut log = Log::new(COUNT_DEF, "");
    log.append("ERROR old history\nERROR more history\n");
    let rows = log.run(0); // the tail starts here: the two lines above are history
    assert!(rows.is_empty(), "{rows:?}");
    log.append("ERROR one\nfine\nERROR two status=500\nstatus=200\n");
    let rows = log.run(10);
    assert_eq!(value_of(&rows, "app.lg.errors", ""), Some(2.0));
    assert_eq!(value_of(&rows, "app.lg.by_status", "status=500"), Some(1.0));
    assert_eq!(value_of(&rows, "app.lg.by_status", "status=200"), Some(1.0));
    // a counter is the total since the start: it stays and grows
    log.append("ERROR three\n");
    let rows = log.run(20);
    assert_eq!(value_of(&rows, "app.lg.errors", ""), Some(3.0));
    let rows = log.run(30);
    assert_eq!(
        value_of(&rows, "app.lg.errors", ""),
        Some(3.0),
        "no new lines: unchanged"
    );
}

#[test]
fn from_start_reads_the_history() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    std::fs::write(&path, "ERROR a\nERROR b\n").unwrap();
    let binding = format!(
        "file = \"{}\"\nfrom_start = true",
        path.to_string_lossy().replace('\\', "/")
    );
    let src = LogSource::new(&plan(&log_def(COUNT_DEF), &binding)).unwrap();
    let mut em = Emitter::new("lg", "inst", 50);
    src.run(&mut em, Instant::now()).unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(value_of(&rows, "app.lg.errors", ""), Some(2.0));
}

#[test]
fn a_rate_is_the_matches_per_second_of_the_interval_and_a_gauge_the_last_value() {
    let defs = "[metrics.errors_per_s]\nkind = \"rate\"\nexpr = 'ERROR'\n[metrics.last]\nexpr = 'took (?P<value>\\d+) ms'\n";
    let mut log = Log::new(defs, "");
    log.run(0);
    log.append("ERROR\nERROR\nERROR\nERROR\ntook 5 ms\ntook 9 ms\n");
    let rows = log.run(2);
    assert_eq!(value_of(&rows, "app.lg.errors_per_s", ""), Some(2.0));
    assert_eq!(value_of(&rows, "app.lg.last", ""), Some(9.0));
    let rows = log.run(4);
    assert_eq!(
        value_of(&rows, "app.lg.errors_per_s", ""),
        Some(0.0),
        "a quiet interval is a rate of zero"
    );
    assert_eq!(
        value_of(&rows, "app.lg.last", ""),
        Some(9.0),
        "the gauge keeps the last value read"
    );
}

#[test]
fn a_counter_with_a_value_group_sums_the_numbers() {
    let defs = "[metrics.bytes]\nkind = \"counter\"\nexpr = 'sent (?P<value>\\d+)'\n";
    let mut log = Log::new(defs, "");
    log.run(0);
    log.append("sent 100\nsent 250\nsent notanumber\n");
    assert_eq!(value_of(&log.run(1), "app.lg.bytes", ""), Some(350.0));
}

#[test]
fn a_partial_line_waits_for_its_end() {
    let mut log = Log::new(COUNT_DEF, "");
    log.run(0);
    log.append("ERR");
    assert!(log.run(1).is_empty());
    log.append("OR one\n");
    assert_eq!(value_of(&log.run(2), "app.lg.errors", ""), Some(1.0));
}

#[test]
fn rotation_by_rename_reads_the_end_of_the_old_file_then_the_new_one_from_its_start() {
    let mut log = Log::new(COUNT_DEF, "");
    log.run(0);
    log.append("ERROR before rotation\n");
    assert_eq!(value_of(&log.run(1), "app.lg.errors", ""), Some(1.0));
    // lines written after the last run, then the rotation, then lines in the new file
    log.append("ERROR late line of the old file\n");
    std::fs::rename(log.path(), log.dir.path().join("app.log.1")).unwrap();
    std::fs::write(log.path(), "ERROR first of the new file\nERROR second\n").unwrap();
    let rows = log.run(2);
    assert_eq!(
        value_of(&rows, "app.lg.errors", ""),
        Some(4.0),
        "1 + the late one + the two of the new file"
    );
    log.append("ERROR after\n");
    assert_eq!(value_of(&log.run(3), "app.lg.errors", ""), Some(5.0));
}

#[test]
fn truncation_in_place_starts_again_from_the_beginning() {
    let mut log = Log::new(COUNT_DEF, "");
    log.run(0);
    log.append("ERROR a\nERROR b\nERROR c\n");
    assert_eq!(value_of(&log.run(1), "app.lg.errors", ""), Some(3.0));
    std::fs::write(log.path(), "ERROR d\n").unwrap(); // copytruncate: same inode, shorter
    assert_eq!(value_of(&log.run(2), "app.lg.errors", ""), Some(4.0));
}

#[test]
fn a_missing_file_is_a_failed_run_and_a_file_that_appears_is_read_from_its_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("later.log");
    let binding = format!("file = \"{}\"", path.to_string_lossy().replace('\\', "/"));
    let src = LogSource::new(&plan(&log_def(COUNT_DEF), &binding)).unwrap();
    let mut em = Emitter::new("lg", "inst", 50);
    assert_eq!(src.run(&mut em, Instant::now()).unwrap_err().0, "file");
    std::fs::write(&path, "ERROR first line of a new log\n").unwrap();
    let mut em = Emitter::new("lg", "inst", 50);
    src.run(&mut em, Instant::now()).unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert_eq!(value_of(&rows, "app.lg.errors", ""), Some(1.0));
}

#[test]
fn a_directory_is_refused_and_so_is_a_fifo_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let binding = format!(
        "file = \"{}\"",
        dir.path().to_string_lossy().replace('\\', "/")
    );
    let src = LogSource::new(&plan(&log_def(COUNT_DEF), &binding)).unwrap();
    let mut em = Emitter::new("lg", "inst", 50);
    assert_eq!(src.run(&mut em, Instant::now()).unwrap_err().0, "file");

    #[cfg(unix)]
    {
        let fifo = dir.path().join("pipe");
        let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let binding = format!("file = \"{}\"", fifo.to_string_lossy());
        let src = LogSource::new(&plan(&log_def(COUNT_DEF), &binding)).unwrap();
        let started = Instant::now();
        let mut em = Emitter::new("lg", "inst", 50);
        assert_eq!(src.run(&mut em, Instant::now()).unwrap_err().0, "file");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "a FIFO must not hold the worker"
        );
    }
}

#[test]
fn a_line_over_16_kib_is_skipped_whole_and_the_lines_after_it_are_read() {
    let mut log = Log::new(COUNT_DEF, "");
    log.run(0);
    log.append(&format!("ERROR {}\n", "x".repeat(40_000)));
    log.append("ERROR short\n");
    assert_eq!(value_of(&log.run(1), "app.lg.errors", ""), Some(1.0));
    assert_eq!(log.src.long_lines(), 1);
    // a long line arriving in pieces across runs is still one skipped line
    log.append("ERROR ");
    log.append(&"y".repeat(30_000));
    log.run(2);
    log.append(&"z".repeat(30_000));
    log.run(3);
    log.append("\nERROR after\n");
    assert_eq!(value_of(&log.run(4), "app.lg.errors", ""), Some(2.0));
    assert_eq!(log.src.long_lines(), 2);
}

#[test]
fn a_run_reads_at_most_8_mib_and_the_rest_waits_for_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.log");
    let line = format!("ERROR {}\n", "p".repeat(93)); // exactly 100 bytes
    assert_eq!(line.len(), 100);
    let total_lines = 100_000; // 10 MB
    std::fs::write(&path, line.repeat(total_lines)).unwrap();
    let binding = format!(
        "file = \"{}\"\nfrom_start = true",
        path.to_string_lossy().replace('\\', "/")
    );
    let src = LogSource::new(&plan(&log_def(COUNT_DEF), &binding)).unwrap();
    let mut em = Emitter::new("lg", "inst", 50);
    src.run(&mut em, Instant::now()).unwrap();
    let first = value_of(
        &em.into_points().iter().map(row).collect::<Vec<_>>(),
        "app.lg.errors",
        "",
    )
    .unwrap();
    assert!(
        first < total_lines as f64,
        "the first run stops at its bound: {first}"
    );
    assert!(first >= 80_000.0, "8 MiB of 100-byte lines: {first}");
    let mut em = Emitter::new("lg", "inst", 50);
    src.run(&mut em, Instant::now()).unwrap();
    let second = value_of(
        &em.into_points().iter().map(row).collect::<Vec<_>>(),
        "app.lg.errors",
        "",
    )
    .unwrap();
    assert_eq!(
        second, total_lines as f64,
        "the rest is read by the next run"
    );
}

#[test]
fn the_series_of_a_label_are_bounded_by_the_budget() {
    let mut log = Log::new(COUNT_DEF, "series_budget = 4");
    log.run(0);
    let lines: String = (100..200).map(|n| format!("status={n}\n")).collect();
    log.append(&lines);
    let rows = log.run(1);
    assert_eq!(rows.iter().filter(|r| r.0 == "app.lg.by_status").count(), 4);
}

#[test]
fn text_that_is_not_utf8_and_binary_noise_are_read_without_a_panic() {
    let mut log = Log::new(COUNT_DEF, "");
    log.run(0);
    let mut junk: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();
    junk.extend_from_slice(b"\nERROR \xff\xfe visible\n");
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(log.path())
        .unwrap();
    f.write_all(&junk).unwrap();
    drop(f);
    let rows = log.run(1);
    assert!(value_of(&rows, "app.lg.errors", "").unwrap_or(0.0) >= 1.0);
}

#[test]
fn a_catastrophic_pattern_is_linear_on_a_hostile_line() {
    let defs = "[metrics.evil]\nkind = \"counter\"\nexpr = '^(a+)+$'\n[metrics.evil2]\nkind = \"counter\"\nexpr = '(x+x+)+y'\n";
    let mut log = Log::new(defs, "");
    log.run(0);
    for _ in 0..50 {
        log.append(&format!("{}b\n", "a".repeat(15_000)));
        log.append(&format!("{}\n", "x".repeat(15_000)));
    }
    let started = Instant::now();
    log.run(1);
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn the_collector_rebuilds_its_state_when_switched_off_and_on() {
    use crate::ports::collector::Collector;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    std::fs::write(&path, "").unwrap();
    let c = collector(
        &log_def(COUNT_DEF),
        &format!("file = \"{}\"", path.to_string_lossy().replace('\\', "/")),
    );
    run_once(&c);
    std::fs::write(&path, "ERROR a\n").unwrap();
    assert_eq!(value_of(&run_once(&c), "app.lg.errors", ""), Some(1.0));
    c.on_disable();
    // switched on again: a fresh start (from the end, the totals begin again)
    c.on_enable();
    std::fs::write(&path, "ERROR a\nERROR b\n").unwrap();
    let rows = run_once(&c);
    assert_eq!(value_of(&rows, "app.lg.errors", ""), None, "{rows:?}");
}

// ── file_parse ──────────────────────────────────────────────────────────────────────────────────

fn file_def(metrics: &str, path_line: &str) -> String {
    format!("schema = 1\nid = \"fp\"\nname = \"F\"\nseries_budget = 50\n[source]\nkind = \"file_parse\"\n{path_line}\n{metrics}")
}

#[test]
fn a_proc_file_is_read_through_its_definition_path() {
    if !std::path::Path::new("/proc/meminfo").exists() {
        return;
    }
    let c = collector(FILE_DEF, "");
    let rows = run_once(&c);
    assert_eq!(value_of(&rows, "app.procfiles.up", ""), Some(1.0));
    assert!(value_of(&rows, "app.procfiles.mem_total_kib", "").unwrap() > 1000.0);
    assert!(value_of(&rows, "app.procfiles.mem_all", "field=MemTotal").unwrap() > 1000.0);
    assert!(value_of(&rows, "app.procfiles.mem_all", "field=MemFree").is_some());
}

#[test]
fn a_proc_file_behind_a_symlink_is_read_and_a_rate_over_its_counters_works() {
    // /proc/net/dev is a link to the process's own directory: the real path is checked, not refused
    if !std::path::Path::new("/proc/net/dev").exists() {
        return;
    }
    let def = file_def(
        "[metrics.rx_per_s]\nkind = \"rate\"\nexpr = '(?m)^\\s*(?P<iface>\\w+):\\s*(?P<value>\\d+)'\nlabels = [\"iface\"]\n",
        "path = \"/proc/net/dev\"",
    );
    let src = FileSource::new(&plan(&def, "")).unwrap();
    let mut em = Emitter::new("fp", "inst", 50);
    src.run(&mut em, Instant::now()).unwrap();
    assert!(
        em.into_points().is_empty(),
        "a rate has no value at the first reading"
    );
    let mut em = Emitter::new("fp", "inst", 50);
    src.run(&mut em, Instant::now() + Duration::from_secs(1))
        .unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    assert!(
        value_of(&rows, "app.fp.rx_per_s", "iface=lo").is_some(),
        "{rows:?}"
    );
}

#[test]
fn an_operator_named_file_is_any_regular_file_and_parsed_by_the_patterns() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stats.txt");
    std::fs::write(&path, "alpha: 10\nbeta: 20\nbeta: 5\ngamma: x\n").unwrap();
    let def = file_def(
        "[metrics.v]\nexpr = '(?m)^(?P<name>\\w+): (?P<value>\\d+)'\nlabels = [\"name\"]\n[metrics.total]\nexpr = '(?m)^\\w+: (?P<value>\\d+)'\n[metrics.biggest]\nexpr = '(?m)^\\w+: (?P<value>\\d+)'\naggregate = \"max\"\n",
        "",
    );
    let c = collector(
        &def,
        &format!("file = \"{}\"", path.to_string_lossy().replace('\\', "/")),
    );
    let rows = run_once(&c);
    assert_eq!(value_of(&rows, "app.fp.v", "name=alpha"), Some(10.0));
    assert_eq!(
        value_of(&rows, "app.fp.v", "name=beta"),
        Some(25.0),
        "two matches with one label set are summed"
    );
    assert_eq!(value_of(&rows, "app.fp.total", ""), Some(35.0));
    assert_eq!(value_of(&rows, "app.fp.biggest", ""), Some(20.0));
    assert_eq!(value_of(&rows, "app.fp.v", "name=gamma"), None);
}

#[test]
fn a_file_too_large_or_missing_or_not_regular_is_a_failed_run() {
    let dir = tempfile::tempdir().unwrap();
    let def = file_def("[metrics.v]\nexpr = '(?P<value>\\d+)'\n", "");
    let big = dir.path().join("big");
    std::fs::write(&big, "1".repeat(1024 * 1024 + 10)).unwrap();
    for (what, path) in [
        ("big", big.to_string_lossy().to_string()),
        (
            "missing",
            dir.path().join("nope").to_string_lossy().to_string(),
        ),
        ("dir", dir.path().to_string_lossy().to_string()),
    ] {
        let c = collector(&def, &format!("file = \"{}\"", path.replace('\\', "/")));
        assert_eq!(
            value_of(&run_once(&c), "app.fp.up", ""),
            Some(0.0),
            "{what}"
        );
    }
}

#[test]
fn the_real_path_of_a_definitions_file_must_still_be_under_proc_or_sys() {
    use super::sources::file_parse::real_path_allowed;
    for ok in [
        "/proc/1234/net/dev",
        "/proc/meminfo",
        "/sys/devices/system/cpu/online",
    ] {
        assert!(real_path_allowed(ok), "{ok}");
    }
    for bad in [
        "/etc/passwd",
        "/procx/meminfo",
        "/proc",
        "/sys",
        "/home/u/.ssh/id",
        "proc/meminfo",
        "",
    ] {
        assert!(!real_path_allowed(bad), "{bad}");
    }
}

#[test]
fn a_file_parse_collector_without_any_path_is_not_built() {
    let def = file_def("[metrics.v]\nexpr = '(?P<value>\\d+)'\n", "");
    let e = try_plan("i", &def, "")
        .and_then(|p| super::sources::build(&p).map(|_| ()))
        .unwrap_err();
    assert!(e.contains("path"), "{e}");
}
