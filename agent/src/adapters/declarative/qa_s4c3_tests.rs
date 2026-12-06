//! VEZHA-208 S4c-3 QA: attacks on the grace of a rotated file (F-1), the kind of a failed open (F-2) and the
//! ceiling on the handles of the log collectors (F-4), on top of `s4c3_tests.rs` (the dev's, not edited).
//!
//! Like the dev's, no test here measures a wall-clock time: the clock of a run is an argument (`started`),
//! every ceiling test brings a budget of its own. The Windows module asks the real system (no fakes).
//!
//! The tests whose name starts with `qa_probe_` pin a behaviour that is not a defect but that a reader of
//! the grace should know (the finding that goes with it is in `TESTING.md`, section "S4c-3 QA").

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::pattern::MAX_LINE_BYTES;
use super::sources::log_parse::{
    HandleBudget, LogSource, HANDLE_CEILING, MAX_RETIRED, RETIRED_GRACE,
};
use super::sources::Source;
use super::testkit::*;

const DEF: &str = "schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 50\n[source]\nkind = \"log_parse\"\n[metrics.lines]\nkind = \"counter\"\nexpr = 'ERROR id=\\d+'\n[metrics.ids]\nkind = \"counter\"\nexpr = 'ERROR id=(?P<value>\\d+)'\n";

fn append(path: &Path, text: &str) {
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

/// A line of 50 bytes with the number `id`.
fn fixed(id: u64) -> String {
    let head = format!("ERROR id={id:05} ");
    format!("{head}{}\n", "y".repeat(50 - head.len() - 1))
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A tail on `<dir>/<name>`; the clock of a run is chosen by the test.
struct Rig {
    dir: Arc<tempfile::TempDir>,
    name: String,
    src: LogSource,
    t0: Instant,
    dropped: AtomicUsize,
}

impl Rig {
    fn new(tweak: impl FnOnce(LogSource) -> LogSource) -> Rig {
        Rig::on(Arc::new(tempfile::tempdir().unwrap()), "app.log", tweak)
    }

    fn on(
        dir: Arc<tempfile::TempDir>,
        name: &str,
        tweak: impl FnOnce(LogSource) -> LogSource,
    ) -> Rig {
        let path = dir.path().join(name);
        std::fs::write(&path, "").unwrap();
        let binding = format!("file = '{}'", path.to_string_lossy());
        let src = tweak(LogSource::new(&plan(DEF, &binding)).unwrap());
        Rig {
            dir,
            name: name.to_string(),
            src,
            t0: Instant::now(),
            dropped: AtomicUsize::new(0),
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join(&self.name)
    }

    fn rel(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// One run at `at`; `(lines, ids)` as counted so far.
    fn try_run_at(&self, at: Duration) -> Result<(f64, f64), &'static str> {
        let mut em = Emitter::new("lg", "inst", 50);
        self.src.run(&mut em, self.t0 + at).map_err(|e| e.0)?;
        self.dropped.fetch_add(em.dropped, Ordering::SeqCst);
        let rows: Vec<_> = em.into_points().iter().map(row).collect();
        let get = |name: &str| value_of(&rows, &format!("app.lg.{name}"), "").unwrap_or(0.0);
        Ok((get("lines"), get("ids")))
    }

    fn run_at(&self, at: Duration) -> (f64, f64) {
        self.try_run_at(at)
            .unwrap_or_else(|e| panic!("the run at {at:?} failed: {e}"))
    }

    fn lines(&self, at: Duration) -> f64 {
        self.run_at(at).0
    }

    /// Rotate by rename (`<name>` becomes `to`) and make the log again.
    fn rotate_to(&self, to: &str) {
        std::fs::rename(self.path(), self.rel(to)).unwrap();
        std::fs::write(self.path(), "").unwrap();
    }
}

/// A configuration directory with the definition `lg` and one enabled log collector per name, each on its own
/// (empty) log `<name>.log` in the root.
struct Store {
    root: tempfile::TempDir,
}

impl Store {
    fn with_logs(names: &[&str]) -> Store {
        Store::with_logs_def(names, DEF)
    }

    fn with_logs_def(names: &[&str], def: &str) -> Store {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        std::fs::create_dir_all(dir.join("collectors")).unwrap();
        std::fs::write(dir.join("collectors").join("lg.toml"), def).unwrap();
        let mut toml = String::from("server_id = \"srv\"\nendpoint = \"https://e.example\"\n");
        for name in names {
            let log = dir.join(format!("{name}.log"));
            std::fs::write(&log, "").unwrap();
            toml.push_str(&format!(
                "[collectors.{name}]\ndefinition = \"lg\"\nenabled = true\ninterval_secs = 1\nfile = '{}'\n",
                log.to_string_lossy()
            ));
        }
        std::fs::write(dir.join("agent.toml"), toml).unwrap();
        Store { root }
    }
}

impl crate::ports::config::ConfigStore for Store {
    fn data_dir(&self) -> PathBuf {
        self.root.path().join("data")
    }
    fn config_path(&self) -> PathBuf {
        self.root.path().join("agent.toml")
    }
}

// ── F-1: the grace, attacked ────────────────────────────────────────────────────────────────────

#[test]
fn qa_two_rotations_inside_one_grace_each_old_file_has_its_own_clock() {
    let r = Rig::new(|s| s);
    r.run_at(ms(0));
    let g = RETIRED_GRACE.as_millis() as u64;
    // A is seen rotated at 1 s (its first end: 1000), B at 3 s (its first end: 3000)
    append(&r.path(), &fixed(1));
    r.rotate_to("a.log");
    assert_eq!(r.lines(ms(1000)), 1.0);
    append(&r.path(), &fixed(2));
    r.rotate_to("b.log");
    assert_eq!(r.lines(ms(3000)), 2.0);
    assert_eq!(r.src.lingering(), 2, "both wait out their own grace");
    // A late line into A just before A's deadline is read
    append(&r.rel("a.log"), &fixed(3));
    assert_eq!(r.lines(ms(1000 + g - 100)), 3.0);
    // the run AT A's deadline is A's last look; B (deadline 3000 + g) is still held
    append(&r.rel("a.log"), &fixed(4));
    append(&r.rel("b.log"), &fixed(5));
    assert_eq!(r.lines(ms(1000 + g)), 5.0);
    assert_eq!(r.src.lingering(), 1, "A is let go, B is not");
    // a line into A after its end is never read, a line into B before its deadline is
    append(&r.rel("a.log"), &fixed(6));
    append(&r.rel("b.log"), &fixed(7));
    assert_eq!(r.lines(ms(3000 + g - 100)), 6.0);
    // B's last look
    append(&r.rel("b.log"), &fixed(8));
    assert_eq!(r.lines(ms(3000 + g)), 7.0);
    assert_eq!(r.src.lingering(), 0);
    append(&r.rel("b.log"), &fixed(9));
    assert_eq!(r.lines(ms(3000 + g + 5000)), 7.0);
    assert_eq!(r.src.given_up(), (0, 0));
    assert_eq!(r.dropped.load(Ordering::SeqCst), 0);
}

#[cfg(unix)]
#[test]
fn qa_a_file_deleted_not_renamed_is_read_through_the_writers_descriptor_in_the_grace() {
    let r = Rig::new(|s| s);
    r.run_at(ms(0));
    // the writer holds its descriptor; the file is unlinked, not renamed. While the path names nothing the
    // tail keeps the file it holds as its live file (the verdict is "keep") and reads on
    let mut writer = std::fs::OpenOptions::new()
        .append(true)
        .open(r.path())
        .unwrap();
    writer.write_all(fixed(1).as_bytes()).unwrap();
    std::fs::remove_file(r.path()).unwrap();
    assert_eq!(r.lines(ms(1000)), 1.0);
    writer.write_all(fixed(2).as_bytes()).unwrap(); // into the unlinked file
    assert_eq!(r.lines(ms(1500)), 2.0);
    // the writer makes the log again: the unlinked file is queued, read to its end and graced
    std::fs::write(r.path(), fixed(3)).unwrap();
    assert_eq!(
        r.lines(ms(2000)),
        3.0,
        "the unlinked file's two and the new one"
    );
    assert_eq!(r.src.lingering(), 1);
    writer.write_all(fixed(4).as_bytes()).unwrap(); // late line into the unlinked, finished file
    assert_eq!(r.lines(ms(3000)), 4.0);
    writer.write_all(fixed(5).as_bytes()).unwrap();
    assert_eq!(
        r.lines(ms(2000) + RETIRED_GRACE),
        5.0,
        "the last look reads it"
    );
    assert_eq!(r.src.lingering(), 0);
    writer.write_all(fixed(6).as_bytes()).unwrap();
    assert_eq!(
        r.lines(ms(2000) + RETIRED_GRACE * 2),
        5.0,
        "and after it nothing"
    );
    assert_eq!(r.src.given_up(), (0, 0));
}

#[test]
fn qa_a_partial_line_completed_at_the_deadline_is_counted_and_one_completed_after_it_is_not() {
    let g = RETIRED_GRACE;
    for completed_in_time in [true, false] {
        let r = Rig::new(|s| s);
        r.run_at(ms(0));
        append(&r.path(), &format!("{}ERROR id=2 par", fixed(1)));
        std::fs::rename(r.path(), r.rel("a.log")).unwrap();
        std::fs::write(r.path(), fixed(9)).unwrap();
        assert_eq!(r.lines(ms(1000)), 2.0, "line 1 and the new file's line");
        let deadline = ms(1000) + g;
        if completed_in_time {
            append(&r.rel("a.log"), "tial\n");
            assert_eq!(
                r.lines(deadline),
                3.0,
                "completed in the last look: counted"
            );
        } else {
            assert_eq!(r.lines(deadline), 2.0, "the last look, nothing to read");
            append(&r.rel("a.log"), "tial\n");
        }
        assert_eq!(r.src.lingering(), 0);
        // the next file's first line is its own: no glue from the dropped half line
        append(&r.path(), &fixed(10));
        let want = if completed_in_time { 4.0 } else { 3.0 };
        assert_eq!(r.lines(deadline + ms(1000)), want);
        assert_eq!(r.lines(deadline + ms(2000)), want, "and not read later");
    }
}

#[test]
fn qa_a_full_queue_cuts_the_grace_of_the_oldest_and_its_late_lines_are_lost_silently() {
    // five rotations 100 ms apart, then a late line into EVERY old file: the oldest was cut short by the full
    // queue, so its late line is the only one never read; nothing is counted (given up 0, dropped 0). This is
    // the design (a file that was read to its end is not "given up"), pinned so that the silence is known
    let r = Rig::new(|s| s);
    r.run_at(ms(0));
    for n in 1..=(MAX_RETIRED as u64 + 1) {
        append(&r.path(), &fixed(n));
        r.rotate_to(&format!("f{n}.log"));
        r.run_at(ms(n * 100));
    }
    assert_eq!(r.src.lingering(), MAX_RETIRED);
    for n in 1..=(MAX_RETIRED as u64 + 1) {
        append(&r.rel(&format!("f{n}.log")), &fixed(100 + n));
    }
    let lines = r.lines(ms(1000));
    assert_eq!(
        lines,
        (MAX_RETIRED + 1) as f64 + MAX_RETIRED as f64,
        "five originals and the late lines of the four files that are still held"
    );
    assert_eq!(r.src.given_up(), (0, 0));
    assert_eq!(r.dropped.load(Ordering::SeqCst), 0, "and no point says so");
}

#[test]
fn qa_a_very_long_line_in_the_grace_is_skipped_and_does_not_leak_into_the_next_file() {
    let r = Rig::new(|s| s);
    r.run_at(ms(0));
    append(&r.path(), &fixed(1));
    r.rotate_to("a.log");
    assert_eq!(r.lines(ms(1000)), 1.0);
    // a late line over the limit (finished), then a normal one
    let big = "x".repeat(MAX_LINE_BYTES + 100);
    append(&r.rel("a.log"), &format!("ERROR id=2 {big}\n"));
    append(&r.rel("a.log"), &fixed(3));
    assert_eq!(
        r.lines(ms(2000)),
        2.0,
        "the long line is skipped, the next one counted"
    );
    assert_eq!(r.src.long_lines(), 1);
    // an unfinished long line at the end of the grace goes with the file, not into the next one
    append(&r.rel("a.log"), &format!("ERROR id=4 {big}"));
    assert_eq!(r.lines(ms(3000)), 2.0);
    assert_eq!(r.lines(ms(1000) + RETIRED_GRACE), 2.0);
    assert_eq!(r.src.lingering(), 0);
    assert_eq!(r.src.long_lines(), 2);
    append(&r.path(), &fixed(5));
    assert_eq!(r.lines(ms(1000) + RETIRED_GRACE + ms(1000)), 3.0);
    assert_eq!(
        r.src.long_lines(),
        2,
        "nothing of the dropped line is counted again"
    );
}

#[test]
fn qa_a_log_replaced_by_renaming_a_new_file_over_it_is_read_to_its_end_and_graced() {
    // the `create`-style rotation that writes the new log aside and renames it OVER the old name (no moment
    // without the log); the writer still holds the old file. Runs natively on Windows too
    let r = Rig::new(|s| s);
    r.run_at(ms(0));
    let mut writer = std::fs::OpenOptions::new()
        .append(true)
        .open(r.path())
        .unwrap();
    writer.write_all(fixed(1).as_bytes()).unwrap();
    std::fs::write(r.rel("new.tmp"), fixed(9)).unwrap();
    std::fs::rename(r.rel("new.tmp"), r.path()).unwrap();
    writer.write_all(fixed(2).as_bytes()).unwrap(); // after the rename, before the first look
    assert_eq!(
        r.lines(ms(1000)),
        3.0,
        "both old lines and the new file's one"
    );
    assert_eq!(r.src.lingering(), 1);
    writer.write_all(fixed(3).as_bytes()).unwrap(); // late, in the grace
    assert_eq!(r.lines(ms(2000)), 4.0);
    drop(writer);
    assert_eq!(r.lines(ms(1000) + RETIRED_GRACE), 4.0);
    assert_eq!(r.src.lingering(), 0);
    assert_eq!(r.src.given_up(), (0, 0));
}

#[cfg(unix)]
#[test]
fn qa_three_hundred_delete_and_create_cycles_count_every_line_once_whatever_the_inodes_do() {
    // the file is deleted and made again at once, 300 times, with two lines in each; a freed inode number
    // comes back on most file systems (the held file keeps its own alive, so the live file can never be taken
    // for the new one). The number of reused inodes is printed
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt;
    let r = Rig::new(|s| s);
    r.run_at(ms(0));
    let mut seen = HashSet::new();
    let mut reused = 0;
    for i in 1..=300u64 {
        append(&r.path(), &fixed(i));
        append(&r.path(), &fixed(1000 + i));
        std::fs::remove_file(r.path()).unwrap();
        std::fs::write(r.path(), "").unwrap();
        if !seen.insert(std::fs::metadata(r.path()).unwrap().ino()) {
            reused += 1;
        }
        r.run_at(ms(i * 50));
    }
    eprintln!("QA inode numbers reused by the new file: {reused} of 300");
    assert_eq!(r.lines(ms(300 * 50 + 20_000)), 600.0);
    assert_eq!(r.src.given_up(), (0, 0));
    assert_eq!(r.src.lingering(), 0);
}

#[test]
fn qa_probe_a_clock_that_goes_back_does_not_end_a_grace_early() {
    let r = Rig::new(|s| s);
    r.run_at(ms(10_000));
    append(&r.path(), &fixed(1));
    r.rotate_to("a.log");
    assert_eq!(r.lines(ms(20_000)), 1.0);
    // the run's clock jumps back by an hour: the grace is not over, and a late line is still read
    append(&r.rel("a.log"), &fixed(2));
    assert_eq!(r.lines(ms(1)), 2.0);
    assert_eq!(r.src.lingering(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn qa_probe_a_rotated_and_deleted_file_keeps_its_disk_space_until_the_last_look() {
    // `rotate 0` style: the rotator renames the log and deletes it. The tail reads it to its end and keeps the
    // descriptor for the grace, and the last look is the NEXT RUN (a poll of 10 s by default, up to a day), so
    // the blocks of a deleted file are held until then; before S4c-3 the same file was let go in the run that
    // read it. Bounded by the queue (4 files). The fd list of the test process shows it
    let held = |needle: &str| -> bool {
        std::fs::read_dir("/proc/self/fd").unwrap().any(|e| {
            std::fs::read_link(e.unwrap().path())
                .map(|t| {
                    t.to_string_lossy().contains(needle)
                        && t.to_string_lossy().contains("(deleted)")
                })
                .unwrap_or(false)
        })
    };
    let r = Rig::new(|s| s);
    r.run_at(ms(0));
    append(&r.path(), &fixed(1));
    r.rotate_to("gone.log");
    std::fs::remove_file(r.rel("gone.log")).unwrap();
    assert_eq!(r.lines(ms(1000)), 1.0);
    assert!(held("gone.log"), "the deleted file is held in its grace");
    // no run happens: nothing lets it go (an hour of a poll interval would be an hour)
    assert!(held("gone.log"));
    r.run_at(ms(1000) + RETIRED_GRACE);
    assert!(!held("gone.log"), "the last look lets it go");
}

#[test]
fn qa_probe_data_over_the_run_budget_in_the_grace_makes_a_backlog_and_the_grace_starts_again() {
    // a writer that never reopens and writes more than a run reads: the file is a backlog again (the grace is
    // not "extended by data" below the budget; above it the file is read to a new end and graced from there)
    let r = Rig::new(|s| s.with_run_budget(200));
    r.run_at(ms(0));
    append(&r.path(), &fixed(1));
    r.rotate_to("a.log");
    r.run_at(ms(1000));
    assert_eq!(r.src.lingering(), 1);
    let late: String = (2..22).map(fixed).collect();
    append(&r.rel("a.log"), &late);
    // past the original deadline (6 s), the file is a backlog: it is read on, not let go
    r.run_at(ms(5500));
    assert_eq!(r.src.retired(), 1, "the flood is a backlog");
    r.run_at(ms(6500));
    assert_eq!(
        r.src.retired() + r.src.lingering(),
        1,
        "past the first deadline it is still held"
    );
    let mut at = 6500;
    while r.src.retired() > 0 {
        at += 1000;
        r.run_at(ms(at));
        assert!(at < 60_000);
    }
    assert_eq!(r.src.lingering(), 1, "read to a new end: graced from there");
    assert_eq!(
        r.lines(ms(at + 1000)),
        21.0,
        "all 21 lines of A counted once"
    );
}

// ── F-4: the ceiling, attacked ──────────────────────────────────────────────────────────────────

fn rigs(n: usize, budget: &Arc<HandleBudget>) -> Vec<Rig> {
    let dir = Arc::new(tempfile::tempdir().unwrap());
    (0..n)
        .map(|i| {
            let budget = budget.clone();
            Rig::on(dir.clone(), &format!("log{i}.log"), move |s| {
                s.with_handles(budget)
            })
        })
        .collect()
}

/// Every log of `rigs` is rotated by rename at once (what a daily `logrotate` does) and gets a line.
fn rotate_all(rigs: &[Rig], round: u64) {
    for (i, r) in rigs.iter().enumerate() {
        append(&r.path(), &fixed(round * 100 + i as u64));
        r.rotate_to(&format!("{}.{round}", r.name));
    }
}

#[test]
fn qa_all_logs_rotating_at_once_on_a_full_ceiling_cost_each_collector_one_failed_run() {
    // N collectors on a ceiling of N: every live file holds a handle, nothing is spare. A rotation of all the
    // logs at once (a daily cron) refuses every collector once (class `handle_ceiling`, `up` 0); the next run
    // of each lets go of its own finished old file and opens the new log, from its start: nothing is lost
    const N: usize = 8;
    let budget = HandleBudget::new(N);
    let rigs = rigs(N, &budget);
    for r in &rigs {
        r.run_at(ms(0));
    }
    assert_eq!(budget.open(), N);
    for round in 1..=3u64 {
        rotate_all(&rigs, round);
        let before = budget.refused();
        for r in &rigs {
            assert_eq!(r.try_run_at(ms(round * 10_000)), Err(HANDLE_CEILING));
            assert!(budget.open() <= N);
        }
        assert_eq!(
            budget.refused() - before,
            N as u64,
            "round {round}: each once"
        );
        for r in &rigs {
            r.run_at(ms(round * 10_000 + 1000));
            assert!(budget.open() <= N);
        }
        assert_eq!(budget.refused() - before, N as u64, "and no more");
        assert!(rigs.iter().all(|r| r.src.holds_live_file()));
        assert_eq!(budget.open(), N, "round {round}");
    }
    for (i, r) in rigs.iter().enumerate() {
        // 3 rounds, one old line each (the new logs are empty)
        assert_eq!(r.lines(ms(100_000)), 3.0, "collector {i}");
        assert_eq!(r.src.given_up(), (0, 0));
    }
    drop(rigs);
    assert_eq!(budget.open(), 0);
}

#[test]
fn qa_one_spare_handle_does_not_help_a_simultaneous_rotation_of_many_logs() {
    // N collectors on a ceiling of N + 1: the first collector to see its rotation takes the spare for the
    // whole of its grace (it holds the old file and the new one), so the other N - 1 are refused at the same
    // look. They recover at their next run. Measured, not a defect of the ceiling's logic
    const N: usize = 6;
    let budget = HandleBudget::new(N + 1);
    let rigs = rigs(N, &budget);
    for r in &rigs {
        r.run_at(ms(0));
    }
    rotate_all(&rigs, 1);
    let results: Vec<_> = rigs.iter().map(|r| r.try_run_at(ms(10_000))).collect();
    let refused = results
        .iter()
        .filter(|r| **r == Err(HANDLE_CEILING))
        .count();
    assert_eq!(refused, N - 1, "{results:?}");
    for r in &rigs {
        let _ = r.try_run_at(ms(11_000));
    }
    assert!(rigs.iter().all(|r| r.src.holds_live_file()));
    assert!(budget.open() <= N + 1);
}

#[test]
fn qa_refused_opens_never_leave_a_handle_in_the_books_over_many_rounds() {
    // a ceiling of 3 against 7 collectors rotating their logs 40 times, stopped and started at random-ish
    // points: the books never go over the ceiling and end at zero
    let budget = HandleBudget::new(3);
    let rigs = rigs(7, &budget);
    for round in 0..40u64 {
        for (i, r) in rigs.iter().enumerate() {
            let _ = r.try_run_at(ms(round * 1000));
            assert!(budget.open() <= 3);
            if (round + i as u64).is_multiple_of(5) {
                append(&r.path(), &fixed(round));
                r.rotate_to(&format!("{}.{round}", r.name));
            }
            if (round * 7 + i as u64).is_multiple_of(11) {
                r.src.stop();
            }
        }
    }
    drop(rigs);
    assert_eq!(budget.open(), 0);
}

#[test]
fn qa_two_loads_have_two_independent_budgets_and_a_dropped_load_gives_its_handles_back() {
    // `load` makes a budget per load: two loads do not count each other (so a process that holds two
    // registries at once can hold twice the ceiling: that is why the old registry must be gone first, see
    // `qa_the_collectors_of_a_stream_that_ended_are_dropped_before_the_next_load`)
    use crate::adapters::declarative::loader::load_with_handles;
    use crate::adapters::declarative::pack::format::PackKeys;
    let store = Store::with_logs(&["a", "b"]);
    let one = HandleBudget::new(10);
    let two = HandleBudget::new(10);
    let mut first = load_with_handles(&store, PackKeys::embedded(), one.clone());
    let mut second = load_with_handles(&store, PackKeys::embedded(), two.clone());
    assert_eq!(first.collectors.len(), 2);
    assert_eq!(second.collectors.len(), 2);
    for (_, c, _) in first.collectors.iter().chain(second.collectors.iter()) {
        let rows = run_once(c);
        assert_eq!(value_of(&rows, "app.lg.up", ""), Some(1.0));
    }
    assert_eq!(
        (one.open(), two.open()),
        (2, 2),
        "each load counts its own, nobody counts twice"
    );
    first.collectors.clear();
    assert_eq!((one.open(), two.open()), (0, 2));
    second.collectors.clear();
    assert_eq!(two.open(), 0);
}

#[test]
fn qa_a_refusal_is_not_an_attempt_even_through_the_loader_and_the_first_run() {
    // through the real collector: the first refused run is `up 0`, and when a handle is free the collector
    // starts at the END of a log that has history (the dev's tail-level test, here with the collector)
    use crate::adapters::declarative::loader::load_with_handles;
    use crate::adapters::declarative::pack::format::PackKeys;
    let store = Store::with_logs(&["a", "b"]);
    std::fs::write(
        store.root.path().join("b.log"),
        (1..=3).map(fixed).collect::<String>(),
    )
    .unwrap();
    let budget = HandleBudget::new(1);
    let loaded = load_with_handles(&store, PackKeys::embedded(), budget.clone());
    let mut cs = loaded.collectors;
    let b = cs.pop().unwrap().1;
    let a = cs.pop().unwrap().1;
    assert_eq!(value_of(&run_once(&a), "app.lg.up", ""), Some(1.0));
    assert_eq!(value_of(&run_once(&b), "app.lg.up", ""), Some(0.0));
    drop(a);
    assert_eq!(budget.open(), 0);
    let rows = run_once(&b);
    assert_eq!(value_of(&rows, "app.lg.up", ""), Some(1.0));
    assert_eq!(
        value_of(&rows, "app.lg.lines", ""),
        None,
        "three old lines are history: no series yet"
    );
}

#[test]
fn qa_the_largest_configuration_of_log_collectors_has_the_headroom_and_a_rotation_of_all_costs_the_rest_one_run(
) {
    // MAX_COLLECTORS (256) log collectors against MAX_OPEN_HANDLES, through the real loader with the
    // documented ceiling. S4c-4 (701.1, the finding F-2 of this QA fixed): the ceiling was 256 and every
    // collector was refused once by a rotation of every log at once; it is now MAX_COLLECTORS + HANDLE_HEADROOM,
    // so the headroom's worth of collectors takes the spare handle for its grace and the others (a rotation of
    // EVERY log at once is the worst case) are refused once and recover at their next run
    use crate::adapters::declarative::loader::{load_with_handles, MAX_COLLECTORS};
    use crate::adapters::declarative::pack::format::PackKeys;
    use crate::adapters::declarative::sources::log_parse::{HANDLE_HEADROOM, MAX_OPEN_HANDLES};
    const SMALL: &str = "schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 5\n[source]\nkind = \"log_parse\"\n[metrics.lines]\nkind = \"counter\"\nexpr = 'ERROR id=\\d+'\n";
    let names: Vec<String> = (0..MAX_COLLECTORS).map(|i| format!("c{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let store = Store::with_logs_def(&refs, SMALL);
    let budget = HandleBudget::new(MAX_OPEN_HANDLES);
    let loaded = load_with_handles(&store, PackKeys::embedded(), budget.clone());
    assert!(loaded.rejected.is_empty(), "{}", loaded.rejected.len());
    assert_eq!(loaded.collectors.len(), MAX_COLLECTORS);
    let up = |c: &crate::adapters::declarative::collector::DeclarativeCollector| {
        value_of(&run_once(c), "app.lg.up", "").expect("an up point")
    };
    assert!(loaded.collectors.iter().all(|(_, c, _)| up(c) == 1.0));
    assert_eq!(
        budget.open(),
        MAX_COLLECTORS,
        "the live files alone leave the headroom free"
    );
    for name in &names {
        let log = store.root.path().join(format!("{name}.log"));
        append(&log, &fixed(1));
        std::fs::rename(&log, store.root.path().join(format!("{name}.1"))).unwrap();
        std::fs::write(&log, "").unwrap();
    }
    let first: Vec<f64> = loaded.collectors.iter().map(|(_, c, _)| up(c)).collect();
    let refused = first.iter().filter(|u| **u == 0.0).count();
    eprintln!("QA {MAX_COLLECTORS} collectors at a ceiling of {MAX_OPEN_HANDLES}: {refused} refused at the first look after a simultaneous rotation");
    let second: Vec<f64> = loaded.collectors.iter().map(|(_, c, _)| up(c)).collect();
    assert!(
        second.iter().all(|u| *u == 1.0),
        "every collector recovers at its next run"
    );
    assert_eq!(
        refused,
        MAX_COLLECTORS - HANDLE_HEADROOM,
        "the headroom's worth of collectors keep two files each, the others are refused once"
    );
    // (the collectors run on the real clock here, so how many of the early ones still hold their old file in
    // its grace at this point is not asserted: bounds only)
    assert!(budget.open() >= MAX_COLLECTORS && budget.open() <= MAX_OPEN_HANDLES);
}

// ── F-4: the books through failures and stops ────────────────────────────────────────────────────

#[test]
fn qa_a_log_that_cannot_be_opened_holds_no_handle_in_the_books() {
    // a missing log, a directory in its place: the permit taken for the open goes back when the open fails,
    // run after run
    let budget = HandleBudget::new(4);
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let r = Rig::on(dir.clone(), "app.log", |s| s.with_handles(budget.clone()));
    std::fs::remove_file(r.path()).unwrap();
    for at in 0..20u64 {
        assert_eq!(r.try_run_at(ms(at * 1000)), Err("file"));
        assert_eq!(budget.open(), 0, "missing, run {at}");
    }
    std::fs::create_dir(r.path()).unwrap();
    for at in 20..40u64 {
        assert_eq!(r.try_run_at(ms(at * 1000)), Err("file"));
        assert_eq!(budget.open(), 0, "a directory, run {at}");
    }
    assert_eq!(
        budget.refused(),
        0,
        "nothing was refused: the ceiling was never near"
    );
}

#[test]
fn qa_stop_gives_back_the_handles_of_the_queue_and_of_the_grace_as_well_as_the_live_file() {
    let budget = HandleBudget::new(10);
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let r = Rig::on(dir, "app.log", |s| {
        s.with_handles(budget.clone()).with_run_budget(100)
    });
    r.run_at(ms(0));
    // one finished file in grace, and one backlog behind it
    append(&r.path(), &fixed(1));
    r.rotate_to("a.log");
    r.run_at(ms(1000));
    append(&r.path(), &(2..=12).map(fixed).collect::<String>());
    r.rotate_to("b.log");
    r.run_at(ms(2000));
    assert_eq!(r.src.lingering(), 1);
    assert_eq!(r.src.retired(), 1);
    assert_eq!(budget.open(), 3, "live, grace, backlog");
    r.src.stop();
    assert_eq!(
        budget.open(),
        0,
        "switching the collector off gives everything back"
    );
}

// ── F-4: the lifecycle of a stream's collectors ─────────────────────────────────────────────────

#[tokio::test]
async fn qa_the_collectors_of_a_stream_that_ended_are_dropped_before_the_next_load() {
    // what `run_stream` does, with the real sampling loop and scheduler: the registry is shared by the loop's
    // scheduler and the session; the stream ends (the receiver of the sink is dropped), the loop ends at its
    // next publish and drops the scheduler: the last owner of the registry goes and the handles come back.
    // The handles of the ended stream are in the books of ITS load only; the next load starts at zero
    use crate::adapters::declarative::loader::load_with_handles;
    use crate::adapters::declarative::pack::format::PackKeys;
    use crate::adapters::scheduling::MonotonicClock;
    use crate::adapters::sink::ChannelSink;
    use crate::ports::collector::Platform;
    use crate::ports::registry::CollectorRegistry;
    use crate::ports::scheduler::Scheduler;
    use crate::sampling::{run, LoopKnobs};
    use crate::wire::IngestMode;
    use std::sync::atomic::{AtomicI32, AtomicU32};
    use std::sync::Mutex;

    let store = Store::with_logs(&["a", "b", "c"]);
    let budget = HandleBudget::new(256);
    let mut loaded = load_with_handles(&store, PackKeys::embedded(), budget.clone());
    let registry = Arc::new(CollectorRegistry::new(Platform::current()));
    for (_, c, enabled) in std::mem::take(&mut loaded.collectors) {
        let spec = crate::ports::collector::Collector::describe(&*c);
        let handle: Arc<dyn crate::ports::collector::Collector> = c;
        registry.register(handle);
        registry.set_enabled(&spec.id, enabled);
    }
    drop(loaded);
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let knobs = LoopKnobs {
        topn: Arc::new(AtomicU32::new(10)),
        ingest: Arc::new(AtomicI32::new(IngestMode::Active as i32)),
        watches: Arc::new(Mutex::new(Vec::new())),
        entry_limit: Arc::new(AtomicU32::new(200)),
        favorites: Arc::new(Mutex::new(Vec::new())),
    };
    let scheduler = Scheduler::new(Arc::clone(&registry), Arc::new(MonotonicClock::new()));
    let task = tokio::spawn(run(
        Arc::new(ChannelSink::new(tx)),
        "srv".into(),
        "sess".into(),
        knobs,
        scheduler,
    ));
    // the session's own Arc of the registry goes with the end of the stream
    let mut rx = rx;
    // the collectors open their logs in their first runs (start offsets spread over the interval); the
    // loop keeps sending frames, so read them until all three hold a handle (no time is asserted: a hang
    // guard on the number of frames only)
    let mut frames = 0u32;
    while budget.open() < 3 {
        rx.recv().await.expect("the loop is alive");
        frames += 1;
        assert!(frames < 400, "the collectors never opened their logs");
    }
    assert_eq!(budget.open(), 3);
    // the stream ends: the receiver goes, and the session's Arc with it
    drop(rx);
    drop(registry);
    task.await.expect("the loop ends by itself");
    assert_eq!(
        budget.open(),
        0,
        "the loop ended and its scheduler was the last owner: no handle is left"
    );
    // the next load, in the next stream, draws on a budget that is not burdened by the ended stream
    let next = HandleBudget::new(256);
    assert_eq!(next.open(), 0);
}

#[tokio::test(start_paused = true)]
async fn qa_probe_in_ignore_mode_the_loop_of_an_ended_stream_holds_its_handles_for_nine_virtual_seconds(
) {
    // the same lifecycle with the ingest mode IGNORE (the collectors opened their logs while the stream was
    // Active, then the backend paused ingest): the loop only learns that the stream ended at its next
    // HEARTBEAT, the tenth tick, so the old registry (and its handles) lives up to nine seconds after the stream
    // ended, while the reconnect waits five (`RECONNECT_DELAY`). The next load builds its own budget, so for
    // that overlap the process holds the handles of both. Measured on virtual time
    use crate::adapters::declarative::loader::load_with_handles;
    use crate::adapters::declarative::pack::format::PackKeys;
    use crate::adapters::scheduling::MonotonicClock;
    use crate::adapters::sink::ChannelSink;
    use crate::ports::collector::Platform;
    use crate::ports::registry::CollectorRegistry;
    use crate::ports::scheduler::Scheduler;
    use crate::sampling::{run, LoopKnobs};
    use crate::wire::IngestMode;
    use std::sync::atomic::{AtomicI32, AtomicU32};
    use std::sync::Mutex;

    let store = Store::with_logs(&["a", "b"]);
    let budget = HandleBudget::new(256);
    let mut loaded = load_with_handles(&store, PackKeys::embedded(), budget.clone());
    for (_, c, _) in &loaded.collectors {
        assert_eq!(value_of(&run_once(c), "app.lg.up", ""), Some(1.0));
    }
    assert_eq!(budget.open(), 2);
    let registry = Arc::new(CollectorRegistry::new(Platform::current()));
    for (_, c, enabled) in std::mem::take(&mut loaded.collectors) {
        let spec = crate::ports::collector::Collector::describe(&*c);
        let handle: Arc<dyn crate::ports::collector::Collector> = c;
        registry.register(handle);
        registry.set_enabled(&spec.id, enabled);
    }
    drop(loaded);
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let knobs = LoopKnobs {
        topn: Arc::new(AtomicU32::new(10)),
        ingest: Arc::new(AtomicI32::new(IngestMode::Ignore as i32)),
        watches: Arc::new(Mutex::new(Vec::new())),
        entry_limit: Arc::new(AtomicU32::new(200)),
        favorites: Arc::new(Mutex::new(Vec::new())),
    };
    let scheduler = Scheduler::new(Arc::clone(&registry), Arc::new(MonotonicClock::new()));
    let task = tokio::spawn(run(
        Arc::new(ChannelSink::new(tx)),
        "srv".into(),
        "sess".into(),
        knobs,
        scheduler,
    ));
    drop(rx); // the stream ended
    drop(registry);
    let ended = tokio::time::Instant::now();
    task.await.expect("the loop ends by itself");
    let lag = ended.elapsed();
    eprintln!("QA Ignore mode: the loop of the ended stream lived {lag:?} after it, handles open until then");
    assert_eq!(budget.open(), 0, "and then everything is given back");
    assert!(
        lag > Duration::from_secs(5),
        "the lag ({lag:?}) is longer than the reconnect delay of 5 s: the overlap this probe documents"
    );
}

// ── F-2 and F-1 on the real system (Windows) ────────────────────────────────────────────────────

#[cfg(windows)]
mod windows {
    use super::*;
    use std::io::{BufRead, BufReader, ErrorKind};
    use std::os::windows::fs::OpenOptionsExt;
    use std::process::{Child, Command, Stdio};

    use crate::adapters::declarative::sources::file_identity::open_regular;

    /// The classic delete: the name stays "delete pending" until the last handle closes.
    fn classic_delete(path: &Path) {
        let h = std::fs::OpenOptions::new()
            .access_mode(0x0001_0000) // DELETE
            .share_mode(7)
            .custom_flags(0x0400_0000) // FILE_FLAG_DELETE_ON_CLOSE
            .open(path)
            .unwrap();
        drop(h);
    }

    /// A process of its own that holds `path` open with the sharing `share` ("None", "Read", "ReadWrite")
    /// until it is killed; returns when it says it holds the file.
    fn foreign_holder(path: &Path, share: &str) -> Child {
        let script = format!(
            "$f=[IO.File]::Open('{}','OpenOrCreate','ReadWrite','{}'); [Console]::Out.WriteLine('held'); [Console]::Out.Flush(); Start-Sleep -Seconds 120",
            path.display(),
            share
        );
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .spawn()
            .expect("powershell starts");
        let mut line = String::new();
        BufReader::new(child.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "held", "the holder did not start");
        child
    }

    fn kind_of(path: &Path) -> Option<(ErrorKind, Option<i32>)> {
        open_regular(&path.to_string_lossy())
            .err()
            .map(|e| (e.kind(), e.raw_os_error()))
    }

    #[test]
    fn qa_win_the_kind_of_a_failed_open_for_each_way_a_name_can_be_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.log");
        let mut table: Vec<(String, Option<(ErrorKind, Option<i32>)>)> = Vec::new();
        // 1. no file; 2. no directory above it
        let missing = kind_of(&p);
        table.push(("missing file".into(), missing));
        assert_eq!(missing.map(|m| m.0), Some(ErrorKind::NotFound));
        let deep = kind_of(&dir.path().join("nodir").join("k.log"));
        table.push(("missing directory".into(), deep));
        assert_eq!(deep.map(|m| m.0), Some(ErrorKind::NotFound));
        // 3. a directory in the name's place
        std::fs::create_dir(&p).unwrap();
        let as_dir = kind_of(&p);
        table.push(("directory".into(), as_dir));
        assert!(as_dir.is_some() && as_dir.map(|m| m.0) != Some(ErrorKind::NotFound));
        std::fs::remove_dir(&p).unwrap();
        // 4. classic delete under the tail's own handle (delete pending)
        std::fs::write(&p, "x\n").unwrap();
        let (held, _) = open_regular(&p.to_string_lossy()).unwrap();
        classic_delete(&p);
        let pending = kind_of(&p);
        table.push(("classic delete pending".into(), pending));
        assert!(pending.is_some() && pending.map(|m| m.0) != Some(ErrorKind::NotFound));
        drop(held);
        // after the last handle closed the name is free again
        let freed = kind_of(&p);
        table.push(("after the delete completed".into(), freed));
        assert_eq!(freed.map(|m| m.0), Some(ErrorKind::NotFound));
        // 5. POSIX delete under the tail's own handle: free at once
        std::fs::write(&p, "x\n").unwrap();
        let (held, _) = open_regular(&p.to_string_lossy()).unwrap();
        std::fs::remove_file(&p).unwrap();
        let posix = kind_of(&p);
        table.push(("POSIX delete under a handle".into(), posix));
        assert_eq!(posix.map(|m| m.0), Some(ErrorKind::NotFound));
        drop(held);
        // 6. another process holds it exclusively (sharing violation); 7. holds it without FILE_SHARE_DELETE
        let q = dir.path().join("q.log");
        let mut exclusive = foreign_holder(&q, "None");
        let violation = kind_of(&q);
        table.push(("held by another process, share none".into(), violation));
        assert!(violation.is_some() && violation.map(|m| m.0) != Some(ErrorKind::NotFound));
        exclusive.kill().unwrap();
        exclusive.wait().unwrap();
        let w = dir.path().join("w.log");
        let mut writer = foreign_holder(&w, "ReadWrite");
        let opened = kind_of(&w);
        table.push((
            "held by another process, share read+write (no delete)".into(),
            opened,
        ));
        assert_eq!(
            opened, None,
            "a writer that does not share delete can still be tailed"
        );
        writer.kill().unwrap();
        writer.wait().unwrap();
        for (what, k) in &table {
            eprintln!("QA kind: {what:<58} -> {k:?}");
        }
    }

    #[test]
    fn qa_win_a_finished_file_in_grace_that_the_rotator_deletes_classically_keeps_its_own_name_blocked(
    ) {
        // the rotator renames app.log to app.log.1 and, a moment later, deletes app.log.1 the CLASSIC way, then
        // rotates again onto app.log.1. While the tail holds the finished old file in its grace, the name
        // app.log.1 is "delete pending": the rotator cannot make it again. Before the grace the tail let the
        // finished file go at once. The free name of the LIVE log is the only name the tail protects
        //
        // S4c-4 (701.1: this was the ignored repro of the finding F-1 of the S4c-3 QA; it is un-ignored and
        // changed in ONE way): the tail cannot know of the delete before it looks, so a run is made between
        // the delete and the second rotation. The window between the delete and the tail's next look is not
        // closed by any fix (the name is blocked there, `blocked_before_the_look` is printed); what the fix
        // closes is the grace that followed: the file is let go at that look, not at the end of the grace
        let r = Rig::new(|s| s);
        r.run_at(ms(0));
        append(&r.path(), &fixed(1));
        r.rotate_to("app.log.1");
        assert_eq!(r.lines(ms(1000)), 1.0);
        assert_eq!(r.src.lingering(), 1);
        classic_delete(&r.rel("app.log.1"));
        let made = std::fs::write(r.rel("app.log.1"), "again\n");
        eprintln!("QA the name of a classically deleted file in grace, before the tail's next look: blocked_before_the_look = {made:?}");
        // the next look, well inside the grace
        assert_eq!(r.lines(ms(1100)), 1.0);
        assert_eq!(
            r.src.lingering(),
            0,
            "the finished file that is deleted is let go at the look that finds it so"
        );
        std::fs::write(r.rel("app.log.1"), "again\n")
            .expect("the rotator can make the name again at once, not after the grace");
        assert_eq!(r.src.given_up(), (0, 0));
    }

    #[test]
    fn qa_win_a_posix_delete_of_a_finished_file_in_grace_does_not_block_its_name() {
        let r = Rig::new(|s| s);
        r.run_at(ms(0));
        append(&r.path(), &fixed(1));
        r.rotate_to("app.log.1");
        assert_eq!(r.lines(ms(1000)), 1.0);
        std::fs::remove_file(r.rel("app.log.1")).unwrap();
        std::fs::write(r.rel("app.log.1"), "again\n")
            .expect("a POSIX delete frees the name at once");
        assert_eq!(r.src.lingering(), 1);
        append(&r.rel("app.log.1"), "ERROR id=7\n");
        // the file that is read now is the unlinked old one (late lines through a handle are not made here),
        // the tail does not take the new `app.log.1` for anything
        assert_eq!(r.lines(ms(2000)), 1.0);
    }

    #[test]
    fn qa_win_a_writer_that_shares_no_delete_is_tailed_and_its_rotation_by_rename_is_refused_by_the_system(
    ) {
        // the other direction: the foreign writer holds app.log without FILE_SHARE_DELETE. The tail opens it
        // (share all) and reads; the rotator's rename of the log fails in the system, not in the tail
        let dir = Arc::new(tempfile::tempdir().unwrap());
        let r = Rig::on(dir.clone(), "app.log", |s| s);
        let mut writer = foreign_holder(&r.path(), "ReadWrite");
        r.run_at(ms(0));
        assert!(
            r.src.holds_live_file(),
            "the tail holds a file another process holds"
        );
        let rename = std::fs::rename(r.path(), r.rel("app.log.1"));
        eprintln!("QA rename of a log held by a writer without share-delete: {rename:?}");
        assert!(rename.is_err(), "the system refuses it");
        writer.kill().unwrap();
        writer.wait().unwrap();
    }
}
