//! VEZHA-208 S4c-3: the three findings of the QA of S4c-2 that were queued for this slice, held by tests.
//!
//! * F-1 (the grace): a rotated-away file is not let go at its first end of file. A writer that keeps its
//!   descriptor until it is told to reopen goes on writing into the renamed file; those lines are read until
//!   [`RETIRED_GRACE`] after the first end, and the run that finds the grace over is the last look.
//! * F-2 (Windows): a log that cannot be opened because its NAME is in the way (access denied or a sharing
//!   violation of a classic delete that waits for the tail's handle) is not the same as a path that names
//!   nothing (`NotFound`: a POSIX delete, a rename, a log not created yet). Only the first lets a
//!   delete-pending file with a backlog be given up. The Linux tests fake the Windows answer "delete pending"
//!   (`with_delete_pending`); the module `windows` asks the real system.
//! * F-4 (the ceiling): all the log collectors of the agent together hold at most `MAX_OPEN_HANDLES` files
//!   open, counted by a [`HandleBudget`]; a collector over it fails the run with the class `handle_ceiling`
//!   and the agent log says so once. Every test of the ceiling brings a budget of its own (the agent's is
//!   shared by every test of the process, so nothing here asserts a number on it).
//!
//! No test here depends on how long the host took: the clock of a run is an argument (`started`), and the
//! threads of the one concurrent test assert an invariant that holds in every interleaving.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::log_parse::{
    HandleBudget, LogSource, HANDLE_CEILING, MAX_OPEN_HANDLES, MAX_RETIRED, RETIRED_GRACE,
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

/// What a run counted so far (the counters are totals) and what it dropped.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Seen {
    lines: f64,
    ids: f64,
    dropped: usize,
}

/// A tail on `<dir>/<name>`; the clock of a run is chosen by the test (`run_at`).
struct Tail {
    dir: Arc<tempfile::TempDir>,
    name: String,
    src: LogSource,
    t0: Instant,
    dropped_total: AtomicUsize,
}

impl Tail {
    /// A tail with the agent's own budget of handles and no fakes.
    fn new() -> Tail {
        Tail::build(
            Arc::new(tempfile::tempdir().unwrap()),
            "app.log",
            true,
            |s| s,
        )
    }

    /// A tail on `name` in `dir` (made empty when `make`), `tweak` sets its budgets and fakes.
    fn build(
        dir: Arc<tempfile::TempDir>,
        name: &str,
        make: bool,
        tweak: impl FnOnce(LogSource) -> LogSource,
    ) -> Tail {
        let path = dir.path().join(name);
        if make {
            std::fs::write(&path, "").unwrap();
        }
        let binding = format!("file = '{}'", path.to_string_lossy());
        let src = tweak(LogSource::new(&plan(DEF, &binding)).unwrap());
        Tail {
            dir,
            name: name.to_string(),
            src,
            t0: Instant::now(),
            dropped_total: AtomicUsize::new(0),
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join(&self.name)
    }

    fn rel(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// One run at `at` after the start of the test's clock.
    fn try_run_at(&self, at: Duration) -> Result<Seen, &'static str> {
        run_source(&self.src, self.t0, at, &self.dropped_total)
    }

    fn run_at(&self, at: Duration) -> Seen {
        self.try_run_at(at)
            .unwrap_or_else(|e| panic!("the run failed: {e}"))
    }

    fn lines(&self, at: Duration) -> f64 {
        self.run_at(at).lines
    }
}

fn run_source(
    src: &LogSource,
    t0: Instant,
    at: Duration,
    dropped_total: &AtomicUsize,
) -> Result<Seen, &'static str> {
    let mut em = Emitter::new("lg", "inst", 50);
    src.run(&mut em, t0 + at).map_err(|e| e.0)?;
    let dropped = em.dropped;
    dropped_total.fetch_add(dropped, Ordering::SeqCst);
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    let get = |name: &str| value_of(&rows, &format!("app.lg.{name}"), "").unwrap_or(0.0);
    Ok(Seen {
        lines: get("lines"),
        ids: get("ids"),
        dropped,
    })
}

/// A log written, rotated by rename with the new file made at once, and read to the end of the old file:
/// returns the instant of that run (the first end of file of the old one). `n` lines of the old file, ids
/// from `first`.
fn rotate_and_read(t: &Tail, first: u64, n: u64, at: Duration) {
    let text: String = (first..first + n).map(fixed).collect();
    append(&t.path(), &text);
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), "").unwrap();
    t.run_at(at);
}

// ── F-1: the grace of a rotated-away file ───────────────────────────────────────────────────────

#[test]
fn a_line_written_to_the_rotated_file_after_its_first_end_is_read() {
    // the QA's repro in miniature: the writer holds the old descriptor and writes after the rotation
    let t = Tail::new();
    t.run_at(ms(0));
    append(&t.path(), &(1..=3).map(fixed).collect::<String>());
    assert_eq!(t.lines(ms(1000)), 3.0);
    rotate_and_read(&t, 4, 2, ms(2000));
    assert_eq!(
        t.src.lingering(),
        1,
        "the end of the old file was reached: it waits out the grace"
    );
    assert_eq!(t.src.retired(), 0, "and it has no backlog");
    append(&t.rel("app.log.1"), &fixed(6)); // the late line, into the renamed file
    append(&t.path(), &fixed(7)); // and the new file's own
    let s = t.run_at(ms(3000));
    assert_eq!(s.lines, 7.0, "all seven lines, the late one too");
    assert_eq!(s.ids, 28.0);
    assert_eq!(t.src.given_up(), (0, 0));
    assert_eq!(t.dropped_total.load(Ordering::SeqCst), 0);
}

#[test]
fn the_grace_is_over_at_its_deadline_and_that_run_is_the_last_look() {
    let t = Tail::new();
    t.run_at(ms(0));
    let first_end = ms(2000);
    rotate_and_read(&t, 1, 2, first_end);
    let g = RETIRED_GRACE;
    // one tick before the deadline: still held, and a late line is read
    append(&t.rel("app.log.1"), &fixed(3));
    assert_eq!(t.lines(first_end + g - ms(1)), 3.0);
    assert_eq!(t.src.lingering(), 1, "one millisecond short of the grace");
    // the run AT the deadline reads what is there and lets the file go
    append(&t.rel("app.log.1"), &fixed(4));
    assert_eq!(
        t.lines(first_end + g),
        4.0,
        "the last look reads the late line"
    );
    assert_eq!(t.src.lingering(), 0, "and the file is let go");
    // after it, the old file is not looked at any more
    append(&t.rel("app.log.1"), &fixed(5));
    assert_eq!(t.lines(first_end + g + ms(1000)), 4.0);
    assert_eq!(t.lines(first_end + g * 3), 4.0);
    assert_eq!(
        t.src.given_up(),
        (0, 0),
        "a file read to its end and let go is not given up"
    );
}

#[test]
fn a_poll_interval_longer_than_the_grace_still_gets_one_more_look() {
    // polls a minute apart: the deadline is long past at the next run, which is the last look all the same
    let t = Tail::new();
    t.run_at(ms(0));
    rotate_and_read(&t, 1, 2, ms(1000));
    append(&t.rel("app.log.1"), &fixed(3));
    append(&t.path(), &fixed(4));
    let s = t.run_at(ms(61_000));
    assert_eq!(s.lines, 4.0, "the late line and the new one");
    assert_eq!(t.src.lingering(), 0, "and it is let go in that same run");
}

#[test]
fn the_grace_is_not_extended_by_the_data_that_arrives_in_it() {
    // a writer that never reopens: its lines are read for the grace and not one second longer
    let t = Tail::new();
    t.run_at(ms(0));
    let first_end = ms(1000);
    rotate_and_read(&t, 1, 1, first_end);
    let mut want = 1.0;
    for sec in 1..RETIRED_GRACE.as_secs() {
        append(&t.rel("app.log.1"), &fixed(100 + sec));
        want += 1.0;
        assert_eq!(t.lines(first_end + Duration::from_secs(sec)), want);
    }
    append(&t.rel("app.log.1"), &fixed(900));
    want += 1.0;
    assert_eq!(
        t.lines(first_end + RETIRED_GRACE),
        want,
        "read at the deadline"
    );
    assert_eq!(t.src.lingering(), 0);
    append(&t.rel("app.log.1"), &fixed(901));
    assert_eq!(
        t.lines(first_end + RETIRED_GRACE + ms(1)),
        want,
        "not after it"
    );
}

#[test]
fn a_partial_line_of_the_old_file_is_finished_in_the_grace_and_dropped_after_it() {
    let t = Tail::new();
    t.run_at(ms(0));
    append(&t.path(), &format!("{}ERROR id=2 par", fixed(1)));
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), fixed(9)).unwrap();
    assert_eq!(t.lines(ms(1000)), 2.0, "line 1 and the new file's line");
    append(&t.rel("app.log.1"), "tial\n");
    assert_eq!(
        t.lines(ms(2000)),
        3.0,
        "the partial line was finished in the grace"
    );
    // a second partial line that is never finished is dropped with the file, and does not stick to the
    // first line of the new one
    append(&t.rel("app.log.1"), "ERROR id=3 dang");
    assert_eq!(t.lines(ms(3000)), 3.0);
    let over = ms(1000) + RETIRED_GRACE + ms(1);
    assert_eq!(t.lines(over), 3.0);
    assert_eq!(t.src.lingering(), 0);
    append(&t.path(), &fixed(10));
    assert_eq!(
        t.lines(over + ms(1000)),
        4.0,
        "one more line, not a glued one"
    );
}

#[test]
fn a_file_in_its_grace_makes_room_in_the_queue_without_being_counted_as_given_up() {
    // five rotations, a second apart, the old files read to their end each time: the fifth finds the queue
    // full of files that only wait out the grace; the oldest goes and nothing was lost, so nothing is counted
    let t = Tail::new();
    t.run_at(ms(0));
    let mut next = 1;
    let mut written = 0.0;
    for r in 1..=(MAX_RETIRED as u64 + 1) {
        let text: String = (next..next + 2).map(fixed).collect();
        next += 2;
        written += 2.0;
        append(&t.path(), &text);
        std::fs::rename(t.path(), t.rel(&format!("app.log.{r}"))).unwrap();
        std::fs::write(t.path(), "").unwrap();
        t.run_at(ms(r * 100));
        assert!(
            t.src.lingering() <= MAX_RETIRED,
            "round {r}: {} files wait out the grace",
            t.src.lingering()
        );
    }
    assert_eq!(
        t.src.lingering(),
        MAX_RETIRED,
        "the queue is full of finished files"
    );
    assert_eq!(
        t.src.given_up(),
        (0, 0),
        "nothing was lost, nothing is given up"
    );
    assert_eq!(
        t.dropped_total.load(Ordering::SeqCst),
        0,
        "and no dropped_series point"
    );
    assert_eq!(t.lines(ms(10_000)), written, "every line counted once");
}

#[test]
fn a_backlog_is_not_a_grace_and_is_still_read_first_then_graced() {
    // a run reads 200 bytes (4 lines); the old file holds 20: it is a backlog (retired) until it is read to
    // its end, and only then does the grace start
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let t = Tail::build(dir, "app.log", true, |s| s.with_run_budget(200));
    t.run_at(ms(0));
    append(&t.path(), &(1..=20).map(fixed).collect::<String>());
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), "").unwrap();
    let mut at = 0;
    loop {
        at += 1000;
        t.run_at(ms(at));
        if t.src.lingering() == 1 {
            break;
        }
        assert_eq!(t.src.retired(), 1, "the backlog is the queue, not a grace");
        assert!(at < 100_000, "the backlog never drained");
    }
    assert_eq!(t.src.retired(), 0);
    // the rotation was seen at 1 s: a grace that ran from there would be over by now (the backlog took more
    // than RETIRED_GRACE to read). It runs from the first end of file
    let first_end = at;
    assert!(
        first_end >= 1000 + RETIRED_GRACE.as_millis() as u64,
        "the model is only meaningful when the backlog outlasts a grace: {first_end} ms"
    );
    append(&t.rel("app.log.1"), &fixed(21));
    let s = t.run_at(ms(first_end + 1000));
    assert_eq!(
        s.lines, 21.0,
        "the late line was read in the grace that started at the first end"
    );
    assert_eq!(t.src.lingering(), 1);
}

// ── F-2: a name that is free against a name that is in the way ──────────────────────────────────

/// A tail on Linux whose files answer "delete pending" when `flag` is up: what the handle of a deleted file
/// says on Windows, for the POSIX delete as for the classic one.
fn windows_like(budget: Option<usize>, flag: &Arc<AtomicBool>) -> Tail {
    let flag = flag.clone();
    Tail::build(
        Arc::new(tempfile::tempdir().unwrap()),
        "app.log",
        true,
        move |s| {
            let s = s.with_delete_pending(move |_| flag.load(Ordering::SeqCst));
            match budget {
                Some(bytes) => s.with_run_budget(bytes),
                None => s,
            }
        },
    )
}

#[test]
fn a_posix_deleted_log_with_a_backlog_is_read_on_while_the_path_names_nothing() {
    // the repro of F-2: the file is deleted (delete pending on its handle, the path names nothing) and the
    // writer has not made the log again at the look: a backlog over the budget is NOT given up
    let pending = Arc::new(AtomicBool::new(false));
    let t = windows_like(Some(100), &pending);
    t.run_at(ms(0));
    append(&t.path(), &(1..=20).map(fixed).collect::<String>());
    assert_eq!(t.lines(ms(1000)), 2.0, "100 bytes of it");
    std::fs::remove_file(t.path()).unwrap();
    pending.store(true, Ordering::SeqCst);
    // the path names nothing: the open fails with NotFound, which is a free name
    assert_eq!(t.try_run_at(ms(2000)), Err("file"));
    assert_eq!(
        t.src.given_up(),
        (0, 0),
        "the name is merely free: nothing is given up"
    );
    assert_eq!(t.src.retired(), 1, "the backlog waits");
    // the writer makes the log again
    pending.store(false, Ordering::SeqCst);
    std::fs::write(t.path(), fixed(21)).unwrap();
    let mut last = t.run_at(ms(3000));
    for at in 4..40 {
        last = t.run_at(ms(at * 1000));
    }
    assert_eq!(
        last.lines, 21.0,
        "all 20 lines of the deleted file and the new one"
    );
    assert_eq!(last.ids, 231.0);
    assert_eq!(t.src.given_up(), (0, 0));
    assert_eq!(t.dropped_total.load(Ordering::SeqCst), 0);
}

#[test]
fn a_delete_pending_backlog_is_given_up_when_something_else_holds_the_name() {
    // the other half of the rule, which a plain "never give up" would lose: the name is taken (here by a
    // directory, which cannot be opened as a log: any failure that is not NotFound), and the old file is
    // delete pending, which on Windows means the writer cannot create the name while the tail holds it
    let pending = Arc::new(AtomicBool::new(false));
    let t = windows_like(Some(100), &pending);
    t.run_at(ms(0));
    append(&t.path(), &(1..=20).map(fixed).collect::<String>());
    assert_eq!(t.lines(ms(1000)), 2.0);
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::create_dir(t.path()).unwrap();
    pending.store(true, Ordering::SeqCst);
    assert_eq!(t.try_run_at(ms(2000)), Err("file"));
    let (files, bytes) = t.src.given_up();
    assert_eq!(files, 1, "the backlog is given up");
    assert!(bytes > 0 && bytes < 1000, "{bytes}");
    assert_eq!(t.src.retired(), 0, "and its handle is closed");
}

#[test]
fn a_finished_file_that_is_delete_pending_is_let_go_at_once_whatever_the_name_says() {
    // the grace must not keep the name from the writer: a finished file that is delete pending is let go at
    // once while the live name is in the way AND while it is free (S4c-4, QA F-1 of S4c-3: until then the
    // second half said "it waits out the grace", which holds the rotated name against a classic delete)
    let pending = Arc::new(AtomicBool::new(false));
    let blocked = windows_like(None, &pending);
    blocked.run_at(ms(0));
    append(&blocked.path(), &fixed(1));
    assert_eq!(blocked.lines(ms(1000)), 1.0);
    std::fs::rename(blocked.path(), blocked.rel("app.log.1")).unwrap();
    std::fs::create_dir(blocked.path()).unwrap();
    pending.store(true, Ordering::SeqCst);
    assert_eq!(blocked.try_run_at(ms(2000)), Err("file"));
    assert_eq!(
        blocked.src.lingering(),
        0,
        "the name is in the way: let go at once"
    );
    assert_eq!(
        blocked.src.given_up(),
        (0, 0),
        "it was read to its end: not given up"
    );

    let pending = Arc::new(AtomicBool::new(false));
    let free = windows_like(None, &pending);
    free.run_at(ms(0));
    append(&free.path(), &fixed(1));
    assert_eq!(free.lines(ms(1000)), 1.0);
    std::fs::remove_file(free.path()).unwrap();
    pending.store(true, Ordering::SeqCst);
    assert_eq!(free.try_run_at(ms(2000)), Err("file"));
    assert_eq!(
        free.src.lingering(),
        0,
        "the name is free and the file is deleted: let go at once all the same"
    );
    assert_eq!(free.src.given_up(), (0, 0));
}

// ── F-4: the ceiling on the handles of all the log collectors ───────────────────────────────────

/// `n` tails in one directory on the budget `budget`, each on its own log `log<i>.log`.
fn collectors(n: usize, budget: &Arc<HandleBudget>) -> Vec<Tail> {
    let dir = Arc::new(tempfile::tempdir().unwrap());
    (0..n)
        .map(|i| {
            let budget = budget.clone();
            Tail::build(dir.clone(), &format!("log{i}.log"), true, move |s| {
                s.with_handles(budget)
            })
        })
        .collect()
}

#[test]
fn a_plan_has_a_budget_of_the_documented_ceiling_of_its_own() {
    let a = plan(DEF, "file = '/tmp/a.log'");
    let b = plan(DEF, "file = '/tmp/b.log'");
    assert_eq!(a.handles.ceiling(), MAX_OPEN_HANDLES);
    // the ceiling has headroom over the collectors (S4c-4: it used to be 256, the number of collectors)
    assert_eq!(
        MAX_OPEN_HANDLES,
        crate::adapters::declarative::loader::MAX_COLLECTORS
            + crate::adapters::declarative::sources::log_parse::HANDLE_HEADROOM
    );
    // under the soft limit of systemd (1024 descriptors), by a compile-time check
    const _: () = assert!(MAX_OPEN_HANDLES < 1024);
    assert!(
        !Arc::ptr_eq(&a.handles, &b.handles),
        "two plans made alone do not share"
    );
}

/// A configuration directory with the definition `lg` and one log collector table per file.
struct Store {
    root: tempfile::TempDir,
}

impl crate::ports::config::ConfigStore for Store {
    fn data_dir(&self) -> PathBuf {
        self.root.path().join("data")
    }
    fn config_path(&self) -> PathBuf {
        self.root.path().join("agent.toml")
    }
}

#[test]
fn the_log_collectors_of_one_load_draw_on_one_budget_end_to_end() {
    // the wiring, through the real loader and the real collectors (the class is what the operator sees: the
    // run is `up 0`): three enabled log collectors, a ceiling of two
    use crate::adapters::declarative::loader::load_with_handles;
    use crate::adapters::declarative::pack::format::PackKeys;
    let store = Store {
        root: tempfile::tempdir().unwrap(),
    };
    let dir = store.root.path();
    std::fs::create_dir_all(dir.join("collectors")).unwrap();
    std::fs::write(dir.join("collectors").join("lg.toml"), DEF).unwrap();
    let mut toml = String::from("server_id = \"srv\"\nendpoint = \"https://e.example\"\n");
    for name in ["a", "b", "c"] {
        let log = dir.join(format!("{name}.log"));
        std::fs::write(&log, "").unwrap();
        toml.push_str(&format!(
            "[collectors.{name}]\ndefinition = \"lg\"\nenabled = true\nfile = '{}'\n",
            log.to_string_lossy()
        ));
    }
    std::fs::write(dir.join("agent.toml"), toml).unwrap();
    let budget = HandleBudget::new(2);
    let mut loaded = load_with_handles(&store, PackKeys::embedded(), budget.clone());
    assert!(loaded.rejected.is_empty(), "{:?}", loaded.rejected.len());
    assert_eq!(loaded.collectors.len(), 3);
    let up = |c: &crate::adapters::declarative::collector::DeclarativeCollector| {
        value_of(&run_once(c), "app.lg.up", "").expect("an up point")
    };
    let ups: Vec<f64> = loaded.collectors.iter().map(|(_, c, _)| up(c)).collect();
    assert_eq!(ups, vec![1.0, 1.0, 0.0], "the third could not open its log");
    assert_eq!(budget.open(), 2);
    assert_eq!(budget.refused(), 1);
    // the first collector goes away (a reload that no longer has it): its handle is back, the third runs
    drop(loaded.collectors.remove(0));
    assert_eq!(budget.open(), 1);
    let (_, third, _) = &loaded.collectors[1];
    assert_eq!(up(third), 1.0);
    assert_eq!(budget.open(), 2);
}

#[test]
fn the_ceiling_holds_across_collectors_is_counted_and_is_released() {
    let budget = HandleBudget::new(6);
    let tails = collectors(9, &budget);
    let mut refused = Vec::new();
    for (i, t) in tails.iter().enumerate() {
        match t.try_run_at(ms(0)) {
            Ok(_) => assert!(budget.open() <= 6),
            Err(class) => {
                assert_eq!(class, HANDLE_CEILING, "the class of a refused run");
                refused.push(i);
            }
        }
        assert!(budget.open() <= budget.ceiling(), "never over the ceiling");
    }
    assert_eq!(budget.open(), 6, "the ceiling is reached");
    assert_eq!(
        refused,
        vec![6, 7, 8],
        "the three that came last were refused"
    );
    assert_eq!(budget.refused(), 3, "the counter says so");
    assert!(tails[0].src.holds_live_file());
    assert!(!tails[6].src.holds_live_file());
    // a refused one is still refused while the others hold their handles
    assert_eq!(tails[6].try_run_at(ms(1000)), Err(HANDLE_CEILING));
    assert_eq!(budget.refused(), 4);
    assert_eq!(budget.open(), 6);
    // two collectors are switched off: their handles are released at once
    tails[0].src.stop();
    tails[1].src.stop();
    assert_eq!(budget.open(), 4, "released");
    // the refused collectors open their logs now, in the order they ask, and the ceiling holds again
    for i in [6, 7, 8] {
        let r = tails[i].try_run_at(ms(2000));
        assert!(budget.open() <= 6);
        if i == 8 {
            assert_eq!(r, Err(HANDLE_CEILING), "only two handles were free");
        } else {
            assert!(r.is_ok(), "collector {i}: {r:?}");
        }
    }
    assert_eq!(budget.open(), 6);
    // everything dropped gives everything back
    drop(tails);
    assert_eq!(budget.open(), 0, "no handle is left in the books");
}

#[test]
fn a_collector_that_was_refused_still_starts_at_the_end_of_its_log() {
    // the first successful open of a collector honours "no history" (from_start = false): a refusal is not
    // an attempt, so the history that is in the file is not replayed when a handle is free at last
    let budget = HandleBudget::new(1);
    let tails = collectors(2, &budget);
    assert!(tails[0].try_run_at(ms(0)).is_ok());
    append(&tails[1].path(), &(1..=3).map(fixed).collect::<String>());
    assert_eq!(tails[1].try_run_at(ms(1000)), Err(HANDLE_CEILING));
    tails[0].src.stop();
    let s = tails[1].run_at(ms(2000));
    assert_eq!(s.lines, 0.0, "the three old lines are history");
    append(&tails[1].path(), &fixed(4));
    assert_eq!(tails[1].lines(ms(3000)), 1.0);
}

#[test]
fn a_rotation_at_the_ceiling_reads_the_old_file_and_opens_the_new_one_when_a_handle_is_free() {
    let budget = HandleBudget::new(2);
    let tails = collectors(2, &budget);
    for t in &tails {
        t.run_at(ms(0));
    }
    assert_eq!(budget.open(), 2);
    let a = &tails[0];
    append(&a.path(), &(1..=3).map(fixed).collect::<String>());
    std::fs::rename(a.path(), a.rel("rotated.log")).unwrap();
    std::fs::write(a.path(), fixed(4)).unwrap();
    // the new file cannot be opened: the run fails with the class, and the old file is still read
    assert_eq!(a.try_run_at(ms(1000)), Err(HANDLE_CEILING));
    assert_eq!(budget.open(), 2, "never over the ceiling");
    assert!(!a.src.holds_live_file());
    assert_eq!(a.src.lingering(), 1, "the old file was read to its end");
    // another collector lets go: the new file is opened and read from its beginning
    tails[1].src.stop();
    assert_eq!(
        budget.open(),
        1,
        "only the old file of the first collector is held"
    );
    let s = a.run_at(ms(2000));
    assert_eq!(
        s.lines, 4.0,
        "three lines of the old file and the one of the new, each once"
    );
    assert!(a.src.holds_live_file());
    assert!(budget.open() <= 2);
}

#[test]
fn a_collector_makes_room_for_its_own_new_log_by_letting_go_of_a_finished_old_one() {
    // ceiling 2, one collector: the live file and one old file fill it; the next rotation needs a handle
    // for the new file, and the finished old file (waiting out its grace) gives it up first
    let budget = HandleBudget::new(2);
    let tails = collectors(1, &budget);
    let t = &tails[0];
    t.run_at(ms(0));
    let mut next = 1;
    let mut written = 0.0;
    for r in 1..=6u64 {
        let text: String = (next..next + 2).map(fixed).collect();
        next += 2;
        written += 2.0;
        append(&t.path(), &text);
        std::fs::rename(t.path(), t.rel(&format!("old{r}.log"))).unwrap();
        std::fs::write(t.path(), "").unwrap();
        let s = t
            .try_run_at(ms(r * 100))
            .unwrap_or_else(|e| panic!("round {r}: {e}"));
        assert!(budget.open() <= 2, "round {r}: {} open", budget.open());
        assert!(s.lines <= written);
    }
    assert_eq!(budget.refused(), 0, "it never had to refuse itself");
    assert_eq!(t.lines(ms(10_000)), written);
}

#[test]
fn the_ceiling_is_said_once_when_it_is_hit_and_once_when_it_is_over() {
    let (_guard, logs) = capture_logs();
    let budget = HandleBudget::new(2);
    let tails = collectors(4, &budget);
    for t in &tails {
        let _ = t.try_run_at(ms(0));
    }
    for t in &tails {
        let _ = t.try_run_at(ms(1000));
    }
    let text = logs.text();
    assert_eq!(budget.refused(), 4, "two collectors refused, twice");
    assert_eq!(
        text.matches("log tail DEGRADED").count(),
        1,
        "said once, not at every refused run: {text}"
    );
    assert!(
        text.contains("ceiling on file handles") && text.contains("handle_ceiling"),
        "the message names the ceiling and the class: {text}"
    );
    assert!(
        text.contains("ceiling=2") && text.contains("open=2"),
        "{text}"
    );
    // room again: one collector is stopped and another one is given a handle with room to spare
    tails[0].src.stop();
    tails[1].src.stop();
    assert!(tails[2].try_run_at(ms(2000)).is_ok());
    let text = logs.text();
    assert_eq!(
        text.matches("handles are available again").count(),
        1,
        "{text}"
    );
}

#[test]
fn the_ceiling_is_never_exceeded_by_collectors_on_threads_that_rotate_their_logs() {
    // 24 collectors on 8 threads against a ceiling of 10 (each wants up to 5): the invariant holds in
    // every interleaving, and every handle is given back at the end
    let budget = HandleBudget::new(10);
    let tails = collectors(24, &budget);
    let worst = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for chunk in tails.chunks(3) {
            let (budget, worst) = (&budget, &worst);
            scope.spawn(move || {
                for round in 0..30u64 {
                    for t in chunk {
                        let _ = t.try_run_at(ms(round * 100));
                        worst.fetch_max(budget.open(), Ordering::SeqCst);
                        append(&t.path(), &fixed(round));
                        let _ = std::fs::rename(t.path(), t.rel(&format!("{}.{round}", t.name)));
                        let _ = std::fs::write(t.path(), "");
                        let _ = t.try_run_at(ms(round * 100 + 50));
                        worst.fetch_max(budget.open(), Ordering::SeqCst);
                    }
                }
            });
        }
    });
    assert!(
        worst.load(Ordering::SeqCst) <= 10,
        "the most handles ever seen open: {}",
        worst.load(Ordering::SeqCst)
    );
    assert!(budget.open() <= 10);
    drop(tails);
    assert_eq!(budget.open(), 0, "every handle was given back");
}

// ── Windows: the real system's answers ──────────────────────────────────────────────────────────

#[cfg(windows)]
mod windows {
    use super::*;
    use std::io::ErrorKind;
    use std::os::windows::fs::OpenOptionsExt;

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

    #[test]
    fn the_failed_open_of_a_log_says_whether_the_name_is_free_or_held() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        let name = path.to_string_lossy().into_owned();
        // no such file: NotFound
        assert_eq!(
            open_regular(&name).err().map(|e| e.kind()),
            Some(ErrorKind::NotFound)
        );
        // a POSIX delete under an open handle (what `std::fs::remove_file` does here): the name is free
        std::fs::write(&path, "x\n").unwrap();
        let (held, _) = open_regular(&name).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            open_regular(&name).err().map(|e| e.kind()),
            Some(ErrorKind::NotFound),
            "a POSIX-deleted name is free"
        );
        drop(held);
        // a classic delete under an open handle: the name is held by the delete that waits for the handle
        std::fs::write(&path, "x\n").unwrap();
        let (held, _) = open_regular(&name).unwrap();
        classic_delete(&path);
        let kind = open_regular(&name).err().map(|e| e.kind());
        assert!(
            kind.is_some() && kind != Some(ErrorKind::NotFound),
            "a classically deleted name is held, and is not NotFound: {kind:?}"
        );
        drop(held);
    }

    #[test]
    fn a_classically_deleted_log_with_a_backlog_is_given_up_but_a_posix_deleted_one_is_not() {
        // the two deletes side by side on the real system, through the real tail (no fakes): the classic one
        // keeps the name, the backlog is given up and the writer can create the log; the POSIX one leaves
        // the name free and the backlog is read on
        let classic = Tail::build(
            Arc::new(tempfile::tempdir().unwrap()),
            "app.log",
            true,
            |s| s.with_run_budget(100),
        );
        classic.run_at(ms(0));
        append(&classic.path(), &(1..=20).map(fixed).collect::<String>());
        assert_eq!(classic.lines(ms(1000)), 2.0);
        classic_delete(&classic.path());
        assert_eq!(classic.try_run_at(ms(2000)), Err("file"));
        assert_eq!(classic.src.given_up().0, 1, "the classic delete: given up");
        std::fs::write(classic.path(), fixed(21)).expect("the writer can create the log");

        let posix = Tail::build(
            Arc::new(tempfile::tempdir().unwrap()),
            "app.log",
            true,
            |s| s.with_run_budget(100),
        );
        posix.run_at(ms(0));
        append(&posix.path(), &(1..=20).map(fixed).collect::<String>());
        assert_eq!(posix.lines(ms(1000)), 2.0);
        std::fs::remove_file(posix.path()).unwrap();
        let _ = posix.try_run_at(ms(2000));
        assert_eq!(
            posix.src.given_up(),
            (0, 0),
            "the POSIX delete: not given up"
        );
        std::fs::write(posix.path(), fixed(21)).unwrap();
        let mut last = posix.run_at(ms(3000));
        for at in 4..60 {
            last = posix.run_at(ms(at * 1000));
        }
        assert_eq!(last.lines, 21.0);
    }
}
