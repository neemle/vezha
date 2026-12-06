//! VEZHA-208 S4c-4: the two findings the QA of S4c-3 queued for this slice, held by tests.
//!
//! * F-1 (Windows): a finished rotated file in its grace is let go at once when the rotator deleted it the
//!   CLASSIC way (delete on close: the file keeps its own name while the tail holds it), WHATEVER the state of
//!   the live name. Until S4c-4 it was let go at once only while the live name was blocked, so a rotator that
//!   deleted `app.log.1` and rotated onto that name again was refused (`PermissionDenied`) for the whole grace
//!   and the run after it. A file that is delete pending in another way (a POSIX delete, a file replaced by a
//!   rename over it) has no name any more and keeps its grace: the writer that still holds it goes on writing
//!   into it (the first version of this fix released every delete-pending file and lost those lines: the
//!   native test `qa_a_log_replaced_by_renaming_a_new_file_over_it_...` found it). The Linux tests fake the
//!   Windows answers "delete pending" and "classic, own name held" for chosen files (`Deleted`: by the
//!   identity of the file the handle is of, so the live log and the other rotated files do not answer); the
//!   module `windows` asks the real system.
//! * F-2: the ceiling on the handles of the log collectors is `MAX_COLLECTORS + HANDLE_HEADROOM`; a rotation
//!   needs the new file's handle while the old one waits out its grace, so with a ceiling equal to the number
//!   of collectors every collector that rotated was refused once. The tests go through the real loader.
//!
//! No test here depends on how long the host took: the clock of a run is an argument (`started`) wherever the
//! grace matters; the loader tests (the real collectors, the real clock) assert counts that do not depend on
//! it (refusals happen at the first look after the rotation, and nothing here waits for a grace to end).

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::file_identity::{same_file, Identify, Identity, Native};
use super::sources::log_parse::{
    HandleBudget, LogSource, HANDLE_HEADROOM, MAX_OPEN_HANDLES, RETIRED_GRACE,
};
use super::sources::Source;
use super::testkit::*;

const DEF: &str = "schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 5\n[source]\nkind = \"log_parse\"\n[metrics.lines]\nkind = \"counter\"\nexpr = 'ERROR id=\\d+'\n";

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

/// The files that answer "delete pending" (and, for the classic delete, "my own name is held"), chosen by
/// identity: what the handle of a file that the rotator deleted says on Windows, while the live log and the
/// other files of the rotation say no.
#[derive(Clone, Default)]
struct Deleted {
    classic: Arc<Mutex<Vec<Identity>>>,
    posix: Arc<Mutex<Vec<Identity>>>,
}

fn is_in(list: &Mutex<Vec<Identity>>, file: &File) -> bool {
    match Native.of_handle(file) {
        Ok(id) => list.lock().unwrap().iter().any(|d| same_file(d, &id)),
        Err(_) => false,
    }
}

impl Deleted {
    /// The file that `path` names now is deleted the classic way (delete pending, its own name held).
    fn classic(&self, path: &Path) {
        let id = Native.of_path(&path.to_string_lossy()).unwrap();
        self.classic.lock().unwrap().push(id);
    }

    /// The file that `path` names now is deleted with POSIX semantics, or replaced by a rename over it
    /// (delete pending, no name any more).
    fn posix(&self, path: &Path) {
        let id = Native.of_path(&path.to_string_lossy()).unwrap();
        self.posix.lock().unwrap().push(id);
    }

    /// The answer "delete pending": both kinds.
    fn pending(&self) -> impl Fn(&File) -> bool + Send + Sync + 'static {
        let me = self.clone();
        move |file| is_in(&me.classic, file) || is_in(&me.posix, file)
    }

    /// The answer "deleted the classic way, its own name is held": the first kind only.
    fn named(&self) -> impl Fn(&File) -> bool + Send + Sync + 'static {
        let me = self.clone();
        move |file| is_in(&me.classic, file)
    }
}

/// A tail on `<dir>/app.log`, a budget of its own, the clock of a run chosen by the test.
struct Tail {
    dir: tempfile::TempDir,
    src: LogSource,
    t0: Instant,
    deleted: Deleted,
    budget: Arc<HandleBudget>,
}

impl Tail {
    fn new(run_budget: Option<usize>) -> Tail {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.log");
        std::fs::write(&path, "").unwrap();
        let binding = format!("file = '{}'", path.to_string_lossy());
        let deleted = Deleted::default();
        let budget = HandleBudget::new(10);
        let mut src = LogSource::new(&plan(DEF, &binding))
            .unwrap()
            .with_handles(budget.clone())
            .with_delete_pending(deleted.pending())
            .with_own_name_held(deleted.named());
        if let Some(bytes) = run_budget {
            src = src.with_run_budget(bytes);
        }
        Tail {
            dir,
            src,
            t0: Instant::now(),
            deleted,
            budget,
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("app.log")
    }

    fn rel(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Rotate by rename (`app.log` becomes `to`) and make the log again: the live name is free and opens.
    fn rotate_to(&self, to: &str) {
        std::fs::rename(self.path(), self.rel(to)).unwrap();
        std::fs::write(self.path(), "").unwrap();
    }

    /// One run at `at`: the lines counted so far.
    fn lines(&self, at: Duration) -> f64 {
        let mut em = Emitter::new("lg", "inst", 5);
        self.src
            .run(&mut em, self.t0 + at)
            .unwrap_or_else(|e| panic!("the run at {at:?} failed: {}", e.0));
        let rows: Vec<_> = em.into_points().iter().map(row).collect();
        value_of(&rows, "app.lg.lines", "").unwrap_or(0.0)
    }
}

// ── F-1: a finished file that is deleted is let go at the look that finds it so ─────────────────

#[test]
fn a_finished_file_that_the_rotator_deletes_is_let_go_at_the_next_look_while_the_live_name_is_open()
{
    // the twin of the QA's native repro: the rotation by rename has made the new log (the live name opens: it
    // is NOT blocked), the old file was read to its end and waits out its grace; then the rotator deletes the
    // rotated file (delete pending). The next look lets it go, long before the grace is over
    let t = Tail::new(None);
    t.lines(ms(0));
    append(&t.path(), &fixed(1));
    t.rotate_to("app.log.1");
    assert_eq!(t.lines(ms(1000)), 1.0);
    assert_eq!(
        t.src.lingering(),
        1,
        "the finished file waits out its grace"
    );
    assert_eq!(t.budget.open(), 2, "the live file and the old one");
    t.deleted.classic(&t.rel("app.log.1"));
    assert_eq!(t.lines(ms(1100)), 1.0);
    assert_eq!(t.src.lingering(), 0, "deleted: let go at the look");
    assert_eq!(t.budget.open(), 1, "its handle is back in the books");
    assert_eq!(
        t.src.given_up(),
        (0, 0),
        "it was read to its end: not given up"
    );
    assert!(t.src.holds_live_file());
}

#[test]
fn a_line_written_before_the_delete_is_read_in_the_run_that_lets_the_file_go() {
    // the release comes AFTER the read of the run: a line that the writer put into the rotated file before the
    // rotator deleted it is counted, then the file goes
    let t = Tail::new(None);
    t.lines(ms(0));
    append(&t.path(), &fixed(1));
    t.rotate_to("app.log.1");
    assert_eq!(t.lines(ms(1000)), 1.0);
    append(&t.rel("app.log.1"), &fixed(2));
    t.deleted.classic(&t.rel("app.log.1"));
    assert_eq!(t.lines(ms(1100)), 2.0, "read, then let go");
    assert_eq!(t.src.lingering(), 0);
    assert_eq!(t.budget.open(), 1);
}

#[test]
fn a_finished_file_that_is_not_deleted_still_waits_out_its_grace() {
    // the control: only the "delete pending" answer shortens the grace
    let t = Tail::new(None);
    t.lines(ms(0));
    append(&t.path(), &fixed(1));
    t.rotate_to("app.log.1");
    assert_eq!(t.lines(ms(1000)), 1.0);
    let g = RETIRED_GRACE.as_millis() as u64;
    assert_eq!(t.lines(ms(1000 + g - 100)), 1.0);
    assert_eq!(t.src.lingering(), 1, "not deleted: held to the deadline");
    assert_eq!(t.lines(ms(1000 + g)), 1.0);
    assert_eq!(t.src.lingering(), 0, "the last look at the deadline");
}

#[test]
fn only_the_finished_file_that_is_deleted_is_let_go_not_the_others_in_grace() {
    // two finished files in grace; the rotator deletes the first: the second keeps waiting
    let t = Tail::new(None);
    t.lines(ms(0));
    append(&t.path(), &fixed(1));
    t.rotate_to("app.log.1");
    assert_eq!(t.lines(ms(1000)), 1.0);
    append(&t.path(), &fixed(2));
    t.rotate_to("app.log.2");
    assert_eq!(t.lines(ms(2000)), 2.0);
    assert_eq!(t.src.lingering(), 2);
    t.deleted.classic(&t.rel("app.log.1"));
    assert_eq!(t.lines(ms(2100)), 2.0);
    assert_eq!(t.src.lingering(), 1, "the other one is still in its grace");
    assert_eq!(t.budget.open(), 2, "the live file and the second old file");
    // a late line into the second file is still read (it is looked at)
    append(&t.rel("app.log.2"), &fixed(3));
    assert_eq!(t.lines(ms(2200)), 3.0);
}

#[test]
fn a_deleted_backlog_is_still_read_on_while_the_live_name_opens() {
    // the rule for a file with unread bytes is NOT changed by this slice: it is given up only while the live
    // name is in the way. Here the new log opens, so the deleted backlog is read on, to its end, and then let
    // go at the look that finds its end
    let t = Tail::new(Some(100));
    t.lines(ms(0));
    append(&t.path(), &(1..=20).map(fixed).collect::<String>());
    assert_eq!(t.lines(ms(1000)), 2.0, "100 bytes of 1000");
    t.rotate_to("app.log.1");
    t.deleted.classic(&t.rel("app.log.1"));
    let mut at = 2000;
    let mut seen = t.lines(ms(at));
    assert_eq!(
        t.src.retired(),
        1,
        "the rotation is seen: the backlog waits"
    );
    while t.src.retired() > 0 {
        at += 1000;
        seen = t.lines(ms(at));
        assert!(at < 100_000, "the backlog never drained");
    }
    assert_eq!(seen, 20.0, "all 20 lines of the deleted backlog");
    assert_eq!(t.src.given_up(), (0, 0), "nothing was given up");
    assert_eq!(t.src.lingering(), 0, "and the finished file is let go");
}

#[test]
fn a_finished_file_that_is_delete_pending_without_its_name_keeps_its_grace_and_its_late_lines() {
    // a POSIX delete, or a file replaced by a rename over it: delete pending, but its name is gone and nobody
    // is kept from creating anything. The writer that still holds it goes on writing into it: those lines
    // are read in the grace. A rule that let every delete-pending file go at once (the first version of the
    // fix of F-1, and the literal reading of the decision) loses them on Windows: the native test
    // `qa_a_log_replaced_by_renaming_a_new_file_over_it_is_read_to_its_end_and_graced` is the real witness
    let t = Tail::new(None);
    t.lines(ms(0));
    append(&t.path(), &fixed(1));
    t.rotate_to("app.log.1");
    assert_eq!(t.lines(ms(1000)), 1.0);
    t.deleted.posix(&t.rel("app.log.1"));
    append(&t.rel("app.log.1"), &fixed(2));
    assert_eq!(t.lines(ms(1100)), 2.0);
    assert_eq!(t.src.lingering(), 1, "no name is held: the grace runs");
    assert_eq!(t.budget.open(), 2);
    append(&t.rel("app.log.1"), &fixed(3));
    assert_eq!(t.lines(ms(1200)), 3.0, "a late line is read in the grace");
    let g = RETIRED_GRACE.as_millis() as u64;
    assert_eq!(t.lines(ms(1000 + g)), 3.0);
    assert_eq!(t.src.lingering(), 0, "and the grace ends at its deadline");
}

#[test]
fn the_place_where_ntfs_keeps_a_deleted_file_is_not_a_name() {
    use super::sources::file_identity::names_a_deleted_file;
    // what GetFinalPathNameByHandle gave for a POSIX-deleted file and for one replaced by a rename (native probe)
    assert!(names_a_deleted_file(
        r"\\?\C:\$Extend\$Deleted\000C0000000FC550552C7DD2"
    ));
    assert!(names_a_deleted_file(r"\\?\c:\$EXTEND\$DELETED\0001"));
    // the real name of a file that waits for its handle after a classic delete
    assert!(!names_a_deleted_file(r"\\?\C:\Users\x\logs\app.log.1"));
    assert!(!names_a_deleted_file(r"\\?\C:\logs\$Deleted\app.log"));
    assert!(!names_a_deleted_file(r"\\?\C:\logs\$Extend\app.log"));
    assert!(!names_a_deleted_file(""));
}

// ── F-2: the ceiling has headroom ───────────────────────────────────────────────────────────────

#[test]
fn the_ceiling_is_the_most_collectors_plus_the_named_headroom() {
    use crate::adapters::declarative::loader::MAX_COLLECTORS;
    assert_eq!(HANDLE_HEADROOM, 32);
    assert_eq!(MAX_OPEN_HANDLES, MAX_COLLECTORS + HANDLE_HEADROOM);
    // the soft limit of systemd is 1024 descriptors
    const _: () = assert!(MAX_OPEN_HANDLES < 1024);
}

/// A configuration directory with the definition `lg` and one enabled log collector per name.
struct Store {
    root: tempfile::TempDir,
}

impl Store {
    fn with_logs(names: &[String]) -> Store {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        std::fs::create_dir_all(dir.join("collectors")).unwrap();
        std::fs::write(dir.join("collectors").join("lg.toml"), DEF).unwrap();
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

    fn log(&self, name: &str) -> PathBuf {
        self.root.path().join(format!("{name}.log"))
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

/// The values of the points of one run of a collector.
type Collector = Arc<crate::adapters::declarative::collector::DeclarativeCollector>;

fn up(c: &Collector) -> f64 {
    value_of(&run_once(c), "app.lg.up", "").expect("an up point")
}

fn lines_of(c: &Collector) -> f64 {
    value_of(&run_once(c), "app.lg.lines", "").unwrap_or(0.0)
}

/// `MAX_COLLECTORS` log collectors on the real loader with the agent's ceiling; all have started and are up.
/// `rotated` of them (the first ones) get a line and are rotated by rename at once. Returns the first look
/// after the rotation of each collector (its `up`), the second, and the books.
struct Rotation {
    collectors: Vec<Collector>,
    first: Vec<f64>,
    second: Vec<f64>,
    budget: Arc<HandleBudget>,
    // keeps the logs alive
    _store: Store,
}

fn rotate(rotated: usize) -> Rotation {
    use crate::adapters::declarative::loader::{load_with_handles, MAX_COLLECTORS};
    use crate::adapters::declarative::pack::format::PackKeys;
    let names: Vec<String> = (0..MAX_COLLECTORS).map(|i| format!("c{i}")).collect();
    let store = Store::with_logs(&names);
    let budget = HandleBudget::new(MAX_OPEN_HANDLES);
    let loaded = load_with_handles(&store, PackKeys::embedded(), budget.clone());
    assert!(loaded.rejected.is_empty(), "{}", loaded.rejected.len());
    assert_eq!(loaded.collectors.len(), MAX_COLLECTORS);
    // the collectors come in the order of the names or not: key them by their log
    let collectors: Vec<Collector> = loaded.collectors.into_iter().map(|(_, c, _)| c).collect();
    assert!(collectors.iter().all(|c| up(c) == 1.0));
    assert_eq!(budget.open(), MAX_COLLECTORS);
    for name in names.iter().take(rotated) {
        append(&store.log(name), &fixed(1));
        std::fs::rename(store.log(name), store.root.path().join(format!("{name}.1"))).unwrap();
        std::fs::write(store.log(name), "").unwrap();
    }
    let first: Vec<f64> = collectors.iter().map(up).collect();
    let second: Vec<f64> = collectors.iter().map(up).collect();
    Rotation {
        collectors,
        first,
        second,
        budget,
        _store: store,
    }
}

#[test]
fn as_many_logs_rotating_at_once_as_the_headroom_refuse_no_collector_through_the_loader() {
    // the N-1 case of the QA (a rotation needs a second handle while the old file waits out its grace; with a
    // ceiling equal to the number of collectors, or one spare, nearly every collector was refused): the
    // headroom's worth of collectors rotating at once are all served and nobody is refused
    let r = rotate(HANDLE_HEADROOM);
    assert!(
        r.first.iter().all(|u| *u == 1.0),
        "no collector is refused at the first look after the rotation"
    );
    assert_eq!(r.budget.refused(), 0, "nothing was refused at the ceiling");
    assert!(r.second.iter().all(|u| *u == 1.0));
    assert!(r.budget.open() <= MAX_OPEN_HANDLES);
}

#[test]
fn one_log_more_than_the_headroom_rotating_at_once_is_refused_once_and_recovers() {
    let r = rotate(HANDLE_HEADROOM + 1);
    let refused = r.first.iter().filter(|u| **u == 0.0).count();
    assert_eq!(refused, 1, "exactly the one without a spare handle");
    assert_eq!(r.budget.refused(), 1);
    assert!(
        r.second.iter().all(|u| *u == 1.0),
        "it recovers at its next run"
    );
    // nothing of it was lost: each rotated log had one line, counted once; the others had none
    let counted: Vec<f64> = r.collectors.iter().map(lines_of).collect();
    assert_eq!(
        counted.iter().filter(|l| **l == 1.0).count(),
        HANDLE_HEADROOM + 1
    );
    assert!(
        counted.iter().all(|l| *l == 1.0 || *l == 0.0),
        "{counted:?}"
    );
    assert!(r.budget.open() <= MAX_OPEN_HANDLES);
}

#[test]
fn every_log_rotating_at_once_refuses_only_the_collectors_over_the_headroom_once() {
    // the worst case that remains, stated: a rotation of EVERY log at once needs 2 x MAX_COLLECTORS handles
    // for the grace; the ceiling gives the headroom's worth of collectors their second handle and the rest
    // are refused once each (class `handle_ceiling`, `up` 0), recover at their next run, and lose no line
    use crate::adapters::declarative::loader::MAX_COLLECTORS;
    let r = rotate(MAX_COLLECTORS);
    let refused = r.first.iter().filter(|u| **u == 0.0).count();
    assert_eq!(refused, MAX_COLLECTORS - HANDLE_HEADROOM);
    assert_eq!(
        r.budget.refused(),
        (MAX_COLLECTORS - HANDLE_HEADROOM) as u64
    );
    assert!(r.second.iter().all(|u| *u == 1.0), "all recover");
    let all: Vec<f64> = r.collectors.iter().map(lines_of).collect();
    assert!(all.iter().all(|l| *l == 1.0), "no line is lost");
    assert!(r.budget.open() <= MAX_OPEN_HANDLES);
}

// ── Windows: the real system's answers ──────────────────────────────────────────────────────────

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::adapters::declarative::sources::file_identity::open_regular;
    use std::os::windows::fs::OpenOptionsExt;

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

    /// A tail with no fakes (the system's own "delete pending") and a budget of its own.
    fn native() -> (tempfile::TempDir, LogSource, Instant, Arc<HandleBudget>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.log");
        std::fs::write(&path, "").unwrap();
        let binding = format!("file = '{}'", path.to_string_lossy());
        let budget = HandleBudget::new(10);
        let src = LogSource::new(&plan(DEF, &binding))
            .unwrap()
            .with_handles(budget.clone());
        (dir, src, Instant::now(), budget)
    }

    fn run(src: &LogSource, t0: Instant, at: Duration) -> f64 {
        let mut em = Emitter::new("lg", "inst", 5);
        src.run(&mut em, t0 + at)
            .unwrap_or_else(|e| panic!("the run at {at:?} failed: {}", e.0));
        let rows: Vec<_> = em.into_points().iter().map(row).collect();
        value_of(&rows, "app.lg.lines", "").unwrap_or(0.0)
    }

    #[test]
    fn a_classically_deleted_finished_file_is_let_go_at_the_look_and_its_name_is_free_natively() {
        // the real system, no fakes, the rotator's whole sequence twice over: rename, classic delete of the
        // rotated file, a look, and the name is made again at once; then again onto the same name
        let (dir, src, t0, budget) = native();
        let log = dir.path().join("app.log");
        let old = dir.path().join("app.log.1");
        run(&src, t0, ms(0));
        for round in 1..=2u64 {
            append(&log, &fixed(round));
            std::fs::rename(&log, &old).unwrap();
            std::fs::write(&log, "").unwrap();
            let at = round * 10_000;
            assert_eq!(run(&src, t0, ms(at)), round as f64);
            assert_eq!(src.lingering(), 1, "round {round}: in grace");
            assert_eq!(budget.open(), 2);
            classic_delete(&old);
            // the next look, inside the grace
            assert_eq!(run(&src, t0, ms(at + 100)), round as f64);
            assert_eq!(src.lingering(), 0, "round {round}: let go at the look");
            assert_eq!(budget.open(), 1);
            // the rotator's next move onto that name works at once
            std::fs::write(&old, "free\n").expect("the rotated name is free after the look");
            std::fs::remove_file(&old).unwrap();
        }
        assert_eq!(src.given_up(), (0, 0));
    }

    #[test]
    fn a_posix_deleted_finished_file_keeps_its_grace_and_the_late_lines_of_its_writer_natively() {
        // `std::fs::remove_file` on a current Windows frees the name at once; the handle of the tail answers
        // "delete pending" but the file has no name: the grace runs, and a writer that still holds the file
        // (it shares delete, as a rotator needs) goes on writing into it
        let (dir, src, t0, budget) = native();
        let log = dir.path().join("app.log");
        let old = dir.path().join("app.log.1");
        run(&src, t0, ms(0));
        let mut writer = std::fs::OpenOptions::new()
            .append(true)
            .share_mode(7)
            .open(&log)
            .unwrap();
        writer.write_all(fixed(1).as_bytes()).unwrap();
        std::fs::rename(&log, &old).unwrap();
        std::fs::write(&log, "").unwrap();
        assert_eq!(run(&src, t0, ms(1000)), 1.0);
        assert_eq!(src.lingering(), 1);
        std::fs::remove_file(&old).unwrap();
        writer.write_all(fixed(2).as_bytes()).unwrap();
        assert_eq!(run(&src, t0, ms(1100)), 2.0, "the late line is read");
        assert_eq!(src.lingering(), 1, "no name is held: the grace runs");
        assert_eq!(budget.open(), 2);
        drop(writer);
        assert_eq!(run(&src, t0, ms(1000) + RETIRED_GRACE), 2.0);
        assert_eq!(src.lingering(), 0, "and the grace ends at its deadline");
    }

    #[test]
    fn the_system_says_classic_only_for_a_classic_delete() {
        // the discriminator, natively: `own_name_held` is true for a file deleted on close (it keeps its own
        // name while a handle is open), false for a POSIX delete, a replace by rename, a rename aside and a
        // file that is not deleted at all
        let dir = tempfile::tempdir().unwrap();
        let p = |name: &str| dir.path().join(name);
        let open = |path: &Path| open_regular(&path.to_string_lossy()).unwrap().0;
        // not deleted
        std::fs::write(p("plain.log"), "x\n").unwrap();
        let held = open(&p("plain.log"));
        assert!(!Native.own_name_held(&held));
        // renamed aside
        std::fs::rename(p("plain.log"), p("aside.log")).unwrap();
        assert!(!Native.own_name_held(&held));
        // renamed aside and then deleted the classic way
        classic_delete(&p("aside.log"));
        assert!(Native.delete_pending(&held));
        assert!(Native.own_name_held(&held), "classic: the name is held");
        drop(held);
        // POSIX delete
        std::fs::write(p("posix.log"), "x\n").unwrap();
        let held = open(&p("posix.log"));
        std::fs::remove_file(p("posix.log")).unwrap();
        assert!(Native.delete_pending(&held));
        assert!(!Native.own_name_held(&held), "POSIX: no name left");
        drop(held);
        // replaced by a rename over it
        std::fs::write(p("over.log"), "old\n").unwrap();
        std::fs::write(p("over.tmp"), "new\n").unwrap();
        let held = open(&p("over.log"));
        std::fs::rename(p("over.tmp"), p("over.log")).unwrap();
        assert!(Native.delete_pending(&held));
        assert!(!Native.own_name_held(&held), "replaced: no name left");
    }
}
