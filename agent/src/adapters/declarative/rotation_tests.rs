//! The identity of the file a log tail holds, and the rotations that follow from it (VEZHA-208 S4c).
//!
//! Three layers. (1) The decision, `judge` and `same_file`, over plain values. (2) The sequences of a rotation
//! through `check` with a scripted `Identify` (the values Windows gives, made on any system). (3) Real files in
//! a temp dir, through the real `LogSource`, on both systems: rotation by rename, by copy and truncate, by
//! delete and recreate, a file that goes away and comes back, sharing and a long path. The Windows-only tests
//! are the ones that need Windows behaviour (a delete that waits for the last handle, a writer that denies
//! sharing).

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::file_identity::{
    check, judge, same_file, Identify, Identity, Seen, Verdict, HEAD_BYTES,
};
use super::sources::log_parse::LogSource;
use super::sources::Source;
use super::testkit::*;

// ── 1. the decision ──────────────────────────────────────────────────────────────────────────────

fn id(volume: u64, index: u64) -> Identity {
    Identity {
        id: Some((volume, index)),
        created: Some(1),
        head: Vec::new(),
    }
}

fn fp(created: Option<u64>, head: &[u8]) -> Identity {
    Identity {
        id: None,
        created,
        head: head.to_vec(),
    }
}

#[test]
fn the_same_volume_and_index_is_the_same_file_whatever_else_differs() {
    let mut a = id(7, 100);
    let mut b = id(7, 100);
    a.created = Some(1);
    b.created = Some(2);
    b.head = b"other".to_vec();
    assert!(same_file(&a, &b));
}

#[test]
fn another_index_or_another_volume_is_another_file() {
    assert!(!same_file(&id(7, 100), &id(7, 101)));
    assert!(!same_file(&id(7, 100), &id(8, 100)));
    assert!(!same_file(&id(7, 100), &id(8, 101)));
}

#[test]
fn the_unix_identity_is_the_inode_alone() {
    assert_eq!(Identity::inode(42).id, Some((0, 42)));
    assert!(same_file(&Identity::inode(42), &Identity::inode(42)));
    assert!(!same_file(&Identity::inode(42), &Identity::inode(43)));
    assert_eq!(Identity::inode(42).created, None);
    assert!(Identity::inode(42).head.is_empty());
}

#[test]
fn without_an_index_the_creation_time_and_the_head_decide() {
    let h = b"2026-12-03 start of log\n";
    assert!(same_file(&fp(Some(5), h), &fp(Some(5), h)));
    assert!(
        !same_file(&fp(Some(5), h), &fp(Some(6), h)),
        "created later"
    );
    assert!(
        !same_file(&fp(Some(5), h), &fp(Some(5), b"2026-12-03 another log\n")),
        "another beginning"
    );
}

#[test]
fn a_head_that_has_grown_is_still_the_same_file() {
    let short = b"hello";
    let long = b"hello, and then some more lines";
    assert!(same_file(&fp(Some(5), short), &fp(Some(5), long)));
    assert!(same_file(&fp(Some(5), long), &fp(Some(5), short)));
    assert!(!same_file(&fp(Some(5), b"hellx"), &fp(Some(5), long)));
}

#[test]
fn a_file_with_no_evidence_at_all_is_taken_for_the_same() {
    assert!(same_file(&Identity::default(), &Identity::default()));
    assert!(same_file(&fp(None, b""), &fp(None, b"abc")));
    assert!(
        same_file(&fp(Some(5), b""), &fp(None, b"abc")),
        "one created time is not a pair"
    );
}

#[test]
fn one_side_with_an_index_and_the_other_without_falls_back_to_the_fingerprint() {
    let mut with = id(7, 100);
    with.created = Some(5);
    assert!(same_file(&with, &fp(Some(5), b"")));
    assert!(!same_file(&with, &fp(Some(6), b"")));
}

#[test]
fn the_verdict_follows_the_path() {
    let held = id(7, 100);
    assert_eq!(judge(&held, false, &Seen::File(id(7, 100))), Verdict::Keep);
    assert_eq!(
        judge(&held, false, &Seen::File(id(7, 101))),
        Verdict::Replaced
    );
    // nothing at the path for now, or a path that cannot be looked at: no evidence, keep reading
    assert_eq!(judge(&held, false, &Seen::Missing), Verdict::Keep);
    assert_eq!(judge(&held, false, &Seen::Unreadable), Verdict::Keep);
}

#[test]
fn a_file_deleted_under_the_handle_is_let_go_whatever_the_path_says() {
    let held = id(7, 100);
    for seen in [
        Seen::File(id(7, 100)),
        Seen::File(id(7, 101)),
        Seen::Missing,
        Seen::Unreadable,
    ] {
        assert_eq!(judge(&held, true, &seen), Verdict::Replaced, "{seen:?}");
    }
}

#[test]
fn what_an_error_of_the_path_means() {
    assert_eq!(Seen::of(Ok(id(1, 2))), Seen::File(id(1, 2)));
    assert_eq!(Seen::of(Err(io::ErrorKind::NotFound.into())), Seen::Missing);
    assert_eq!(
        Seen::of(Err(io::ErrorKind::PermissionDenied.into())),
        Seen::Unreadable
    );
    assert_eq!(
        Seen::of(Err(io::Error::from_raw_os_error(32))),
        Seen::Unreadable,
        "a sharing violation (Windows 32) or a broken pipe (Linux) is no evidence"
    );
}

// ── 2. the sequences, through a scripted system ─────────────────────────────────────────────────

/// A system that answers from a script: what the handle is, what the path names at each look, whether
/// the handle's file is deleted.
struct Script {
    handles: RefCell<VecDeque<io::Result<Identity>>>,
    paths: RefCell<VecDeque<io::Result<Identity>>>,
    pending: RefCell<VecDeque<bool>>,
    handle_calls: Cell<usize>,
    path_calls: Cell<usize>,
}

impl Script {
    fn new() -> Script {
        Script {
            handles: RefCell::default(),
            paths: RefCell::default(),
            pending: RefCell::default(),
            handle_calls: Cell::new(0),
            path_calls: Cell::new(0),
        }
    }

    fn path(self, answers: Vec<io::Result<Identity>>) -> Script {
        *self.paths.borrow_mut() = answers.into();
        self
    }

    fn handle(self, answers: Vec<io::Result<Identity>>) -> Script {
        *self.handles.borrow_mut() = answers.into();
        self
    }

    fn pending(self, answers: Vec<bool>) -> Script {
        *self.pending.borrow_mut() = answers.into();
        self
    }
}

impl Identify for Script {
    fn of_handle(&self, _file: &File) -> io::Result<Identity> {
        self.handle_calls.set(self.handle_calls.get() + 1);
        self.handles
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| Err(io::ErrorKind::Other.into()))
    }

    fn of_path(&self, _path: &str) -> io::Result<Identity> {
        self.path_calls.set(self.path_calls.get() + 1);
        self.paths
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| Err(io::ErrorKind::NotFound.into()))
    }

    fn delete_pending(&self, _file: &File) -> bool {
        self.pending.borrow_mut().pop_front().unwrap_or(false)
    }
}

fn many(of: Identity, n: usize) -> Vec<io::Result<Identity>> {
    (0..n).map(|_| Ok(of.clone())).collect()
}

fn gone() -> io::Result<Identity> {
    Err(io::ErrorKind::NotFound.into())
}

/// The looks of a sequence, from the first run after the open on, as verdicts.
fn looks(script: &Script, held: Identity, n: usize) -> Vec<Verdict> {
    let file = tempfile::tempfile().unwrap();
    let mut held = held;
    let mut out = Vec::new();
    for _ in 0..n {
        let v = check(script, &file, &mut held, "/any/path");
        if v == Verdict::Replaced {
            // the tail opens the new file: its identity is the one the path just named
            held = Identity::inode(999);
        }
        out.push(v);
    }
    out
}

#[test]
fn a_rotation_by_rename_is_seen_at_the_first_look_after_it() {
    let s = Script::new().path(vec![Ok(id(1, 10)), Ok(id(1, 10)), Ok(id(1, 11))]);
    assert_eq!(
        looks(&s, id(1, 10), 3),
        vec![Verdict::Keep, Verdict::Keep, Verdict::Replaced]
    );
}

#[test]
fn a_rotation_through_a_gap_without_the_path_is_seen_when_the_new_file_exists() {
    // renamed away (the path is gone), a look or two, then the writer creates the log again
    let s = Script::new().path(vec![
        Ok(id(1, 10)),
        gone(),
        gone(),
        Ok(id(1, 11)),
        Ok(id(1, 11)),
    ]);
    let v = looks(&s, id(1, 10), 4);
    assert_eq!(
        v,
        vec![
            Verdict::Keep,
            Verdict::Keep,
            Verdict::Keep,
            Verdict::Replaced
        ]
    );
}

#[test]
fn copy_and_truncate_keeps_the_identity_and_is_not_a_rotation_for_the_identity() {
    // the shrink of the file is the signal of the tail for this one (the size check of `run`)
    let s = Script::new().path(many(id(1, 10), 5));
    assert!(looks(&s, id(1, 10), 5).iter().all(|v| *v == Verdict::Keep));
}

#[test]
fn delete_and_recreate_with_the_name_taken_over_at_once_is_a_rotation() {
    // a POSIX delete: the name is free at once; the new file has another index
    let s = Script::new().path(vec![Ok(id(1, 10)), Ok(id(1, 12))]);
    assert_eq!(
        looks(&s, id(1, 10), 2),
        vec![Verdict::Keep, Verdict::Replaced]
    );
}

#[test]
fn a_delete_that_waits_for_the_last_handle_makes_the_tail_let_go_before_the_path_changes() {
    // delete pending: the name still exists, it cannot be opened (a path that cannot be looked at), and
    // the writer cannot create it until the tail's handle is closed
    let s = Script::new()
        .path(vec![
            Ok(id(1, 10)),
            Err(io::ErrorKind::PermissionDenied.into()),
        ])
        .pending(vec![false, true]);
    assert_eq!(
        looks(&s, id(1, 10), 2),
        vec![Verdict::Keep, Verdict::Replaced]
    );
}

#[test]
fn a_file_that_is_gone_for_good_is_kept_until_something_takes_its_place() {
    let s = Script::new();
    assert!(looks(&s, id(1, 10), 6).iter().all(|v| *v == Verdict::Keep));
}

#[test]
fn an_identity_with_an_index_is_never_asked_of_the_handle_again() {
    let s = Script::new().path(many(id(1, 10), 4));
    let _ = looks(&s, id(1, 10), 4);
    assert_eq!(s.handle_calls.get(), 0);
    assert_eq!(s.path_calls.get(), 4);
}

#[test]
fn a_fingerprint_is_refreshed_from_the_handle_at_every_look() {
    // the head of a short file grows: the held fingerprint follows it, so that a file that merely grew
    // is not taken for another one
    let s = Script::new()
        .handle(vec![Ok(fp(Some(5), b"abc")), Ok(fp(Some(5), b"abcdef"))])
        .path(vec![
            Ok(fp(Some(5), b"abcdef")),
            Ok(fp(Some(5), b"abcdefgh")),
        ]);
    let v = looks(&s, fp(Some(5), b"ab"), 2);
    assert_eq!(v, vec![Verdict::Keep, Verdict::Keep]);
    assert_eq!(s.handle_calls.get(), 2);
}

#[test]
fn a_file_rewritten_in_place_without_an_index_is_the_same_file_because_the_held_head_follows_it() {
    // copy and truncate on a file system with no file index: the head of the very file changes; the
    // handle shows the new head and so does the path, so the file is not taken for another one
    let s = Script::new()
        .handle(vec![Ok(fp(Some(5), b"the new beginning of it"))])
        .path(vec![Ok(fp(Some(5), b"the new beginning of it"))]);
    assert_eq!(
        looks(&s, fp(Some(5), b"the old beginning of it"), 1),
        vec![Verdict::Keep]
    );
}

#[test]
fn a_handle_that_cannot_be_asked_keeps_the_identity_held() {
    let s = Script::new()
        .handle(vec![Err(io::ErrorKind::Other.into())])
        .path(vec![Ok(fp(Some(5), b"abc"))]);
    assert_eq!(looks(&s, fp(Some(5), b"abc"), 1), vec![Verdict::Keep]);
}

#[test]
fn a_fingerprint_sees_a_rotation_by_the_creation_time() {
    let s = Script::new()
        .handle(many(fp(Some(5), b"same header\n"), 2))
        .path(vec![
            Ok(fp(Some(5), b"same header\n")),
            Ok(fp(Some(9), b"same header\n")),
        ]);
    assert_eq!(
        looks(&s, fp(Some(5), b"same header\n"), 2),
        vec![Verdict::Keep, Verdict::Replaced]
    );
}

#[test]
fn the_head_is_as_long_as_the_fingerprint_holds() {
    assert_eq!(HEAD_BYTES, 64);
}

// ── 3. real files ───────────────────────────────────────────────────────────────────────────────

const DEF: &str = "schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 50\n[source]\nkind = \"log_parse\"\n[metrics.errors]\nkind = \"counter\"\nexpr = 'ERROR'\n";

fn toml_path(p: &std::path::Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

struct Tail {
    dir: tempfile::TempDir,
    src: LogSource,
    t0: Instant,
}

impl Tail {
    fn new() -> Tail {
        Tail::in_dir(tempfile::tempdir().unwrap())
    }

    fn in_dir(dir: tempfile::TempDir) -> Tail {
        Tail::at(dir, "app.log")
    }

    fn at(dir: tempfile::TempDir, rel: &str) -> Tail {
        let path = dir.path().join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, "").unwrap();
        let binding = format!("file = \"{}\"", toml_path(&path));
        let src = LogSource::new(&plan(DEF, &binding)).unwrap();
        Tail {
            dir,
            src,
            t0: Instant::now(),
        }
    }

    fn rel(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn path(&self) -> PathBuf {
        self.rel("app.log")
    }

    /// One run; the counter `errors` when it ran, the class when it failed.
    fn try_run(&self, secs: u64) -> Result<Option<f64>, &'static str> {
        let mut em = Emitter::new("lg", "inst", 50);
        self.src
            .run(&mut em, self.t0 + Duration::from_secs(secs))
            .map_err(|e| e.0)?;
        let rows: Vec<_> = em.into_points().iter().map(row).collect();
        Ok(value_of(&rows, "app.lg.errors", ""))
    }

    fn run(&self, secs: u64) -> Option<f64> {
        self.try_run(secs)
            .unwrap_or_else(|e| panic!("run failed: {e}"))
    }

    /// The first run (the tail starts at the end of what is there).
    fn start(&self) {
        assert_eq!(self.run(0), None);
    }
}

fn append(path: &std::path::Path, text: &str) {
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

#[test]
fn a_rename_rotation_is_followed_even_when_the_new_file_is_longer_than_the_old_position() {
    let t = Tail::new();
    t.start();
    append(&t.path(), "ERROR one\n");
    assert_eq!(t.run(1), Some(1.0));
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    // the new file is longer than the position held in the old one: only the identity sees the change
    let long: String = (0..50).map(|i| format!("ERROR new {i}\n")).collect();
    std::fs::write(t.path(), &long).unwrap();
    assert_eq!(t.run(2), Some(51.0));
    append(&t.path(), "ERROR after\n");
    assert_eq!(t.run(3), Some(52.0));
}

#[test]
fn the_end_of_the_old_file_is_read_before_the_new_one_in_a_rename_rotation() {
    let t = Tail::new();
    t.start();
    append(
        &t.path(),
        "ERROR late line of the old file\nERROR and another\n",
    );
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), "ERROR new\n").unwrap();
    assert_eq!(t.run(1), Some(3.0));
}

#[test]
fn the_old_file_is_still_written_after_the_rename_and_its_tail_is_read_while_the_path_is_empty() {
    // a Windows writer that renames the log and goes on writing to the renamed file for a while; the
    // path names nothing in that time: the tail reads through its handle
    let t = Tail::new();
    t.start();
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    append(&t.rel("app.log.1"), "ERROR written to the renamed file\n");
    assert_eq!(t.run(1), Some(1.0));
    append(&t.rel("app.log.1"), "ERROR and again\n");
    assert_eq!(t.run(2), Some(2.0));
    std::fs::write(t.path(), "ERROR the new file\n").unwrap();
    assert_eq!(t.run(3), Some(3.0));
}

#[test]
fn rotations_in_a_row_are_each_followed_like_logrotate_numbers_them() {
    let t = Tail::new();
    t.start();
    let mut total = 0.0;
    for round in 1..=4u64 {
        append(&t.path(), "ERROR a\nERROR b\n");
        total += 2.0;
        assert_eq!(t.run(round * 2), Some(total), "round {round}");
        // shift the numbered files up and rename the live one to .1
        for n in (1..round).rev() {
            std::fs::rename(
                t.rel(&format!("app.log.{n}")),
                t.rel(&format!("app.log.{}", n + 1)),
            )
            .unwrap();
        }
        std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
        std::fs::write(t.path(), "ERROR first of the new one\n").unwrap();
        total += 1.0;
        assert_eq!(t.run(round * 2 + 1), Some(total), "round {round} after");
    }
}

#[test]
fn two_rotations_between_two_runs_lose_the_middle_file_and_nothing_else() {
    // the documented limit of every tailer: a file that was created and rotated away between two looks
    // is never held
    let t = Tail::new();
    t.start();
    append(&t.path(), "ERROR old\n");
    std::fs::rename(t.path(), t.rel("app.log.2")).unwrap();
    std::fs::write(t.path(), "ERROR middle 1\nERROR middle 2\n").unwrap();
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), "ERROR now\n").unwrap();
    assert_eq!(t.run(1), Some(2.0), "the old tail and the live file");
}

#[test]
fn a_partial_line_of_the_old_file_does_not_stick_to_the_first_line_of_the_new_one() {
    let t = Tail::new();
    t.start();
    append(&t.path(), "ERROR whole\nERRO"); // the writer stopped in the middle of a line
    assert_eq!(t.run(1), Some(1.0));
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), "R is how the new file begins\nERROR second\n").unwrap();
    // "ERRO" + "R is how ..." would be an ERROR line; the carry of the old file is dropped
    assert_eq!(t.run(2), Some(2.0));
}

#[test]
fn copy_and_truncate_starts_again_from_the_beginning() {
    let t = Tail::new();
    t.start();
    append(&t.path(), "ERROR a\nERROR b\nERROR c\nERROR d\n");
    assert_eq!(t.run(1), Some(4.0));
    // copytruncate: the content is copied away, the file is emptied in place, the writer goes on
    std::fs::copy(t.path(), t.rel("app.log.1")).unwrap();
    File::create(t.path()).unwrap(); // truncates the same file (same index)
    append(&t.path(), "ERROR e\n");
    assert_eq!(t.run(2), Some(5.0));
    append(&t.path(), "ERROR f\nERROR g\n");
    assert_eq!(t.run(3), Some(7.0));
}

#[test]
fn delete_and_recreate_reads_the_new_file_from_its_start() {
    let t = Tail::new();
    t.start();
    append(&t.path(), "ERROR one\n");
    assert_eq!(t.run(1), Some(1.0));
    std::fs::remove_file(t.path()).unwrap();
    std::fs::write(t.path(), "ERROR new a\nERROR new b\n").unwrap();
    assert_eq!(t.run(2), Some(3.0));
    append(&t.path(), "ERROR new c\n");
    assert_eq!(t.run(3), Some(4.0));
}

#[test]
fn the_end_of_a_deleted_file_is_not_lost() {
    let t = Tail::new();
    t.start();
    append(&t.path(), "ERROR written just before the delete\n");
    std::fs::remove_file(t.path()).unwrap();
    // the run after the delete: Ok where the name goes at once, or the class `file` where the system
    // keeps the name until the handle closes and the tail let it go; either way nothing is lost
    let first = t.try_run(1);
    assert!(
        matches!(first, Ok(Some(v)) if v == 1.0) || first == Err("file"),
        "{first:?}"
    );
    std::fs::write(t.path(), "ERROR the file is back\n").unwrap();
    assert_eq!(t.run(2), Some(2.0));
}

#[test]
fn a_file_that_goes_away_for_some_runs_and_comes_back_is_read_from_its_start() {
    let t = Tail::new();
    t.start();
    append(&t.path(), "ERROR one\n");
    assert_eq!(t.run(1), Some(1.0));
    std::fs::remove_file(t.path()).unwrap();
    for secs in 2..5 {
        let r = t.try_run(secs);
        assert!(
            matches!(r, Ok(Some(v)) if v == 1.0) || r == Err("file"),
            "{r:?}"
        );
    }
    std::fs::write(t.path(), "ERROR it is back\nERROR with two lines\n").unwrap();
    assert_eq!(t.run(6), Some(3.0));
}

#[test]
fn a_file_that_stays_deleted_never_makes_the_run_panic_and_its_counter_stays() {
    let t = Tail::new();
    t.start();
    append(&t.path(), "ERROR one\n");
    assert_eq!(t.run(1), Some(1.0));
    std::fs::remove_file(t.path()).unwrap();
    for secs in 2..8 {
        let r = t.try_run(secs);
        assert!(
            matches!(r, Ok(Some(v)) if v == 1.0) || r == Err("file"),
            "{r:?}"
        );
    }
}

#[test]
fn a_file_replaced_by_one_that_is_shorter_is_a_rotation_too() {
    let t = Tail::new();
    t.start();
    append(
        &t.path(),
        "ERROR a long first line to be longer than the next file\n",
    );
    assert_eq!(t.run(1), Some(1.0));
    std::fs::rename(t.path(), t.rel("app.log.1")).unwrap();
    std::fs::write(t.path(), "ERROR b\n").unwrap();
    assert_eq!(t.run(2), Some(2.0));
}

#[test]
fn the_tail_holds_the_file_in_a_way_a_rotator_can_rename_and_delete() {
    // the rename of every test above is this; here the deletion of the HELD file, from a second
    // handle, with the tail still holding it open, must also work on both systems
    let t = Tail::new();
    t.start();
    append(&t.path(), "ERROR held\n");
    assert_eq!(t.run(1), Some(1.0));
    std::fs::rename(t.path(), t.rel("gone.log")).unwrap();
    std::fs::remove_file(t.rel("gone.log")).unwrap();
}

#[test]
fn a_long_path_is_tailed() {
    // over the 260 characters of the classic Windows limit
    let dir = tempfile::tempdir().unwrap();
    let mut rel = String::new();
    while dir.path().to_string_lossy().len() + rel.len() < 330 {
        rel.push_str("long_directory_name_of_thirty_c/");
    }
    rel.push_str("app.log");
    let t = Tail::at(dir, &rel);
    let path = t.rel(&rel);
    assert!(path.to_string_lossy().len() > 300);
    t.start();
    append(&path, "ERROR deep\nERROR deeper\n");
    assert_eq!(t.run(1), Some(2.0));
    // and its rotation
    std::fs::rename(&path, path.with_file_name("app.log.1")).unwrap();
    std::fs::write(&path, "ERROR fresh\n").unwrap();
    assert_eq!(t.run(2), Some(3.0));
}

#[test]
fn a_file_with_spaces_and_non_ascii_in_its_name_is_tailed_through_a_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let t = Tail::at(dir, "my logs/journal \u{00e9}t\u{00e9}.log");
    let path = t.rel("my logs/journal \u{00e9}t\u{00e9}.log");
    t.start();
    append(&path, "ERROR a\n");
    assert_eq!(t.run(1), Some(1.0));
    std::fs::rename(&path, t.rel("my logs/old.log")).unwrap();
    std::fs::write(&path, "ERROR b\nERROR c\n").unwrap();
    assert_eq!(t.run(2), Some(3.0));
}

#[test]
fn the_native_identity_of_two_files_differs_and_of_one_file_does_not() {
    use super::sources::file_identity::Native;
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    std::fs::write(&a, "x").unwrap();
    std::fs::write(&b, "x").unwrap();
    let (fa, ida) = super::sources::file_identity::open_regular(&a.to_string_lossy()).unwrap();
    let (_fb, idb) = super::sources::file_identity::open_regular(&b.to_string_lossy()).unwrap();
    assert_ne!(ida, idb);
    assert!(!same_file(&ida, &idb));
    assert_eq!(Native.of_path(&a.to_string_lossy()).unwrap().id, ida.id);
    assert_eq!(Native.of_handle(&fa).unwrap().id, ida.id);
    assert!(ida.id.is_some(), "a local disk has an index");
    // renamed: the path names nothing, the handle is the same file
    std::fs::rename(&a, dir.path().join("c")).unwrap();
    assert!(Native.of_path(&a.to_string_lossy()).is_err());
    assert_eq!(Native.of_handle(&fa).unwrap().id, ida.id);
    assert_eq!(
        Native
            .of_path(&dir.path().join("c").to_string_lossy())
            .unwrap()
            .id,
        ida.id
    );
    assert!(!Native.delete_pending(&fa));
}

// ── 3b. Windows behaviour ───────────────────────────────────────────────────────────────────────

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;

    /// Delete the file the way `DeleteFile` does (the classic delete): the name stays, as "delete
    /// pending", until every handle is closed. `std::fs::remove_file` deletes with POSIX semantics
    /// where the system allows, which frees the name at once.
    fn classic_delete(path: &std::path::Path) {
        let h = std::fs::OpenOptions::new()
            .access_mode(0x0001_0000) // DELETE
            .share_mode(7)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(path)
            .unwrap();
        drop(h);
    }

    #[test]
    fn a_classic_delete_under_the_tails_handle_is_let_go_so_that_the_writer_can_create_the_name() {
        let t = Tail::new();
        t.start();
        append(&t.path(), "ERROR before the delete\n");
        assert_eq!(t.run(1), Some(1.0));
        append(&t.path(), "ERROR and the last one\n");
        classic_delete(&t.path());
        // delete pending: the tail's handle keeps the name; the writer cannot create it
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(t.path())
                .is_err(),
            "the delete is pending while the tail holds the file"
        );
        // the run reads the end of the file, lets go (the name is free) and finds nothing at the path
        assert_eq!(t.try_run(2), Err("file"));
        // now the writer can create the name, and the new file is read from its start
        std::fs::write(t.path(), "ERROR new a\nERROR new b\n").unwrap();
        assert_eq!(t.run(3), Some(4.0), "1 + the last one + the two new");
    }

    #[test]
    fn a_classic_delete_with_no_new_file_for_a_while_is_a_failed_run_not_a_hang() {
        let t = Tail::new();
        t.start();
        append(&t.path(), "ERROR one\n");
        assert_eq!(t.run(1), Some(1.0));
        classic_delete(&t.path());
        assert_eq!(t.try_run(2), Err("file"));
        assert_eq!(t.try_run(3), Err("file"));
        std::fs::write(t.path(), "ERROR two\n").unwrap();
        assert_eq!(t.run(4), Some(2.0));
    }

    #[test]
    fn a_writer_that_denies_sharing_fails_the_run_with_the_class_file_and_the_tail_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let t = Tail::in_dir(dir);
        // an exclusive writer: nobody else can open the file at all
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .share_mode(0)
            .open(t.path())
            .unwrap();
        assert_eq!(t.try_run(0), Err("file"));
        drop(writer);
        append(&t.path(), "ERROR after the lock\n");
        // the first attempt is spent; the file is read from its start
        assert_eq!(t.run(1), Some(1.0));
    }

    #[test]
    fn a_writer_that_shares_read_and_write_but_not_delete_is_tailed() {
        let t = Tail::new();
        let mut writer = std::fs::OpenOptions::new()
            .append(true)
            .share_mode(1 | 2)
            .open(t.path())
            .unwrap();
        t.start();
        writer.write_all(b"ERROR from the writer\n").unwrap();
        writer.flush().unwrap();
        assert_eq!(t.run(1), Some(1.0));
    }

    #[test]
    fn the_file_index_and_volume_of_a_real_file_are_what_the_system_gives() {
        use super::super::sources::file_identity::{Identify, Native};
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f.log");
        std::fs::write(&p, "abc").unwrap();
        let by_path = Native.of_path(&p.to_string_lossy()).unwrap();
        let (file, held) =
            super::super::sources::file_identity::open_regular(&p.to_string_lossy()).unwrap();
        let (volume, index) = by_path.id.expect("NTFS gives a file index");
        assert_ne!(index, 0);
        assert_ne!(volume, 0);
        assert_eq!(held.id, by_path.id);
        assert!(held.created.is_some());
        assert!(
            held.head.is_empty(),
            "an index makes the fingerprint needless"
        );
        assert!(!Native.delete_pending(&file));
    }

    #[test]
    fn the_head_of_a_file_is_read_without_moving_the_handle() {
        use std::io::{Read, Seek, SeekFrom};
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("h.log");
        let body: Vec<u8> = (0..200u8).collect();
        std::fs::write(&p, &body).unwrap();
        let mut f = File::open(&p).unwrap();
        f.seek(SeekFrom::Start(100)).unwrap();
        let head = super::super::sources::file_identity::win::head_of(&f);
        assert_eq!(head, body[..HEAD_BYTES]);
        let mut next = [0u8; 4];
        f.read_exact(&mut next).unwrap();
        assert_eq!(next, [100, 101, 102, 103], "the position is where it was");
    }
}
