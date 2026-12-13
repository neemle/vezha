//! VEZHA-208 S4c-4 QA: attacks on the two fixes of S4c-4 that the dev's own tests do not make.
//!
//! * F-2 (the headroom), through the PRODUCTION loader (`loader::load`, the budget it builds itself): the
//!   dev's loader tests build their own budget with `HandleBudget::new(MAX_OPEN_HANDLES)` and hand it to
//!   `load_with_handles`, so the ceiling that `load()` really uses is held by no test. The tests here also
//!   run a ramp, repeated storms, the release on drop, the warning rate, and the late lines of a writer that
//!   has not reopened its log (a refused collector gives up the grace of its own finished file to get a
//!   handle: that is "drop the grace under pressure" for one collector, which S4c-3 already does).
//! * F-1 (Windows, natively): `Identify::own_name_held` over every situation that the system gives a
//!   delete-pending file: the three ways of a classic delete, the POSIX delete, the rename over, a junction,
//!   a 8.3 name, a different case, a hard link, a long path (the buffer of `GetFinalPathNameByHandleW` has to
//!   grow), a handle with a reduced access, a path with the text `$Extend\$Deleted\` in it. The real tail is
//!   run through the rotator's sequence on a junction path and on long paths.
//!
//! No test measures a wall-clock time. The loader tests run the real collectors on the real clock: what is
//! asserted does not depend on how long the host took (the lines that are asserted exactly are those of the
//! collectors that were refused: they give up their grace at their next run whatever the clock says).

use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use super::loader::{load, load_with_handles, MAX_COLLECTORS};
use super::pack::format::PackKeys;
use super::sources::log_parse::{HandleBudget, HANDLE_HEADROOM, MAX_OPEN_HANDLES};
use super::testkit::*;

const DEF: &str = "schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 5\n[source]\nkind = \"log_parse\"\n[metrics.lines]\nkind = \"counter\"\nexpr = 'ERROR id=\\d+'\n";

/// A line of 50 bytes with the number `id`.
fn fixed(id: u64) -> String {
    let head = format!("ERROR id={id:05} ");
    format!("{head}{}\n", "y".repeat(50 - head.len() - 1))
}

type Collector = Arc<crate::adapters::declarative::collector::DeclarativeCollector>;

/// One look of a collector: its `up` and the lines counted so far (0 when the run did not report them).
fn look(c: &Collector) -> (f64, f64) {
    let rows = run_once(c);
    (
        value_of(&rows, "app.lg.up", "").expect("an up point"),
        value_of(&rows, "app.lg.lines", "").unwrap_or(0.0),
    )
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

    fn old(&self, name: &str, n: usize) -> PathBuf {
        self.root.path().join(format!("{name}.log.{n}"))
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

/// `n` log collectors loaded the way the agent loads them (`production`: `loader::load`, the budget it builds)
/// or on a budget of the test's own (to read the books). Every collector has a WRITER that holds its log
/// open (what an application does) and keeps appending to the file it holds after a rotation by rename,
/// until it reopens (the test never does: the worst writer).
struct Fleet {
    names: Vec<String>,
    collectors: Vec<Collector>,
    store: Store,
    /// the writer of the current live file of each collector
    writers: Vec<File>,
    /// the writers of the files that were rotated away, per collector (a late line goes through them)
    old_writers: Vec<Vec<File>>,
    rotations: Vec<usize>,
    written: u64,
    budget: Option<Arc<HandleBudget>>,
}

impl Fleet {
    fn new(n: usize, production: bool) -> Fleet {
        let names: Vec<String> = (0..n).map(|i| format!("c{i}")).collect();
        let store = Store::with_logs(&names);
        let (loaded, budget) = if production {
            (load(&store), None)
        } else {
            let budget = HandleBudget::new(MAX_OPEN_HANDLES);
            (
                load_with_handles(&store, PackKeys::embedded(), budget.clone()),
                Some(budget),
            )
        };
        assert!(
            loaded.rejected.is_empty(),
            "{:?}",
            loaded
                .rejected
                .iter()
                .map(|r| &r.reason)
                .collect::<Vec<_>>()
        );
        assert_eq!(loaded.collectors.len(), n);
        // the collectors come in the order of their tables, which is the order of the (sorted) names or not:
        // key them by name
        let mut by_name: Vec<(String, Collector)> = loaded
            .collectors
            .into_iter()
            .map(|(name, c, _)| (name, c))
            .collect();
        by_name.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then(a.0.cmp(&b.0)));
        let collectors: Vec<Collector> = by_name.into_iter().map(|(_, c)| c).collect();
        let writers: Vec<File> = names
            .iter()
            .map(|name| {
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(store.log(name))
                    .unwrap()
            })
            .collect();
        let fleet = Fleet {
            old_writers: names.iter().map(|_| Vec::new()).collect(),
            rotations: vec![0; n],
            names,
            collectors,
            store,
            writers,
            written: 0,
            budget,
        };
        // every collector starts: up, holds its handle
        assert!(fleet.collectors.iter().all(|c| look(c).0 == 1.0));
        fleet
    }

    /// The writer puts one line into the live log, the rotator renames it to `.log.<n>` and makes the log
    /// again; the writer goes on holding the OLD file and a new writer is opened on the new one.
    fn rotate(&mut self, i: usize) {
        let name = self.names[i].clone();
        self.written += 1;
        self.writers[i]
            .write_all(fixed(self.written).as_bytes())
            .unwrap();
        self.rotations[i] += 1;
        std::fs::rename(
            self.store.log(&name),
            self.store.old(&name, self.rotations[i]),
        )
        .unwrap();
        std::fs::write(self.store.log(&name), "").unwrap();
        let fresh = std::fs::OpenOptions::new()
            .append(true)
            .open(self.store.log(&name))
            .unwrap();
        let old = std::mem::replace(&mut self.writers[i], fresh);
        self.old_writers[i].push(old);
    }

    /// The writer that has not reopened yet appends a line to the file it still holds.
    fn late_line(&mut self, i: usize) {
        self.written += 1;
        let line = fixed(self.written);
        self.old_writers[i]
            .last_mut()
            .unwrap()
            .write_all(line.as_bytes())
            .unwrap();
    }

    fn looks(&self) -> Vec<(f64, f64)> {
        self.collectors.iter().map(look).collect()
    }
}

fn refused(looks: &[(f64, f64)]) -> usize {
    looks.iter().filter(|(up, _)| *up == 0.0).count()
}

// ── F-2 through the production loader ────────────────────────────────────────────────────────────

#[test]
fn qa_production_load_gives_a_rotation_of_the_headroom_its_spare_handles_and_refuses_the_surplus_once(
) {
    // `loader::load` builds its own budget from `MAX_OPEN_HANDLES`; the dev's loader tests give their own, so
    // a `load` that built `HandleBudget::new(MAX_COLLECTORS)` would pass them all. A ramp of the number of
    // logs that rotate at once, each on a fresh load of the largest configuration: nobody is refused up to
    // the headroom, the surplus is refused exactly once each, and every refused collector is up at its next
    // look. The warning of the degraded stretch is said once per storm, and not at all without a refusal
    for k in [
        1,
        HANDLE_HEADROOM - 1,
        HANDLE_HEADROOM,
        HANDLE_HEADROOM + 1,
        HANDLE_HEADROOM + 8,
        100,
    ] {
        let (_guard, logs) = capture_logs();
        let mut f = Fleet::new(MAX_COLLECTORS, true);
        for i in 0..k {
            f.rotate(i);
        }
        let first = f.looks();
        let second = f.looks();
        let surplus = k.saturating_sub(HANDLE_HEADROOM);
        assert_eq!(refused(&first), surplus, "{k} logs rotate at once");
        assert_eq!(
            refused(&second),
            0,
            "{k}: every collector is up at its next look"
        );
        // the books never went over the ceiling: asserted through the refusals themselves (a budget over its
        // ceiling would have refused none of the surplus)
        let text = logs.text();
        let degraded = text.matches("log tail DEGRADED").count();
        assert_eq!(
            degraded,
            usize::from(surplus > 0),
            "{k}: said once per stretch: {text}"
        );
        assert!(
            text.matches("handles are available again").count() <= 1,
            "{k}: {text}"
        );
        eprintln!(
            "QA ramp: {k} rotate at once, {} refused, {degraded} DEGRADED line(s)",
            refused(&first)
        );
    }
}

#[test]
fn qa_every_log_rotating_at_once_through_the_production_loader_refuses_224_once_each() {
    // the dev's number (256 rotate: 224 refused once each), through `loader::load`
    let mut f = Fleet::new(MAX_COLLECTORS, true);
    for i in 0..MAX_COLLECTORS {
        f.rotate(i);
    }
    let first = f.looks();
    assert_eq!(refused(&first), MAX_COLLECTORS - HANDLE_HEADROOM);
    let second = f.looks();
    assert_eq!(refused(&second), 0);
    let third = f.looks();
    // each rotated log had one line before its rotation: counted once, by every collector (the refused ones
    // read it at the look that refused them, before they were refused)
    assert!(
        third.iter().all(|(up, lines)| *up == 1.0 && *lines == 1.0),
        "{third:?}"
    );
}

#[test]
fn qa_a_refused_collector_loses_the_late_lines_of_its_old_file_probe() {
    // The claim of the dev's section (F-2): "a rotation of more than 32 logs at once still refuses the surplus
    // once each ... recovered at the next run, no line lost". True of the lines that were in the old file at
    // the refusing look. NOT true of the late lines of a writer that has not reopened its log: the collector
    // that was refused recovers at its next run by letting go of its OWN finished old file first
    // (`open`: `retired.retain(|r| r.eof_at.is_none())`), BEFORE that run reads it, so what the writer put
    // into the old file between the two looks is lost, with no counter. That is the S4c-2 loss, for the
    // refused collectors only. The collectors that got a spare handle read the late line in their grace.
    let mut f = Fleet::new(MAX_COLLECTORS, true);
    for i in 0..MAX_COLLECTORS {
        f.rotate(i);
    }
    let first = f.looks();
    for i in 0..MAX_COLLECTORS {
        f.late_line(i);
    }
    let second = f.looks();
    let third = f.looks();
    let lost_by_refused = first
        .iter()
        .zip(&third)
        .filter(|((up1, _), (_, lines))| *up1 == 0.0 && *lines == 1.0)
        .count();
    let counted_two = third.iter().filter(|(_, lines)| *lines == 2.0).count();
    eprintln!(
        "QA late line: {} refused, {lost_by_refused} of them lost it; {counted_two} of {MAX_COLLECTORS} counted both lines",
        refused(&first)
    );
    assert_eq!(refused(&second), 0);
    // the refused collectors counted the line that was in the file at the refusing look and not the late one
    assert_eq!(lost_by_refused, MAX_COLLECTORS - HANDLE_HEADROOM);
    // the collectors with a spare handle did not lose it (the grace is 5 s of the real clock: a host that
    // takes more than that between two looks of this test would end it, so a lower bound only)
    assert!(
        third.iter().filter(|(_, lines)| *lines == 1.0).count() >= MAX_COLLECTORS - HANDLE_HEADROOM
    );
}

#[test]
#[ignore = "QA finding F-1 of the S4c-4 QA: repro, fails today (a refused collector drops the grace of its own finished file)"]
fn qa_repro_no_line_is_lost_for_a_collector_that_the_ceiling_refused() {
    let mut f = Fleet::new(MAX_COLLECTORS, true);
    for i in 0..MAX_COLLECTORS {
        f.rotate(i);
    }
    let _ = f.looks();
    for i in 0..MAX_COLLECTORS {
        f.late_line(i);
    }
    let _ = f.looks();
    let third = f.looks();
    assert!(
        third.iter().all(|(_, lines)| *lines == 2.0),
        "{} of {} collectors lost the late line of their old file",
        third.iter().filter(|(_, l)| *l != 2.0).count(),
        MAX_COLLECTORS
    );
}

#[test]
fn qa_repeated_storms_inside_one_grace_keep_the_books_under_the_ceiling_and_lose_no_line_that_was_written_before_a_rotation(
) {
    // three storms of 100 collectors each, one after the other, with the graces of the earlier ones still
    // running (the real clock, no waiting): 100 + 100 + 100 = 300 second handles are wanted against the 32 of
    // the headroom. Each collector rotates once and a collector of the second storm that rotates AGAIN in the
    // third has two old files. The books stay under the ceiling at every look; every collector is up after
    // two looks; every line that was in a file at the rotation is counted exactly once
    let mut f = Fleet::new(MAX_COLLECTORS, false);
    let budget = f.budget.clone().unwrap();
    let mut written = 0u64;
    let mut max_open = 0;
    let storms: [std::ops::Range<usize>; 3] = [0..100, 100..200, 50..150];
    for storm in storms {
        for i in storm.clone() {
            f.rotate(i);
            written += 1;
        }
        let first = f.looks();
        max_open = max_open.max(budget.open());
        assert!(budget.open() <= MAX_OPEN_HANDLES, "{} open", budget.open());
        let second = f.looks();
        max_open = max_open.max(budget.open());
        assert_eq!(refused(&second), 0, "up again at the next look");
        assert!(refused(&first) <= storm.len());
    }
    let last = f.looks();
    assert_eq!(f.written, written);
    let total: f64 = last.iter().map(|(_, l)| *l).sum();
    eprintln!("QA storms: {written} lines written before rotations, {total} counted, peak open {max_open}, refused {}", budget.refused());
    assert_eq!(total as u64, written, "none lost, none twice");
    assert!(max_open <= MAX_OPEN_HANDLES);
    assert!(
        budget.refused() > 0,
        "the storms were bigger than the headroom"
    );
}

#[test]
fn qa_handles_are_given_back_when_the_collectors_are_dropped_and_a_reload_has_a_budget_of_its_own()
{
    // release on stop / reload: a storm that used the headroom, then the loaded collectors dropped (what the
    // registry does before it loads again): the books of that load are at 0; the next load starts from 0 and
    // has its whole ceiling
    let mut f = Fleet::new(MAX_COLLECTORS, false);
    let budget = f.budget.clone().unwrap();
    for i in 0..HANDLE_HEADROOM {
        f.rotate(i);
    }
    let _ = f.looks();
    assert_eq!(
        budget.open(),
        MAX_COLLECTORS + HANDLE_HEADROOM,
        "the live files and the graced old ones"
    );
    let Fleet {
        collectors, store, ..
    } = f;
    drop(collectors);
    assert_eq!(budget.open(), 0, "every handle is back");
    // a reload on the same logs
    let again = HandleBudget::new(MAX_OPEN_HANDLES);
    let loaded = load_with_handles(&store, PackKeys::embedded(), again.clone());
    assert_eq!(loaded.collectors.len(), MAX_COLLECTORS);
    for (_, c, _) in &loaded.collectors {
        assert_eq!(look(c).0, 1.0);
    }
    assert_eq!(again.open(), MAX_COLLECTORS);
    assert_eq!(again.refused(), 0);
    assert_eq!(
        budget.open(),
        0,
        "the first load's books are untouched by the second"
    );
}

#[test]
fn qa_two_rotations_of_one_collector_at_the_ceiling_cost_it_the_grace_of_its_first_old_file() {
    // the pressure rule that S4c-3 has for ONE collector, seen through the production loader: with the
    // headroom taken by 32 others, a collector that rotates twice inside its grace needs a handle for the
    // new live file at the second rotation; it gets it by letting go of its finished first old file, whose
    // late lines are then lost (no refusal is reported: `up` stays 1). Pinned here as the behaviour
    let mut f = Fleet::new(MAX_COLLECTORS, true);
    for i in 0..HANDLE_HEADROOM {
        f.rotate(i);
    }
    assert_eq!(refused(&f.looks()), 0, "the headroom is used up exactly");
    // the control: collector 1's writer is late, and the grace of collector 1 reads the late line
    f.late_line(1);
    let control = look(&f.collectors[1]);
    assert_eq!(control, (1.0, 2.0), "the late line is read in the grace");
    // collector 0 rotates a second time while its first old file waits out its grace
    f.rotate(0);
    let after = look(&f.collectors[0]);
    // its writer of the FIRST old file is late now: the file was let go to pay for the new live file's handle
    f.old_writers[0][0]
        .write_all(fixed(9999).as_bytes())
        .unwrap();
    let again = look(&f.collectors[0]);
    eprintln!("QA second rotation at the ceiling: {after:?} then {again:?}; control {control:?}");
    assert_eq!(
        after.0, 1.0,
        "not refused: it paid with its own first old file"
    );
    assert_eq!(again.0, 1.0);
    assert_eq!(
        again.1, 2.0,
        "the line of each of its two rotations; the late line of the first old file is lost"
    );
}

// ── F-1, Windows natively ────────────────────────────────────────────────────────────────────────

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::adapters::declarative::emit::Emitter;
    use crate::adapters::declarative::sources::file_identity::{open_regular, Identify, Native};
    use crate::adapters::declarative::sources::log_parse::{LogSource, RETIRED_GRACE};
    use crate::adapters::declarative::sources::Source;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::time::{Duration, Instant};

    const DELETE: u32 = 0x0001_0000;

    fn append(path: &Path, text: &str) {
        let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// The handle a tail holds on `path`.
    fn held(path: &Path) -> File {
        open_regular(&path.to_string_lossy())
            .unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
            .0
    }

    /// Classic delete 1: delete on close, the handle closed.
    fn classic_on_close(path: &Path) {
        let h = std::fs::OpenOptions::new()
            .access_mode(DELETE)
            .share_mode(7)
            .custom_flags(0x0400_0000)
            .open(path)
            .unwrap();
        drop(h);
    }

    fn set_info(path: &Path, class: u32, bytes: &[u8]) {
        let h = std::fs::OpenOptions::new()
            .access_mode(DELETE)
            .share_mode(7)
            .open(path)
            .unwrap();
        // SAFETY: a valid handle and a buffer of the stated length
        let ok = unsafe {
            winapi::um::fileapi::SetFileInformationByHandle(
                h.as_raw_handle().cast(),
                class,
                bytes.as_ptr() as *mut _,
                bytes.len() as u32,
            )
        };
        assert_ne!(ok, 0, "SetFileInformationByHandle class {class}");
    }

    /// Classic delete 2: FileDispositionInfo (class 4).
    fn classic_disposition_info(path: &Path) {
        set_info(path, 4, &[1, 0, 0, 0]);
    }

    /// Classic delete 3: FileDispositionInfoEx (class 21) with DELETE only.
    fn classic_disposition_ex(path: &Path) {
        set_info(path, 21, &1u32.to_le_bytes());
    }

    /// POSIX delete: FileDispositionInfoEx with DELETE | POSIX_SEMANTICS.
    fn posix_disposition_ex(path: &Path) {
        set_info(path, 21, &3u32.to_le_bytes());
    }

    fn short_name(path: &Path) -> PathBuf {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut buf = vec![0u16; 1024];
        // SAFETY: a terminated wide string and a buffer of the stated length
        let n = unsafe {
            winapi::um::fileapi::GetShortPathNameW(
                wide.as_ptr(),
                buf.as_mut_ptr(),
                buf.len() as u32,
            )
        } as usize;
        assert!(n > 0 && n < buf.len(), "this volume has no 8.3 names");
        PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]))
    }

    fn make_junction(link: &Path, target: &Path) {
        let out = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "mklink /J: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    /// A verbatim path of `segments` directories of `width` characters under `base`, made.
    fn deep_dir(base: &Path, segments: usize, width: usize) -> PathBuf {
        let mut p = PathBuf::from(format!(r"\\?\{}", base.display()));
        for _ in 0..segments {
            p.push("x".repeat(width));
        }
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn qa_win_own_name_held_over_every_situation_the_system_gives_a_delete_pending_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let mut rows: Vec<(String, bool, bool)> = Vec::new();
        let mut check = |label: &str, file: &File, expect: bool| {
            let got = Native.own_name_held(file);
            rows.push((label.to_string(), expect, got));
        };
        let make = |dir: &Path, name: &str| {
            let p = dir.join(name);
            std::fs::write(&p, "x\n").unwrap();
            p
        };

        // not deleted
        let p = make(&root, "plain.log");
        let h = held(&p);
        check("not deleted", &h, false);
        drop(h);
        // the three ways of a classic delete
        let p = make(&root, "c1.log");
        let h = held(&p);
        classic_on_close(&p);
        check("classic: delete on close", &h, true);
        drop(h);
        let p = make(&root, "c2.log");
        let h = held(&p);
        classic_disposition_info(&p);
        check("classic: FileDispositionInfo", &h, true);
        drop(h);
        let p = make(&root, "c3.log");
        let h = held(&p);
        classic_disposition_ex(&p);
        check("classic: FileDispositionInfoEx DELETE", &h, true);
        drop(h);
        // POSIX
        let p = make(&root, "p1.log");
        let h = held(&p);
        posix_disposition_ex(&p);
        check("POSIX: FileDispositionInfoEx DELETE|POSIX", &h, false);
        drop(h);
        let p = make(&root, "p2.log");
        let h = held(&p);
        std::fs::remove_file(&p).unwrap();
        check("POSIX: std::fs::remove_file", &h, false);
        drop(h);
        // rename over
        let p = make(&root, "o.log");
        let n = make(&root, "o.new");
        let h = held(&p);
        std::fs::rename(&n, &p).unwrap();
        check("replaced by a rename over it", &h, false);
        drop(h);
        // the rotator: rename aside, then classic delete
        let p = make(&root, "r.log");
        let h = held(&p);
        std::fs::rename(&p, root.join("r.log.1")).unwrap();
        classic_on_close(&root.join("r.log.1"));
        check("renamed aside, then classic delete", &h, true);
        drop(h);
        // delete + recreate the name (POSIX): the file under the handle is the old one
        let p = make(&root, "re.log");
        let h = held(&p);
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, "new\n").unwrap();
        check("POSIX delete, the name made again", &h, false);
        drop(h);
        // a junction on the way
        let real = root.join("real");
        std::fs::create_dir(&real).unwrap();
        let junction = root.join("junc");
        make_junction(&junction, &real);
        let p = make(&real, "j1.log");
        let h = held(&junction.join("j1.log"));
        classic_on_close(&junction.join("j1.log"));
        check("through a junction: classic", &h, true);
        drop(h);
        let _ = p;
        let p = make(&real, "j2.log");
        let h = held(&junction.join("j2.log"));
        std::fs::remove_file(&junction.join("j2.log")).unwrap();
        check("through a junction: POSIX", &h, false);
        drop(h);
        let _ = p;
        // an 8.3 name
        let p = make(&root, "a long file name for the short name.log");
        let short = short_name(&p);
        let h = held(&short);
        classic_on_close(&short);
        check("opened by its 8.3 name: classic", &h, true);
        drop(h);
        let p = make(&root, "another long file name for short.log");
        let short = short_name(&p);
        let h = held(&short);
        std::fs::remove_file(&short).unwrap();
        check("opened by its 8.3 name: POSIX", &h, false);
        drop(h);
        // a different case
        let p = make(&root, "Case.LOG");
        let h = held(&root.join("case.log"));
        classic_on_close(&root.join("CASE.log"));
        check(
            "opened and deleted by a name of another case: classic",
            &h,
            true,
        );
        drop(h);
        let _ = p;
        // hard links: the delete of the name that was opened, and of the other name
        let p = make(&root, "hl.log");
        std::fs::hard_link(&p, root.join("hl.lnk")).unwrap();
        let h = held(&p);
        classic_on_close(&p);
        check("hard link: classic delete of the opened name", &h, true);
        drop(h);
        let p = make(&root, "hl2.log");
        std::fs::hard_link(&p, root.join("hl2.lnk")).unwrap();
        let h = held(&p);
        classic_on_close(&root.join("hl2.lnk"));
        check("hard link: classic delete of the OTHER name", &h, false);
        drop(h);
        // a handle that can read attributes only
        let p = make(&root, "acc.log");
        let h = std::fs::OpenOptions::new()
            .access_mode(0x80)
            .share_mode(7)
            .open(&p)
            .unwrap();
        classic_on_close(&p);
        check("a handle with FILE_READ_ATTRIBUTES only: classic", &h, true);
        drop(h);
        // the text `$Deleted` in a directory name that is not the one of NTFS
        let d = root.join("$Deleted");
        std::fs::create_dir(&d).unwrap();
        let p = make(&d, "t.log");
        let h = held(&p);
        classic_on_close(&p);
        check("a directory named $Deleted: classic", &h, true);
        drop(h);
        // a path over MAX_PATH, and over the 512 UTF-16 units of the first buffer of `final_path`
        let deep = deep_dir(&root, 6, 60);
        let p = make(&deep, "long.log");
        let h = held(&p);
        classic_on_close(&p);
        check("a path over MAX_PATH: classic", &h, true);
        drop(h);
        let p = make(&deep, "long2.log");
        let h = held(&p);
        std::fs::remove_file(&p).unwrap();
        check("a path over MAX_PATH: POSIX", &h, false);
        drop(h);
        let deeper = deep_dir(&root, 4, 200);
        let p = make(&deeper, "longer.log");
        let h = held(&p);
        classic_on_close(&p);
        check("a path over 512 units: classic", &h, true);
        drop(h);
        let p = make(&deeper, "longer2.log");
        let h = held(&p);
        std::fs::remove_file(&p).unwrap();
        check("a path over 512 units: POSIX", &h, false);
        drop(h);

        let mut wrong = Vec::new();
        for (label, expect, got) in &rows {
            eprintln!("QA own_name_held {label:<62} expected {expect:<5} got {got}");
            if expect != got {
                wrong.push(label.clone());
            }
        }
        assert!(wrong.is_empty(), "misclassified: {wrong:?}");
    }

    #[test]
    #[ignore = "QA finding F-2 of the S4c-4 QA: repro, fails natively today (names_a_deleted_file matches the text anywhere in the path)"]
    fn qa_win_a_classically_deleted_file_under_a_directory_named_extend_deleted_keeps_its_own_name_blocked(
    ) {
        // `names_a_deleted_file` is "the path contains `\$extend\$deleted\`" and not "the path is under the
        // `$Extend\$Deleted` of the VOLUME ROOT": a log kept under a directory of that name (the user may make
        // `$Extend\$Deleted` anywhere but at the root of a volume) is classified as POSIX-deleted when the
        // rotator deletes it the classic way, so the S4c-3 grace comes back for it (the safe direction: no
        // line is lost, the rotator is blocked for the grace as before S4c-4)
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("$Extend").join("$Deleted");
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("f.log");
        std::fs::write(&p, "x\n").unwrap();
        let h = held(&p);
        classic_on_close(&p);
        assert!(Native.delete_pending(&h));
        assert!(Native.own_name_held(&h), "the file keeps its own name");
    }

    /// A tail on `<dir>/app.log` with no fakes and a budget of its own.
    struct Native1 {
        dir: PathBuf,
        src: LogSource,
        t0: Instant,
        budget: Arc<HandleBudget>,
        // keeps the temporary directory alive
        _keep: tempfile::TempDir,
    }

    impl Native1 {
        /// `dir` is where the log lives (a path as the TAIL is told it: junction, verbatim long path), `keep` the
        /// directory that is removed at the end.
        fn on(dir: PathBuf, keep: tempfile::TempDir) -> Native1 {
            let path = dir.join("app.log");
            std::fs::write(&path, "").unwrap();
            let binding = format!("file = '{}'", path.to_string_lossy());
            let budget = HandleBudget::new(10);
            let src = LogSource::new(&plan(DEF, &binding))
                .unwrap()
                .with_handles(budget.clone());
            Native1 {
                dir,
                src,
                t0: Instant::now(),
                budget,
                _keep: keep,
            }
        }

        fn run(&self, at: Duration) -> f64 {
            let mut em = Emitter::new("lg", "inst", 5);
            self.src
                .run(&mut em, self.t0 + at)
                .unwrap_or_else(|e| panic!("the run at {at:?} failed: {}", e.0));
            let rows: Vec<_> = em.into_points().iter().map(row).collect();
            value_of(&rows, "app.lg.lines", "").unwrap_or(0.0)
        }
    }

    /// The paths a tail can be told: a plain directory, a junction to one, a verbatim path over MAX_PATH, one
    /// over 512 units.
    fn kinds() -> Vec<(&'static str, Native1)> {
        let mut out = Vec::new();
        let d = tempfile::tempdir().unwrap();
        let p = d.path().to_path_buf();
        out.push(("plain", Native1::on(p, d)));
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let junction = d.path().join("junc");
        make_junction(&junction, &real);
        out.push(("junction", Native1::on(junction, d)));
        let d = tempfile::tempdir().unwrap();
        let deep = deep_dir(d.path(), 6, 60);
        out.push(("over MAX_PATH", Native1::on(deep, d)));
        let d = tempfile::tempdir().unwrap();
        let deeper = deep_dir(d.path(), 4, 200);
        out.push(("over 512 units", Native1::on(deeper, d)));
        out
    }

    #[test]
    fn qa_win_the_rotators_classic_sequence_is_served_on_every_kind_of_path_for_five_rounds() {
        // rename aside, classic delete of the rotated file, a look, the name made again at once, five times on
        // the same name: the real tail, no fakes, on a junction path and on long verbatim paths
        for (kind, t) in kinds() {
            let log = t.dir.join("app.log");
            let old = t.dir.join("app.log.1");
            t.run(ms(0));
            for round in 1..=5u64 {
                append(&log, &fixed(round));
                std::fs::rename(&log, &old).unwrap();
                std::fs::write(&log, "").unwrap();
                let at = round * 10_000;
                assert_eq!(t.run(ms(at)), round as f64, "{kind}: round {round}");
                assert_eq!(t.src.lingering(), 1, "{kind}: round {round}: in grace");
                classic_on_close(&old);
                assert_eq!(t.run(ms(at + 100)), round as f64, "{kind}");
                assert_eq!(
                    t.src.lingering(),
                    0,
                    "{kind}: round {round}: let go at the look"
                );
                assert_eq!(t.budget.open(), 1, "{kind}");
                std::fs::write(&old, "free\n")
                    .unwrap_or_else(|e| panic!("{kind}: round {round}: the name is not free: {e}"));
                std::fs::remove_file(&old).unwrap();
            }
            assert_eq!(t.src.given_up(), (0, 0), "{kind}");
        }
    }

    #[test]
    fn qa_win_a_posix_deleted_file_keeps_its_grace_and_its_late_lines_on_every_kind_of_path() {
        // the opposite kind on the same paths: the writer still holds the POSIX-deleted file and goes on writing
        // into it: those lines are read in the grace, whatever the path looks like
        for (kind, t) in kinds() {
            let log = t.dir.join("app.log");
            let old = t.dir.join("app.log.1");
            t.run(ms(0));
            let mut writer = std::fs::OpenOptions::new()
                .append(true)
                .share_mode(7)
                .open(&log)
                .unwrap();
            writer.write_all(fixed(1).as_bytes()).unwrap();
            std::fs::rename(&log, &old).unwrap();
            std::fs::write(&log, "").unwrap();
            assert_eq!(t.run(ms(1000)), 1.0, "{kind}");
            std::fs::remove_file(&old).unwrap();
            writer.write_all(fixed(2).as_bytes()).unwrap();
            assert_eq!(t.run(ms(1100)), 2.0, "{kind}: the late line is read");
            assert_eq!(
                t.src.lingering(),
                1,
                "{kind}: no name is held, the grace runs"
            );
            writer.write_all(fixed(3).as_bytes()).unwrap();
            assert_eq!(t.run(ms(1200)), 3.0, "{kind}");
            drop(writer);
            assert_eq!(t.run(ms(1000) + RETIRED_GRACE), 3.0, "{kind}");
            assert_eq!(t.src.lingering(), 0, "{kind}");
        }
    }

    #[test]
    fn qa_win_a_classic_delete_then_a_posix_delete_of_two_files_in_grace_let_go_only_the_first() {
        // two finished files in grace; the first is deleted classically, the second with POSIX semantics: the
        // look lets go the first and keeps the second with its late lines
        let d = tempfile::tempdir().unwrap();
        let t = Native1::on(d.path().to_path_buf(), d);
        let log = t.dir.join("app.log");
        t.run(ms(0));
        let mut writer2 = None;
        for n in 1..=2u64 {
            let w = std::fs::OpenOptions::new()
                .append(true)
                .share_mode(7)
                .open(&log)
                .unwrap();
            let mut w = w;
            w.write_all(fixed(n).as_bytes()).unwrap();
            std::fs::rename(&log, t.dir.join(format!("app.log.{n}"))).unwrap();
            std::fs::write(&log, "").unwrap();
            assert_eq!(t.run(ms(1000 * n)), n as f64);
            if n == 2 {
                writer2 = Some(w);
            }
        }
        assert_eq!(t.src.lingering(), 2);
        classic_on_close(&t.dir.join("app.log.1"));
        std::fs::remove_file(t.dir.join("app.log.2")).unwrap();
        writer2
            .as_mut()
            .unwrap()
            .write_all(fixed(3).as_bytes())
            .unwrap();
        assert_eq!(t.run(ms(2100)), 3.0);
        assert_eq!(
            t.src.lingering(),
            1,
            "the POSIX-deleted one is still in its grace"
        );
        assert_eq!(t.budget.open(), 2);
        std::fs::write(t.dir.join("app.log.1"), "free\n").expect("the classic one's name is free");
    }

    // the fleet tests run natively as well (the handles are real Windows handles, the renames are by a
    // rotator that shares delete): the same tests, above, are compiled for Windows too
}
