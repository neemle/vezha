//! VEZHA-26 R4a-3: the third round on the Remote Desktop guard.
//!
//! * F9, the slow-read variant: a `reg query` of the setting that fails or runs out of time is
//!   `Unknown`, not "refused": the guard leaves the setting alone, writes no marker, flips nothing
//!   and so never switches off, at the end, a Remote Desktop an administrator had enabled.
//! * F8b, F8c: the bounded call answers a child that exited although a grandchild holds the pipe
//!   (with what the child wrote), and keeps at most `COMMAND_OUTPUT_MAX` bytes of output.
//! * F5b: the directory or read-only file at the old `.corrupt` name cannot matter any more.
//!
//! Like the earlier tests, nothing here reaches the registry, the service manager, the firewall or
//! the agent's data directory: every host is a double, the file store works in a temporary
//! directory, and the only programs started are the `sh`/`sleep`/`head`/`seq`/`printf` of the Unix
//! tests of `run_within` and, on Windows, `cmd` and a loopback `ping` (never `reg` or `sc`).
//! No test here reads a clock: the bounded-call tests compare a call that takes its limit with one
//! that would take 25 s.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

// ----- F9: the doubles ------------------------------------------------------------------------

/// A host whose answer about the setting is scripted (`read`) apart from what the registry really
/// holds (`actual`, what the restore reads and every write changes): a read that fails says
/// nothing about the value.
struct Scripted {
    read: Mutex<DenySetting>,
    actual: Mutex<Option<u32>>,
    listening: bool,
    log: Mutex<Vec<String>>,
}

impl Scripted {
    fn new(read: DenySetting, actual: Option<u32>) -> Arc<Scripted> {
        Arc::new(Scripted {
            read: Mutex::new(read),
            actual: Mutex::new(actual),
            listening: true,
            log: Mutex::new(Vec::new()),
        })
    }
    fn sets(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("set "))
            .cloned()
            .collect()
    }
    fn actual(&self) -> Option<u32> {
        *self.actual.lock().unwrap()
    }
}

impl HostOps for Scripted {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        match (key, name) {
            (TS_KEY, DENY_VALUE) => self.actual(),
            _ => None,
        }
    }
    fn read_deny(&self) -> DenySetting {
        *self.read.lock().unwrap()
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        self.log.lock().unwrap().push(format!("set {value}"));
        *self.actual.lock().unwrap() = Some(value);
        Ok(())
    }
    fn start_term_service(&self) {}
    fn wait_listening(&self, _port: u16) -> bool {
        self.listening
    }
    fn rdp_auto_enable(&self) -> bool {
        true
    }
}

/// A marker store that only counts.
#[derive(Default)]
struct Marks {
    saved: AtomicUsize,
    cleared: AtomicUsize,
}

impl MarkerStore for Marks {
    fn save(&self, _marker: Marker) -> Result<(), String> {
        self.saved.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn load(&self) -> Result<Option<Stored>, String> {
        Ok(None)
    }
    fn clear(&self) -> Result<(), String> {
        self.cleared.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn state_with_marks() -> (Arc<HostState>, Arc<Marks>) {
    let marks = Arc::new(Marks::default());
    (Arc::new(HostState::with_store(marks.clone())), marks)
}

fn acquire(host: &Arc<Scripted>, state: &Arc<HostState>) -> Result<HostGuard, String> {
    HostGuard::acquire_with(host.clone(), state.clone())
}

// ----- F9: the guard over a read that did not work --------------------------------------------

#[test]
fn an_unreadable_setting_is_left_alone_and_never_switched_off_afterwards() {
    // The registry holds 0: an administrator enabled Remote Desktop. The query was merely slow.
    // Taken for "refused" the guard flipped (a no-op), wrote a marker and, when the session ended,
    // wrote 1: Remote Desktop OFF for good. Now: no marker, no write, at the start or the end.
    let host = Scripted::new(DenySetting::Unknown, Some(0));
    let (state, marks) = state_with_marks();
    let guard = acquire(&host, &state).expect("the session goes on as on an enabled host");
    assert_eq!(guard.port(), 3389);
    assert_eq!(state.snapshot(), (1, false), "nothing was flipped");
    assert_eq!(marks.saved.load(Ordering::SeqCst), 0, "no marker");
    drop(guard);
    assert_eq!(host.sets(), Vec::<String>::new(), "nothing was written");
    assert_eq!(host.actual(), Some(0), "the administrator's setting stands");
    assert_eq!(state.snapshot(), (0, false));
    assert_eq!(marks.saved.load(Ordering::SeqCst), 0);
    assert_eq!(
        marks.cleared.load(Ordering::SeqCst),
        0,
        "nothing to take back"
    );
}

#[test]
fn an_unreadable_setting_on_a_refused_host_ends_with_the_port_error_that_says_so() {
    // The registry holds 1 and the query failed: nothing may be enabled on a guess, so the session
    // ends at the port wait, and the message says the setting could not be read.
    let mut host = Scripted::new(DenySetting::Unknown, Some(1));
    Arc::get_mut(&mut host).unwrap().listening = false;
    let (state, marks) = state_with_marks();
    let err = acquire(&host, &state).err().expect("not listening");
    assert_eq!(
        err,
        "Remote Desktop is not listening on port 3389 (its setting could not be read)"
    );
    assert_eq!(host.sets(), Vec::<String>::new());
    assert_eq!(host.actual(), Some(1));
    assert_eq!(marks.saved.load(Ordering::SeqCst), 0);
    assert_eq!(state.snapshot(), (0, false));
}

#[test]
fn a_read_that_works_still_flips_a_refused_or_missing_setting_and_leaves_an_enabled_one() {
    // The only value that must not be touched is "enabled" (and now "unknown"): 0 is left alone,
    // 1 and a missing value are flipped and put back, and so is any other number (refused too).
    for (read, actual, flips) in [
        (DenySetting::Value(0), Some(0), false),
        (DenySetting::Value(1), Some(1), true),
        (DenySetting::Value(7), Some(7), true),
        (DenySetting::Absent, None, true),
    ] {
        let host = Scripted::new(read, actual);
        let (state, marks) = state_with_marks();
        drop(acquire(&host, &state).expect("guard"));
        let expected: &[&str] = if flips { &["set 0", "set 1"] } else { &[] };
        assert_eq!(host.sets(), expected, "{read:?}");
        assert_eq!(
            marks.saved.load(Ordering::SeqCst),
            usize::from(flips),
            "{read:?}"
        );
    }
}

#[test]
fn the_default_read_of_a_host_says_absent_for_no_value_and_the_number_otherwise() {
    // the doubles of the earlier slices only know `read_dword`: their `None` is "no value"
    struct OnlyDword(Option<u32>);
    impl HostOps for OnlyDword {
        fn read_dword(&self, _key: &str, _name: &str) -> Option<u32> {
            self.0
        }
        fn set_deny_ts_connections(&self, _value: u32) -> Result<(), String> {
            Ok(())
        }
        fn start_term_service(&self) {}
        fn wait_listening(&self, _port: u16) -> bool {
            true
        }
        fn rdp_auto_enable(&self) -> bool {
            true
        }
    }
    assert_eq!(OnlyDword(None).read_deny(), DenySetting::Absent);
    assert_eq!(OnlyDword(Some(0)).read_deny(), DenySetting::Value(0));
    assert_eq!(OnlyDword(Some(1)).read_deny(), DenySetting::Value(1));
}

#[test]
fn an_unreadable_setting_while_another_session_holds_the_flip_changes_nothing_more() {
    // Session A really flipped (the read worked). While it lives, a second session's read fails:
    // the second one joins without a write, and the setting goes back exactly once, when the LAST
    // guard ends, whichever of the two ends first.
    for a_first in [true, false] {
        let host = Scripted::new(DenySetting::Value(1), Some(1));
        let (state, marks) = state_with_marks();
        let a = acquire(&host, &state).expect("a");
        assert_eq!(host.actual(), Some(0));
        *host.read.lock().unwrap() = DenySetting::Unknown;
        let b = acquire(&host, &state).expect("b joins on the setting A enabled");
        assert_eq!(state.snapshot(), (2, true));
        assert_eq!(host.sets(), ["set 0"], "B wrote nothing");
        assert_eq!(marks.saved.load(Ordering::SeqCst), 1, "A's marker only");
        if a_first {
            drop(a);
            assert_eq!(host.actual(), Some(0), "B still uses it");
            drop(b);
        } else {
            drop(b);
            assert_eq!(host.actual(), Some(0), "A still uses it");
            drop(a);
        }
        assert_eq!(host.sets(), ["set 0", "set 1"], "restored once, at the end");
        assert_eq!(host.actual(), Some(1));
        assert_eq!(state.snapshot(), (0, false));
    }
}

// ----- F9: the Windows host over a `System` whose `reg query` does not work -------------------

/// A `System` whose `reg query` answers a script and which records every command line.
struct QuerySys {
    query: Mutex<Result<String, String>>,
    commands: Mutex<Vec<String>>,
}

impl QuerySys {
    fn new(query: Result<String, String>) -> Arc<QuerySys> {
        Arc::new(QuerySys {
            query: Mutex::new(query),
            commands: Mutex::new(Vec::new()),
        })
    }
    fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }
    fn adds(&self) -> usize {
        self.commands()
            .iter()
            .filter(|c| c.contains(" add "))
            .count()
    }
}

struct SharedSys(Arc<QuerySys>);

impl System for SharedSys {
    fn run(&self, program: &str, args: &[String]) -> Result<String, String> {
        self.0
            .commands
            .lock()
            .unwrap()
            .push(format!("{program} {}", args.join(" ")));
        match args.first().map(String::as_str) {
            Some("query") => self.0.query.lock().unwrap().clone(),
            _ => Ok(String::new()),
        }
    }
    fn probe(&self, _port: u16) -> bool {
        true
    }
    fn pause(&self) {}
    fn rdp_auto_enable(&self) -> bool {
        true
    }
}

fn dword(n: u32) -> String {
    format!("\r\nHKEY\r\n    fDenyTSConnections    REG_DWORD    0x{n:x}\r\n\r\n")
}

#[test]
fn a_reg_query_that_fails_times_out_or_answers_no_number_reads_as_unknown() {
    for (what, result) in [
        (
            "killed at its limit",
            Err("reg: did not finish within 10 s".to_owned()),
        ),
        (
            "an exit code",
            Err("reg exit code: 1: ERROR: Access is denied.".to_owned()),
        ),
        (
            "the program is missing",
            Err("reg: program not found".to_owned()),
        ),
        ("an empty answer", Ok(String::new())),
        ("an error text", Ok("ERROR: something".to_owned())),
        (
            "another type",
            Ok("    fDenyTSConnections    REG_SZ    1".to_owned()),
        ),
        (
            "a value that is not hex",
            Ok("    fDenyTSConnections    REG_DWORD    0xZZ".to_owned()),
        ),
    ] {
        let sys = QuerySys::new(result);
        assert_eq!(
            WindowsHost(SharedSys(sys)).read_deny(),
            DenySetting::Unknown,
            "{what}"
        );
    }
    for (n, expected) in [(0, DenySetting::Value(0)), (1, DenySetting::Value(1))] {
        let sys = QuerySys::new(Ok(dword(n)));
        assert_eq!(WindowsHost(SharedSys(sys)).read_deny(), expected);
    }
}

#[test]
fn the_windows_host_asks_for_exactly_the_setting() {
    let sys = QuerySys::new(Ok(dword(1)));
    let _ = WindowsHost(SharedSys(sys.clone())).read_deny();
    assert_eq!(
        sys.commands(),
        [format!("reg query {TS_KEY} /v fDenyTSConnections")]
    );
}

#[test]
fn a_reg_query_that_times_out_leaves_a_windows_host_without_one_write() {
    // End to end over the Windows host: the query of the setting runs out of time (the port read
    // does too: it falls back to 3389). The guard opens, nothing is written when it opens and
    // nothing when it ends: no `reg add` at all, however long the session.
    let sys = QuerySys::new(Err("reg: did not finish within 10 s".to_owned()));
    let host: Arc<dyn HostOps> = Arc::new(WindowsHost(SharedSys(sys.clone())));
    let (state, marks) = state_with_marks();
    let guard = HostGuard::acquire_with(host, state.clone()).expect("guard");
    assert_eq!(guard.port(), 3389);
    assert_eq!(sys.adds(), 0, "the setting was written at the start");
    drop(guard);
    assert_eq!(sys.adds(), 0, "the setting was written at the end");
    assert_eq!(marks.saved.load(Ordering::SeqCst), 0);
    assert_eq!(state.snapshot(), (0, false));
}

#[test]
fn a_reg_query_that_works_still_enables_and_restores_through_the_windows_host() {
    // the other side, so that the test above cannot pass by a host that never writes
    let sys = QuerySys::new(Ok(dword(1)));
    let host: Arc<dyn HostOps> = Arc::new(WindowsHost(SharedSys(sys.clone())));
    let (state, _marks) = state_with_marks();
    drop(HostGuard::acquire_with(host, state).expect("guard"));
    assert_eq!(sys.adds(), 2, "one write to enable, one to restore");
}

// ----- F5b: the old aside name cannot matter ---------------------------------------------------

#[test]
fn a_directory_or_a_read_only_file_at_the_old_aside_name_changes_nothing() {
    // R4a-2 renamed a marker that was not text to `rdp-restore.json.corrupt`, and a directory or
    // a read-only file at that name left the marker in place for ever (F5b). Nothing is renamed any
    // more: the marker is read lossily, restores to 1 and is consumed, whatever stands at the name.
    for read_only_file in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(MARKER_FILE);
        let aside = dir.path().join(format!("{MARKER_FILE}.corrupt"));
        if read_only_file {
            std::fs::write(&aside, b"older").unwrap();
            let mut perms = std::fs::metadata(&aside).unwrap().permissions();
            perms.set_readonly(true);
            std::fs::set_permissions(&aside, perms).unwrap();
        } else {
            std::fs::create_dir(&aside).unwrap();
            std::fs::write(aside.join("inner"), b"x").unwrap();
        }
        std::fs::write(&path, [0xff, 0xfe, 0x00, b'{', 0x80, 0x81]).unwrap();
        let store = FileMarkerStore::new(path.clone());
        let host = Scripted::new(DenySetting::Value(0), Some(0));
        for start in 0..3 {
            let expected = if start == 0 {
                RestoreOutcome::PutBack
            } else {
                RestoreOutcome::NoMarker
            };
            assert_eq!(
                restore_pending(&*host, &store),
                expected,
                "read_only_file={read_only_file}, start {start}"
            );
        }
        assert!(!path.exists(), "consumed at the first start");
        assert_eq!(host.sets(), ["set 1"], "restored once");
        if read_only_file {
            assert_eq!(std::fs::read(&aside).unwrap(), b"older", "untouched");
            let mut perms = std::fs::metadata(&aside).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(&aside, perms);
        } else {
            assert!(aside.join("inner").exists(), "untouched");
        }
    }
}

// ----- F8b, F8c: the bounded call --------------------------------------------------------------

#[test]
fn the_output_cap_is_one_mebibyte() {
    assert_eq!(COMMAND_OUTPUT_MAX, 1 << 20);
}

#[cfg(unix)]
mod bounded {
    use super::*;
    use std::process::Command;

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(script);
        cmd
    }
    const POLL: Duration = Duration::from_millis(5);

    #[test]
    fn output_below_the_cap_comes_back_whole_and_in_order() {
        // 20 000 numbers, about 109 kB: more than a pipe holds, so the reader has to keep up
        let expected: String = (1..=20_000).map(|n| format!("{n}\n")).collect();
        let (status, out) =
            run_within(sh("seq 1 20000"), Duration::from_secs(60), POLL).expect("ran");
        assert!(status.success());
        assert_eq!(out.len(), expected.len());
        assert!(
            out == expected.as_bytes(),
            "the pieces were reordered or lost"
        );
    }

    #[test]
    fn output_beyond_the_cap_is_cut_at_exactly_the_cap_and_the_child_still_succeeds() {
        // 3 MiB: the first MiB is kept, the rest is read and dropped, so the child neither blocks
        // on a full pipe nor dies of a closed one
        let (status, out) = run_within(
            sh("head -c 3145728 /dev/zero"),
            Duration::from_secs(60),
            POLL,
        )
        .expect("ran");
        assert!(status.success(), "the child died: {status:?}");
        assert_eq!(out.len(), COMMAND_OUTPUT_MAX);
        assert!(out.iter().all(|b| *b == 0));
    }

    #[test]
    fn the_kept_part_is_the_beginning() {
        // the cap keeps the FIRST bytes (what a `reg query` says first), never the last ones
        let (status, out) = run_within(
            sh("printf FIRST; head -c 2097152 /dev/zero; printf LAST"),
            Duration::from_secs(60),
            POLL,
        )
        .expect("ran");
        assert!(status.success());
        assert_eq!(out.len(), COMMAND_OUTPUT_MAX);
        assert!(out.starts_with(b"FIRST"));
        assert!(!out.ends_with(b"LAST"));
    }

    #[test]
    fn a_child_that_exits_with_a_grandchild_on_the_pipe_is_answered_with_what_it_wrote() {
        // F8b: the child writes, exits, and leaves a grandchild that holds the pipe for 25 s. The
        // call ends at its limit (300 ms) with the child's own status and output; the margin to
        // the 25 s of a call that waits for the pipe is 40 times the limit.
        let t = std::time::Instant::now();
        let r = run_within(
            sh("printf hello; sleep 25 & exit 3"),
            Duration::from_millis(300),
            POLL,
        );
        let took = t.elapsed();
        assert!(
            took < Duration::from_secs(12),
            "the call took {took:?} for a limit of 300 ms"
        );
        let (status, out) = r.expect("the child exited: an answer, not a failure");
        assert_eq!(status.code(), Some(3), "the child's own status");
        assert_eq!(out, b"hello", "what the child wrote before it exited");
    }

    #[test]
    fn a_child_that_exits_and_closes_the_pipe_is_answered_at_once_whatever_the_limit() {
        // the common case: the pipe ends with the child, the call does not wait for its limit.
        // A limit of an hour would hang the test if it did.
        let (status, out) = run_within(
            sh("printf done"),
            Duration::from_secs(3600),
            Duration::from_millis(5),
        )
        .expect("ran");
        assert!(status.success());
        assert_eq!(out, b"done");
    }
}

/// F8b on Windows, with BENIGN programs only: `cmd` writes a word, exits, and leaves a loopback
/// `ping` of about 25 s that holds the pipe. Nothing here touches the registry, a service, the
/// firewall or any host setting.
#[cfg(windows)]
mod bounded_win {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    #[test]
    fn a_child_that_exits_with_a_grandchild_on_the_pipe_is_answered_with_what_it_wrote() {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C")
            .raw_arg("echo hello& start /B ping -n 26 127.0.0.1");
        let t = std::time::Instant::now();
        let r = run_within(cmd, Duration::from_millis(500), Duration::from_millis(5));
        let took = t.elapsed();
        assert!(
            took < Duration::from_secs(12),
            "the call took {took:?} for a limit of 500 ms"
        );
        let (status, out) = r.expect("the child exited: an answer, not a failure");
        assert!(status.success());
        assert!(
            String::from_utf8_lossy(&out).starts_with("hello"),
            "{:?}",
            String::from_utf8_lossy(&out)
        );
    }
}
