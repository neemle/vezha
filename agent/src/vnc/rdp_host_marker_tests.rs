//! VEZHA-26 R4a: the restore marker (G1), the host provider seam and the process-wide state.
//!
//! Everything runs against fakes: a `World` that is at once the registry (`HostOps`) and the marker
//! file (`MarkerStore`) and logs every call in ONE list, so the ORDER of the marker and the registry
//! writes is asserted, and a real `FileMarkerStore` on a temporary directory. Nothing here reads or
//! writes the registry, the service manager, the firewall or the agent's real data directory: no
//! test calls `acquire` on a provider that holds `process_state()` (its store points at the real
//! data directory); the process state is only compared, never used.

use super::*;

/// The registry and the marker file of a pretend host, one call log for both.
struct World {
    deny: Mutex<Option<u32>>,
    marker: Mutex<Option<Marker>>,
    log: Mutex<Vec<String>>,
    listening: bool,
    fail_save: bool,
    fail_set: bool,
    fail_clear: bool,
    fail_load: bool,
}

impl World {
    fn new(deny: Option<u32>) -> World {
        World {
            deny: Mutex::new(deny),
            marker: Mutex::new(None),
            log: Mutex::new(Vec::new()),
            listening: true,
            fail_save: false,
            fail_set: false,
            fail_clear: false,
            fail_load: false,
        }
    }
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    fn push(&self, line: &str) {
        self.log.lock().unwrap().push(line.to_owned());
    }
    fn deny(&self) -> Option<u32> {
        *self.deny.lock().unwrap()
    }
    fn marker(&self) -> Option<Marker> {
        *self.marker.lock().unwrap()
    }
    /// The calls that change something (the reads and the wait are noise here).
    fn writes(&self) -> Vec<String> {
        self.log()
            .into_iter()
            .filter(|l| l.starts_with("set ") || l.starts_with("save") || l.starts_with("clear"))
            .collect()
    }
}

impl HostOps for World {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        match (key, name) {
            (TS_KEY, "fDenyTSConnections") => self.deny(),
            _ => None,
        }
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        self.push(&format!("set {value}"));
        if self.fail_set {
            return Err("access denied".to_owned());
        }
        *self.deny.lock().unwrap() = Some(value);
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

impl MarkerStore for World {
    fn save(&self, marker: Marker) -> Result<(), String> {
        self.push("save");
        if self.fail_save {
            return Err("disk full".to_owned());
        }
        *self.marker.lock().unwrap() = Some(marker);
        Ok(())
    }
    fn load(&self) -> Result<Option<Stored>, String> {
        self.push("load");
        if self.fail_load {
            return Err("unreadable".to_owned());
        }
        Ok(self.marker().map(Stored::Marker))
    }
    fn clear(&self) -> Result<(), String> {
        self.push("clear");
        if self.fail_clear {
            return Err("locked".to_owned());
        }
        *self.marker.lock().unwrap() = None;
        Ok(())
    }
}

fn state_of(world: &Arc<World>) -> Arc<HostState> {
    Arc::new(HostState::with_store(world.clone()))
}

fn acquire(world: &Arc<World>, state: &Arc<HostState>) -> Result<HostGuard, String> {
    HostGuard::acquire_with(world.clone(), state.clone())
}

const DENIED: Marker = Marker {
    deny_ts_connections: 1,
};

// ----- the marker around the flip ------------------------------------------------------------

#[test]
fn the_marker_is_written_before_the_flip_and_removed_after_the_restore() {
    let world = Arc::new(World::new(Some(1)));
    let state = state_of(&world);
    let guard = acquire(&world, &state).expect("guard");
    assert_eq!(
        world.marker(),
        Some(DENIED),
        "on disk while Remote Desktop is on"
    );
    assert_eq!(
        world.writes(),
        ["save", "set 0"],
        "the marker FIRST: a crash between the two is harmless"
    );
    drop(guard);
    assert_eq!(world.deny(), Some(1));
    assert_eq!(world.marker(), None, "gone after the restore");
    assert_eq!(
        world.writes(),
        ["save", "set 0", "set 1", "clear"],
        "the marker goes only after the setting is back"
    );
}

#[test]
fn an_already_enabled_host_gets_no_marker() {
    let world = Arc::new(World::new(Some(0)));
    let state = state_of(&world);
    drop(acquire(&world, &state).expect("guard"));
    assert!(world.writes().is_empty(), "{:?}", world.log());
}

#[test]
fn two_guards_share_one_marker_removed_with_the_last() {
    let world = Arc::new(World::new(Some(1)));
    let state = state_of(&world);
    let first = acquire(&world, &state).expect("first");
    let second = acquire(&world, &state).expect("second");
    assert_eq!(world.writes(), ["save", "set 0"], "one flip, one marker");
    drop(first);
    assert_eq!(
        world.marker(),
        Some(DENIED),
        "still needed by the second guard"
    );
    drop(second);
    assert_eq!(world.marker(), None);
    assert_eq!(world.writes(), ["save", "set 0", "set 1", "clear"]);
}

#[test]
fn a_marker_that_cannot_be_written_stops_the_enable() {
    let mut w = World::new(Some(1));
    w.fail_save = true;
    let world = Arc::new(w);
    let state = state_of(&world);
    let err = acquire(&world, &state).err().expect("refused");
    assert!(err.contains("restore marker could not be written"), "{err}");
    assert!(err.contains("disk full"), "{err}");
    assert_eq!(world.deny(), Some(1), "fail closed: nothing was enabled");
    assert_eq!(world.writes(), ["save"], "no registry write at all");
    assert_eq!(state.snapshot(), (0, false));
}

#[test]
fn a_failed_enable_removes_the_marker_it_wrote() {
    let mut w = World::new(Some(1));
    w.fail_set = true;
    let world = Arc::new(w);
    let state = state_of(&world);
    let err = acquire(&world, &state).err().expect("error");
    assert!(err.starts_with("Could not enable Remote Desktop:"), "{err}");
    assert_eq!(
        world.marker(),
        None,
        "nothing was changed, so nothing to restore"
    );
    // R4a-4 (F12): a failed enable may have landed, so the guard writes 1 back before it lets go
    // (here that write is refused too, and the setting reads refused: nothing was changed, the
    // marker goes). Until R4a-3 the sequence was ["save", "set 0", "clear"].
    assert_eq!(world.writes(), ["save", "set 0", "set 1", "clear"]);
}

#[test]
fn a_service_that_never_listens_restores_and_removes_the_marker() {
    let mut w = World::new(Some(1));
    w.listening = false;
    let world = Arc::new(w);
    let state = state_of(&world);
    assert!(acquire(&world, &state).is_err());
    assert_eq!(world.deny(), Some(1));
    assert_eq!(world.marker(), None);
    assert_eq!(world.writes(), ["save", "set 0", "set 1", "clear"]);
}

#[test]
fn a_restore_that_fails_keeps_the_marker_for_the_next_start() {
    let world = Arc::new(World::new(Some(1)));
    let state = state_of(&world);
    let mut guard = acquire(&world, &state).expect("guard");
    // the registry write of the restore fails (the host is a different fake from here on)
    let mut failing = World::new(Some(0));
    failing.fail_set = true;
    guard.ops = Arc::new(failing);
    drop(guard);
    assert_eq!(
        world.marker(),
        Some(DENIED),
        "a setting that is still on keeps its marker: the next start retries"
    );
    assert_eq!(
        world.writes(),
        ["save", "set 0"],
        "no clear after a failed restore"
    );
}

#[test]
fn a_marker_that_cannot_be_removed_does_not_fail_the_session_end() {
    let mut w = World::new(Some(1));
    w.fail_clear = true;
    let world = Arc::new(w);
    let state = state_of(&world);
    drop(acquire(&world, &state).expect("guard"));
    assert_eq!(world.deny(), Some(1), "the setting is restored regardless");
    assert_eq!(
        world.marker(),
        Some(DENIED),
        "the stale marker is for the next start to find harmless"
    );
}

// ----- the restore at start-up ----------------------------------------------------------------

#[test]
fn no_marker_means_no_restore_and_no_registry_call() {
    let world = World::new(Some(0));
    assert_eq!(restore_pending(&world, &world), RestoreOutcome::NoMarker);
    assert_eq!(
        world.log(),
        ["load"],
        "nothing but the marker was looked at"
    );
    assert_eq!(
        world.deny(),
        Some(0),
        "an enabled host the agent never touched stays enabled"
    );
}

#[test]
fn a_marker_after_a_crash_puts_the_setting_back_and_is_consumed() {
    let world = World::new(Some(0));
    *world.marker.lock().unwrap() = Some(DENIED);
    assert_eq!(restore_pending(&world, &world), RestoreOutcome::PutBack);
    assert_eq!(world.deny(), Some(1));
    assert_eq!(world.marker(), None);
    assert_eq!(world.writes(), ["set 1", "clear"]);
}

#[test]
fn a_marker_over_a_setting_that_is_already_right_is_only_consumed() {
    let world = World::new(Some(1));
    *world.marker.lock().unwrap() = Some(DENIED);
    assert_eq!(
        restore_pending(&world, &world),
        RestoreOutcome::AlreadyRight
    );
    assert_eq!(
        world.writes(),
        ["clear"],
        "no registry write when the value is already right"
    );
}

#[test]
fn a_restore_that_cannot_write_the_setting_keeps_the_marker() {
    let mut w = World::new(Some(0));
    w.fail_set = true;
    *w.marker.lock().unwrap() = Some(DENIED);
    let world = w;
    assert_eq!(restore_pending(&world, &world), RestoreOutcome::Failed);
    assert_eq!(world.marker(), Some(DENIED), "the next start tries again");
    assert_eq!(world.deny(), Some(0));
}

#[test]
fn an_unreadable_marker_touches_nothing() {
    let mut w = World::new(Some(0));
    w.fail_load = true;
    *w.marker.lock().unwrap() = Some(DENIED);
    let world = w;
    assert_eq!(restore_pending(&world, &world), RestoreOutcome::Failed);
    assert_eq!(
        world.writes(),
        Vec::<String>::new(),
        "unknown state: no write, no clear"
    );
}

#[test]
fn a_marker_that_cannot_be_consumed_still_restores_the_setting() {
    let mut w = World::new(Some(0));
    w.fail_clear = true;
    *w.marker.lock().unwrap() = Some(DENIED);
    let world = w;
    assert_eq!(restore_pending(&world, &world), RestoreOutcome::PutBack);
    assert_eq!(world.deny(), Some(1));
}

#[test]
fn an_agent_crash_in_the_middle_of_a_session_is_undone_by_the_next_start() {
    // THE G1 scenario end to end: the agent enables Remote Desktop for a session and dies without
    // running a single destructor (`forget` is the crash); the next process finds the marker.
    let world = Arc::new(World::new(Some(1)));
    let crashed = acquire(&world, &state_of(&world)).expect("guard");
    assert_eq!(
        world.deny(),
        Some(0),
        "Remote Desktop is open while the session lives"
    );
    std::mem::forget(crashed);
    assert_eq!(
        world.deny(),
        Some(0),
        "nothing restored it: this is the exposure of G1"
    );

    assert_eq!(restore_pending(&*world, &*world), RestoreOutcome::PutBack);
    assert_eq!(world.deny(), Some(1), "back to the original");
    assert_eq!(world.marker(), None);
    // and the start after that finds nothing to do
    assert_eq!(restore_pending(&*world, &*world), RestoreOutcome::NoMarker);
}

// ----- the marker's text ----------------------------------------------------------------------

#[test]
fn the_marker_text_round_trips_and_defaults_to_refused() {
    assert_eq!(Marker::parse(&DENIED.to_json()), DENIED);
    assert_eq!(DENIED.to_json(), r#"{"version":1,"deny_ts_connections":1}"#);
    let enabled = Marker {
        deny_ts_connections: 0,
    };
    assert_eq!(Marker::parse(&enabled.to_json()), enabled);
    // garbage, a wrong type, a number that is neither 0 nor 1: the safe value
    for text in [
        "",
        "{",
        "[]",
        "{}",
        r#"{"deny_ts_connections":"0"}"#,
        r#"{"deny_ts_connections":7}"#,
        r#"{"deny_ts_connections":-1}"#,
    ] {
        assert_eq!(Marker::parse(text), DENIED, "{text:?}");
    }
}

// ----- the marker file ------------------------------------------------------------------------

fn file_store(dir: &tempfile::TempDir) -> FileMarkerStore {
    FileMarkerStore::new(dir.path().join("data").join(MARKER_FILE))
}

#[test]
fn the_file_store_creates_its_directory_and_writes_the_exact_marker() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    assert_eq!(store.load(), Ok(None), "no file, no marker");
    store.save(DENIED).expect("save");
    let path = dir.path().join("data").join(MARKER_FILE);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        r#"{"version":1,"deny_ts_connections":1}"#
    );
    assert_eq!(store.load(), Ok(Some(Stored::Marker(DENIED))));
    // no temporary file is left beside it
    let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, [MARKER_FILE.to_owned()], "{names:?}");
}

#[cfg(unix)]
#[test]
fn the_file_store_writes_an_owner_only_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    store.save(DENIED).expect("save");
    let mode = std::fs::metadata(dir.path().join("data").join(MARKER_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
    // a second save replaces the file and keeps the mode
    store
        .save(Marker {
            deny_ts_connections: 0,
        })
        .expect("save again");
    let mode = std::fs::metadata(dir.path().join("data").join(MARKER_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(
        store.load(),
        Ok(Some(Stored::Marker(Marker {
            deny_ts_connections: 0
        })))
    );
}

#[test]
fn the_file_store_clear_is_idempotent_and_a_torn_file_reads_as_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    assert_eq!(store.clear(), Ok(()), "clearing nothing is not an error");
    store.save(DENIED).unwrap();
    assert_eq!(store.clear(), Ok(()));
    assert_eq!(store.load(), Ok(None));
    // a half-written file from a foreign writer still reads as the safe marker
    std::fs::write(dir.path().join("data").join(MARKER_FILE), b"{\"deny_").unwrap();
    assert_eq!(store.load(), Ok(Some(Stored::Marker(DENIED))));
}

#[test]
fn the_file_store_reports_what_it_cannot_read_or_remove() {
    let dir = tempfile::tempdir().unwrap();
    // a DIRECTORY where the file should be: neither readable nor removable as a file
    let path = dir.path().join(MARKER_FILE);
    std::fs::create_dir(&path).unwrap();
    let store = FileMarkerStore::new(path);
    assert!(store.load().is_err());
    assert!(store.clear().is_err());
    assert!(
        store.save(DENIED).is_err(),
        "nothing to rename over a directory"
    );
}

#[test]
fn the_guard_over_a_file_store_survives_a_crash_on_disk() {
    // The same crash as above, with the real file and the real restore function.
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(file_store(&dir));
    let path = dir.path().join("data").join(MARKER_FILE);
    let world = Arc::new(World::new(Some(1)));
    let state = Arc::new(HostState::with_store(store.clone()));
    let crashed = HostGuard::acquire_with(world.clone(), state).expect("guard");
    assert!(
        path.exists(),
        "the marker is on disk while Remote Desktop is on"
    );
    std::mem::forget(crashed);

    // "the next process": a new state over the same file
    assert_eq!(restore_pending(&*world, &*store), RestoreOutcome::PutBack);
    assert_eq!(world.deny(), Some(1));
    assert!(!path.exists(), "the marker is consumed");
}

// ----- the provider and the process-wide state --------------------------------------------------

#[tokio::test]
async fn one_provider_shares_one_state_between_its_guards() {
    // The first bridge to leave must not restore the setting under the second: a provider that
    // handed each call a fresh HostState (a mutant of `acquire`) would flip back at the first drop.
    let world = Arc::new(World::new(Some(1)));
    let provider = LocalHostProvider::new(world.clone(), state_of(&world));
    let first = provider.acquire().await.expect("first");
    let second = provider.acquire().await.expect("second");
    assert_eq!(
        world.writes(),
        ["save", "set 0"],
        "the second guard did not flip again"
    );
    drop(first);
    assert_eq!(world.deny(), Some(0), "still in use by the second guard");
    drop(second);
    assert_eq!(world.deny(), Some(1), "restored after the last one");
    assert_eq!(world.marker(), None);
}

#[tokio::test]
async fn a_provider_acts_on_its_own_host() {
    let one = Arc::new(World::new(Some(1)));
    let other = Arc::new(World::new(Some(1)));
    let provider = LocalHostProvider::new(one.clone(), state_of(&one));
    let guard = provider.acquire().await.expect("guard");
    assert_eq!(one.deny(), Some(0));
    assert_eq!(other.deny(), Some(1));
    drop(guard);
}

/// A `System` that must never be asked anything: the process-wide tests only build providers.
struct Untouchable;

impl System for Untouchable {
    fn run(&self, program: &str, _args: &[String]) -> Result<String, String> {
        panic!("the host was asked to run {program}");
    }
    fn probe(&self, _port: u16) -> bool {
        panic!("the host was probed");
    }
    fn pause(&self) {
        panic!("the host was paused on");
    }
    fn rdp_auto_enable(&self) -> bool {
        panic!("the host was asked for its configuration");
    }
}

#[test]
fn every_process_wide_provider_holds_the_one_process_state() {
    // Each stream of the agent builds its own manager and with it its own provider; the guards of
    // two of them still count on ONE state. A provider (or `process_state`) that built a fresh state
    // per call would let the first bridge to leave restore the setting under the second.
    let a = LocalHostProvider::process_wide(Untouchable);
    let b = LocalHostProvider::process_wide(Untouchable);
    assert!(Arc::ptr_eq(a.state(), b.state()));
    assert!(Arc::ptr_eq(a.state(), &process_state()));
    assert!(Arc::ptr_eq(&process_state(), &process_state()));
    // and it is the state WITH the marker file: the one the G1 restore depends on
    assert!(process_state().store.is_some());
}

#[test]
fn a_shared_state_is_created_once_and_then_returned() {
    let cell = OnceLock::new();
    let mut created = 0;
    let first = shared_state(&cell, || {
        created += 1;
        Arc::new(HostState::default())
    });
    let second = shared_state(&cell, || {
        created += 1;
        Arc::new(HostState::default())
    });
    assert_eq!(created, 1);
    assert!(Arc::ptr_eq(&first, &second));
}

#[cfg(windows)]
#[test]
fn the_real_provider_is_the_process_wide_one() {
    // Builds the real provider and compares its state; `real()` makes no call to the host.
    let real = LocalHostProvider::real();
    assert!(Arc::ptr_eq(real.state(), &process_state()));
}

#[test]
fn the_marker_file_lives_in_the_agent_data_directory() {
    assert_eq!(
        marker_path(),
        crate::config::AgentConfig::data_dir().join("rdp-restore.json")
    );
}
