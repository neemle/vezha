//! VEZHA-26 R4a QA (run8-agent-r4a-qa): attacks on the restore marker and the guard around it.
//!
//! Like the tests of the slice, nothing here reaches the registry, the service manager, the
//! firewall or the agent's real data directory: a `World` stands for the registry and the marker
//! file, a `FileMarkerStore` works in a temporary directory, and every host double that must not
//! be asked for something panics when it is. Tests named `qa_f*_repro_*` are `#[ignore]`d
//! reproductions of real defects (they FAIL when run with `--ignored`; they assert the behaviour
//! the defect denies); `characterisation_*` tests pin a behaviour that is accepted but worth
//! knowing, so a change of it is made on purpose.

use super::*;

/// The registry and the marker file of a pretend host; every write is logged.
struct World {
    deny: Mutex<Option<u32>>,
    marker: Mutex<Option<Marker>>,
    log: Mutex<Vec<String>>,
    /// how many of the next `set_deny_ts_connections` calls fail
    set_failures: Mutex<usize>,
    /// run once, inside the next read of `fDenyTSConnections`, AFTER the value was captured
    after_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl World {
    fn new(deny: Option<u32>) -> Arc<World> {
        Arc::new(World {
            deny: Mutex::new(deny),
            marker: Mutex::new(None),
            log: Mutex::new(Vec::new()),
            set_failures: Mutex::new(0),
            after_read: Mutex::new(None),
        })
    }
    fn deny(&self) -> Option<u32> {
        *self.deny.lock().unwrap()
    }
    fn writes(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

impl HostOps for World {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        if (key, name) != (TS_KEY, "fDenyTSConnections") {
            return None;
        }
        let seen = self.deny();
        let hook = self.after_read.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        seen
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        self.log.lock().unwrap().push(format!("set {value}"));
        let mut failures = self.set_failures.lock().unwrap();
        if *failures > 0 {
            *failures -= 1;
            return Err("access denied".to_owned());
        }
        *self.deny.lock().unwrap() = Some(value);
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

impl MarkerStore for World {
    fn save(&self, marker: Marker) -> Result<(), String> {
        self.log.lock().unwrap().push("save".to_owned());
        *self.marker.lock().unwrap() = Some(marker);
        Ok(())
    }
    fn load(&self) -> Result<Option<Stored>, String> {
        Ok((*self.marker.lock().unwrap()).map(Stored::Marker))
    }
    fn clear(&self) -> Result<(), String> {
        self.log.lock().unwrap().push("clear".to_owned());
        *self.marker.lock().unwrap() = None;
        Ok(())
    }
}

/// A host on which ONLY `fDenyTSConnections` may be read or written: everything else panics.
struct OnlyTheSetting {
    deny: Mutex<Option<u32>>,
    sets: Mutex<Vec<u32>>,
}

impl HostOps for OnlyTheSetting {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        assert_eq!(
            (key, name),
            (TS_KEY, "fDenyTSConnections"),
            "the restore read another value"
        );
        *self.deny.lock().unwrap()
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        self.sets.lock().unwrap().push(value);
        *self.deny.lock().unwrap() = Some(value);
        Ok(())
    }
    fn start_term_service(&self) {
        panic!("the restore started TermService");
    }
    fn wait_listening(&self, _port: u16) -> bool {
        panic!("the restore waited for the port");
    }
    fn rdp_auto_enable(&self) -> bool {
        panic!("the restore asked for rdp_auto_enable");
    }
}

fn state_of(world: &Arc<World>) -> Arc<HostState> {
    Arc::new(HostState::with_store(world.clone()))
}

fn acquire(world: &Arc<World>, state: &Arc<HostState>) -> Result<HostGuard, String> {
    HostGuard::acquire_with(world.clone(), state.clone())
}

fn file_marker(dir: &tempfile::TempDir, text: &str) -> FileMarkerStore {
    let path = dir.path().join(MARKER_FILE);
    std::fs::write(&path, text).expect("plant the marker");
    FileMarkerStore::new(path)
}

// ----- a forged or stale marker --------------------------------------------------------------

/// QA F1 (real defect, low-medium): the restore writes whatever 0 or 1 the file names, and the
/// guard only ever writes 1 (the marker means "I enabled Remote Desktop, put it back to DENIED").
/// A marker that names 0, or a duplicate key whose last value is 0, makes the next start ENABLE
/// Remote Desktop on a host that has it off. The data directory is locked to SYSTEM and
/// administrators by the service installer, so the writer is already privileged; the restore
/// should still refuse to enable (it restores the recorded ORIGINAL, and the original is always
/// "denied"). FIXED in R4a-2: the restore writes 1 only and a marker that names anything else is
/// consumed without touching the host (this was the `#[ignore]`d reproduction; it passes now).
#[test]
fn qa_f1_repro_a_forged_marker_never_enables_remote_desktop() {
    for text in [
        r#"{"version":1,"deny_ts_connections":0}"#,
        r#"{"deny_ts_connections":0}"#,
        r#"{"deny_ts_connections":1,"deny_ts_connections":0}"#,
        r#"{"version":9,"deny_ts_connections":0,"note":"from the future"}"#,
    ] {
        let dir = tempfile::tempdir().expect("dir");
        let store = file_marker(&dir, text);
        let host = OnlyTheSetting {
            deny: Mutex::new(Some(1)),
            sets: Mutex::new(Vec::new()),
        };
        restore_pending(&host, &store);
        assert_eq!(
            *host.deny.lock().unwrap(),
            Some(1),
            "marker {text}: Remote Desktop was ENABLED by the start-up restore (sets {:?})",
            host.sets.lock().unwrap()
        );
        assert!(
            host.sets.lock().unwrap().is_empty(),
            "marker {text}: the host was written to at all"
        );
    }
}

#[test]
fn characterisation_only_a_whole_number_zero_names_enabled() {
    // The shapes that are NOT the integer 0 all fall to the safe value, DENIED.
    for text in [
        "",
        "{",
        "\u{feff}{\"deny_ts_connections\":0}",
        r#"{"deny_ts_connections":0.0}"#,
        r#"{"deny_ts_connections":-0}"#,
        r#"{"deny_ts_connections":"0"}"#,
        r#"{"deny_ts_connections":false}"#,
        r#"{"deny_ts_connections":null}"#,
        r#"{"deny_ts_connections":[0]}"#,
        r#"{"deny_ts_connections":00}"#,
        r#"{"deny_ts_connections":0} trailing"#,
        r#"[{"deny_ts_connections":0}]"#,
        r#"{"DENY_TS_CONNECTIONS":0}"#,
        r#"{"nested":{"deny_ts_connections":0}}"#,
    ] {
        assert_eq!(
            Marker::parse(text).deny_ts_connections,
            1,
            "text {text:?} must fall to denied"
        );
    }
}

#[test]
fn fuzz_a_marker_text_never_panics_and_names_only_zero_or_one() {
    let seeds = [
        r#"{"version":1,"deny_ts_connections":1}"#,
        r#"{"deny_ts_connections":0}"#,
        r#"{"deny_ts_connections":18446744073709551615}"#,
        "{",
    ];
    let mut state: u64 = 0x1234_5678_9ABC_DEF1;
    let mut next = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    for _ in 0..20_000 {
        let mut bytes = seeds[(next() % seeds.len() as u64) as usize]
            .as_bytes()
            .to_vec();
        for _ in 0..(next() % 5) {
            if bytes.is_empty() {
                break;
            }
            let at = (next() % bytes.len() as u64) as usize;
            match next() % 4 {
                0 => bytes[at] = (next() & 0xFF) as u8,
                1 => {
                    bytes.remove(at);
                }
                2 => bytes.insert(at, (next() & 0xFF) as u8),
                _ => bytes.truncate(at),
            }
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let value = Marker::parse(&text).deny_ts_connections;
        assert!(value <= 1, "{text:?} -> {value}");
    }
}

#[test]
fn characterisation_a_stale_marker_disables_a_setting_an_administrator_enabled() {
    // The marker says "the agent enabled it", not WHICH enable. After a crash between the marker
    // write and the flip (or a failed restore that an administrator then fixed by enabling Remote
    // Desktop on purpose), the next start puts the setting back to DENIED. Accepted by the slice
    // ("harmless"): it is a loss of access, never an exposure.
    let world = World::new(Some(0)); // an administrator turned Remote Desktop on
    *world.marker.lock().unwrap() = Some(Marker::ORIGINALLY_DENIED); // left by an earlier run
    assert_eq!(restore_pending(&*world, &*world), RestoreOutcome::PutBack);
    assert_eq!(world.deny(), Some(1));
}

#[test]
fn the_restore_touches_only_the_one_setting_and_never_the_service_or_the_firewall() {
    for marker in [
        Marker::ORIGINALLY_DENIED,
        Marker {
            deny_ts_connections: 0,
        },
    ] {
        for deny in [Some(0), Some(1), None] {
            let host = OnlyTheSetting {
                deny: Mutex::new(deny),
                sets: Mutex::new(Vec::new()),
            };
            let world = World::new(deny);
            *world.marker.lock().unwrap() = Some(marker);
            restore_pending(&host, &*world);
            // OnlyTheSetting panics on every other call; the writes it took are the setting only
            for value in host.sets.lock().unwrap().iter() {
                assert!(*value <= 1);
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn a_marker_path_that_is_a_symlink_is_replaced_not_written_through() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().expect("dir");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, "precious").expect("victim");
    let path = dir.path().join(MARKER_FILE);
    symlink(&victim, &path).expect("symlink");
    let store = FileMarkerStore::new(path.clone());
    store.save(Marker::ORIGINALLY_DENIED).expect("save");
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");
    assert!(!std::fs::symlink_metadata(&path)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        store.load().unwrap(),
        Some(Stored::Marker(Marker::ORIGINALLY_DENIED))
    );
    // a planted symlink at the temporary name is unlinked, not followed
    let tmp = dir.path().join(format!("{MARKER_FILE}.tmp"));
    symlink(&victim, &tmp).expect("tmp symlink");
    store.save(Marker::ORIGINALLY_DENIED).expect("save again");
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");
}

#[test]
fn a_huge_or_binary_marker_is_read_without_harm_and_consumed() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(MARKER_FILE);
    let mut junk = vec![0u8; 8 * 1024 * 1024];
    for (i, b) in junk.iter_mut().enumerate() {
        *b = (i * 31 % 251) as u8;
    }
    std::fs::write(&path, &junk).expect("junk");
    let store = FileMarkerStore::new(path.clone());
    let host = OnlyTheSetting {
        deny: Mutex::new(Some(0)),
        sets: Mutex::new(Vec::new()),
    };
    // 8 MiB of bytes that are not UTF-8 (F5: it used to be a read error that every start answered
    // with `Failed` for ever; R4a-2 set it aside; since R4a-3 it is read lossily): it reads as
    // "not a 0", so it restores the setting to 1 like any other garbage, and it is consumed.
    // Nothing is set aside.
    let outcome = restore_pending(&host, &store);
    assert_eq!(outcome, RestoreOutcome::PutBack);
    assert_eq!(*host.sets.lock().unwrap(), vec![1]);
    assert!(
        !path.exists(),
        "the marker is consumed, the next start is clean"
    );
    assert!(
        !dir.path().join(format!("{MARKER_FILE}.corrupt")).exists(),
        "nothing is set aside any more"
    );
    // an 8 MiB text that is valid UTF-8 but not JSON restores to DENIED and is consumed
    *host.deny.lock().unwrap() = Some(0);
    std::fs::write(&path, "x".repeat(8 * 1024 * 1024)).expect("text");
    assert_eq!(restore_pending(&host, &store), RestoreOutcome::PutBack);
    assert_eq!(*host.sets.lock().unwrap(), vec![1, 1]);
    assert!(!path.exists());
}

// ----- two processes, and the start-up race ---------------------------------------------------

#[test]
fn a_second_process_starting_while_the_first_holds_the_setting_leaves_a_consistent_host() {
    // P1 (the old process, still alive in an upgrade restart or a foreground run beside the
    // service) holds a guard; P2 starts and runs the start-up restore: it puts the setting back
    // and consumes the marker UNDER P1's open session. P1's next login flips again and writes the
    // marker again; at the end the host is denied and the marker gone.
    let world = World::new(Some(1));
    let p1 = state_of(&world);
    let first = acquire(&world, &p1).expect("p1 guard");
    assert_eq!(world.deny(), Some(0));
    assert_eq!(restore_pending(&*world, &*world), RestoreOutcome::PutBack);
    assert_eq!(
        world.deny(),
        Some(1),
        "the new process took the setting back"
    );
    assert!(
        world.marker.lock().unwrap().is_none(),
        "and the marker with it"
    );
    // P1's session is open; it opens a second one
    let second = acquire(&world, &p1).expect("p1 second guard");
    assert_eq!(world.deny(), Some(0), "the next login flips it again");
    assert_eq!(
        *world.marker.lock().unwrap(),
        Some(Marker::ORIGINALLY_DENIED)
    );
    drop(first);
    assert_eq!(world.deny(), Some(0));
    drop(second);
    assert_eq!(world.deny(), Some(1));
    assert!(world.marker.lock().unwrap().is_none());
}

#[test]
fn characterisation_a_second_process_rides_on_the_first_ones_flip_and_loses_it() {
    // Two processes, each with its own state (not a supported setup): P2 reads 0 (P1 flipped it),
    // flips nothing and writes no marker; when P1's last guard goes the setting is put back under
    // P2's live guard. A loss of function for P2, never an exposure.
    let world = World::new(Some(1));
    let (p1, p2) = (state_of(&world), state_of(&world));
    let g1 = acquire(&world, &p1).expect("p1");
    let g2 = acquire(&world, &p2).expect("p2 rides");
    assert_eq!(
        p2.snapshot(),
        (1, false),
        "p2 believes the host was already enabled"
    );
    drop(g1);
    assert_eq!(world.deny(), Some(1), "P1 restored under P2's guard");
    drop(g2);
    assert_eq!(world.deny(), Some(1));
}

// ----- the guard itself ------------------------------------------------------------------------

/// QA F3 (real defect, pre-existing in the guard of R1, low-medium): `acquire_with` reads
/// `fDenyTSConnections` BEFORE it takes the state lock. A viewer that reconnects opens its new
/// login while the old bridge is ending: the new acquire reads 0 (the old guard's flip), the old
/// guard then drops and restores the setting to 1, and the new acquire takes the lock, sees the
/// stale "already enabled", flips nothing and returns a guard over a DENIED host: the login then
/// meets a refused port. FIXED in R4a-2 (the setting is read under the state lock; this was the
/// `#[ignore]`d reproduction). The old bridge ends "in the window between the read and the lock":
/// the hook drops the old guard there when the state lock is FREE (the window exists); with the
/// read under the lock there is no window, the hook finds the lock held and does nothing (the old
/// guard cannot be dropped inside the read: its drop takes the same lock), and the new guard is
/// over an enabled host.
#[test]
fn qa_f3_repro_an_acquire_that_succeeds_holds_an_enabled_host() {
    let world = World::new(Some(1));
    let state = state_of(&world);
    let old = acquire(&world, &state).expect("old guard");
    assert_eq!(world.deny(), Some(0));
    let old_slot = Arc::new(Mutex::new(Some(old)));
    {
        let slot = old_slot.clone();
        let state = state.clone();
        *world.after_read.lock().unwrap() = Some(Box::new(move || {
            if state.counts.try_lock().is_ok() {
                drop(slot.lock().unwrap().take());
            }
        }));
    }
    let new = acquire(&world, &state).expect("the new guard");
    assert_eq!(
        world.deny(),
        Some(0),
        "a guard was returned over a host whose Remote Desktop is DENIED (writes {:?})",
        world.writes()
    );
    drop(new);
}

/// QA F2 (real defect, low): when the restore at the last drop FAILS the guard forgets the flip
/// (`st.1 = false`) and only the marker remembers it; Remote Desktop stays enabled for as long as
/// the process lives (the next start retries). A later guard sees "already enabled", flips
/// nothing and never retries. The slice's own hand-over asks whether it should; it should: keep
/// the flip and let the next acquire/drop retry. FIXED in R4a-2 (this was the `#[ignore]`d
/// reproduction; the retry thread is tested in `rdp_host_r4a2_tests.rs`).
#[test]
fn qa_f2_repro_a_failed_restore_is_retried_by_the_next_guard() {
    let world = World::new(Some(1));
    let state = state_of(&world);
    let first = acquire(&world, &state).expect("first");
    *world.set_failures.lock().unwrap() = 1;
    drop(first); // the restore fails: the setting stays 0, the marker stays
    assert_eq!(world.deny(), Some(0));
    assert!(world.marker.lock().unwrap().is_some());
    let second = acquire(&world, &state).expect("second");
    drop(second);
    assert_eq!(
        world.deny(),
        Some(1),
        "Remote Desktop stayed enabled after a later session ended (writes {:?})",
        world.writes()
    );
}

#[test]
fn characterisation_a_failed_restore_leaves_the_marker_and_the_next_start_puts_it_right() {
    let world = World::new(Some(1));
    let state = state_of(&world);
    let first = acquire(&world, &state).expect("first");
    *world.set_failures.lock().unwrap() = 1;
    drop(first);
    assert_eq!(world.deny(), Some(0));
    assert_eq!(
        *world.marker.lock().unwrap(),
        Some(Marker::ORIGINALLY_DENIED)
    );
    // the next start
    assert_eq!(restore_pending(&*world, &*world), RestoreOutcome::PutBack);
    assert_eq!(world.deny(), Some(1));
    assert!(world.marker.lock().unwrap().is_none());
}

#[test]
fn many_threads_acquiring_and_dropping_end_with_the_host_denied_and_no_marker() {
    // Eight threads open and close 200 guards each against one state. At every moment a live
    // guard may exist only on an enabled host EXCEPT in the window of F3 (not asserted here); at
    // the end nothing is held: denied, no marker, counts back to zero.
    let world = World::new(Some(1));
    let state = state_of(&world);
    let mut threads = Vec::new();
    for _ in 0..8 {
        let (world, state) = (world.clone(), state.clone());
        threads.push(std::thread::spawn(move || {
            for _ in 0..200 {
                let guard = acquire(&world, &state).expect("guard");
                std::thread::yield_now();
                drop(guard);
            }
        }));
    }
    for t in threads {
        t.join().expect("thread");
    }
    assert_eq!(state.snapshot(), (0, false));
    assert_eq!(world.deny(), Some(1));
    assert!(world.marker.lock().unwrap().is_none());
}

#[test]
fn the_marker_is_never_saved_while_the_setting_is_not_ours_to_change() {
    // An enabled host: no marker, no write. A refused auto-enable: no marker, no write.
    let world = World::new(Some(0));
    let state = state_of(&world);
    drop(acquire(&world, &state).expect("guard"));
    assert!(world.writes().is_empty(), "{:?}", world.writes());
    assert!(world.marker.lock().unwrap().is_none());
}
