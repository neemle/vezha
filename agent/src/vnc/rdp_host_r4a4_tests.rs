//! VEZHA-26 R4a-4: an enable that reports a failure may have landed (F12), the marker file is read
//! up to a cap, `sc start TermService` is not run on a setting that could not be read, and the
//! reader of a finished bounded call lets the pipe go (F8d).
//!
//! Like the earlier tests nothing here reaches the registry, the service manager or the agent's
//! data directory: every host is a double, files live in a temporary directory, and no test here
//! depends on a clock, on uid 0 or on the number of races won.

use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

// ===== doubles ======================================================================================

/// A marker store in memory that remembers whether a marker is there.
struct MemStore {
    present: AtomicBool,
    saves: AtomicUsize,
    clear_fails: bool,
}

impl MemStore {
    fn new(clear_fails: bool) -> Arc<MemStore> {
        Arc::new(MemStore {
            present: AtomicBool::new(false),
            saves: AtomicUsize::new(0),
            clear_fails,
        })
    }
    fn present(&self) -> bool {
        self.present.load(Ordering::SeqCst)
    }
}

impl MarkerStore for MemStore {
    fn save(&self, _marker: Marker) -> Result<(), String> {
        self.saves.fetch_add(1, Ordering::SeqCst);
        self.present.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn load(&self) -> Result<Option<Stored>, String> {
        Ok(self
            .present()
            .then_some(Stored::Marker(Marker::ORIGINALLY_DENIED)))
    }
    fn clear(&self) -> Result<(), String> {
        if self.clear_fails {
            return Err("locked".to_owned());
        }
        self.present.store(false, Ordering::SeqCst);
        Ok(())
    }
}

/// A retry that runs nothing by itself: the test fires the attempt by hand.
#[derive(Default)]
struct ManualRetry {
    started: AtomicUsize,
    attempt: Mutex<Option<Box<dyn FnMut() -> bool + Send>>>,
}

impl RestoreRetry for ManualRetry {
    fn start(&self, attempt: Box<dyn FnMut() -> bool + Send>) -> bool {
        self.started.fetch_add(1, Ordering::SeqCst);
        *self.attempt.lock().unwrap() = Some(attempt);
        true
    }
}

impl ManualRetry {
    fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }
    fn fire(&self) -> bool {
        let mut slot = self.attempt.lock().unwrap();
        (slot.as_mut().expect("a retry was started"))()
    }
}

/// A host whose enable (a write of 0) can fail, and fail AFTER the registry took the value (a
/// `reg add` killed at its limit). A write of 1 can fail. After an enable was tried, the setting can
/// stop being readable.
struct Host {
    deny: Mutex<Option<u32>>,
    enable_errors: bool,
    enable_lands: bool,
    write_one_fails: AtomicBool,
    unreadable_after_enable: bool,
    enable_tried: AtomicBool,
    unreadable_always: bool,
    log: Mutex<Vec<String>>,
}

impl Host {
    fn new(deny: Option<u32>) -> Host {
        Host {
            deny: Mutex::new(deny),
            enable_errors: false,
            enable_lands: false,
            write_one_fails: AtomicBool::new(false),
            unreadable_after_enable: false,
            enable_tried: AtomicBool::new(false),
            unreadable_always: false,
            log: Mutex::new(Vec::new()),
        }
    }
    fn deny(&self) -> Option<u32> {
        *self.deny.lock().unwrap()
    }
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    fn writes(&self) -> Vec<String> {
        self.log()
            .into_iter()
            .filter(|l| l.starts_with("set "))
            .collect()
    }
}

impl HostOps for Host {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        match (key, name) {
            (TS_KEY, DENY_VALUE) => self.deny(),
            _ => None,
        }
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        self.log.lock().unwrap().push(format!("set {value}"));
        if value == 0 {
            self.enable_tried.store(true, Ordering::SeqCst);
            if self.enable_errors {
                if self.enable_lands {
                    *self.deny.lock().unwrap() = Some(0);
                }
                return Err("reg: did not finish within 10 s".to_owned());
            }
        }
        if value == 1 && self.write_one_fails.load(Ordering::SeqCst) {
            return Err("access denied".to_owned());
        }
        *self.deny.lock().unwrap() = Some(value);
        Ok(())
    }
    fn start_term_service(&self) {
        self.log
            .lock()
            .unwrap()
            .push("start TermService".to_owned());
    }
    fn wait_listening(&self, port: u16) -> bool {
        self.log.lock().unwrap().push(format!("wait {port}"));
        true
    }
    fn rdp_auto_enable(&self) -> bool {
        true
    }
    fn read_deny(&self) -> DenySetting {
        if self.unreadable_always
            || (self.unreadable_after_enable && self.enable_tried.load(Ordering::SeqCst))
        {
            return DenySetting::Unknown;
        }
        match self.deny() {
            Some(v) => DenySetting::Value(v),
            None => DenySetting::Absent,
        }
    }
}

fn acquire_err(host: &Arc<Host>, state: &Arc<HostState>) -> String {
    HostGuard::acquire_with(host.clone(), state.clone())
        .err()
        .expect("the enable failed, so no guard")
}

// ===== F12: the enable that reports a failure ============================================================

#[test]
fn f12_an_enable_that_landed_is_written_back_at_once_and_owns_nothing() {
    let mut h = Host::new(Some(1));
    h.enable_errors = true;
    h.enable_lands = true;
    let host = Arc::new(h);
    let store = MemStore::new(false);
    let retry = Arc::new(ManualRetry::default());
    let state = Arc::new(HostState::with_store(store.clone()).with_retry(retry.clone()));
    let err = acquire_err(&host, &state);
    assert!(err.starts_with("Could not enable Remote Desktop:"), "{err}");
    assert_eq!(host.deny(), Some(1), "the landed enable was written back");
    assert_eq!(host.writes(), vec!["set 0", "set 1"]);
    assert!(!store.present(), "nothing is owned: no marker");
    assert_eq!(state.snapshot(), (0, false));
    assert_eq!(retry.started(), 0, "no retry for a setting that is right");
}

#[test]
fn f12_an_enable_that_did_not_land_and_cannot_be_written_back_owns_nothing_and_starts_no_retry() {
    // a host that refuses every write (the agent is not elevated): the setting reads refused, so
    // the enable did not land; a retry thread that writes every minute for ever would be a waste
    let mut h = Host::new(Some(1));
    h.enable_errors = true;
    h.write_one_fails = AtomicBool::new(true);
    let host = Arc::new(h);
    let store = MemStore::new(false);
    let retry = Arc::new(ManualRetry::default());
    let state = Arc::new(HostState::with_store(store.clone()).with_retry(retry.clone()));
    acquire_err(&host, &state);
    assert_eq!(host.deny(), Some(1));
    assert_eq!(
        host.writes(),
        vec!["set 0", "set 1"],
        "the write of 1 was tried"
    );
    assert!(!store.present());
    assert_eq!(state.snapshot(), (0, false));
    assert_eq!(retry.started(), 0);
}

#[test]
fn f12_a_setting_that_reads_absent_after_a_failed_enable_owns_nothing() {
    let mut h = Host::new(None);
    h.enable_errors = true;
    h.write_one_fails = AtomicBool::new(true);
    let host = Arc::new(h);
    let store = MemStore::new(false);
    let state = Arc::new(HostState::with_store(store.clone()));
    acquire_err(&host, &state);
    assert!(!store.present());
    assert_eq!(state.snapshot(), (0, false));
}

#[test]
fn f12_an_enable_that_landed_and_cannot_be_written_back_keeps_the_marker_and_the_flip_and_is_retried(
) {
    let mut h = Host::new(Some(1));
    h.enable_errors = true;
    h.enable_lands = true;
    h.write_one_fails = AtomicBool::new(true);
    let host = Arc::new(h);
    let store = MemStore::new(false);
    let retry = Arc::new(ManualRetry::default());
    let state = Arc::new(HostState::with_store(store.clone()).with_retry(retry.clone()));
    acquire_err(&host, &state);
    assert_eq!(host.deny(), Some(0), "it is on, because of us");
    assert!(store.present(), "the marker stays: the next start restores");
    assert_eq!(state.snapshot(), (0, true), "the flip is ours");
    assert_eq!(retry.started(), 1);
    // the retry fails while the registry refuses, and keeps everything
    assert!(!retry.fire());
    assert_eq!(host.deny(), Some(0));
    assert!(store.present());
    assert_eq!(state.snapshot(), (0, true));
    // and puts it back as soon as it can
    host.write_one_fails.store(false, Ordering::SeqCst);
    assert!(retry.fire());
    assert_eq!(host.deny(), Some(1));
    assert!(!store.present());
    assert_eq!(state.snapshot(), (0, false));
}

#[test]
fn f12_a_setting_that_cannot_be_read_after_a_failed_enable_is_treated_as_on() {
    let mut h = Host::new(Some(1));
    h.enable_errors = true; // it did not land, but nobody can tell
    h.write_one_fails = AtomicBool::new(true);
    h.unreadable_after_enable = true;
    let host = Arc::new(h);
    let store = MemStore::new(false);
    let retry = Arc::new(ManualRetry::default());
    let state = Arc::new(HostState::with_store(store.clone()).with_retry(retry.clone()));
    acquire_err(&host, &state);
    assert!(store.present());
    assert_eq!(state.snapshot(), (0, true));
    assert_eq!(retry.started(), 1);
    // a restore that works finds the setting right and ends the ownership
    host.write_one_fails.store(false, Ordering::SeqCst);
    assert!(retry.fire());
    assert!(!store.present());
    assert_eq!(state.snapshot(), (0, false));
}

#[test]
fn f12_the_next_start_restores_what_a_failed_enable_left_on() {
    // the process ends with the state owned (crash, kill): the marker is all that is left
    let mut h = Host::new(Some(1));
    h.enable_errors = true;
    h.enable_lands = true;
    h.write_one_fails = AtomicBool::new(true);
    let host = Arc::new(h);
    let store = MemStore::new(false);
    let state = Arc::new(HostState::with_store(store.clone()));
    acquire_err(&host, &state);
    assert_eq!(host.deny(), Some(0));
    drop(state);
    host.write_one_fails.store(false, Ordering::SeqCst);
    assert_eq!(restore_pending(&*host, &*store), RestoreOutcome::PutBack);
    assert_eq!(host.deny(), Some(1));
    assert!(!store.present());
}

#[test]
fn f12_the_next_session_over_a_landed_enable_is_served_and_restores_it_at_its_end() {
    // the enable landed, could not be written back; the next login finds the setting on and gets
    // its guard; the end of that session puts the setting back (the flip was ours)
    let mut h = Host::new(Some(1));
    h.enable_errors = true;
    h.enable_lands = true;
    h.write_one_fails = AtomicBool::new(true);
    let host = Arc::new(h);
    let store = MemStore::new(false);
    let state = Arc::new(HostState::with_store(store.clone()));
    acquire_err(&host, &state);
    host.write_one_fails.store(false, Ordering::SeqCst);
    let guard =
        HostGuard::acquire_with(host.clone(), state.clone()).expect("a guard over an enabled host");
    assert_eq!(state.snapshot(), (1, true));
    drop(guard);
    assert_eq!(host.deny(), Some(1));
    assert!(!store.present());
    assert_eq!(state.snapshot(), (0, false));
}

#[test]
fn f12_a_failed_enable_with_no_store_and_no_retry_is_still_tracked() {
    let mut h = Host::new(Some(1));
    h.enable_errors = true;
    h.enable_lands = true;
    h.write_one_fails = AtomicBool::new(true);
    let host = Arc::new(h);
    let state = Arc::new(HostState::default());
    acquire_err(&host, &state);
    assert_eq!(
        state.snapshot(),
        (0, true),
        "the next last guard restores it"
    );
}

#[test]
fn f12_every_failed_enable_leaves_the_host_either_right_or_owned() {
    // landed x write-1 fails x unreadable x store x clear fails x retry: 64 x 2 hosts. Whatever
    // the host did, a setting left ON is owned (flip + marker + retry), a setting that is right
    // owns nothing, and what is owned can be put back by the retry or by the next start.
    let mut runs = 0;
    for landed in [false, true] {
        for write_one_fails in [false, true] {
            for unreadable in [false, true] {
                for with_store in [false, true] {
                    for clear_fails in [false, true] {
                        for retry_armed in [false, true] {
                            runs += 1;
                            let label = format!(
                                "landed={landed} write1_fails={write_one_fails} unreadable={unreadable} store={with_store} clear_fails={clear_fails} retry={retry_armed}"
                            );
                            let mut h = Host::new(Some(1));
                            h.enable_errors = true;
                            h.enable_lands = landed;
                            h.write_one_fails = AtomicBool::new(write_one_fails);
                            h.unreadable_after_enable = unreadable;
                            let host = Arc::new(h);
                            let store = MemStore::new(clear_fails);
                            let retry = Arc::new(ManualRetry::default());
                            let mut st = if with_store {
                                HostState::with_store(store.clone())
                            } else {
                                HostState::default()
                            };
                            if retry_armed {
                                st = st.with_retry(retry.clone());
                            }
                            let state = Arc::new(st);

                            let err = acquire_err(&host, &state);
                            assert!(err.starts_with("Could not enable"), "{label}: {err}");
                            let (active, flipped) = state.snapshot();
                            assert_eq!(active, 0, "{label}");
                            // owned exactly when the write of 1 failed and the host may be on
                            assert_eq!(
                                flipped,
                                write_one_fails && (landed || unreadable),
                                "{label}"
                            );
                            if host.deny() == Some(0) {
                                assert!(flipped, "{label}: left on and nobody owns it");
                                if with_store {
                                    assert!(store.present(), "{label}: left on, no marker");
                                }
                            }
                            if !write_one_fails {
                                assert_eq!(host.deny(), Some(1), "{label}");
                            }
                            if flipped && retry_armed {
                                assert_eq!(retry.started(), 1, "{label}");
                            } else {
                                assert_eq!(retry.started(), 0, "{label}");
                            }
                            if flipped && with_store {
                                assert!(store.present(), "{label}: owned without a marker");
                            }
                            if !flipped && with_store && !clear_fails {
                                assert!(!store.present(), "{label}: a marker owning nothing");
                            }
                            // what is owned is put back, by the retry or by the next start
                            if flipped {
                                host.write_one_fails.store(false, Ordering::SeqCst);
                                if retry_armed {
                                    assert!(retry.fire(), "{label}");
                                    assert_eq!(state.snapshot(), (0, false), "{label}");
                                } else if with_store {
                                    let expected = if host.deny() == Some(1) {
                                        RestoreOutcome::AlreadyRight
                                    } else {
                                        RestoreOutcome::PutBack
                                    };
                                    assert_eq!(
                                        restore_pending(&*host, &*store),
                                        expected,
                                        "{label}"
                                    );
                                }
                                if retry_armed || with_store {
                                    assert_eq!(host.deny(), Some(1), "{label}: not put back");
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(runs, 64);
}

#[test]
fn f12_an_enable_that_works_is_unchanged() {
    // the failure branch is the only thing that changed: a clean enable and a clean restore write
    // 0 then 1, nothing else
    let host = Arc::new(Host::new(Some(1)));
    let store = MemStore::new(false);
    let state = Arc::new(HostState::with_store(store.clone()));
    let guard = HostGuard::acquire_with(host.clone(), state.clone()).expect("guard");
    assert!(store.present());
    assert_eq!(state.snapshot(), (1, true));
    drop(guard);
    assert_eq!(host.writes(), vec!["set 0", "set 1"]);
    assert!(!store.present());
}

// ===== `sc start TermService` ============================================================================

fn started(host: &Host) -> bool {
    host.log().contains(&"start TermService".to_owned())
}

#[test]
fn a_setting_that_could_not_be_read_does_not_start_the_service_and_changes_nothing() {
    let mut h = Host::new(Some(0));
    h.unreadable_always = true;
    let host = Arc::new(h);
    let store = MemStore::new(false);
    let state = Arc::new(HostState::with_store(store.clone()));
    let guard = HostGuard::acquire_with(host.clone(), state.clone()).expect("guard");
    assert!(!started(&host), "{:?}", host.log());
    assert!(host.writes().is_empty(), "{:?}", host.log());
    assert!(!store.present());
    assert!(
        host.log().contains(&"wait 3389".to_owned()),
        "the port is still waited for"
    );
    drop(guard);
    assert!(host.writes().is_empty());
    assert_eq!(state.snapshot(), (0, false));
}

#[test]
fn an_unread_setting_and_a_port_that_never_opens_ends_with_the_port_error_and_no_service_start() {
    struct Deaf(Host);
    impl HostOps for Deaf {
        fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
            self.0.read_dword(key, name)
        }
        fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
            self.0.set_deny_ts_connections(value)
        }
        fn start_term_service(&self) {
            self.0.start_term_service()
        }
        fn wait_listening(&self, _port: u16) -> bool {
            false
        }
        fn rdp_auto_enable(&self) -> bool {
            true
        }
        fn read_deny(&self) -> DenySetting {
            DenySetting::Unknown
        }
    }
    let mut h = Host::new(Some(1));
    h.unreadable_always = true;
    let deaf = Arc::new(Deaf(h));
    let state = Arc::new(HostState::default());
    let err = HostGuard::acquire_with(deaf.clone(), state.clone())
        .err()
        .expect("no listener");
    assert!(err.contains("setting could not be read"), "{err}");
    assert!(!started(&deaf.0), "{:?}", deaf.0.log());
    assert!(deaf.0.writes().is_empty());
}

#[test]
fn the_service_is_still_started_when_the_setting_is_read() {
    // read as on, read as refused (flipped), read as absent (flipped): every readable answer
    for (deny, writes) in [
        (Some(0), 0),
        (Some(1), 2),
        (None, 2),
        (Some(7), 2), // anything but 0 is refused
    ] {
        let host = Arc::new(Host::new(deny));
        let state = Arc::new(HostState::default());
        drop(HostGuard::acquire_with(host.clone(), state).expect("guard"));
        assert!(started(&host), "{deny:?}: {:?}", host.log());
        assert_eq!(host.writes().len(), writes, "{deny:?}");
    }
}

// ===== the marker file is read up to a cap ===============================================================

#[test]
fn the_cap_is_64_kib() {
    assert_eq!(MARKER_MAX_BYTES, 64 * 1024);
}

#[test]
fn read_capped_reads_what_fits_and_gives_up_on_what_does_not() {
    assert_eq!(read_capped(&b""[..], 4).unwrap(), Some(Vec::new()));
    assert_eq!(read_capped(&b"abc"[..], 4).unwrap(), Some(b"abc".to_vec()));
    assert_eq!(
        read_capped(&b"abcd"[..], 4).unwrap(),
        Some(b"abcd".to_vec())
    );
    assert_eq!(read_capped(&b"abcde"[..], 4).unwrap(), None);
    assert_eq!(read_capped(&b"abcdefghij"[..], 4).unwrap(), None);
    assert_eq!(read_capped(&b""[..], 0).unwrap(), Some(Vec::new()));
    assert_eq!(read_capped(&b"a"[..], 0).unwrap(), None);
}

/// A reader of `total` bytes that counts what it hands out.
struct Counting {
    left: usize,
    handed: Arc<AtomicUsize>,
}

impl std::io::Read for Counting {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.left);
        buf[..n].fill(b'x');
        self.left -= n;
        self.handed.fetch_add(n, Ordering::SeqCst);
        Ok(n)
    }
}

#[test]
fn read_capped_never_takes_more_than_one_byte_past_the_cap_from_a_huge_source() {
    for max in [0usize, 1, 40, 8192, MARKER_MAX_BYTES] {
        let handed = Arc::new(AtomicUsize::new(0));
        let reader = Counting {
            left: 64 * 1024 * 1024,
            handed: handed.clone(),
        };
        assert_eq!(read_capped(reader, max).unwrap(), None);
        assert_eq!(
            handed.load(Ordering::SeqCst),
            max + 1,
            "cap {max}: the rest of the source was read"
        );
    }
}

#[test]
fn read_capped_reports_a_read_error() {
    struct Broken;
    impl std::io::Read for Broken {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk"))
        }
    }
    assert!(read_capped(Broken, 10).is_err());
}

/// The marker file as a store reads it, in a temporary directory, with `bytes` as its content.
fn store_with(bytes: &[u8]) -> (tempfile::TempDir, FileMarkerStore) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(MARKER_FILE);
    std::fs::write(&path, bytes).unwrap();
    (dir, FileMarkerStore::new(path))
}

/// `{"deny_ts_connections":0}` padded with spaces to exactly `len` bytes: a strictly well-formed
/// marker naming 0.
fn zero_marker_of(len: usize) -> Vec<u8> {
    let mut v = br#"{"deny_ts_connections":0}"#.to_vec();
    assert!(len >= v.len());
    v.resize(len, b' ');
    v
}

#[test]
fn a_marker_of_exactly_the_cap_is_read_as_it_is() {
    // inside the cap a well-formed 0 is still a 0, which the restore refuses to act on
    let (_dir, store) = store_with(&zero_marker_of(MARKER_MAX_BYTES));
    assert_eq!(
        store.load().unwrap(),
        Some(Stored::Marker(Marker {
            deny_ts_connections: 0
        }))
    );
    let host = Host::new(Some(0));
    assert_eq!(restore_pending(&host, &store), RestoreOutcome::Ignored);
    assert!(host.writes().is_empty());
    assert_eq!(store.load().unwrap(), None, "consumed");
}

#[test]
fn a_marker_one_byte_over_the_cap_is_corrupt_and_restores_to_one() {
    // the same text, one byte longer: no longer the agent's marker, so the safe value
    let (_dir, store) = store_with(&zero_marker_of(MARKER_MAX_BYTES + 1));
    assert_eq!(
        store.load().unwrap(),
        Some(Stored::Marker(Marker::ORIGINALLY_DENIED))
    );
    let host = Host::new(Some(0));
    assert_eq!(restore_pending(&host, &store), RestoreOutcome::PutBack);
    assert_eq!(host.deny(), Some(1));
    assert_eq!(
        host.writes(),
        vec!["set 1"],
        "restored to 1 and to nothing else"
    );
    assert_eq!(store.load().unwrap(), None, "consumed");
}

#[test]
fn a_big_marker_on_a_host_that_is_already_refused_is_consumed_without_a_write() {
    let (_dir, store) = store_with(&vec![b'x'; 3 * 1024 * 1024]);
    let host = Host::new(Some(1));
    assert_eq!(restore_pending(&host, &store), RestoreOutcome::AlreadyRight);
    assert!(host.writes().is_empty());
    assert_eq!(store.load().unwrap(), None);
}

#[test]
fn a_big_binary_marker_is_corrupt_too() {
    let mut bytes = vec![0xFFu8; MARKER_MAX_BYTES * 2];
    bytes[0] = b'{';
    let (_dir, store) = store_with(&bytes);
    let host = Host::new(Some(0));
    assert_eq!(restore_pending(&host, &store), RestoreOutcome::PutBack);
    assert_eq!(host.writes(), vec!["set 1"]);
}

#[test]
fn a_normal_marker_round_trips_through_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = FileMarkerStore::new(dir.path().join(MARKER_FILE));
    assert_eq!(store.load().unwrap(), None);
    store.save(Marker::ORIGINALLY_DENIED).unwrap();
    assert_eq!(
        store.load().unwrap(),
        Some(Stored::Marker(Marker::ORIGINALLY_DENIED))
    );
    store.clear().unwrap();
    assert_eq!(store.load().unwrap(), None);
}

#[test]
fn a_marker_path_that_cannot_be_read_is_still_an_error_and_not_a_marker() {
    // a directory where the file should be: not "no marker", not a marker
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(MARKER_FILE);
    std::fs::create_dir(&path).unwrap();
    let store = FileMarkerStore::new(path);
    assert!(store.load().is_err());
    let host = Host::new(Some(0));
    assert_eq!(restore_pending(&host, &store), RestoreOutcome::Failed);
    assert!(host.writes().is_empty());
}

// ===== F8d: the reader of a finished call ===============================================================

/// A pipe that never ends and is never quiet: `chunk` bytes per read, until `eof_after` reads
/// (a bound for the test, so that a reader that never stops fails instead of hanging); sets the
/// call's `over` flag during read number `over_at`.
struct Chatty {
    reads: usize,
    over_at: usize,
    eof_after: usize,
    over: Arc<AtomicBool>,
}

impl std::io::Read for Chatty {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        if self.reads == self.over_at {
            self.over.store(true, Ordering::SeqCst);
        }
        if self.reads > self.eof_after {
            return Ok(0);
        }
        buf.fill(b'y');
        Ok(buf.len())
    }
}

#[test]
fn the_reader_ends_at_the_first_read_after_the_call_is_over_also_past_the_cap() {
    // 200 reads of 8 KiB = 1.6 MB: the cap (1 MiB) is passed after 128 reads, so from there on the
    // reader sends nothing and, before this fix, never saw that the caller had gone
    let over = Arc::new(AtomicBool::new(false));
    let mut pipe = Chatty {
        reads: 0,
        over_at: 300,
        eof_after: 100_000,
        over: over.clone(),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    // the flag is set during read 300; the reader must not read once more than that
    read_pipe(&mut pipe, &tx, &over);
    assert_eq!(
        pipe.reads, 300,
        "the reader read on after the call was over"
    );
    drop(tx);
    let kept: usize = rx.try_iter().map(|p| p.len()).sum();
    assert_eq!(kept, COMMAND_OUTPUT_MAX, "the cap holds");
}

#[test]
fn the_reader_of_a_call_that_is_already_over_reads_once_and_sends_nothing() {
    let over = Arc::new(AtomicBool::new(true));
    let mut pipe = Chatty {
        reads: 0,
        over_at: usize::MAX,
        eof_after: 100_000,
        over: over.clone(),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    read_pipe(&mut pipe, &tx, &over);
    assert_eq!(pipe.reads, 1);
    drop(tx);
    assert_eq!(rx.try_iter().count(), 0);
}

#[test]
fn while_the_call_is_not_over_the_reader_keeps_draining_past_the_cap() {
    // the cap is a cap on what is KEPT: the child must still be able to write all it wants
    let over = Arc::new(AtomicBool::new(false));
    let mut pipe = Chatty {
        reads: 0,
        over_at: usize::MAX,
        eof_after: 500,
        over: over.clone(),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    read_pipe(&mut pipe, &tx, &over);
    assert_eq!(pipe.reads, 501, "read to the end of the pipe");
    drop(tx);
    let kept: usize = rx.try_iter().map(|p| p.len()).sum();
    assert_eq!(kept, COMMAND_OUTPUT_MAX);
}

#[test]
fn the_reader_still_ends_when_the_caller_has_dropped_the_channel() {
    let over = Arc::new(AtomicBool::new(false));
    let mut pipe = Chatty {
        reads: 0,
        over_at: usize::MAX,
        eof_after: 100_000,
        over,
    };
    let (tx, rx) = std::sync::mpsc::channel();
    drop(rx);
    let over = AtomicBool::new(false);
    read_pipe(&mut pipe, &tx, &over);
    assert_eq!(pipe.reads, 1, "the first send failed: the pipe is let go");
}

#[test]
fn the_over_flag_is_set_when_the_guard_is_dropped_and_not_before() {
    let flag = Arc::new(AtomicBool::new(false));
    let guard = SetOnDrop(flag.clone());
    assert!(!flag.load(Ordering::SeqCst));
    drop(guard);
    assert!(flag.load(Ordering::SeqCst));
}
