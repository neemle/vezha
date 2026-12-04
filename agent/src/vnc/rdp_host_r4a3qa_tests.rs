//! VEZHA-26 R4a-3 QA: the guard and the bounded call attacked beyond the slice's own tests.
//!
//! * F5: 40 000 forged markers (random bytes, JSON-shaped text with every kind of value for the
//!   key, a byte-order mark, doubled keys, invalid bytes inside and outside strings, a nested key,
//!   escapes in the key, big binary files) through the file store and the restore: the host is
//!   never written with anything but 1, a strictly well-formed 0 is never written at all, the file
//!   is always consumed and nothing is set aside.
//! * F9: every transition of the guard over a scripted host (two sessions in four orders, every
//!   read answer, a failing marker write, enable, restore and clear, a host that does not listen):
//!   an enabled host is never written, a flip never exists without its marker, and whatever the
//!   guard flipped is put back or still owned by a marker.
//! * F8: a thousand calls of four kinds leave no thread, pipe or zombie behind; the first 1 MiB is
//!   kept exactly; the status of a child that is killed by a signal, closes its output early or
//!   exits with a code is reported as it is.
//!
//! Like the earlier tests nothing here reaches the registry, the service manager, the firewall or
//! the agent's data directory: every host is a double, files live in a temporary directory, and
//! the only programs started are `sh`, `sleep`, `head`, `tr`, `seq`, `yes`, `printf` (Unix) and
//! `cmd` and a loopback `ping` that ends by itself (Windows), never `reg` or `sc`.

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

// ===== F5: forged markers =========================================================================

/// A host that records what is written to the setting; reads answer what it holds.
struct Recorder {
    deny: Mutex<Option<u32>>,
    sets: Mutex<Vec<u32>>,
}

impl HostOps for Recorder {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        match (key, name) {
            (TS_KEY, DENY_VALUE) => *self.deny.lock().unwrap(),
            _ => None,
        }
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        self.sets.lock().unwrap().push(value);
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

/// xorshift64*: a fixed sequence, so a failure names its case.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

const VALUES: &[&str] = &[
    "0",
    "1",
    "2",
    "-1",
    "0.0",
    "-0",
    "1e0",
    "0e0",
    "\"0\"",
    "null",
    "true",
    "false",
    "[0]",
    "{}",
    "18446744073709551615",
    "18446744073709551616",
    "00",
    "0 ",
    " 0",
    "0x0",
];

/// One forged marker. The kind decides its shape; all of them are deterministic in `rng`.
fn forged(rng: &mut Rng) -> Vec<u8> {
    let value = VALUES[rng.below(VALUES.len())];
    let key = "deny_ts_connections";
    match rng.below(9) {
        0 => {
            let n = rng.below(64);
            rng.bytes(n)
        }
        1 => format!("{{\"{key}\":{value}}}").into_bytes(),
        2 => {
            let mut v = b"\xEF\xBB\xBF".to_vec(); // a byte-order mark, as a Windows editor writes it
            v.extend_from_slice(format!("{{\"version\":1,\"{key}\":{value}}}").as_bytes());
            v
        }
        3 => {
            let second = VALUES[rng.below(VALUES.len())];
            format!("{{\"{key}\":{value},\"{key}\":{second}}}").into_bytes()
        }
        4 => {
            // an invalid byte at a random place of an otherwise well-formed marker
            let mut v = format!("{{\"version\":1,\"{key}\":{value}}}").into_bytes();
            let at = rng.below(v.len() + 1);
            v.insert(at, [0xFF, 0xFE, 0x80, 0xC3][rng.below(4)]);
            v
        }
        5 => format!("{{\"x\":{{\"{key}\":{value}}}}}").into_bytes(),
        6 => {
            // the key spelled with an escape: the JSON text is the same key
            format!("{{\"deny\\u005fts_connections\":{value}}}").into_bytes()
        }
        7 => {
            // an invalid byte INSIDE a string value of a well-formed zero
            let mut v = format!("{{\"{key}\":0,\"note\":\"").into_bytes();
            v.push(0xFF);
            v.extend_from_slice(b"\"}");
            v
        }
        _ => {
            // a big file now and then; the rest stay small so that 40 000 of them are fast
            let n = if rng.below(64) == 0 {
                1 + rng.below(64 * 1024)
            } else {
                rng.below(300)
            };
            rng.bytes(n)
        }
    }
}

/// The strict reading of the bytes, written independently of `Marker::parse`: they are a JSON
/// value with the key at exactly the integer 0.
fn strictly_names_zero(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| {
            v.get("deny_ts_connections")
                .and_then(serde_json::Value::as_u64)
        })
        == Some(0)
}

#[test]
fn forty_thousand_forged_markers_never_write_anything_but_one() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(MARKER_FILE);
    let store = FileMarkerStore::new(path.clone());
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut zeros, mut put_back, mut already, mut utf8_bad) = (0usize, 0usize, 0usize, 0usize);
    // 40 000 on Linux; a Windows host with a virus scanner takes minutes for as many file writes
    // (9 minutes measured natively), so there it is 3 000: the same generator, the same rules
    let cases: usize = if cfg!(windows) { 3_000 } else { 40_000 };
    for case in 0..cases {
        let bytes = forged(&mut rng);
        std::fs::write(&path, &bytes).expect("plant");
        // alternate the host: enabled by somebody (0) or refused (1), so that both the write and
        // the "already right" answers are met
        let held = if case % 2 == 0 { 0 } else { 1 };
        let host = Recorder {
            deny: Mutex::new(Some(held)),
            sets: Mutex::new(Vec::new()),
        };
        let outcome = restore_pending(&host, &store);
        let sets = host.sets.lock().unwrap().clone();
        assert!(
            sets.iter().all(|v| *v == 1),
            "case {case}: written {sets:?} for {bytes:?}"
        );
        assert!(
            !path.exists(),
            "case {case}: the marker was not consumed ({outcome:?}) for {bytes:?}"
        );
        assert!(
            !dir.path().join(format!("{MARKER_FILE}.corrupt")).exists(),
            "case {case}: something was set aside"
        );
        let valid_utf8 = std::str::from_utf8(&bytes).is_ok();
        if strictly_names_zero(&bytes) {
            zeros += 1;
            assert_eq!(outcome, RestoreOutcome::Ignored, "case {case}: {bytes:?}");
            assert!(sets.is_empty(), "case {case}: a zero was acted on");
            assert_eq!(*host.deny.lock().unwrap(), Some(held));
        } else if valid_utf8 {
            // for text the lossy read is the identity: exactly the behaviour of before R4a-3
            assert!(
                matches!(
                    outcome,
                    RestoreOutcome::PutBack | RestoreOutcome::AlreadyRight
                ),
                "case {case}: {outcome:?} for {bytes:?}"
            );
        } else {
            utf8_bad += 1;
            // bytes that are not text: a write of 1 or nothing; "Ignored" only when the lossy text
            // is itself a well-formed zero (invalid bytes inside a string)
            if outcome == RestoreOutcome::Ignored {
                assert!(
                    strictly_names_zero(String::from_utf8_lossy(&bytes).as_bytes()),
                    "case {case}: Ignored for {bytes:?}"
                );
            }
        }
        match outcome {
            RestoreOutcome::PutBack => {
                put_back += 1;
                assert_eq!(sets, [1], "case {case}");
                assert_eq!(held, 0);
            }
            RestoreOutcome::AlreadyRight => {
                already += 1;
                assert!(sets.is_empty() && held == 1, "case {case}");
            }
            RestoreOutcome::Ignored => assert!(sets.is_empty(), "case {case}"),
            other => panic!("case {case}: {other:?} for {bytes:?}"),
        }
    }
    // the generator really did reach every answer (a test that only ever met one proves nothing)
    assert!(zeros > cases / 150, "zeros {zeros}");
    assert!(put_back > cases / 8, "put back {put_back}");
    assert!(already > cases / 8, "already {already}");
    assert!(utf8_bad > cases / 20, "bytes that are not text {utf8_bad}");
}

#[test]
fn a_marker_with_a_byte_order_mark_or_an_escaped_key_is_read_as_the_strict_text_says() {
    // the pinned shape of the two most plausible foreign writers: a Windows editor (BOM) and a
    // tool that escapes the key. A BOM is not JSON, so it restores to 1 (never a zero that holds
    // the host off); the escaped key IS the key.
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(MARKER_FILE);
    let store = FileMarkerStore::new(path.clone());
    for (bytes, expected) in [
        (
            &b"\xEF\xBB\xBF{\"deny_ts_connections\":0}"[..],
            RestoreOutcome::PutBack,
        ),
        (
            &b"{\"deny\\u005fts_connections\":0}"[..],
            RestoreOutcome::Ignored,
        ),
        (
            &b"{\"deny_ts_connections\":0,\"deny_ts_connections\":1}"[..],
            RestoreOutcome::PutBack,
        ),
        (
            &b"{\"deny_ts_connections\":1,\"deny_ts_connections\":0}"[..],
            RestoreOutcome::Ignored,
        ),
    ] {
        std::fs::write(&path, bytes).unwrap();
        let host = Recorder {
            deny: Mutex::new(Some(0)),
            sets: Mutex::new(Vec::new()),
        };
        assert_eq!(restore_pending(&host, &store), expected, "{bytes:?}");
    }
}

// ===== F9: every transition of the guard =========================================================

/// The marker file as a double: present or not, with the failures the scenario asks for. It also
/// tells the host whether a marker stands, so that the host can check "marker first, flip second".
struct Marks {
    present: AtomicBool,
    save_fails: bool,
    clear_fails: bool,
}

impl MarkerStore for Marks {
    fn save(&self, _marker: Marker) -> Result<(), String> {
        if self.save_fails {
            return Err("disk full".to_owned());
        }
        self.present.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn load(&self) -> Result<Option<Stored>, String> {
        Ok(self
            .present
            .load(Ordering::SeqCst)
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

/// How the next read of the setting answers.
#[derive(Clone, Copy, Debug)]
enum Read {
    /// the truth
    Honest,
    /// a `reg query` that was slow or failed
    Unknown,
}

/// A host over a real setting (`actual`) and a marker store it can look at.
struct Model {
    actual: Mutex<Option<u32>>,
    read: Mutex<Read>,
    marks: Arc<Marks>,
    enable_fails: bool,
    restore_fails: bool,
    listening: bool,
    writes: Mutex<Vec<u32>>,
}

impl HostOps for Model {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        match (key, name) {
            (TS_KEY, DENY_VALUE) => *self.actual.lock().unwrap(),
            _ => None,
        }
    }
    fn read_deny(&self) -> DenySetting {
        match *self.read.lock().unwrap() {
            Read::Unknown => DenySetting::Unknown,
            Read::Honest => match *self.actual.lock().unwrap() {
                Some(v) => DenySetting::Value(v),
                None => DenySetting::Absent,
            },
        }
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        if value == 0 {
            // the marker first, the flip second
            assert!(
                self.marks.present.load(Ordering::SeqCst),
                "the setting was enabled with no marker standing"
            );
            if self.enable_fails {
                return Err("access denied".to_owned());
            }
        } else if self.restore_fails {
            return Err("access denied".to_owned());
        }
        self.writes.lock().unwrap().push(value);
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

/// One scenario step.
#[derive(Clone, Copy, Debug)]
enum Step {
    Acquire(usize, Read),
    Drop(usize),
}

fn orders(a: Read, b: Read) -> Vec<(&'static str, Vec<Step>)> {
    use Step::{Acquire, Drop};
    vec![
        ("A", vec![Acquire(0, a), Drop(0)]),
        (
            "A B dropA dropB",
            vec![Acquire(0, a), Acquire(1, b), Drop(0), Drop(1)],
        ),
        (
            "A B dropB dropA",
            vec![Acquire(0, a), Acquire(1, b), Drop(1), Drop(0)],
        ),
        (
            "A dropA B dropB",
            vec![Acquire(0, a), Drop(0), Acquire(1, b), Drop(1)],
        ),
    ]
}

#[test]
fn the_guard_over_every_read_every_failure_and_every_order_never_breaks_its_promises() {
    let mut runs = 0usize;
    for initial in [Some(0u32), Some(1), Some(7), None] {
        for (read_a, read_b) in [
            (Read::Honest, Read::Honest),
            (Read::Unknown, Read::Honest),
            (Read::Honest, Read::Unknown),
            (Read::Unknown, Read::Unknown),
        ] {
            for fails in 0..32u32 {
                let (save_fails, enable_fails, restore_fails, clear_fails, listening) = (
                    fails & 1 != 0,
                    fails & 2 != 0,
                    fails & 4 != 0,
                    fails & 8 != 0,
                    fails & 16 == 0,
                );
                for (name, steps) in orders(read_a, read_b) {
                    runs += 1;
                    let marks = Arc::new(Marks {
                        present: AtomicBool::new(false),
                        save_fails,
                        clear_fails,
                    });
                    let host = Arc::new(Model {
                        actual: Mutex::new(initial),
                        read: Mutex::new(Read::Honest),
                        marks: marks.clone(),
                        enable_fails,
                        restore_fails,
                        listening,
                        writes: Mutex::new(Vec::new()),
                    });
                    let state = Arc::new(HostState::with_store(marks.clone()));
                    let label = format!(
                        "initial {initial:?} reads {read_a:?}/{read_b:?} fails {fails:05b} order {name}"
                    );
                    let mut guards: [Option<HostGuard>; 2] = [None, None];
                    for step in steps {
                        match step {
                            Step::Acquire(i, read) => {
                                *host.read.lock().unwrap() = read;
                                if let Ok(g) = HostGuard::acquire_with(host.clone(), state.clone())
                                {
                                    guards[i] = Some(g);
                                }
                            }
                            Step::Drop(i) => drop(guards[i].take()),
                        }
                        // after EVERY step: a flip is never without its marker and its record
                        let actual = *host.actual.lock().unwrap();
                        if actual == Some(0) && initial != Some(0) {
                            assert!(
                                marks.present.load(Ordering::SeqCst),
                                "{label}: enabled and no marker after {step:?}"
                            );
                            assert!(state.snapshot().1, "{label}: enabled, not owned ({step:?})");
                        }
                    }
                    let writes = host.writes.lock().unwrap().clone();
                    let (active, flipped) = state.snapshot();
                    assert_eq!(active, 0, "{label}: a guard leaked");
                    // an enabled host is NEVER written (not by a slow read either)
                    if initial == Some(0) {
                        assert!(writes.is_empty(), "{label}: wrote {writes:?}");
                        assert_eq!(*host.actual.lock().unwrap(), Some(0), "{label}");
                        assert!(!marks.present.load(Ordering::SeqCst), "{label}");
                    }
                    // nothing else is ever written but 0 (the flip) and 1 (the restore)
                    assert!(writes.iter().all(|v| *v <= 1), "{label}: {writes:?}");
                    // a session whose read is unknown never flips; with both unknown: no write at all
                    if matches!((read_a, read_b), (Read::Unknown, Read::Unknown)) {
                        assert!(writes.is_empty(), "{label}: wrote {writes:?}");
                    }
                    // what was flipped is put back, or is still owned (flipped + marker)
                    let actual = *host.actual.lock().unwrap();
                    if initial != Some(0) && actual == Some(0) {
                        assert!(flipped, "{label}: left enabled and nobody owns it");
                        assert!(marks.present.load(Ordering::SeqCst), "{label}");
                        assert!(
                            restore_fails,
                            "{label}: left enabled with a working restore"
                        );
                    }
                    if !flipped && !clear_fails {
                        assert!(
                            !marks.present.load(Ordering::SeqCst),
                            "{label}: a marker with no flip"
                        );
                    }
                    if initial != Some(0) && !restore_fails {
                        // never touched, or refused again: not left enabled
                        assert!(
                            actual == initial || matches!(actual, Some(v) if v != 0),
                            "{label}: ended at {actual:?}"
                        );
                    }
                }
            }
        }
    }
    assert_eq!(runs, 4 * 4 * 32 * 4);
}

/// A host whose enable (`reg add ... 0`) is killed at its limit AFTER the registry took the write:
/// the call reports a failure, the setting is 0.
struct LandedButReportedFailed {
    actual: Mutex<Option<u32>>,
}

impl HostOps for LandedButReportedFailed {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        match (key, name) {
            (TS_KEY, DENY_VALUE) => *self.actual.lock().unwrap(),
            _ => None,
        }
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        *self.actual.lock().unwrap() = Some(value);
        if value == 0 {
            return Err("reg: did not finish within 10 s".to_owned());
        }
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

#[test]
fn qa_f12_an_enable_that_landed_but_was_reported_failed_is_put_back() {
    // (Was an `#[ignore]`d reproduction of QA F12 at R4a-3; fixed in R4a-4.)
    // The mirror of F9 on the WRITE: the guard reads 1 (refused), writes its marker, calls
    // `reg add ... 0`, which runs out of its 10 s and is killed (an `Err`), but the registry had
    // taken the value. The error path used to clear the marker and forget the flip: the host
    // stayed enabled, nobody owned it, and neither the retry nor the next start knew. It now
    // writes 1 back.
    let marks = Arc::new(Marks {
        present: AtomicBool::new(false),
        save_fails: false,
        clear_fails: false,
    });
    let host = Arc::new(LandedButReportedFailed {
        actual: Mutex::new(Some(1)),
    });
    let state = Arc::new(HostState::with_store(marks.clone()));
    let err = HostGuard::acquire_with(host.clone(), state.clone())
        .err()
        .expect("the enable failed");
    assert!(err.contains("Could not enable"), "{err}");
    assert_eq!(
        *host.actual.lock().unwrap(),
        Some(1),
        "Remote Desktop was left enabled by a session that failed to enable it (marker present: {}, flipped: {})",
        marks.present.load(Ordering::SeqCst),
        state.snapshot().1
    );
}

// ===== F8: the bounded call ==========================================================================

#[cfg(unix)]
mod bounded_qa {
    use super::*;
    use std::process::Command;

    const POLL: Duration = Duration::from_millis(5);

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(script);
        cmd
    }

    fn threads() -> usize {
        std::fs::read_dir("/proc/self/task").unwrap().count()
    }

    fn fds() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    /// Children of this process that are zombies (ended and not waited for).
    fn zombie_children() -> usize {
        let me = std::process::id();
        let mut n = 0;
        for entry in std::fs::read_dir("/proc").unwrap().flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            // "pid (comm) S ppid ...": comm may hold spaces and parentheses, so cut at the last ')'
            let Some(rest) = stat
                .rsplit_once(')')
                .map(|(_, r)| r.trim_start().to_owned())
            else {
                continue;
            };
            let mut fields = rest.split_whitespace();
            let state = fields.next();
            let ppid = fields.next().and_then(|p| p.parse::<u32>().ok());
            if state == Some("Z") && ppid == Some(me) {
                n += 1;
            }
        }
        n
    }

    #[test]
    fn a_thousand_calls_of_four_kinds_leave_no_thread_pipe_or_zombie_behind() {
        let (threads0, fds0) = (threads(), fds());
        for i in 0..1000 {
            match i % 4 {
                // a child that answers and ends
                0 => {
                    let (status, out) = run_within(sh("echo hi"), Duration::from_secs(10), POLL)
                        .expect("a plain call");
                    assert!(status.success());
                    assert_eq!(out, b"hi\n");
                }
                // a child that outlives its limit: killed (the `exec` makes the sleeper THE child)
                1 => {
                    let r = run_within(sh("exec sleep 30"), Duration::from_millis(20), POLL);
                    assert!(r.is_err(), "call {i}");
                }
                // a child that exits and leaves a grandchild on the pipe for two seconds
                2 => {
                    let r = run_within(
                        sh("sleep 2 & echo x; exit 3"),
                        Duration::from_millis(20),
                        POLL,
                    );
                    // a loaded machine may not have started `sh` within 20 ms (an `Err`, the kill
                    // path: also a call that must leave nothing behind); when it did, the answer is
                    // the child's own
                    if let Ok((status, out)) = r {
                        assert_eq!(status.code(), Some(3), "call {i}");
                        // what the child wrote is there unless the reader was slower than the limit
                        assert!(out.is_empty() || out == b"x\n", "call {i}: {out:?}");
                    }
                }
                // a chatty child, over the cap
                _ => {
                    let (status, out) = run_within(
                        sh("head -c 1500000 /dev/zero"),
                        Duration::from_secs(10),
                        POLL,
                    )
                    .expect("a chatty call");
                    assert!(status.success(), "call {i}");
                    assert_eq!(out.len(), COMMAND_OUTPUT_MAX, "call {i}");
                }
            }
        }
        // the grandchildren end within two seconds and let their readers go
        let mut waited = 0;
        while (threads() > threads0 + 120 || fds() > fds0 + 120) && waited < 100 {
            std::thread::sleep(Duration::from_millis(100));
            waited += 1;
        }
        let (threads1, fds1) = (threads(), fds());
        // a leak of one thread or pipe per call of the kinds that can leak is 250 to 1000; the
        // margin is for the other tests that run beside this one
        assert!(
            threads1 <= threads0 + 120,
            "threads {threads0} -> {threads1} after 1000 calls"
        );
        assert!(
            fds1 <= fds0 + 120,
            "open files {fds0} -> {fds1} after 1000 calls"
        );
        // a child of ANOTHER test that has just exited may be a zombie for a moment: look for ~5 s
        let mut zombies = zombie_children();
        for _ in 0..100 {
            if zombies == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            zombies = zombie_children();
        }
        assert_eq!(zombies, 0, "zombie children after 1000 calls");
    }

    #[test]
    fn the_first_megabyte_is_kept_exactly_across_every_piece_boundary() {
        let expected: Vec<u8> = (1..=500_000u32)
            .flat_map(|i| format!("{i}\n").into_bytes())
            .collect();
        assert!(expected.len() > 2 * COMMAND_OUTPUT_MAX);
        let (status, out) = run_within(sh("seq 1 500000"), Duration::from_secs(20), POLL).unwrap();
        assert!(status.success());
        assert_eq!(out.len(), COMMAND_OUTPUT_MAX);
        assert!(
            out == expected[..COMMAND_OUTPUT_MAX],
            "the kept bytes are not the first megabyte"
        );
    }

    #[test]
    fn a_child_that_writes_exactly_the_cap_or_one_byte_more_or_less_is_kept_whole_or_cut_at_the_cap(
    ) {
        for (len, kept) in [
            (COMMAND_OUTPUT_MAX - 1, COMMAND_OUTPUT_MAX - 1),
            (COMMAND_OUTPUT_MAX, COMMAND_OUTPUT_MAX),
            (COMMAND_OUTPUT_MAX + 1, COMMAND_OUTPUT_MAX),
            (8192, 8192),
            (8193, 8193),
            (1, 1),
        ] {
            let (status, out) = run_within(
                sh(&format!("head -c {len} /dev/zero | tr '\\0' q")),
                Duration::from_secs(20),
                POLL,
            )
            .unwrap();
            assert!(status.success(), "{len}");
            assert_eq!(out.len(), kept, "{len}");
            assert!(out.iter().all(|b| *b == b'q'), "{len}");
        }
    }

    #[test]
    fn the_status_of_a_child_is_reported_as_it_is() {
        // killed by a signal: an answer, not a success, no exit code
        let (status, _) = run_within(sh("kill -9 $$"), Duration::from_secs(10), POLL).unwrap();
        assert!(!status.success());
        assert_eq!(status.code(), None);
        // a code, with output on the way out
        let (status, out) =
            run_within(sh("echo bye; exit 7"), Duration::from_secs(10), POLL).unwrap();
        assert_eq!(status.code(), Some(7));
        assert_eq!(out, b"bye\n");
        // output closed early, the child still running: the answer comes at the EXIT, with its code
        let t = std::time::Instant::now();
        let (status, out) = run_within(
            sh("echo first; exec 1>&-; sleep 0.4; exit 5"),
            Duration::from_secs(10),
            POLL,
        )
        .unwrap();
        assert_eq!(status.code(), Some(5));
        assert_eq!(out, b"first\n");
        assert!(
            t.elapsed() >= Duration::from_millis(350),
            "answered before the child ended ({:?})",
            t.elapsed()
        );
        // stderr is dropped, stdin is closed
        let (status, out) = run_within(
            sh("echo to-stderr >&2; cat; echo done"),
            Duration::from_secs(10),
            POLL,
        )
        .unwrap();
        assert!(status.success());
        assert_eq!(out, b"done\n", "stdin must read end-of-file at once");
    }

    #[test]
    fn a_reader_lets_the_pipe_go_when_the_caller_has_gone() {
        // The documented end of a reader whose caller is gone: its next `send` fails and it drops
        // the pipe, so a grandchild that writes AGAIN later gets a broken pipe (and not a reader
        // that reads and throws away for as long as it lives). The grandchild writes at 1.5 s and
        // at 2.5 s and leaves a file behind only if the second write worked. The call is over at
        // its limit (600 ms), before the first one. (On a machine so loaded that `sh` is not up in
        // 600 ms the call is an `Err`, the kill path, and there is nothing to judge.)
        let dir = tempfile::tempdir().unwrap();
        let done = dir.path().join("second-write-worked");
        let script = format!(
            "( sleep 1.5; echo one; sleep 1; echo two && touch '{}' ) & exit 0",
            done.display()
        );
        let Ok((status, out)) = run_within(sh(&script), Duration::from_millis(600), POLL) else {
            return;
        };
        assert!(status.success());
        assert!(out.is_empty(), "{out:?}");
        std::thread::sleep(Duration::from_millis(3500));
        assert!(
            !done.exists(),
            "the reader of a finished call kept the pipe open for a later write"
        );
    }

    #[test]
    fn a_program_that_does_not_exist_is_an_error_and_starts_no_thread() {
        let threads0 = threads();
        for _ in 0..200 {
            let r = run_within(
                Command::new("/nonexistent/vezha-qa-program"),
                Duration::from_secs(1),
                POLL,
            );
            assert!(r.is_err());
        }
        assert!(threads() <= threads0 + 60);
    }

    /// The pid line of what a call answered (`yes` writes `y`, so a line of digits is the pid).
    fn pid_in(out: &[u8]) -> Option<u32> {
        String::from_utf8_lossy(out)
            .lines()
            .find_map(|l| l.trim().parse::<u32>().ok().filter(|p| *p > 1))
    }

    /// Whether process `pid` is gone: no `/proc` entry, or a zombie (a grandchild whose parent
    /// has gone is adopted by a PID 1 that may never wait for it, which is all the same here).
    fn process_gone(pid: u32) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat
                .rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        }
    }

    #[test]
    fn qa_f8d_a_chatty_grandchild_gets_a_broken_pipe_once_the_call_has_returned() {
        // (Was an `#[ignore]`d reproduction of QA F8d at R4a-3, measured as CPU burnt in a second;
        // fixed in R4a-4, and judged here without a clock threshold.)
        // reg.exe and sc.exe start no children: not reachable with the real programs. A child that
        // exits and leaves `yes` on the pipe: the call is answered at its limit, and the reader,
        // past the cap, never sent again, so it never saw that the caller had gone and read until
        // the writer ended. Now it lets the pipe go at its next read, and `yes` dies of the broken
        // pipe at its next write: the grandchild is gone, and nothing but a still-open pipe could
        // have ended it (the test kills it only if that did not happen, to fail cleanly).
        // (On a machine so starved that `sh` is not up within the limit the call is an `Err`, the
        // kill path, and there is nothing to judge: the hosted runner is slower than a container.)
        let Ok((status, out)) =
            run_within(sh("yes & echo $!; exit 0"), Duration::from_secs(2), POLL)
        else {
            return;
        };
        assert!(status.success());
        let pid = pid_in(&out).expect("the grandchild's pid");
        let mut gone = false;
        for _ in 0..200 {
            if process_gone(pid) {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !gone {
            let _ = Command::new("kill").arg(pid.to_string()).status();
        }
        assert!(
            gone,
            "the grandchild {pid} was still writing 10 s after the call had returned"
        );
    }
}

/// The same attacks on Windows with BENIGN programs only (`cmd` and a loopback `ping` that ends by
/// itself): the open handles of the process are counted before and after.
#[cfg(windows)]
mod bounded_win_qa {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const POLL: Duration = Duration::from_millis(5);

    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn GetProcessHandleCount(process: isize, count: *mut u32) -> i32;
    }

    fn handles() -> u32 {
        let mut n = 0u32;
        // SAFETY: the pseudo handle of this process and a valid out pointer
        let ok = unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut n) };
        assert_ne!(ok, 0);
        n
    }

    fn cmd_line(line: &str) -> Command {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").raw_arg(line);
        cmd
    }

    #[test]
    fn calls_of_four_kinds_leave_no_handle_behind_and_the_kill_path_answers_at_once() {
        let handles0 = handles();
        for i in 0..120 {
            match i % 4 {
                0 => {
                    let (status, out) =
                        run_within(cmd_line("echo hi"), Duration::from_secs(10), POLL).unwrap();
                    assert!(status.success());
                    assert_eq!(String::from_utf8_lossy(&out).trim(), "hi");
                }
                // killed at the limit: the foreground ping goes with its cmd? no: only cmd is
                // killed, the ping ends by itself after about four seconds
                1 => {
                    let t = std::time::Instant::now();
                    let r = run_within(
                        cmd_line("ping -n 5 127.0.0.1"),
                        Duration::from_millis(150),
                        POLL,
                    );
                    assert!(r.is_err(), "call {i}");
                    assert!(
                        t.elapsed() < Duration::from_secs(3),
                        "call {i}: {:?}",
                        t.elapsed()
                    );
                }
                // the child exits at once and a grandchild keeps the pipe for about six seconds;
                // the limit is long enough for `cmd` to start on a host with a virus scanner (a
                // first version with 150 ms ran out of time on this host before `cmd` was up)
                2 => {
                    let t = std::time::Instant::now();
                    let r = run_within(
                        cmd_line("start /B ping -n 7 127.0.0.1"),
                        Duration::from_millis(1500),
                        POLL,
                    );
                    // an `Err` is `cmd` not up in time (the kill path): nothing to judge
                    if let Ok((status, _)) = r {
                        assert!(status.success());
                    }
                    assert!(
                        t.elapsed() < Duration::from_secs(4),
                        "call {i}: {:?}",
                        t.elapsed()
                    );
                }
                _ => {
                    let (status, out) =
                        run_within(cmd_line("exit /B 3"), Duration::from_secs(10), POLL).unwrap();
                    assert_eq!(status.code(), Some(3));
                    assert!(out.is_empty());
                }
            }
        }
        // the pings of the kill and grandchild kinds end by themselves
        let mut waited = 0;
        while handles() > handles0 + 40 && waited < 150 {
            std::thread::sleep(Duration::from_millis(100));
            waited += 1;
        }
        let handles1 = handles();
        assert!(
            handles1 <= handles0 + 40,
            "handles {handles0} -> {handles1} after 120 calls"
        );
    }
}
