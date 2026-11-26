//! VEZHA-205 slice 2: the echo mode the agent reports (`TerminalData.input_mode`), without a PTY.
//! The tests with a real PTY (`stty -echo` in a shell, `read -s`, readline) are in
//! `pty_echo_tests.rs`.
//!
//! What is pinned: the classification (NO_ECHO iff ECHO off AND ICANON on), that EVERY frame of a
//! session carries the mode sampled when it is sent (output, heartbeat, `Started`) and never the one
//! of an earlier state, that a mode-change frame carries no data, that a frame that cannot say is
//! UNSPECIFIED and has no field on the wire, that `write_input` samples before it writes and never
//! blocks, and that the sampler sleeps on a timer (no busy loop) and ends with the session.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use prost::Message;

use super::*;

const UNSPEC: i32 = TerminalInputMode::Unspecified as i32;
const ECHO: i32 = TerminalInputMode::Echo as i32;
const NO_ECHO: i32 = TerminalInputMode::NoEcho as i32;

/// A gate whose sampler answers whatever the test set last.
fn gate(
    capacity: usize,
) -> (
    ModeGate,
    Arc<Mutex<EchoMode>>,
    mpsc::Receiver<AgentToServer>,
) {
    let (tx, rx) = mpsc::channel(capacity);
    let current = Arc::new(Mutex::new(EchoMode::Echo));
    let read = current.clone();
    let gate = ModeGate::new("sess", tx, move || *read.lock().unwrap());
    (gate, current, rx)
}

fn set(current: &Mutex<EchoMode>, mode: EchoMode) {
    *current.lock().unwrap() = mode;
}

fn td(msg: AgentToServer) -> TerminalData {
    match msg.payload {
        Some(agent_to_server::Payload::TerminalData(td)) => td,
        other => panic!("not a terminal frame: {other:?}"),
    }
}

fn drain(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<TerminalData> {
    let mut frames = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        frames.push(td(msg));
    }
    frames
}

fn flags(echo: bool, icanon: bool) -> Option<LocalFlags> {
    Some(LocalFlags { echo, icanon })
}

// ---- the classification ------------------------------------------------------------------------

#[test]
fn no_echo_is_echo_off_and_canonical_mode_on_and_nothing_else() {
    // a secret-style prompt (sudo, ssh, su, passwd, read -s): ECHO off, ICANON on
    assert_eq!(classify(flags(false, true)), EchoMode::NoEcho);
    // a shell at rest, cooked mode
    assert_eq!(classify(flags(true, true)), EchoMode::Echo);
    // a program with a line editor (bash/readline, zsh): ECHO off AND ICANON off, it echoes
    // itself: redacting this would blind the audit of every command
    assert_eq!(classify(flags(false, false)), EchoMode::Echo);
    // raw mode with the echo on
    assert_eq!(classify(flags(true, false)), EchoMode::Echo);
    // no termios (ConPTY) or a failed tcgetattr: no guess
    assert_eq!(classify(None), EchoMode::Unspecified);
}

#[test]
fn the_modes_are_the_values_of_the_wire_enum() {
    assert_eq!(EchoMode::Unspecified.wire(), 0);
    assert_eq!(EchoMode::Echo.wire(), 1);
    assert_eq!(EchoMode::NoEcho.wire(), 2);
}

#[cfg(unix)]
#[test]
fn a_descriptor_that_is_not_a_terminal_gives_no_flags_and_so_unspecified() {
    // /dev/null is not a tty: tcgetattr fails (ENOTTY), and a failure is never a guess
    use std::os::unix::io::AsRawFd;
    let null = std::fs::File::open("/dev/null").unwrap();
    assert_eq!(read_flags(null.as_raw_fd()), None);
    assert_eq!(
        classify(read_flags(null.as_raw_fd())),
        EchoMode::Unspecified
    );
    // a closed descriptor too
    assert_eq!(read_flags(-1), None);
}

// ---- every frame carries the mode of the moment it is sent ---------------------------------------

#[test]
fn every_kind_of_frame_carries_the_current_mode_and_never_an_earlier_one() {
    let (gate, current, mut rx) = gate(64);
    // Started
    set(&current, EchoMode::Echo);
    assert!(gate.started().is_none());
    // output
    assert!(gate.send_data(b"$ ".to_vec()));
    // the prompt turns the echo off: the next output frame says so, whatever came before
    set(&current, EchoMode::NoEcho);
    assert!(gate.send_data(b"Password: ".to_vec()));
    // a heartbeat (empty data) while the prompt waits: still NO_ECHO, not unspecified
    assert!(gate.send_data(Vec::new()));
    // back
    set(&current, EchoMode::Echo);
    assert!(gate.send_data(b"\r\n$ ".to_vec()));
    assert!(gate.send_data(Vec::new()));
    let frames = drain(&mut rx);
    let seen: Vec<(Vec<u8>, i32, i32)> = frames
        .iter()
        .map(|f| (f.data.clone(), f.action, f.input_mode))
        .collect();
    let data = TerminalAction::Data as i32;
    assert_eq!(
        seen,
        vec![
            (Vec::new(), TerminalAction::Started as i32, ECHO),
            (b"$ ".to_vec(), data, ECHO),
            (b"Password: ".to_vec(), data, NO_ECHO),
            (Vec::new(), data, NO_ECHO),
            (b"\r\n$ ".to_vec(), data, ECHO),
            (Vec::new(), data, ECHO),
        ]
    );
    assert!(frames.iter().all(|f| f.session_id == "sess"));
}

#[test]
fn the_started_frame_is_the_first_frame_and_carries_the_mode() {
    let (gate, current, mut rx) = gate(8);
    set(&current, EchoMode::NoEcho);
    assert!(gate.started().is_none());
    let frames = drain(&mut rx);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].action, TerminalAction::Started as i32);
    assert!(frames[0].data.is_empty());
    assert_eq!(frames[0].input_mode, NO_ECHO);
}

#[test]
fn the_frame_that_ends_a_session_reports_no_mode() {
    let (gate, _current, mut rx) = gate(8);
    gate.send_exited();
    let frames = drain(&mut rx);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].action, TerminalAction::Exited as i32);
    assert_eq!(
        frames[0].input_mode, UNSPEC,
        "a stale mode of a PTY that is gone"
    );
}

#[test]
fn a_mode_change_frame_is_a_data_frame_with_no_data_and_only_a_change_sends_one() {
    let (gate, current, mut rx) = gate(64);
    assert!(gate.started().is_none());
    drain(&mut rx);
    // nothing changed: no frame, however often it ticks
    for _ in 0..5 {
        assert!(gate.tick());
    }
    assert!(drain(&mut rx).is_empty());
    set(&current, EchoMode::NoEcho);
    assert!(gate.tick());
    assert!(gate.tick(), "the second tick sees nothing new");
    set(&current, EchoMode::Echo);
    assert!(gate.tick());
    let frames = drain(&mut rx);
    assert_eq!(frames.len(), 2, "one frame per change");
    for (frame, mode) in frames.iter().zip([NO_ECHO, ECHO]) {
        assert!(frame.data.is_empty(), "the mode never travels with data");
        assert_eq!(frame.action, TerminalAction::Data as i32);
        assert_eq!(frame.input_mode, mode);
    }
}

#[test]
fn a_session_whose_mode_is_unspecified_sends_the_field_nowhere_and_no_change_frame() {
    // ConPTY, a docker exec session, a failed tcgetattr
    let (gate, current, mut rx) = gate(64);
    set(&current, EchoMode::Unspecified);
    assert!(gate.started().is_none());
    for _ in 0..3 {
        assert!(gate.tick());
        assert!(gate.send_data(b"x".to_vec()));
        gate.before_write();
    }
    let frames = drain(&mut rx);
    assert_eq!(
        frames.len(),
        4,
        "Started and the three output frames, no mode-only frame"
    );
    assert!(frames.iter().all(|f| f.input_mode == UNSPEC));
    // and on the wire the field is absent, so an old backend sees the frame it always saw
    for frame in &frames {
        let bytes = frame.encode_to_vec();
        assert!(!bytes.windows(2).any(|w| w == [0x20, 0x00]), "{bytes:?}");
        assert_eq!(TerminalData::decode(bytes.as_slice()).unwrap(), *frame);
    }
}

#[test]
fn a_failed_read_after_a_known_mode_is_reported_as_unspecified_not_as_the_old_mode() {
    let (gate, current, mut rx) = gate(64);
    assert!(gate.started().is_none());
    set(&current, EchoMode::NoEcho);
    assert!(gate.tick());
    set(&current, EchoMode::Unspecified);
    assert!(gate.tick());
    assert!(gate.send_data(b"y".to_vec()));
    let modes: Vec<i32> = drain(&mut rx).iter().map(|f| f.input_mode).collect();
    assert_eq!(modes, [ECHO, NO_ECHO, UNSPEC, UNSPEC]);
}

/// The same literals the backend decodes in `terminal_audit_mode_tests::wire` (`AGENT_OUTPUT_FRAME`,
/// `AGENT_MODE_ONLY_FRAME`): the contract between the two crates is pinned on both sides by bytes.
#[test]
fn the_agents_frames_are_the_bytes_the_backend_pins() {
    let (gate, current, mut rx) = gate(8);
    set(&current, EchoMode::NoEcho);
    assert!(gate.send_data(b"p".to_vec()));
    let output = drain(&mut rx).remove(0);
    assert_eq!(
        output.encode_to_vec(),
        b"\x0a\x04sess\x12\x01p\x18\x01\x20\x02"
    );
    // a mode-change frame: an empty frame after the mode changed
    set(&current, EchoMode::Echo);
    assert!(gate.tick());
    set(&current, EchoMode::NoEcho);
    assert!(gate.tick());
    let mode_only = drain(&mut rx).remove(1);
    assert_eq!(mode_only.encode_to_vec(), b"\x0a\x04sess\x18\x01\x20\x02");
}

#[test]
fn the_field_is_additive_on_the_wire_field_four_is_the_mode() {
    let (gate, current, mut rx) = gate(8);
    set(&current, EchoMode::NoEcho);
    assert!(gate.send_data(b"p".to_vec()));
    let frame = drain(&mut rx).remove(0);
    let bytes = frame.encode_to_vec();
    // tag 4, varint: 0x20, value 2
    assert!(bytes.windows(2).any(|w| w == [0x20, 0x02]), "{bytes:?}");
    // a peer of the version before the field reads the same frame and skips it
    #[derive(Clone, PartialEq, Message)]
    struct OldTerminalData {
        #[prost(string, tag = "1")]
        session_id: String,
        #[prost(bytes = "vec", tag = "2")]
        data: Vec<u8>,
        #[prost(enumeration = "TerminalAction", tag = "3")]
        action: i32,
    }
    let old = OldTerminalData::decode(bytes.as_slice()).unwrap();
    assert_eq!(old.session_id, "sess");
    assert_eq!(old.data, b"p");
}

#[test]
fn a_randomised_interleaving_of_the_senders_never_puts_an_older_mode_after_a_newer_one() {
    // the reader, the heartbeat, the sampler and write_input all send through the gate; the
    // order of the frames in the channel is the order of the samples
    let (gate, current, mut rx) = gate(4096);
    let gate = Arc::new(gate);
    assert!(gate.started().is_none());
    let mut expected = vec![ECHO];
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..2000 {
        let mode = match next() % 3 {
            0 => EchoMode::Echo,
            1 => EchoMode::NoEcho,
            _ => EchoMode::Unspecified,
        };
        set(&current, mode);
        match next() % 4 {
            0 => {
                assert!(gate.send_data(b"d".to_vec()));
                expected.push(mode.wire());
            }
            1 => {
                assert!(gate.send_data(Vec::new()));
                expected.push(mode.wire());
            }
            2 => {
                let before = *gate.lock();
                assert!(gate.tick());
                if before != Some(mode) {
                    expected.push(mode.wire());
                }
            }
            _ => {
                let before = *gate.lock();
                gate.before_write();
                if before != Some(mode) {
                    expected.push(mode.wire());
                }
            }
        }
    }
    let seen: Vec<i32> = drain(&mut rx).iter().map(|f| f.input_mode).collect();
    assert_eq!(
        seen, expected,
        "every frame carries the mode of its own sample, in order"
    );
}

#[test]
fn concurrent_senders_keep_the_order_of_their_samples() {
    // one thread flips the mode as fast as it can, three send frames through the gate: in the
    // channel the (flip counter) of the frames never goes back
    let (tx, mut rx) = mpsc::channel(65536);
    let counter = Arc::new(AtomicUsize::new(0));
    let read = counter.clone();
    // the "mode" encodes the counter: even = Echo, odd = NoEcho; the counter is the time
    let gate = Arc::new(ModeGate::new("sess", tx, move || {
        if read.load(Ordering::SeqCst).is_multiple_of(2) {
            EchoMode::Echo
        } else {
            EchoMode::NoEcho
        }
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let flipper = {
        let counter = counter.clone();
        let stop = stop.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                counter.fetch_add(1, Ordering::SeqCst);
                std::thread::yield_now();
            }
        })
    };
    let senders: Vec<_> = (0..3)
        .map(|i| {
            let gate = gate.clone();
            std::thread::spawn(move || {
                for n in 0..300 {
                    match (i + n) % 3 {
                        0 => assert!(gate.send_data(vec![b'a'])),
                        1 => assert!(gate.send_data(Vec::new())),
                        _ => assert!(gate.tick()),
                    }
                }
            })
        })
        .collect();
    for s in senders {
        s.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    flipper.join().unwrap();
    // every frame is a valid mode of a sample, and the told mode is the last frame's
    let frames = drain(&mut rx);
    assert!(!frames.is_empty());
    assert!(frames
        .iter()
        .all(|f| f.input_mode == ECHO || f.input_mode == NO_ECHO));
    let last = frames.last().unwrap().input_mode;
    let told = (*gate.lock()).expect("the server was told something");
    assert_eq!(
        told.wire(),
        last,
        "what the server was told is the last frame it got"
    );
}

// ---- write_input ---------------------------------------------------------------------------------

#[test]
fn write_input_samples_before_the_write_and_sends_only_a_change() {
    let (gate, current, mut rx) = gate(8);
    assert!(gate.started().is_none());
    drain(&mut rx);
    gate.before_write();
    assert!(drain(&mut rx).is_empty(), "no change, no frame");
    // the prompt turned the echo off and the sampler has not ticked yet
    set(&current, EchoMode::NoEcho);
    gate.before_write();
    let frames = drain(&mut rx);
    assert_eq!(frames.len(), 1);
    assert!(frames[0].data.is_empty());
    assert_eq!(frames[0].input_mode, NO_ECHO);
    gate.before_write();
    assert!(drain(&mut rx).is_empty(), "and only once");
    assert!(gate.tick());
    assert!(
        drain(&mut rx).is_empty(),
        "the sampler has nothing left to say"
    );
}

#[test]
fn write_input_never_waits_for_a_busy_gate() {
    let (gate, current, mut rx) = gate(8);
    assert!(gate.started().is_none());
    drain(&mut rx);
    set(&current, EchoMode::NoEcho);
    let held = gate.lock();
    let started = Instant::now();
    gate.before_write();
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "it did not block"
    );
    drop(held);
    assert!(
        drain(&mut rx).is_empty(),
        "the holder's own sample is the fresher one"
    );
    // the sampler repairs it on its next tick
    assert!(gate.tick());
    assert_eq!(drain(&mut rx)[0].input_mode, NO_ECHO);
}

#[test]
fn write_input_never_waits_for_a_full_channel_and_the_sampler_repairs_it() {
    let (gate, current, mut rx) = gate(1);
    // Started fills the channel (capacity 1)
    assert!(gate.started().is_none());
    set(&current, EchoMode::NoEcho);
    let started = Instant::now();
    gate.before_write();
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(drain(&mut rx).len(), 1, "only Started got in");
    // room again: the next tick still sees a mode the server was not told
    assert!(gate.tick());
    let frames = drain(&mut rx);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].input_mode, NO_ECHO);
}

#[test]
fn a_started_frame_that_does_not_fit_is_handed_back_with_its_mode_and_re_announced() {
    let (gate, current, mut rx) = gate(1);
    assert!(gate.send_data(b"fills the channel".to_vec()));
    set(&current, EchoMode::NoEcho);
    let frame = gate.started().expect("the channel is full");
    let frame = td(frame);
    assert_eq!(frame.action, TerminalAction::Started as i32);
    assert_eq!(frame.input_mode, NO_ECHO);
    // it was not told: the first tick says the mode again, even though it is the same
    drain(&mut rx);
    assert!(gate.tick());
    assert_eq!(drain(&mut rx)[0].input_mode, NO_ECHO);
}

// ---- the sampler thread ----------------------------------------------------------------------------

fn alive_pair() -> (Arc<AtomicBool>, Arc<(Mutex<()>, Condvar)>) {
    (
        Arc::new(AtomicBool::new(true)),
        Arc::new((Mutex::new(()), Condvar::new())),
    )
}

/// The CPU time the calling thread has used so far.
#[cfg(unix)]
fn thread_cpu() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer for the call.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0);
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

#[cfg(unix)]
#[test]
fn the_sampler_sleeps_on_a_fifty_millisecond_timer_and_uses_no_cpu_while_idle() {
    assert_eq!(SAMPLE_INTERVAL, Duration::from_millis(50));
    let (tx, _rx) = mpsc::channel(8);
    let samples = Arc::new(AtomicUsize::new(0));
    let counted = samples.clone();
    let gate = Arc::new(ModeGate::new("sess", tx, move || {
        counted.fetch_add(1, Ordering::SeqCst);
        EchoMode::Echo
    }));
    assert!(gate.started().is_none());
    let before = samples.load(Ordering::SeqCst);
    let (alive, cv) = alive_pair();
    let worker = {
        let (gate, alive, cv) = (gate.clone(), alive.clone(), cv.clone());
        std::thread::spawn(move || {
            let start = thread_cpu();
            run_sampler(&gate, &alive, &cv, SAMPLE_INTERVAL);
            thread_cpu() - start
        })
    };
    std::thread::sleep(Duration::from_millis(2000));
    alive.store(false, Ordering::Relaxed);
    cv.1.notify_all();
    let cpu = worker.join().unwrap();
    let ticks = samples.load(Ordering::SeqCst) - before;
    // 2 s of 50 ms ticks = about 40; a busy loop would be millions. Under load the thread may
    // sleep longer between ticks, never shorter.
    assert!((10..=41).contains(&ticks), "{ticks} samples in 2 s");
    // the thread's own CPU time over two seconds of idle: a timer, not a spin
    assert!(cpu < Duration::from_millis(100), "{cpu:?} of CPU in 2 s");
}

#[cfg(unix)]
#[test]
fn a_real_tcgetattr_costs_microseconds() {
    let pty = portable_pty::native_pty_system()
        .openpty(portable_pty::PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .unwrap();
    let fd = pty.master.as_raw_fd().unwrap();
    let started = Instant::now();
    for _ in 0..2000 {
        assert_eq!(
            classify(read_flags(fd)),
            EchoMode::Echo,
            "a fresh PTY is cooked, echoing"
        );
    }
    // 2000 samples = 100 s of the sampler's life; allow a loaded host 1 s for them
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    // and the master, through the trait object the sampler uses
    assert_eq!(sample_master(pty.master.as_ref()), EchoMode::Echo);
}

#[test]
fn a_dropped_session_wakes_the_sampler_at_once() {
    let (tx, _rx) = mpsc::channel(8);
    let gate = Arc::new(ModeGate::new("sess", tx, || EchoMode::Echo));
    let (alive, cv) = alive_pair();
    let worker = {
        let (gate, alive, cv) = (gate.clone(), alive.clone(), cv.clone());
        // an interval of a minute: only the notify can end it in time
        std::thread::spawn(move || run_sampler(&gate, &alive, &cv, Duration::from_secs(60)))
    };
    std::thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    alive.store(false, Ordering::Relaxed);
    cv.1.notify_all();
    worker.join().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn the_sampler_ends_when_the_stream_is_gone() {
    let (gate, current, rx) = gate(8);
    let gate = Arc::new(gate);
    drop(rx);
    set(&current, EchoMode::NoEcho);
    let (alive, cv) = alive_pair();
    let started = Instant::now();
    run_sampler(&gate, &alive, &cv, Duration::from_millis(10));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the thread ended by itself"
    );
}

#[test]
fn the_sampler_announces_a_change_within_its_interval() {
    let (gate, current, mut rx) = gate(64);
    let gate = Arc::new(gate);
    assert!(gate.started().is_none());
    drain(&mut rx);
    let (alive, cv) = alive_pair();
    let worker = {
        let (gate, alive, cv) = (gate.clone(), alive.clone(), cv.clone());
        std::thread::spawn(move || run_sampler(&gate, &alive, &cv, Duration::from_millis(20)))
    };
    set(&current, EchoMode::NoEcho);
    let started = Instant::now();
    let frame = loop {
        if let Ok(msg) = rx.try_recv() {
            break td(msg);
        }
        assert!(started.elapsed() < Duration::from_secs(10), "no frame");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(frame.data.is_empty());
    assert_eq!(frame.input_mode, NO_ECHO);
    alive.store(false, Ordering::Relaxed);
    cv.1.notify_all();
    worker.join().unwrap();
}
