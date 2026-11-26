//! VEZHA-205 slice 2: the echo mode reported on the frames of a REAL PTY with real programs (Unix
//! only; the gate's own behaviour without a PTY is in `echo_mode_tests.rs`).
//!
//! The programs are driven by the test, not by sleeps: a child waits in `read` for a line the test
//! writes after it has SEEN the mode it expects, so a loaded host changes the duration of a test
//! and never its outcome. The passwords are obviously fake canaries.
//!
//! * `stty -echo` inside a shell flips the reported mode to NO_ECHO, `stty echo` back to ECHO
//! * `read -s` (bash: ECHO off, ICANON on) is NO_ECHO and the typed text is not echoed
//! * bash with readline (ECHO off AND ICANON off) is ECHO: a shell that is not a prompt is never
//!   redacted
//! * an output frame carries the mode of the moment AFTER the program wrote its bytes, never the
//!   mode of an earlier frame; heartbeats and `Started` carry it too
//! * `write_input` samples before it writes (no sampler thread in that test)
//! * a resize changes nothing; a docker-exec style session reports nothing at all

use std::time::{Duration, Instant};

use super::super::echo_mode::{classify, LocalFlags, SAMPLE_INTERVAL};
use super::*;
use crate::grpc::proto::{agent_to_server, TerminalAction, TerminalData, TerminalInputMode};
use prost::Message;

const ECHO: i32 = TerminalInputMode::Echo as i32;
const NO_ECHO: i32 = TerminalInputMode::NoEcho as i32;
const UNSPEC: i32 = TerminalInputMode::Unspecified as i32;
const WAIT: Duration = Duration::from_secs(20);

fn sh(script: &str) -> CommandBuilder {
    let mut cmd = CommandBuilder::new("sh");
    cmd.arg("-c");
    cmd.arg(script);
    cmd
}

/// The production periods, except a faster heartbeat so that a test sees several of them.
fn timing() -> Timing {
    Timing {
        keepalive: Some(Duration::from_millis(100)),
        sampler: Some(SAMPLE_INTERVAL),
    }
}

struct Run {
    session: Option<PtySession>,
    rx: mpsc::Receiver<AgentToServer>,
    frames: Vec<TerminalData>,
}

impl Run {
    fn start(cmd: CommandBuilder, source: ModeSource, timing: Timing) -> Run {
        let (tx, rx) = mpsc::channel(1024);
        let session = PtySession::spawn("sess", tx, cmd, source, timing).expect("a PTY session");
        Run {
            session: Some(session),
            rx,
            frames: Vec::new(),
        }
    }

    fn session(&self) -> &PtySession {
        self.session.as_ref().unwrap()
    }

    /// The next frame, recorded; `None` after `within` with nothing.
    async fn next(&mut self, within: Duration) -> Option<usize> {
        let msg = tokio::time::timeout(within, self.rx.recv()).await.ok()??;
        let Some(agent_to_server::Payload::TerminalData(td)) = msg.payload else {
            panic!("not a terminal frame");
        };
        self.frames.push(td);
        Some(self.frames.len() - 1)
    }

    /// Reads frames until one satisfies `pred` (the frames already read count first).
    async fn until(&mut self, what: &str, pred: impl Fn(&[TerminalData]) -> bool) {
        let started = Instant::now();
        while !pred(&self.frames) {
            let left = WAIT.saturating_sub(started.elapsed());
            assert!(
                self.next(left).await.is_some() && started.elapsed() < WAIT,
                "gave up waiting for {what}; frames so far: {:?}",
                self.summary()
            );
        }
    }

    fn summary(&self) -> Vec<(String, i32, i32)> {
        self.frames
            .iter()
            .map(|f| {
                (
                    String::from_utf8_lossy(&f.data).into_owned(),
                    f.action,
                    f.input_mode,
                )
            })
            .collect()
    }

    /// Until the session ended.
    async fn finish(&mut self) {
        self.until("the end of the session", |frames| {
            frames
                .iter()
                .any(|f| f.action == TerminalAction::Exited as i32)
        })
        .await;
    }

    fn text(&self) -> String {
        self.frames
            .iter()
            .map(|f| String::from_utf8_lossy(&f.data).into_owned())
            .collect()
    }

    /// The modes in order of the frames of a running session (the end frame says nothing),
    /// consecutive repeats folded.
    fn modes(&self) -> Vec<i32> {
        let mut modes: Vec<i32> = Vec::new();
        for f in &self.frames {
            if f.action == TerminalAction::Exited as i32 {
                continue;
            }
            if modes.last() != Some(&f.input_mode) {
                modes.push(f.input_mode);
            }
        }
        modes
    }

    fn write(&self, bytes: &[u8]) {
        self.session().write(bytes).expect("write to the PTY");
    }

    /// The termios flags of the PTY as the sampler reads them.
    fn flags(&self) -> Option<LocalFlags> {
        let master = self.session().master.lock().unwrap();
        use std::os::unix::io::RawFd;
        let fd: RawFd = master.as_raw_fd()?;
        // the same read the sampler does, flag by flag, so that a test can wait for the child
        // without a sampler
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut t) } != 0 {
            return None;
        }
        Some(LocalFlags {
            echo: t.c_lflag & libc::ECHO != 0,
            icanon: t.c_lflag & libc::ICANON != 0,
        })
    }
}

fn has(frame: &TerminalData, text: &str) -> bool {
    String::from_utf8_lossy(&frame.data).contains(text)
}

fn seen(frames: &[TerminalData], mode: i32) -> bool {
    frames
        .iter()
        .any(|f| f.input_mode == mode && f.action != TerminalAction::Exited as i32)
}

// ---- stty -echo / stty echo ------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stty_echo_off_in_a_shell_is_no_echo_and_stty_echo_brings_echo_back() {
    let mut run = Run::start(
        sh("read go; stty -echo; printf 'A\\n'; read x; stty echo; printf 'B\\n'; read y; printf 'done\\n'"),
        ModeSource::Termios,
        timing(),
    );
    // the child waits for its first line, so Started is sampled before it touches the terminal
    run.until("Started", |f| !f.is_empty()).await;
    run.write(b"go\n");
    run.until("NO_ECHO", |f| seen(f, NO_ECHO)).await;
    // the first frame of the session is Started, before any output, and the PTY was cooked then
    assert_eq!(run.frames[0].action, TerminalAction::Started as i32);
    assert!(run.frames[0].data.is_empty());
    assert_eq!(run.frames[0].input_mode, ECHO);
    // a "password" typed at the prompt: not echoed by the PTY, so not in the output either
    run.until("the prompt A", |f| f.iter().any(|f| has(f, "A")))
        .await;
    // the prompt waits: a heartbeat (empty DATA frame, every 100 ms) comes while it does, and it
    // says NO_ECHO, not "unspecified" and not the mode of before
    let a_at = run.frames.iter().position(|f| has(f, "A")).unwrap();
    run.until("a heartbeat at the prompt", |f| {
        f.iter()
            .skip(a_at + 1)
            .any(|f| f.data.is_empty() && f.action == TerminalAction::Data as i32)
    })
    .await;
    assert!(
        run.frames
            .iter()
            .skip(a_at + 1)
            .filter(|f| f.data.is_empty())
            .all(|f| f.input_mode == NO_ECHO),
        "{:?}",
        run.summary()
    );
    run.write(b"canary-pw-ZQXJ\n");
    run.until("ECHO again", |f| f.iter().any(|f| has(f, "B")))
        .await;
    let b_at = run.frames.iter().position(|f| has(f, "B")).unwrap();
    run.until("a heartbeat after the prompt", |f| {
        f.iter()
            .skip(b_at + 1)
            .any(|f| f.data.is_empty() && f.action == TerminalAction::Data as i32)
    })
    .await;
    assert!(
        run.frames
            .iter()
            .skip(b_at + 1)
            .filter(|f| f.data.is_empty())
            .all(|f| f.input_mode == ECHO),
        "{:?}",
        run.summary()
    );
    run.write(b"y\n");
    run.finish().await;
    assert_eq!(run.modes(), [ECHO, NO_ECHO, ECHO], "{:?}", run.summary());
    let text = run.text();
    assert!(
        text.contains('A') && text.contains('B') && text.contains("done"),
        "{text:?}"
    );
    assert!(
        !text.contains("canary"),
        "the PTY did not echo what was typed with the echo off: {text:?}"
    );
    // the output frames carry the mode of the moment AFTER the program wrote them: `A` was printed
    // after `stty -echo`, `B` and `done` after `stty echo`; a frame is never one state behind
    let mode_of = |text: &str| {
        let frame = run.frames.iter().find(|f| has(f, text)).unwrap();
        frame.input_mode
    };
    assert_eq!(mode_of("A"), NO_ECHO);
    assert_eq!(mode_of("B"), ECHO);
    assert_eq!(mode_of("done"), ECHO);
    // heartbeats (empty DATA frames) ran every 100 ms and every one of them says the mode
    let beats: Vec<&TerminalData> = run
        .frames
        .iter()
        .filter(|f| f.data.is_empty() && f.action == TerminalAction::Data as i32)
        .collect();
    assert!(
        !beats.is_empty(),
        "no mode-change or heartbeat frame at all"
    );
    assert!(beats.iter().all(|f| f.input_mode != UNSPEC), "{beats:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_started_frame_is_first_and_carries_the_mode_of_the_fresh_pty() {
    let mut run = Run::start(sh("printf hi; sleep 1"), ModeSource::Termios, timing());
    run.until("the output", |f| f.iter().any(|f| has(f, "hi")))
        .await;
    assert_eq!(run.frames[0].action, TerminalAction::Started as i32);
    assert_eq!(run.frames[0].input_mode, ECHO);
    assert!(run.frames.iter().take(1).all(|f| f.data.is_empty()));
}

// ---- a password prompt: bash `read -s` (ECHO off, ICANON on) -----------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_s_prompt_is_no_echo_and_the_text_typed_at_it_is_not_echoed() {
    let mut cmd = CommandBuilder::new("bash");
    cmd.arg("-c");
    cmd.arg("read go; read -s -p 'Password: ' pw; echo; echo \"len=${#pw}\"; read -p 'next: ' z; echo \"z=$z\"");
    let mut run = Run::start(cmd, ModeSource::Termios, timing());
    run.until("Started", |f| !f.is_empty()).await;
    run.write(b"go\n");
    run.until("the prompt", |f| f.iter().any(|f| has(f, "Password: ")))
        .await;
    run.until("NO_ECHO", |f| seen(f, NO_ECHO)).await;
    assert!(
        run.flags().is_some_and(|f| !f.echo && f.icanon),
        "ECHO off, ICANON on"
    );
    run.write(b"hunter2-ZQXJ\n");
    run.until("the length line", |f| f.iter().any(|f| has(f, "len=12")))
        .await;
    // `read -s` put the echo back: the frame with the next output says ECHO
    let after = run.frames.iter().find(|f| has(f, "len=12")).unwrap();
    assert_eq!(after.input_mode, ECHO, "{:?}", run.summary());
    run.until("the second prompt", |f| f.iter().any(|f| has(f, "next: ")))
        .await;
    run.write(b"q\n");
    run.finish().await;
    assert!(
        !run.text().contains("hunter2"),
        "not echoed: {:?}",
        run.text()
    );
    assert_eq!(run.modes(), [ECHO, NO_ECHO, ECHO], "{:?}", run.summary());
}

// ---- a shell with a line editor: ECHO off AND ICANON off is ECHO --------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bash_with_readline_is_echo_never_no_echo_so_commands_are_not_redacted() {
    let mut cmd = CommandBuilder::new("bash");
    cmd.args(["--norc", "--noprofile", "-i"]);
    cmd.env("TERM", "xterm");
    cmd.env("PS1", "READY> ");
    let mut run = Run::start(cmd, ModeSource::Termios, timing());
    run.until("the first prompt", |f| f.iter().any(|f| has(f, "READY> ")))
        .await;
    // the premise: readline runs the PTY with the echo off AND the canonical mode off
    let mut flags = None;
    let started = Instant::now();
    while flags
        != Some(LocalFlags {
            echo: false,
            icanon: false,
        })
    {
        assert!(
            started.elapsed() < WAIT,
            "readline never took the terminal: {flags:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        flags = run.flags();
    }
    assert_eq!(classify(flags), EchoMode::Echo);
    run.write(b"echo hello-readline\n");
    run.until("the command ran", |f| {
        f.iter().filter(|f| has(f, "READY> ")).count() >= 2
            || f.iter().any(|f| has(f, "hello-readline\r\n"))
    })
    .await;
    run.write(b"exit\n");
    run.finish().await;
    assert!(
        !seen(&run.frames, NO_ECHO),
        "a readline shell must never be reported as NO_ECHO: {:?}",
        run.summary()
    );
    assert!(seen(&run.frames, ECHO));
    assert!(run.text().contains("hello-readline"));
}

// ---- sampling: the sampler thread and write_input ---------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sampler_announces_a_flip_with_an_empty_frame_when_the_program_prints_nothing() {
    let mut run = Run::start(
        sh("sleep 0.2; stty -echo; sleep 30"),
        ModeSource::Termios,
        Timing {
            keepalive: None,
            sampler: Some(SAMPLE_INTERVAL),
        },
    );
    run.until("NO_ECHO", |f| seen(f, NO_ECHO)).await;
    let flip = run.frames.iter().find(|f| f.input_mode == NO_ECHO).unwrap();
    assert!(flip.data.is_empty(), "the mode travels alone: no data");
    assert_eq!(flip.action, TerminalAction::Data as i32);
    assert_eq!(run.modes(), [ECHO, NO_ECHO]);
    run.session.take().unwrap().kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_input_samples_before_it_writes_with_no_sampler_thread_at_all() {
    let mut run = Run::start(
        sh("sleep 0.2; stty -echo; read x; printf 'end\\n'"),
        ModeSource::Termios,
        Timing {
            keepalive: None,
            sampler: None,
        },
    );
    // wait until the child really turned the echo off (read straight from the PTY: no sampler)
    let started = Instant::now();
    while !run.flags().is_some_and(|f| !f.echo) {
        assert!(
            started.elapsed() < WAIT,
            "the child never turned the echo off"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // nothing could have said so: no sampler, no heartbeat, no output
    assert!(
        run.next(Duration::from_millis(300)).await.is_some(),
        "Started"
    );
    assert!(
        run.next(Duration::from_millis(400)).await.is_none(),
        "nothing else yet"
    );
    assert_eq!(run.modes(), [ECHO]);
    // the first byte typed at the prompt: the write samples first and sends the mode alone
    run.write(b"q");
    run.until("NO_ECHO", |f| seen(f, NO_ECHO)).await;
    let flip = run.frames.iter().find(|f| f.input_mode == NO_ECHO).unwrap();
    assert!(flip.data.is_empty(), "no data travels with the mode");
    run.write(b"\n");
    run.finish().await;
    assert!(run.text().contains("end"));
}

/// The order, observed and not read from the source: while the PTY's writer is busy (locked by the
/// test), `write()` must already have sampled and sent the mode, because it samples BEFORE it takes
/// the writer. A write that sampled after the bytes were written would sit on the lock and the mode
/// would not leave the agent until the lock was free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_input_has_sampled_before_it_gets_the_writer() {
    let mut run = Run::start(
        sh("sleep 0.5; stty -echo; sleep 30"),
        ModeSource::Termios,
        Timing {
            keepalive: None,
            sampler: None,
        },
    );
    let started = Instant::now();
    while !run.flags().is_some_and(|f| !f.echo) {
        assert!(
            started.elapsed() < WAIT,
            "the child never turned the echo off"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    run.until("Started", |f| !f.is_empty()).await;
    let session = Arc::new(run.session.take().unwrap());
    // a thread that keeps the PTY's writer locked until released
    let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = {
        let session = session.clone();
        std::thread::spawn(move || {
            let _busy = session.writer.lock().unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv();
        })
    };
    locked_rx.recv().unwrap();
    let writer = {
        let session = session.clone();
        std::thread::spawn(move || session.write(b"q").expect("write"))
    };
    // the mode must come out although the writer is not free
    let mut flip = None;
    let started = Instant::now();
    while flip.is_none() && started.elapsed() < Duration::from_secs(5) {
        if let Some(i) = run.next(Duration::from_millis(200)).await {
            if run.frames[i].input_mode == NO_ECHO {
                flip = Some(i);
            }
        }
    }
    let flip = flip.expect("the mode was not sent before the write got the writer");
    assert!(run.frames[flip].data.is_empty(), "and it travels alone");
    assert!(
        !writer.is_finished(),
        "the write is still waiting for the writer"
    );
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    writer.join().unwrap();
}

#[test]
fn write_input_samples_before_the_write_in_the_source() {
    let src = include_str!("pty_session.rs");
    let write = src
        .split("pub fn write(&self")
        .nth(1)
        .and_then(|rest| rest.split("pub fn resize").next())
        .expect("write()");
    let sample = write
        .find("self.gate.before_write()")
        .expect("write() samples");
    let put = write.find("write_all(data)").expect("write() writes");
    assert!(
        sample < put,
        "the sample is taken BEFORE the bytes are written"
    );
    assert!(
        src.contains("ModeSource::Termios,"),
        "the login shell reads the termios"
    );
    let docker = src.split("pub fn new_docker_exec").nth(1).unwrap();
    assert!(
        docker.contains("ModeSource::Unspecified,"),
        "a docker exec session reports no mode"
    );
    assert!(
        docker
            .split("pub fn write")
            .next()
            .unwrap()
            .contains("sampler: None"),
        "and runs no sampler"
    );
}

// ---- resize, and a session that reports nothing -------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resize_does_not_change_the_reported_mode() {
    let mut run = Run::start(
        sh("read go; stty -echo; printf 'A\\n'; read x; stty size"),
        ModeSource::Termios,
        timing(),
    );
    run.until("Started", |f| !f.is_empty()).await;
    run.write(b"go\n");
    run.until("NO_ECHO", |f| seen(f, NO_ECHO)).await;
    run.until("the prompt", |f| f.iter().any(|f| has(f, "A")))
        .await;
    run.session().resize(40, 100).expect("resize");
    // some more samples pass; the mode stays
    tokio::time::sleep(SAMPLE_INTERVAL * 4).await;
    run.write(b"\n");
    run.finish().await;
    assert!(
        run.text().contains("40 100"),
        "the PTY was resized: {:?}",
        run.text()
    );
    assert_eq!(run.modes(), [ECHO, NO_ECHO], "{:?}", run.summary());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_no_mode_source_reports_nothing_whatever_the_terminal_does() {
    // the way a docker exec session is built: the host side of its PTY says nothing about the
    // terminal inside the container (the client keeps it raw), so every frame is UNSPECIFIED
    let mut run = Run::start(
        sh("stty -echo; printf 'A\\n'; read x; printf 'done\\n'"),
        ModeSource::Unspecified,
        Timing {
            keepalive: Some(Duration::from_millis(100)),
            sampler: None,
        },
    );
    run.until("the prompt", |f| f.iter().any(|f| has(f, "A")))
        .await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    run.write(b"\n");
    run.finish().await;
    assert!(
        run.frames.iter().all(|f| f.input_mode == UNSPEC),
        "{:?}",
        run.summary()
    );
    assert!(
        run.frames
            .iter()
            .any(|f| f.data.is_empty() && f.action == TerminalAction::Data as i32),
        "heartbeats ran"
    );
    for frame in &run.frames {
        let bytes = frame.encode_to_vec();
        assert!(
            !bytes.windows(2).any(|w| w == [0x20, 0x00]),
            "no field 4 on the wire"
        );
    }
}

// ---- Tech Lead review scenarios (VEZHA-205, run8-i205-tl): real programs, the property end to end -------
//
// The claim under test is the privacy property of the echo mode: input typed at a prompt whose echo is
// off and whose line mode is canonical (a secret) is reported NO_ECHO; everything else is not. Each test
// drives a real child on a real PTY and waits for what it has SEEN, never for a sleep.

/// A child of the shell (the shape of `su` / `sudo` / `ssh`: a process that is not the session's own
/// shell opens /dev/tty, which is the SAME PTY) flips the LOCAL termios: the master sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tl1_a_child_that_opens_dev_tty_flips_the_local_pty_like_sudo_and_su_do() {
    let mut run = Run::start(
        sh("read go; sh -c 'stty -echo </dev/tty; printf \"Password: \" >/dev/tty; read p </dev/tty; stty echo </dev/tty; printf \"got=%s\\n\" \"${#p}\"'; read z"),
        ModeSource::Termios,
        timing(),
    );
    run.until("Started", |f| !f.is_empty()).await;
    run.write(b"go\n");
    run.until("the prompt", |f| f.iter().any(|f| has(f, "Password: ")))
        .await;
    run.until("NO_ECHO", |f| seen(f, NO_ECHO)).await;
    run.write(b"canary-pw-1\n");
    run.until("the length", |f| f.iter().any(|f| has(f, "got=11")))
        .await;
    run.write(b"x\n");
    run.finish().await;
    assert_eq!(run.modes(), [ECHO, NO_ECHO, ECHO], "{:?}", run.summary());
    assert!(!run.text().contains("canary-pw"), "not echoed");
}

/// `passwd`-like: python's getpass opens /dev/tty, ECHO off, line mode on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tl2_python_getpass_is_no_echo() {
    let mut cmd = CommandBuilder::new("python3");
    cmd.arg("-c");
    cmd.arg("import getpass,sys; input(); p=getpass.getpass('New password: '); print('len=%d' % len(p)); sys.stdout.flush(); input()");
    let mut run = Run::start(cmd, ModeSource::Termios, timing());
    run.until("Started", |f| !f.is_empty()).await;
    run.write(b"go\n");
    run.until("the prompt", |f| f.iter().any(|f| has(f, "New password: ")))
        .await;
    run.until("NO_ECHO", |f| seen(f, NO_ECHO)).await;
    assert!(run.flags().is_some_and(|f| !f.echo && f.icanon));
    run.write(b"canary-pw-2\n");
    run.until("the length", |f| f.iter().any(|f| has(f, "len=11")))
        .await;
    run.write(b"\n");
    run.finish().await;
    assert_eq!(run.modes(), [ECHO, NO_ECHO, ECHO], "{:?}", run.summary());
}

/// An editor (vim: raw, ECHO off AND ICANON off): classified ECHO, so what is typed in it IS recorded
/// by the backend (as keystrokes of an editing session). Judged: not a secret prompt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tl3_an_editor_in_raw_mode_is_echo_and_never_redacted() {
    let mut run = Run::start(
        sh("read go; stty raw -echo; printf 'EDITOR\\n'; dd bs=1 count=4 2>/dev/null >/dev/null; stty sane; printf 'bye\\n'; read z"),
        ModeSource::Termios,
        timing(),
    );
    run.until("Started", |f| !f.is_empty()).await;
    run.write(b"go\n");
    run.until("the editor", |f| f.iter().any(|f| has(f, "EDITOR")))
        .await;
    let mut flags = None;
    let started = Instant::now();
    while flags
        != Some(LocalFlags {
            echo: false,
            icanon: false,
        })
    {
        assert!(started.elapsed() < WAIT, "raw never set: {flags:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
        flags = run.flags();
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    run.write(b"abcd");
    run.until("bye", |f| f.iter().any(|f| has(f, "bye"))).await;
    run.write(b"\n");
    run.finish().await;
    assert!(
        !seen(&run.frames, NO_ECHO),
        "raw is never NO_ECHO: {:?}",
        run.summary()
    );
}

/// A curses full-screen program (cbreak + noecho: ICANON off, ECHO off): ECHO.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tl4_a_curses_full_screen_app_is_echo() {
    let mut cmd = CommandBuilder::new("python3");
    cmd.arg("-c");
    cmd.arg("import curses\ndef main(s):\n    s.addstr(0,0,'CURSES-READY'); s.refresh(); s.getch()\ncurses.wrapper(main)\nprint('left')");
    cmd.env("TERM", "xterm");
    let mut run = Run::start(cmd, ModeSource::Termios, timing());
    run.until("the screen", |f| f.iter().any(|f| has(f, "CURSES-READY")))
        .await;
    let mut flags = None;
    let started = Instant::now();
    while !flags.is_some_and(|f: LocalFlags| !f.echo && !f.icanon) {
        assert!(
            started.elapsed() < WAIT,
            "curses never took the tty: {flags:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        flags = run.flags();
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    run.write(b"q");
    run.finish().await;
    // While the program runs (the frame of its screen) the mode is ECHO. FINDING (INFO): curses sets
    // `noecho()` BEFORE `cbreak()` on entry and `nocbreak()` BEFORE `echo()` on exit, so for a moment
    // the termios is ECHO off + ICANON on, and a frame sent in that instant is stamped NO_ECHO
    // (observed in about one run of six). It is transient: the next frame says ECHO again; it matters
    // only to a key typed in that instant (over-redaction, never a leak).
    let screen = run
        .frames
        .iter()
        .find(|f| has(f, "CURSES-READY"))
        .expect("the screen frame");
    assert_eq!(screen.input_mode, ECHO, "{:?}", run.summary());
    let last = run
        .frames
        .iter()
        .rev()
        .find(|f| f.action != TerminalAction::Exited as i32)
        .unwrap();
    assert_eq!(last.input_mode, ECHO, "{:?}", run.summary());
}

/// ssh residual, emulated exactly as `ssh` behaves on the LOCAL tty: the password prompt of ssh itself
/// (getpass-style, canonical, echo off) is NO_ECHO, then ssh puts the local tty RAW for the whole remote
/// session, so a password typed at a prompt of a program INSIDE the remote shell (remote `sudo`) is typed
/// into a local PTY that reads ECHO off + ICANON off: classified ECHO, so it IS recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tl5_ssh_residual_the_second_hop_password_is_echo_locally() {
    let mut cmd = CommandBuilder::new("python3");
    cmd.arg("-c");
    cmd.arg("import getpass,tty,sys,os\ninput()\ngetpass.getpass('host password: ')\ntty.setraw(0)\nos.write(1,b'REMOTE-SUDO [sudo] password: ')\nos.read(0,32)\nos.write(1,b'REMOTE-DONE')\nos.read(0,1)");
    let mut run = Run::start(cmd, ModeSource::Termios, timing());
    run.until("Started", |f| !f.is_empty()).await;
    run.write(b"go\n");
    run.until("the ssh prompt", |f| {
        f.iter().any(|f| has(f, "host password: "))
    })
    .await;
    run.until("NO_ECHO at the ssh prompt", |f| seen(f, NO_ECHO))
        .await;
    run.write(b"canary-ssh-pw\n");
    run.until("the remote prompt", |f| {
        f.iter().any(|f| has(f, "REMOTE-SUDO"))
    })
    .await;
    let prompt_at = run
        .frames
        .iter()
        .position(|f| has(f, "REMOTE-SUDO"))
        .unwrap();
    let at_prompt = run.frames[prompt_at].input_mode;
    tokio::time::sleep(Duration::from_millis(250)).await;
    run.write(b"canary-remote-sudo-pw\n");
    run.until("done", |f| f.iter().any(|f| has(f, "REMOTE-DONE")))
        .await;
    run.write(b"x");
    run.finish().await;
    // THE RESIDUAL: at the remote prompt the local PTY says ECHO (recorded by the backend)
    assert_eq!(at_prompt, ECHO, "{:?}", run.summary());
    let after_prompt: Vec<i32> = run.frames[prompt_at..]
        .iter()
        .filter(|f| f.action != TerminalAction::Exited as i32)
        .map(|f| f.input_mode)
        .collect();
    assert!(after_prompt.iter().all(|m| *m == ECHO), "{after_prompt:?}");
}

/// The F3 residual: a dash-like shell (no line editor) the user turned `stty -echo` in stays NO_ECHO
/// from then on: every later line is redacted (the audit is blinded, visibly: one marker row per line).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tl6_an_echo_off_plain_shell_stays_no_echo_for_every_later_line() {
    // dash is the shell without a line editor (Debian and Ubuntu: /bin/sh); a host without it skips
    if std::process::Command::new("dash")
        .args(["-c", "true"])
        .status()
        .is_err()
    {
        eprintln!("tl6: no dash on this host, skipped");
        return;
    }
    let mut cmd = CommandBuilder::new("dash");
    cmd.arg("-i");
    cmd.env("PS1", "READY> ");
    let mut run = Run::start(cmd, ModeSource::Termios, timing());
    run.until("the prompt", |f| f.iter().any(|f| has(f, "READY> ")))
        .await;
    run.write(b"stty -echo\n");
    run.until("NO_ECHO", |f| seen(f, NO_ECHO)).await;
    let n = run.frames.len();
    run.write(b"echo visible-command-1\n");
    run.until("its output", |f| {
        f.iter().skip(n).any(|f| has(f, "visible-command-1"))
    })
    .await;
    run.write(b"echo visible-command-2\n");
    run.until("its output", |f| {
        f.iter().skip(n).any(|f| has(f, "visible-command-2"))
    })
    .await;
    // every frame after the flip says NO_ECHO: the typed lines are all redacted by the backend
    assert!(
        run.frames[n..]
            .iter()
            .filter(|f| f.action != TerminalAction::Exited as i32)
            .all(|f| f.input_mode == NO_ECHO),
        "{:?}",
        run.summary()
    );
    run.write(b"exit\n");
    run.finish().await;
}

/// The same trick in bash (readline re-takes the tty at every prompt): the user's later lines are NOT
/// blinded, because the line editor runs ICANON off while the line is typed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tl7_stty_echo_off_in_bash_does_not_blind_the_prompt() {
    let mut cmd = CommandBuilder::new("bash");
    cmd.args(["--norc", "--noprofile", "-i"]);
    cmd.env("TERM", "xterm");
    cmd.env("PS1", "READY> ");
    let mut run = Run::start(cmd, ModeSource::Termios, timing());
    run.until("the prompt", |f| f.iter().any(|f| has(f, "READY> ")))
        .await;
    run.write(b"stty -echo\n");
    run.until("the second prompt", |f| {
        f.iter().filter(|f| has(f, "READY> ")).count() >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // at the prompt readline owns the tty: ECHO (not redacted)
    let flags = run.flags();
    assert_eq!(classify(flags), EchoMode::Echo, "{flags:?}");
    run.write(b"exit\n");
    run.finish().await;
}

/// After the child exited the session handle lives on until the manager stops it, and so does the
/// sampler: what does it say once the slave side is gone? (It must never claim NO_ECHO.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tl8_the_sampler_after_the_child_exited_never_claims_no_echo() {
    let mut run = Run::start(sh("printf hi"), ModeSource::Termios, timing());
    run.finish().await;
    let exited_at = run
        .frames
        .iter()
        .position(|f| f.action == TerminalAction::Exited as i32)
        .unwrap();
    // about 12 sampler ticks and 6 heartbeats of the shortened timing
    let until = Instant::now() + Duration::from_millis(900);
    while Instant::now() < until {
        let _ = run.next(Duration::from_millis(100)).await;
    }
    let after: Vec<i32> = run.frames[exited_at + 1..]
        .iter()
        .map(|f| f.input_mode)
        .collect();
    assert!(after.iter().all(|m| *m != NO_ECHO), "{after:?}");
}
