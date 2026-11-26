//! The echo mode of a terminal session's PTY (VEZHA-205 slice 2, decision VEZHA-203).
//!
//! The backend audits what a user types into a terminal. A password typed at a `sudo` / `ssh` /
//! `su` prompt is typed while the PTY echoes nothing, and must not reach the audit log. Only this
//! side can tell: the PTY's termios says whether the line discipline echoes. The agent reports it
//! in the additive `TerminalData.input_mode` field (`TerminalInputMode`), and the backend redacts
//! the input of a session whose mode is `NO_ECHO`.
//!
//! * [`classify`]: `NO_ECHO` iff ECHO is off AND ICANON is on (a secret-style prompt: `sudo`, `ssh`,
//!   `su`, `passwd`, `read -s`). A shell with a line editor (bash/readline, zsh) runs with ECHO off
//!   AND ICANON off and does its own echo: that is `ECHO`, or every command would be redacted.
//!   ConPTY (Windows) has no termios, and a failed `tcgetattr` is no answer: both are
//!   `UNSPECIFIED`, never a guess (the backend keeps today's behaviour for a session of an unknown
//!   mode, and the `echo-strict` policy refuses to record it).
//! * [`ModeGate`]: the ONE place that sends a frame of a session. Every frame it sends carries the
//!   mode sampled at the moment it is sent (output, heartbeat, `Started`; the backend resets the
//!   mode to unknown on a frame that carries none, so a frame without the field would blind the
//!   audit), and the sampling and the send happen under one lock, so the frames reach the channel
//!   in the order of the samples (a frame is never followed by an older mode). A change of the mode
//!   is announced by the sampler (every [`SAMPLE_INTERVAL`]) as an ordinary DATA frame with EMPTY
//!   data; the data path (the bytes the shell wrote) is never touched.
//! * `write_input` samples BEFORE it writes ([`ModeGate::before_write`]): a password typed right
//!   after its prompt appears is covered without waiting for the sampler's tick.
//!
//! A session of `docker exec` has no mode: the host side of its PTY is the `docker` client's, kept
//! raw (ECHO off, ICANON off) by the client, so it would say `ECHO` whatever the container's
//! terminal does. Its sampler answers `UNSPECIFIED` (and no sampler thread runs).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, TryLockError};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::grpc::proto::{
    agent_to_server, AgentToServer, TerminalAction, TerminalData, TerminalInputMode,
};

/// How often the sampler reads the PTY's termios: the delay between the prompt turning the echo off
/// and the backend learning it is at most this plus one network round trip. A `tcgetattr` is a
/// system call of microseconds, so this costs nothing; the thread sleeps on a timer between ticks.
pub(super) const SAMPLE_INTERVAL: Duration = Duration::from_millis(50);

/// What the agent reports about the PTY (`TerminalInputMode` on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EchoMode {
    /// Not known: ConPTY, a failed read, a docker exec session. On the wire the field is absent.
    Unspecified,
    /// The PTY echoes what is typed (a shell, readline): typed text is a command.
    #[cfg_attr(not(unix), allow(dead_code))]
    Echo,
    /// A secret-style prompt (ECHO off AND ICANON on): typed text is a secret.
    #[cfg_attr(not(unix), allow(dead_code))]
    NoEcho,
}

impl EchoMode {
    fn wire(self) -> i32 {
        match self {
            Self::Unspecified => TerminalInputMode::Unspecified as i32,
            Self::Echo => TerminalInputMode::Echo as i32,
            Self::NoEcho => TerminalInputMode::NoEcho as i32,
        }
    }
}

/// The two local flags of the termios of a PTY that decide the mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) struct LocalFlags {
    pub(super) echo: bool,
    pub(super) icanon: bool,
}

/// The mode of a PTY whose flags were read (`None`: they could not be, or there are none).
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) fn classify(flags: Option<LocalFlags>) -> EchoMode {
    match flags {
        None => EchoMode::Unspecified,
        Some(f) if !f.echo && f.icanon => EchoMode::NoEcho,
        Some(_) => EchoMode::Echo,
    }
}

/// The flags of the termios of the terminal behind `fd` (the master side of a PTY gives the
/// slave's termios), `None` when `tcgetattr` fails.
#[cfg(unix)]
fn read_flags(fd: std::os::unix::io::RawFd) -> Option<LocalFlags> {
    // SAFETY: `termios` is plain data that `tcgetattr` fills in; a zeroed one is a valid value to
    // pass, and the call only reads `fd` (a descriptor that is not a terminal fails with an error).
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut t) } != 0 {
        return None;
    }
    Some(LocalFlags {
        echo: t.c_lflag & libc::ECHO != 0,
        icanon: t.c_lflag & libc::ICANON != 0,
    })
}

/// The mode of the PTY whose master is `master`: the classification of its termios on Unix,
/// `UNSPECIFIED` on Windows (ConPTY has no termios) and when the descriptor cannot be had.
#[cfg(unix)]
pub(super) fn sample_master(master: &dyn portable_pty::MasterPty) -> EchoMode {
    classify(master.as_raw_fd().and_then(read_flags))
}

#[cfg(not(unix))]
pub(super) fn sample_master(_master: &dyn portable_pty::MasterPty) -> EchoMode {
    EchoMode::Unspecified
}

/// Reads the current mode (called with the gate's lock held).
type Sampler = Box<dyn Fn() -> EchoMode + Send + Sync>;

/// The frames of one terminal session, each stamped with the mode of the moment it is sent.
pub(super) struct ModeGate {
    session_id: String,
    tx: mpsc::Sender<AgentToServer>,
    sampler: Sampler,
    /// The mode the server was last told by a frame that reached the channel (`None`: none yet, or
    /// the last attempt did not get in). Also the lock that orders sample and send.
    told: Mutex<Option<EchoMode>>,
}

impl ModeGate {
    pub(super) fn new(
        session_id: &str,
        tx: mpsc::Sender<AgentToServer>,
        sampler: impl Fn() -> EchoMode + Send + Sync + 'static,
    ) -> Self {
        Self {
            session_id: session_id.to_string(),
            tx,
            sampler: Box::new(sampler),
            told: Mutex::new(None),
        }
    }

    fn frame(&self, data: Vec<u8>, action: TerminalAction, mode: EchoMode) -> AgentToServer {
        AgentToServer {
            payload: Some(agent_to_server::Payload::TerminalData(TerminalData {
                session_id: self.session_id.clone(),
                data,
                action: action.into(),
                input_mode: mode.wire(),
            })),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<EchoMode>> {
        self.told.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The `Started` frame, first in the channel (the caller sends it before any thread of the
    /// session runs). `Some(frame)`: the channel is full (or closed); the caller sends that frame
    /// itself (it carries a mode sampled now) and the sampler repeats the mode on its first tick.
    pub(super) fn started(&self) -> Option<AgentToServer> {
        let mut told = self.lock();
        let mode = (self.sampler)();
        let frame = self.frame(Vec::new(), TerminalAction::Started, mode);
        match self.tx.try_send(frame) {
            Ok(()) => {
                *told = Some(mode);
                None
            }
            Err(e) => {
                *told = None;
                Some(match e {
                    mpsc::error::TrySendError::Full(f) | mpsc::error::TrySendError::Closed(f) => f,
                })
            }
        }
    }

    /// An output frame (the bytes the shell wrote) or, with empty `data`, a heartbeat: carries the
    /// mode sampled now, sent under the lock so no older mode follows it. Blocks while the channel
    /// is full (a thread of the session, never a task). `false`: the channel is closed.
    pub(super) fn send_data(&self, data: Vec<u8>) -> bool {
        let mut told = self.lock();
        let mode = (self.sampler)();
        let sent = self
            .tx
            .blocking_send(self.frame(data, TerminalAction::Data, mode))
            .is_ok();
        if sent {
            *told = Some(mode);
        }
        sent
    }

    /// The session is over. It reports no mode: a stale one would claim a PTY that is gone, and
    /// the backend ignores the mode of the frame that ends a session.
    pub(super) fn send_exited(&self) {
        let _told = self.lock();
        let _ = self.tx.blocking_send(self.frame(
            Vec::new(),
            TerminalAction::Exited,
            EchoMode::Unspecified,
        ));
    }

    /// One tick of the sampler: samples, and when the mode differs from what the server was told
    /// sends the mode alone, as a DATA frame with empty data. `false`: the channel is closed.
    pub(super) fn tick(&self) -> bool {
        let mut told = self.lock();
        let mode = (self.sampler)();
        if *told == Some(mode) {
            return !self.tx.is_closed();
        }
        let sent = self
            .tx
            .blocking_send(self.frame(Vec::new(), TerminalAction::Data, mode))
            .is_ok();
        if sent {
            *told = Some(mode);
        }
        sent
    }

    /// Called by `write_input` BEFORE the bytes are written to the PTY (a password typed right
    /// after its prompt appears is then covered without waiting for the next tick). Never blocks:
    /// it runs on the async runtime. A busy gate (another thread is sampling and sending, with a
    /// fresher sample than any this call could take) or a full channel leaves it to the sampler.
    pub(super) fn before_write(&self) {
        let mut told = match self.told.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        let mode = (self.sampler)();
        if *told == Some(mode) {
            return;
        }
        if self
            .tx
            .try_send(self.frame(Vec::new(), TerminalAction::Data, mode))
            .is_ok()
        {
            *told = Some(mode);
        }
    }
}

/// Sleeps for `interval` or until `alive` is cleared and `cv` is notified, whichever comes first.
/// `true` while the session is alive.
pub(super) fn wait_alive(
    alive: &AtomicBool,
    cv: &(Mutex<()>, Condvar),
    interval: Duration,
) -> bool {
    {
        let (lock, cvar) = cv;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = cvar
            .wait_timeout(guard, interval)
            .unwrap_or_else(|e| e.into_inner());
    }
    alive.load(Ordering::Relaxed)
}

/// The body of the sampler thread: one [`ModeGate::tick`] every `interval` while the session is
/// alive (the same cancellable wait as the keepalive: a dropped session wakes it at once).
pub(super) fn run_sampler(
    gate: &ModeGate,
    alive: &AtomicBool,
    cv: &(Mutex<()>, Condvar),
    interval: Duration,
) {
    while wait_alive(alive, cv, interval) {
        if !gate.tick() {
            break;
        }
    }
}

#[cfg(test)]
#[path = "echo_mode_tests.rs"]
mod tests;
