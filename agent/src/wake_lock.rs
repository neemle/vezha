//! Sleep / display-blank inhibitor for the duration of an active
//! terminal, VNC, or docker-exec session.
//!
//! Motivation: a Windows host with default power settings will sleep
//! after 15-30 minutes of idle. The screen blanks even sooner. The
//! moment the OS suspends, the agent's gRPC stream dies, the live
//! VNC capture loop loses BitBlt access, and any open terminal /
//! exec session is torn down. The user reconnects and gets a
//! freshly-spawned PTY (their cmd / Far / vim is gone) and a fresh
//! VNC stream that may stay black for a while because the wake
//! cycle takes seconds to recover the desktop session.
//!
//! With this module, the agent tells Windows "I'm in active use" via
//! `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED |
//! ES_DISPLAY_REQUIRED)` whenever an interactive session starts, and
//! releases the request when the last session ends. The host stays
//! awake for the duration of the connection.
//!
//! Counter-based so concurrent sessions stack correctly: 2 terminals
//! + 1 VNC = count 3, releasing two terminals leaves count 1 and
//! the inhibitor stays held until the VNC ends.
//!
//! Linux / macOS: stub implementations (no-op). Equivalent APIs
//! exist (systemd-inhibit, IOPMAssertionCreateWithName) but the
//! agent runs as a service / daemon on those platforms — sleep is
//! controlled at the system level. Windows is the platform where
//! desktop-style consumer power settings most commonly bite.

#[cfg(windows)]
mod imp {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::sync::OnceLock;

    use winapi::um::winbase::SetThreadExecutionState;
    use winapi::um::winnt::{ES_CONTINUOUS, ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED};

    /// Channel commands the inhibitor thread listens for.
    enum Cmd {
        Hold,
        Release,
    }

    struct WakeLockState {
        counter: AtomicUsize,
        tx: mpsc::Sender<Cmd>,
    }

    static STATE: OnceLock<WakeLockState> = OnceLock::new();

    fn ensure_state() -> &'static WakeLockState {
        STATE.get_or_init(|| {
            let (tx, rx) = mpsc::channel::<Cmd>();
            // Dedicated thread that owns the SetThreadExecutionState
            // flags. Per-thread state per Win32 docs, so we keep a
            // single thread alive for the lifetime of the agent and
            // funnel all hold/release transitions through it.
            std::thread::Builder::new()
                .name("vezha-wake-lock".to_string())
                .spawn(move || {
                    while let Ok(cmd) = rx.recv() {
                        unsafe {
                            match cmd {
                                Cmd::Hold => {
                                    SetThreadExecutionState(
                                        ES_CONTINUOUS
                                            | ES_SYSTEM_REQUIRED
                                            | ES_DISPLAY_REQUIRED,
                                    );
                                }
                                Cmd::Release => {
                                    SetThreadExecutionState(ES_CONTINUOUS);
                                }
                            }
                        }
                    }
                })
                .ok();
            WakeLockState { counter: AtomicUsize::new(0), tx }
        })
    }

    pub fn acquire() {
        let state = ensure_state();
        if state.counter.fetch_add(1, Ordering::SeqCst) == 0 {
            let _ = state.tx.send(Cmd::Hold);
            tracing::info!("Wake lock acquired (Windows): system + display kept on");
        }
    }

    pub fn release() {
        let state = ensure_state();
        let prev = state.counter.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            let _ = state.tx.send(Cmd::Release);
            tracing::info!("Wake lock released (Windows): system may sleep again");
        } else if prev == 0 {
            // Underflow guard — release without a paired acquire is a
            // bug. Repair the counter so subsequent acquire/release
            // pairs still work, but log loudly.
            state.counter.store(0, Ordering::SeqCst);
            tracing::warn!("Wake lock release without paired acquire");
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn acquire() {}
    pub fn release() {}
}

/// RAII guard. `acquire()` on creation, `release()` on Drop. Use
/// this in callers to make pair-correctness mechanical:
/// ```
/// let _wake = wake_lock::Guard::new();
/// // ... do session work ...
/// // _wake released automatically
/// ```
pub struct Guard {
    _private: (),
}

impl Guard {
    pub fn new() -> Self {
        imp::acquire();
        Self { _private: () }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        imp::release();
    }
}
