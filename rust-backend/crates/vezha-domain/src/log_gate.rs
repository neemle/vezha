//! "One log line per interval, with the number held back" (BERSERK run 1, stage 3 refactor, P7).
//!
//! A hostile or broken peer can make the same refusal happen once per packet. The counters keep
//! the exact total; the log gets ONE line per window and that line carries how many lines were
//! held back since the previous one. The rule was written out eight times (the connection
//! backoff, the JWKS warning, the ingress and client-address gates, the refusal gates of the
//! gRPC hub, the NATS authentication warn and the role-refusal limiter); this module is the one
//! place that decides it. Every gate takes the time as an argument, so a test moves the clock
//! without sleeping.
//!
//! * [`Window`]: the rule itself, pure state (`burst` lines per window, the rest counted).
//! * [`LogGate`]: one line per window behind a mutex; the window is the caller's (a `const`
//!   constructor, so a gate can be a `static`).
//! * [`IntervalGate`]: a [`LogGate`] that owns its window.
//! * [`AtomicGate`]: the same decision without a lock, for hot paths, on a millisecond clock.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The state of one window: when it started, how many lines it let through and how many it
/// held back.
#[derive(Clone, Copy, Debug, Default)]
pub struct Window {
    started: Option<Instant>,
    logged: u32,
    held_back: u64,
}

impl Window {
    /// `Some(lines held back in the previous window)` when the caller should log now, `None`
    /// when this line is held back. A window lets `burst` lines through, then counts; the next
    /// window (`window` after the start of this one) opens with a line that carries the count.
    pub fn admit(&mut self, now: Instant, window: Duration, burst: u32) -> Option<u64> {
        let mut carried = 0;
        match self.started {
            Some(start) if now.saturating_duration_since(start) < window => {}
            _ => {
                carried = self.held_back;
                *self = Window {
                    started: Some(now),
                    logged: 0,
                    held_back: 0,
                };
            }
        }
        if self.logged < burst {
            self.logged += 1;
            Some(carried)
        } else {
            self.held_back += 1;
            None
        }
    }

    /// (lines let through, lines held back) in the current window.
    #[cfg(any(test, feature = "test-support"))]
    pub fn counts(&self) -> (u32, u64) {
        (self.logged, self.held_back)
    }

    /// When the current window started (`None` before the first line).
    pub fn started(&self) -> Option<Instant> {
        self.started
    }
}

/// At most one log line per window, counting what it swallowed.
pub struct LogGate {
    state: Mutex<Window>,
}

impl LogGate {
    // `pub` since the move into the domain crate (VEZHA-34 D1): clippy asks an exported type for a `Default`; unchanged on purpose
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(Window {
                started: None,
                logged: 0,
                held_back: 0,
            }),
        }
    }

    /// `Some(held_back)` when the caller should log now (`held_back` lines were swallowed since
    /// the previous one), `None` when this one is swallowed.
    pub fn admit(&self, now: Instant, window: Duration) -> Option<u64> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admit(now, window, 1)
    }
}

/// A [`LogGate`] with its own window: one gate per kind of line.
pub struct IntervalGate {
    interval: Duration,
    gate: LogGate,
}

impl IntervalGate {
    pub const fn new(interval: Duration) -> Self {
        Self {
            interval,
            gate: LogGate::new(),
        }
    }

    /// `Some(lines held back since the last one)` when a line may be written now.
    pub fn due(&self, now: Instant) -> Option<u64> {
        self.gate.admit(now, self.interval)
    }
}

/// One window per KEY (a server, an owner): each key gets its own line per interval, so several
/// keys that go wrong at once are each named, and the number of keys remembered is bounded.
///
/// When the map is full the windows that are over are dropped first (a key whose window is over
/// would open a fresh one anyway; only the count it still carried is lost); when every key is
/// still inside its window, a NEW key shares ONE overflow window (one line per interval for all
/// the keys that did not fit) instead of growing the map. The map is created on first use, so a
/// gate has a `const` constructor and can be a `static`.
pub struct KeyedGate<K> {
    interval: Duration,
    max_keys: usize,
    state: Mutex<Option<KeyedWindows<K>>>,
}

struct KeyedWindows<K> {
    windows: std::collections::HashMap<K, Window>,
    overflow: Window,
}

impl<K: std::hash::Hash + Eq> KeyedGate<K> {
    pub const fn new(interval: Duration, max_keys: usize) -> Self {
        Self {
            interval,
            max_keys,
            state: Mutex::new(None),
        }
    }

    /// `Some(lines held back for this key since its last line)` when a line for `key` may be
    /// written now, `None` when it is held back.
    pub fn due(&self, key: K, now: Instant) -> Option<u64> {
        let interval = self.interval;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = guard.get_or_insert_with(|| KeyedWindows {
            windows: std::collections::HashMap::new(),
            overflow: Window::default(),
        });
        if let Some(window) = state.windows.get_mut(&key) {
            return window.admit(now, interval, 1);
        }
        if state.windows.len() >= self.max_keys {
            state.windows.retain(|_, w| {
                w.started
                    .is_some_and(|start| now.saturating_duration_since(start) < interval)
            });
        }
        if state.windows.len() >= self.max_keys {
            return state.overflow.admit(now, interval, 1);
        }
        state
            .windows
            .entry(key)
            .or_default()
            .admit(now, interval, 1)
    }

    /// How many keys are remembered.
    #[cfg(any(test, feature = "test-support"))]
    // see `LogGate::new`: the lint is about an exported type, `len` is test-only
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, |s| s.windows.len())
    }
}

/// [`LogGate`] without a lock: the time is a number of milliseconds on a clock the caller
/// chooses, `0` means "no line yet" (a clock that can read 0 adds 1), and the slot of the next
/// line is CLAIMED with a `compare_exchange`, so of two threads that find the window over only
/// one logs and the other counts.
pub struct AtomicGate {
    last_ms: AtomicU64,
    held_back: AtomicU64,
}

impl AtomicGate {
    // `pub` since the move into the domain crate (VEZHA-34 D1): clippy asks an exported type for a `Default`; unchanged on purpose
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            last_ms: AtomicU64::new(0),
            held_back: AtomicU64::new(0),
        }
    }

    /// [`Self::admit_from`] with the time of the last line read now.
    pub fn admit(&self, now_ms: u64, window_ms: u64) -> Option<u64> {
        self.admit_from(self.last_ms(), now_ms, window_ms)
    }

    /// The decision, given the time of the last line as the caller READ it (`last_ms`): a caller
    /// whose `last_ms` was replaced by a concurrent line before it could claim the slot loses
    /// the claim and only counts. Split out so a test can hand it the stale value a racing
    /// thread would have held.
    pub fn admit_from(&self, last_ms: u64, now_ms: u64, window_ms: u64) -> Option<u64> {
        if last_ms != 0 && now_ms.saturating_sub(last_ms) < window_ms {
            self.held_back.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if self
            .last_ms
            .compare_exchange(last_ms, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            self.held_back.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(self.held_back.swap(0, Ordering::Relaxed))
    }

    /// Time of the last line let through (0: none yet).
    pub fn last_ms(&self) -> u64 {
        self.last_ms.load(Ordering::Relaxed)
    }

    /// Lines held back since the last one let through.
    #[cfg(any(test, feature = "test-support"))]
    pub fn held_back(&self) -> u64 {
        self.held_back.load(Ordering::Relaxed)
    }
}
