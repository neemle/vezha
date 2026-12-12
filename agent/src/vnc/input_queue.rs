//! The viewer's input queue of one RDP bridge (VEZHA-26 E-STALL-2).
//!
//! `VncManager::handle_input` pushes every viewer message (mouse, keys, microphone chunks) into this
//! queue and the bridge's session loop takes them out. It replaces the unbounded `tokio` channel the
//! route used before: a bridge parked in a write to a peer that stopped reading (E-STALL, F4c) takes
//! nothing out, and the old channel held everything the viewer sent for as long as the session lived
//! (measured: 76 bytes per mouse move, 109 per key, 1013 per audio chunk; and a count is no bound
//! on memory, because one message can be 4 MiB).
//!
//! What the queue does, and what it never does:
//!
//! * It NEVER drops an event. A key-up that is lost leaves a key held on the remote machine, so a
//!   queue that cannot keep up ENDS THE SESSION (the manager does that, [`Refusal`] says why) and
//!   does not shed load.
//! * **Backstop** ([`BACKLOG_MESSAGES`], [`BACKLOG_BYTES`]): more than 65 536 messages or 8 MiB
//!   waiting is refused with [`Refusal::Backlog`]. Bytes are counted, not only messages.
//! * **Message cap** ([`MESSAGE_LIMIT`]): a single message over 64 KiB is refused with
//!   [`Refusal::TooLarge`] before it is copied (the largest legitimate message is a 961-byte audio
//!   chunk).
//! * **Stall** ([`STALL_LIMIT`]): the queue has something in it and the bridge took nothing out for
//!   30 seconds on tokio's clock ([`InputTx::stalled`]; the manager's watchdog asks). The clock
//!   starts when the bridge first asks for input (a bridge that is still connecting reads nothing,
//!   and its own limits end it) and again at every message it takes.
//! * **Coalescing** ([`COALESCE_DEPTH`]): while the queue is deep, a mouse MOVE that follows a mouse
//!   MOVE replaces it (a pointer position that is held is idempotent: the last one wins). Nothing
//!   else is ever merged: not a key, not a button, not the wheel, not an audio chunk.
//! * A refusal is STICKY: the first refusal (or [`InputTx::end`]) marks the queue ended, and every
//!   later push answers [`Refusal::Closed`], so one cause ends the session once.
//!
//! The types mirror the `tokio::sync::mpsc` unbounded ones the route used (sender, weak sender,
//! receiver), so the change in the rest of the crate is a rename of types.

#![cfg_attr(not(any(windows, test)), allow(dead_code))]

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use tokio::sync::Notify;
use tokio::time::{Duration, Instant};

/// How long a non-empty queue may go without the bridge taking a message before the session is
/// ended. Under the 45 s heartbeat silence and the viewer's 120 s cut.
pub(crate) const STALL_LIMIT: Duration = Duration::from_secs(30);
/// The hard backstop in messages.
pub(crate) const BACKLOG_MESSAGES: usize = 65_536;
/// The hard backstop in bytes of payload waiting.
pub(crate) const BACKLOG_BYTES: usize = 8 * 1024 * 1024;
/// The largest single message accepted.
pub(crate) const MESSAGE_LIMIT: usize = 64 * 1024;
/// From this many waiting messages on, consecutive mouse moves are merged.
pub(crate) const COALESCE_DEPTH: usize = 256;
/// How often the manager's watchdog looks at the clock.
pub(crate) const WATCH_EVERY: Duration = Duration::from_secs(1);

/// The bounds of one queue. Production is [`Limits::production`]; a test of the session loop that
/// needs every message to arrive as it was sent uses [`Limits::exact`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub messages: usize,
    pub bytes: usize,
    pub message: usize,
    /// Merge consecutive mouse moves from this queue depth on; `None` never merges.
    pub coalesce_from: Option<usize>,
    pub stall: Duration,
}

impl Limits {
    pub(crate) const fn production() -> Self {
        Self {
            messages: BACKLOG_MESSAGES,
            bytes: BACKLOG_BYTES,
            message: MESSAGE_LIMIT,
            coalesce_from: Some(COALESCE_DEPTH),
            stall: STALL_LIMIT,
        }
    }

    /// A queue that only delivers: nothing is merged (every message arrives as it was sent) and no
    /// stall is declared (the stall is a clock, and a test of the session loop that spends real
    /// time must not be ended by it under load). The backstop and the message cap stay.
    #[cfg(test)]
    pub(crate) const fn exact() -> Self {
        Self {
            coalesce_from: None,
            stall: Duration::MAX,
            ..Self::production()
        }
    }
}

/// Why a push was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// More than the backstop is waiting (messages or bytes).
    Backlog,
    /// One message over [`Limits::message`].
    TooLarge,
    /// The bridge is gone, or the queue already ended for a cause that was reported once.
    Closed,
}

/// What a successful push did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Accepted {
    Queued,
    /// The message replaced the mouse move that was last in the queue.
    Coalesced,
}

/// What the watchdog learns about a queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Watch {
    /// The queue or the bridge is gone, or the queue already ended: nothing to watch.
    Gone,
    Healthy,
    Stalled,
}

struct Item {
    data: Vec<u8>,
    /// Known only for a message pushed while the queue was deep (the only time it matters).
    mouse_move: bool,
}

struct State {
    items: VecDeque<Item>,
    bytes: usize,
    /// When the oldest wait of the queue began: the first push into an empty queue, or the last
    /// take that left something behind. `None` while the queue is empty or nobody asked yet.
    waiting_since: Option<Instant>,
    /// The bridge has asked for input at least once.
    serving: bool,
    /// Live [`InputTx`] handles; the receiver sees the end of the stream when it reaches 0.
    senders: usize,
    /// The receiver is gone.
    receiver_gone: bool,
    /// A refusal or the watchdog ended the queue.
    ended: bool,
}

struct Shared {
    state: Mutex<State>,
    wake: Notify,
    limits: Limits,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A queue with the production bounds (the manager builds its queues with [`channel_with`] from its
/// own limits; the tests use this).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn channel() -> (InputTx, InputRx) {
    channel_with(Limits::production())
}

pub(crate) fn channel_with(limits: Limits) -> (InputTx, InputRx) {
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            items: VecDeque::new(),
            bytes: 0,
            waiting_since: None,
            serving: false,
            senders: 1,
            receiver_gone: false,
            ended: false,
        }),
        wake: Notify::new(),
        limits,
    });
    (InputTx(shared.clone()), InputRx(shared))
}

/// Whether the queue holds input the bridge has not taken for `stall` at `now` (the one definition
/// of a stall: [`WeakInputTx::watch`] reports it, [`WeakInputTx::end_if_stalled`] acts on it).
fn is_stalled(st: &State, stall: Duration, now: Instant) -> bool {
    st.waiting_since
        .is_some_and(|since| now.saturating_duration_since(since) >= stall)
}

/// Whether `data` is a viewer mouse move (`{"type":"mousemove",...}`).
fn is_mouse_move(data: &[u8]) -> bool {
    // a JSON object starts with `{` (after any whitespace): an audio chunk or other binary is not parsed
    if data.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(data)
        .ok()
        .is_some_and(|v| v.get("type").and_then(|t| t.as_str()) == Some("mousemove"))
}

/// The sending half, held by the session entry of the manager.
pub(crate) struct InputTx(Arc<Shared>);

impl InputTx {
    /// Queue a message (see the module text for what can happen to it).
    pub(crate) fn push(&self, data: &[u8]) -> Result<Accepted, Refusal> {
        self.enqueue(Cow::Borrowed(data))
    }

    /// [`InputTx::push`] of an owned message.
    #[cfg(test)]
    pub(crate) fn send(&self, data: Vec<u8>) -> Result<Accepted, Refusal> {
        self.enqueue(Cow::Owned(data))
    }

    fn enqueue(&self, data: Cow<'_, [u8]>) -> Result<Accepted, Refusal> {
        let limits = self.0.limits;
        // Classified BEFORE the lock is taken (VEZHA-26 E-VIEW-5, E-STALL-2 QA F4): the parse is
        // JSON of up to the message limit, and the bridge takes messages out under the same lock.
        // Only what could be coalesced is looked at (a message over the cap is refused below, not
        // parsed), and only the queue's depth decides under the lock whether the answer is used.
        let looks_like_a_move =
            limits.coalesce_from.is_some() && data.len() <= limits.message && is_mouse_move(&data);
        let mut st = self.0.lock();
        if st.receiver_gone || st.ended {
            return Err(Refusal::Closed);
        }
        if data.len() > limits.message {
            st.ended = true;
            return Err(Refusal::TooLarge);
        }
        let deep = limits
            .coalesce_from
            .is_some_and(|from| st.items.len() >= from);
        let mouse_move = deep && looks_like_a_move;
        if mouse_move && st.items.back().is_some_and(|last| last.mouse_move) {
            let last_len = st.items.back().map_or(0, |last| last.data.len());
            if st.bytes - last_len + data.len() > limits.bytes {
                st.ended = true;
                return Err(Refusal::Backlog);
            }
            st.bytes = st.bytes - last_len + data.len();
            if let Some(last) = st.items.back_mut() {
                last.data = data.into_owned();
            }
            return Ok(Accepted::Coalesced);
        }
        if st.items.len() >= limits.messages || st.bytes + data.len() > limits.bytes {
            st.ended = true;
            return Err(Refusal::Backlog);
        }
        if st.items.is_empty() && st.serving {
            st.waiting_since = Some(Instant::now());
        }
        st.bytes += data.len();
        st.items.push_back(Item {
            data: data.into_owned(),
            mouse_move,
        });
        drop(st);
        self.0.wake.notify_one();
        Ok(Accepted::Queued)
    }

    /// Whether the bridge's end of the queue is gone (its [`InputRx`] was dropped: the bridge
    /// thread is over): a closed route is no route (VEZHA-26 E-VIEW-3, QA F-QA-6), the viewer's
    /// next login starts a new bridge. Same meaning as `is_closed` of tokio's unbounded sender,
    /// which this queue replaced. A queue that was only ENDED (a refusal, a stall) is not closed:
    /// its session is being torn down by [`super::end_for_input`], and a push says [`Refusal::Closed`].
    pub(crate) fn is_closed(&self) -> bool {
        self.0.lock().receiver_gone
    }

    /// A handle that does not keep the queue open.
    pub(crate) fn downgrade(&self) -> WeakInputTx {
        WeakInputTx(Arc::downgrade(&self.0))
    }

    /// Whether both handles are the sender of the same queue.
    pub(crate) fn same_channel(&self, other: &InputTx) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Messages waiting.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.lock().items.len()
    }

    /// Bytes of payload waiting.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.0.lock().bytes
    }
}

impl Clone for InputTx {
    fn clone(&self) -> Self {
        self.0.lock().senders += 1;
        Self(self.0.clone())
    }
}

impl Drop for InputTx {
    fn drop(&mut self) {
        let last = {
            let mut st = self.0.lock();
            st.senders -= 1;
            st.senders == 0
        };
        if last {
            self.0.wake.notify_one();
        }
    }
}

/// A sender handle that does not keep the queue open, for the bridge that identifies itself with
/// it and for the watchdog.
#[derive(Clone)]
pub(crate) struct WeakInputTx(Weak<Shared>);

impl WeakInputTx {
    /// The sender, while the queue still has one.
    pub(crate) fn upgrade(&self) -> Option<InputTx> {
        let shared = self.0.upgrade()?;
        {
            let mut st = shared.lock();
            if st.senders == 0 {
                return None;
            }
            st.senders += 1;
        }
        Some(InputTx(shared))
    }

    /// Whether `tx` is the sender of the queue this handle points to.
    pub(crate) fn points_to(&self, tx: &InputTx) -> bool {
        self.0.ptr_eq(&Arc::downgrade(&tx.0))
    }

    /// What the watchdog should do about the queue at `now`: ask [`Watch`].
    pub(crate) fn watch(&self, now: Instant) -> Watch {
        let Some(shared) = self.0.upgrade() else {
            return Watch::Gone;
        };
        let st = shared.lock();
        if st.receiver_gone || st.ended || st.senders == 0 {
            return Watch::Gone;
        }
        if is_stalled(&st, shared.limits.stall, now) {
            Watch::Stalled
        } else {
            Watch::Healthy
        }
    }

    /// End the queue if it is stalled at `now`, DECIDED AND DONE UNDER ONE LOCK (VEZHA-26 E-VIEW-5,
    /// E-STALL-2 QA F2): the watchdog's [`WeakInputTx::watch`] and the end that follows are two lock
    /// takes, and a bridge that took a message in between (its wait restarted, the queue is healthy)
    /// must not be ended on the stale answer. True for the first caller only, and only while the
    /// stall is there (the cause that ended the queue is reported once, wherever it was found).
    pub(crate) fn end_if_stalled(&self, now: Instant) -> bool {
        let Some(shared) = self.0.upgrade() else {
            return false;
        };
        let mut st = shared.lock();
        if st.receiver_gone || st.ended || !is_stalled(&st, shared.limits.stall, now) {
            return false;
        }
        st.ended = true;
        true
    }

    /// Mark the queue ended whatever its clock says. True for the first caller only. The watchdog
    /// does NOT use this (it decides with [`WeakInputTx::end_if_stalled`]); it is the plain "this
    /// queue ends now" the unit tests of the ending-once rule use.
    #[cfg(test)]
    pub(crate) fn end(&self) -> bool {
        let Some(shared) = self.0.upgrade() else {
            return false;
        };
        let mut st = shared.lock();
        if st.receiver_gone || st.ended {
            return false;
        }
        st.ended = true;
        true
    }
}

/// The receiving half, held by the bridge. Dropping it ends the queue and frees what is waiting.
pub(crate) struct InputRx(Arc<Shared>);

impl InputRx {
    /// The next message, or `None` once every sender is gone and the queue is empty. Cancel safe.
    pub(crate) async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.take() {
                Take::Message(data) => return Some(data),
                Take::Closed => return None,
                Take::Empty => self.0.wake.notified().await,
            }
        }
    }

    /// The next message if there is one now.
    #[cfg(test)]
    pub(crate) fn try_recv(&mut self) -> Result<Vec<u8>, TryRecvError> {
        match self.take() {
            Take::Message(data) => Ok(data),
            Take::Empty => Err(TryRecvError::Empty),
            Take::Closed => Err(TryRecvError::Disconnected),
        }
    }

    fn take(&self) -> Take {
        let mut st = self.0.lock();
        let now = Instant::now();
        if !st.serving {
            // the bridge is reading now: a queue that filled while it connected starts its wait here
            st.serving = true;
            if !st.items.is_empty() {
                st.waiting_since = Some(now);
            }
        }
        match st.items.pop_front() {
            Some(item) => {
                st.bytes -= item.data.len();
                st.waiting_since = if st.items.is_empty() { None } else { Some(now) };
                Take::Message(item.data)
            }
            None if st.senders == 0 => Take::Closed,
            None => Take::Empty,
        }
    }

    /// Messages waiting.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.lock().items.len()
    }
}

/// Why [`InputRx::try_recv`] returned nothing.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TryRecvError {
    Empty,
    Disconnected,
}

enum Take {
    Message(Vec<u8>),
    Empty,
    Closed,
}

impl Drop for InputRx {
    fn drop(&mut self) {
        let mut st = self.0.lock();
        st.receiver_gone = true;
        st.items.clear();
        st.bytes = 0;
        st.waiting_since = None;
    }
}

#[cfg(test)]
#[path = "input_queue_tests.rs"]
mod tests;
