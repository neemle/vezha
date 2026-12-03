//! The heartbeat of a VNC session (VEZHA-26 R4a, decided in the R4v-2 QA record).
//!
//! The viewer closes a Remote Desktop socket that has delivered nothing for 120 s
//! (`staleThresholdMs`, kept). A desktop that does not change sends no frame (the RDP bridge
//! sends a picture only after a graphics update), and a service-mode agent with nobody logged in
//! has nothing to send at all, so an idle but perfectly healthy session was cut after two
//! minutes and the user had to log in again. An RDP-bridge session therefore gets a heartbeat: an
//! EMPTY frame (`VncAction::Frame`, no bytes) every [`VNC_HEARTBEAT_INTERVAL`]. The backend relays
//! it as a zero-length binary message (like the `Started` frame), the viewer's watchdog counts any
//! message and its decoder ignores an empty one, so nothing is drawn and no tag byte is added to
//! the in-band protocol. It also keeps the NATS tunnel of an idle RDP session open (the browser
//! node drops a tunnel that is silent for about 150 s).
//!
//! # Which sessions (VEZHA-26 R4a-2, F4)
//!
//! Only the sessions that are used through the RDP bridge: one with no capture loop on this machine
//! (a Windows service, from its start) and any other from the moment an `rdp_login` takes it over.
//! A session with a running LEGACY capture loop gets none: its loop already sends a frame every
//! 5 s, and the viewer's stall watchdog (15 s for a non-Windows server) is how a dead or wedged
//! loop is noticed and the session reconnected; a heartbeat from another task would hide that. The
//! viewer's 120 s `staleThresholdMs` of a Windows server is kept.
//!
//! # A wedged RDP bridge goes quiet (VEZHA-26 R4a-3, F4b)
//!
//! The beat comes from a task of the manager, independent of the bridge thread, so a bridge whose
//! task is stuck (a write to a server that stopped reading, a send into a full channel, a
//! reactivation that waits for the server) would still leave the viewer a message every 15 s and
//! the viewer's 120 s cut would never fire. The bridge therefore reports its own progress: its
//! 20 ms tick stamps a [`BridgeStamp`] (and it stamps when it gets past each phase of its start),
//! and the heartbeat of a session whose bridge is running SKIPS its beat when that stamp is older
//! than [`BRIDGE_STALL_AFTER`] (45 s, three beats; the viewer cuts at 120 s). The stamp stops
//! moving exactly when the bridge task is stuck outside its own `select!`, which is the case this
//! covers. What it does NOT detect is a server that stays connected and sends nothing (an idle
//! desktop looks the same): that needs an active probe. The viewer's own "never painted" alert
//! (12 s) covers a bridge that never drew, and the 30 minute idle reaper ends a session whose
//! viewer is gone. Between two bridges (the login form) there is no stamp and the heartbeat goes
//! on.
//!
//! Cost when idle: one `AgentToServer` of at most 48 bytes (a UUID session id is most of it) every
//! 15 s, under 4 bytes per second per session before the transport's own framing; the legacy
//! capture's keep-frame it sits beside is a whole JPEG every 5 s. The heartbeat is sent with `try_send`: a full outbound channel skips it (traffic
//! is flowing or the stream is stalled and a heartbeat would not help), it never waits, and it
//! ends when the session is cancelled or the channel is closed.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::time::{interval_at, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::grpc::proto::{agent_to_server, AgentToServer, VncAction, VncData};

/// How often an idle session proves that the pipeline is alive. A quarter of the 120 s of the
/// viewer's watchdog is room for seven lost beats.
pub(crate) const VNC_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// A running bridge whose stamp is older than this is wedged: its session's heartbeat skips the
/// beat. Three beats of room for a bridge that is merely busy, and well under the 120 s cut of the
/// viewer.
pub(crate) const BRIDGE_STALL_AFTER: Duration = Duration::from_secs(45);

/// The progress stamp of ONE RDP bridge: the bridge writes it, the heartbeat of its session reads
/// it. Milliseconds on a monotonic base (the instant of its creation), in an atomic, so that the
/// bridge thread and the manager's task share it with no lock and no channel. The clock is tokio's
/// (the real one in production, the paused one in a test that `advance`s it).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct BridgeStamp {
    base: Instant,
    last_ms: AtomicU64,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl BridgeStamp {
    /// A stamp that says "progress, now".
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            base: Instant::now(),
            last_ms: AtomicU64::new(0),
        })
    }

    /// The bridge is making progress, now.
    pub(crate) fn stamp(&self) {
        self.stamp_at(Instant::now());
    }

    /// [`BridgeStamp::stamp`] at `now` (the stamp never moves backwards).
    pub(crate) fn stamp_at(&self, now: Instant) {
        let ms = now.saturating_duration_since(self.base).as_millis();
        self.last_ms
            .fetch_max(u64::try_from(ms).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    /// How long ago the last stamp was, at `now`.
    pub(crate) fn age_at(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.base)
            .saturating_sub(Duration::from_millis(self.last_ms.load(Ordering::Relaxed)))
    }
}

/// The stamp of the bridge that is running for one session, if one is: shared by the session's
/// registry entry (which sets it when a bridge starts and clears it when that bridge ends) and its
/// heartbeat (which reads it before every beat).
#[derive(Default)]
pub(crate) struct BridgeSlot(Mutex<Option<Arc<BridgeStamp>>>);

#[cfg_attr(not(windows), allow(dead_code))]
impl BridgeSlot {
    /// A bridge is running with this stamp.
    pub(crate) fn set(&self, stamp: Arc<BridgeStamp>) {
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some(stamp);
        }
    }

    /// No bridge is running.
    pub(crate) fn clear(&self) {
        if let Ok(mut slot) = self.0.lock() {
            *slot = None;
        }
    }

    /// Whether a bridge is running that has shown no progress for more than
    /// [`BRIDGE_STALL_AFTER`] at `now`. No bridge, or a lock that is poisoned, is not wedged.
    pub(crate) fn wedged_at(&self, now: Instant) -> bool {
        match self.0.lock() {
            Ok(slot) => slot
                .as_ref()
                .is_some_and(|stamp| stamp.age_at(now) > BRIDGE_STALL_AFTER),
            Err(_) => false,
        }
    }
}

/// The empty frame of session `sid`.
pub(crate) fn empty_frame(sid: &str) -> AgentToServer {
    AgentToServer {
        payload: Some(agent_to_server::Payload::VncData(VncData {
            session_id: sid.to_owned(),
            data: Vec::new(),
            action: VncAction::Frame.into(),
        })),
    }
}

/// Send the heartbeat of `sid` every `every` (the first one after one period) until `cancel`
/// fires or `tx` is closed. Needs a tokio runtime; the period runs on tokio's clock, so a test
/// that pauses time drives it with `advance`.
///
/// This form, with no bridge to watch, is the one the tests of the earlier slices use; the manager
/// calls [`spawn_watching`].
#[cfg(test)]
pub(crate) fn spawn(
    tx: mpsc::Sender<AgentToServer>,
    sid: String,
    every: Duration,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    spawn_watching(tx, sid, every, cancel, Arc::new(BridgeSlot::default()))
}

/// [`spawn`] for a session whose RDP bridge is watched: before every beat the heartbeat asks
/// `bridge` whether a bridge is running that has stopped making progress, and skips the beat if so
/// (F4b, see the module docs). It starts beating again by itself when the stamp moves, or the
/// bridge ends and its slot is cleared.
pub(crate) fn spawn_watching(
    tx: mpsc::Sender<AgentToServer>,
    sid: String,
    every: Duration,
    cancel: CancellationToken,
    bridge: Arc<BridgeSlot>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = interval_at(Instant::now() + every, every);
        // A stalled runtime must not be followed by a burst of catch-up beats.
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut silenced = false;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = ticker.tick() => {}
            }
            if bridge.wedged_at(Instant::now()) {
                if !std::mem::replace(&mut silenced, true) {
                    tracing::warn!(
                        "VNC session {sid}: the RDP bridge has made no progress for {} s; the heartbeat stops until it does",
                        BRIDGE_STALL_AFTER.as_secs()
                    );
                }
                continue;
            }
            silenced = false;
            if let Err(TrySendError::Closed(_)) = tx.try_send(empty_frame(&sid)) {
                break;
            }
        }
    })
}

// VEZHA-26 R4a-3 QA: the slot and the stamp attacked from inside (a poisoned lock, many writers, random schedules against an oracle).
#[cfg(test)]
#[path = "heartbeat_r4a3qa_tests.rs"]
mod r4a3qa_tests;
