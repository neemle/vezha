//! The heartbeat of a VNC session (VEZHA-26 R4a, decided in the R4v-2 QA record).
//!
//! The viewer closes a Remote Desktop socket that has delivered nothing for 120 s
//! (`staleThresholdMs`, kept). A desktop that does not change sends no frame (the RDP bridge
//! sends a picture only after a graphics update), and a service-mode agent with nobody logged in
//! has nothing to send at all, so an idle but perfectly healthy session was cut after two
//! minutes and the user had to log in again. Every session therefore gets a heartbeat: an EMPTY
//! frame (`VncAction::Frame`, no bytes) every [`VNC_HEARTBEAT_INTERVAL`]. The backend relays it
//! as a zero-length binary message (like the `Started` frame), the viewer's watchdog counts any
//! message and its decoder ignores an empty one, so nothing is drawn and no tag byte is added to
//! the in-band protocol.
//!
//! Cost when idle: one `AgentToServer` of at most 48 bytes (a UUID session id is most of it) every
//! 15 s, under 4 bytes per second per session before the transport's own framing; the legacy
//! capture's keep-frame it sits beside is a whole JPEG every 5 s. The heartbeat is sent with `try_send`: a full outbound channel skips it (traffic
//! is flowing or the stream is stalled and a heartbeat would not help), it never waits, and it
//! ends when the session is cancelled or the channel is closed.

use std::time::Duration;

use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::time::{interval_at, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::grpc::proto::{agent_to_server, AgentToServer, VncAction, VncData};

/// How often an idle session proves that the pipeline is alive. A quarter of the 120 s of the
/// viewer's watchdog is room for seven lost beats.
pub(crate) const VNC_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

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
pub(crate) fn spawn(
    tx: mpsc::Sender<AgentToServer>,
    sid: String,
    every: Duration,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = interval_at(Instant::now() + every, every);
        // A stalled runtime must not be followed by a burst of catch-up beats.
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = ticker.tick() => {}
            }
            if let Err(TrySendError::Closed(_)) = tx.try_send(empty_frame(&sid)) {
                break;
            }
        }
    })
}
