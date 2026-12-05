//! The machine under the VNC manager (VEZHA-26 R4a).
//!
//! `VncManager` reaches the machine in exactly two ways: it starts the legacy screen capture of a
//! session, and its RDP bridge asks for a guard on the host's Remote Desktop setting. Both go
//! through a trait held in a [`VncPlatform`] that the manager is BUILT with (the bridge itself is
//! a third seam, [`Bridge`]: a test plays a bridge that connects and then ends, which would need
//! an RDP server that no unit test has; VEZHA-26 E-VIEW-2):
//!
//! * the agent builds it with [`VncPlatform::production`] (`VncManager::new`, called from
//!   `adapters::commands::build`, the one composition point of the stream);
//! * a test builds it with the doubles of `vnc::testing` (`VncManager::for_test` and friends), so
//!   it drives the real manager (registry, reaper, heartbeat, the whole `rdp_login` path) against
//!   a recording capture and a fake host, and no production function carries a test-only branch.
//!
//! Before this seam two guards in production files kept a unit test on Windows away from the real
//! registry and the real GDI grabber (VEZHA-26 native verification); the seam replaces them.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::capture;
#[cfg(any(windows, test))]
use super::heartbeat::BridgeStamp;
use super::rdp_host::{HostGuard, HostProvider};
use crate::grpc::proto::{agent_to_server, AgentToServer, VncAction, VncData};

/// Starts the legacy screen-capture loop of a session.
pub(crate) trait Capture: Send + Sync {
    /// Whether this machine has a screen the agent can capture: what [`Capture::start`] answers,
    /// asked without starting anything, so that the session's capability hello (hello.rs, VEZHA-26
    /// E-VIEW) and the capture agree by construction. A double that does not care says yes.
    fn available(&self) -> bool {
        true
    }

    /// Start capturing for `sid`; the loop ends when `cancel` fires. Must not block. Returns true
    /// when a capture loop was started, false when this machine has no screen to capture (a
    /// Windows service in session 0): such a session can only be used through the RDP bridge, and
    /// the manager keeps it alive with the heartbeat (heartbeat.rs, VEZHA-26 R4a-2 F4); a session
    /// with a capture loop is NOT given one, so the viewer's stall watchdog can see a dead loop.
    #[must_use]
    fn start(
        &self,
        sid: String,
        tx: mpsc::Sender<AgentToServer>,
        quality: u8,
        fps: u32,
        cancel: CancellationToken,
    ) -> bool;
}

/// The agent's capture: the screen of the machine, through `capture.rs`.
pub(crate) struct LiveCapture;

impl Capture for LiveCapture {
    /// As a Windows service (session 0) there is no desktop to scrape; the viewer is expected to
    /// open an RDP bridge session with its login. Everywhere else the agent runs in a session
    /// that has a screen (or fails to grab it, which the session reports itself).
    fn available(&self) -> bool {
        #[cfg(windows)]
        {
            !crate::service::AS_SERVICE.load(std::sync::atomic::Ordering::Relaxed)
        }
        #[cfg(not(windows))]
        {
            true
        }
    }

    fn start(
        &self,
        sid: String,
        tx: mpsc::Sender<AgentToServer>,
        quality: u8,
        fps: u32,
        cancel: CancellationToken,
    ) -> bool {
        // no desktop (a service): don't start a capture loop that can only fail
        if !self.available() {
            return false;
        }

        tokio::spawn(async move {
            if let Err(e) = capture::capture_loop(&sid, tx.clone(), quality, fps, cancel).await {
                // A failed capture does NOT end the session (VEZHA-222 QA, decided):
                // on Windows the viewer can still open an RDP bridge over the same
                // session after the legacy capture failed, so ending it here would
                // break that login. The entry and its wake-lock stay until the
                // viewer's stop or the idle reaper (30 min), whichever is first.
                tracing::error!("VNC capture loop error for {}: {}", sid, e);
                let _ = tx
                    .send(AgentToServer {
                        payload: Some(agent_to_server::Payload::VncData(VncData {
                            session_id: sid,
                            data: format!("Capture error: {}", e).into_bytes(),
                            action: VncAction::Error.into(),
                        })),
                    })
                    .await;
            }
        });
        true
    }
}

/// The host provider of a platform that has no RDP bridge (everything but Windows): it always
/// says so. Nothing reaches it off Windows (the login path is not compiled there); it is the
/// value the field holds.
#[cfg(not(windows))]
pub(crate) struct NoRdpHost;

#[cfg(not(windows))]
impl HostProvider for NoRdpHost {
    fn acquire(&self) -> Pin<Box<dyn Future<Output = Result<HostGuard, String>> + Send>> {
        Box::pin(async { Err("The Remote Desktop bridge is only available on Windows".to_owned()) })
    }
}

/// Everything one RDP bridge needs to run: what `rdp::run` takes.
#[cfg(any(windows, test))]
pub(crate) struct BridgeJob {
    pub sid: String,
    pub tx: mpsc::Sender<AgentToServer>,
    pub login: super::rdp::Login,
    pub quality: u8,
    pub fps: u32,
    pub cancel: CancellationToken,
    pub input_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pub host: Arc<dyn HostProvider>,
    pub progress: Arc<BridgeStamp>,
}

/// Runs one RDP bridge to its end (the session was cancelled, the login failed, or the connection
/// dropped); reports to the viewer itself and never returns an error. The agent's bridge is
/// [`RdpBridge`]; a test plays a scripted one (`vnc::testing`). What the manager does when a
/// bridge ENDS (it brings the desktop stream back, VEZHA-26 E-VIEW-2) is the same for a login that
/// never connected and for a session that connected and then ended.
#[cfg(any(windows, test))]
pub(crate) trait Bridge: Send + Sync {
    /// The future is not `Send` (ironrdp's is not): the manager runs it on a thread of its own.
    fn run(&self, job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>>;
}

/// The agent's bridge: `rdp::run`, the loopback RDP client.
#[cfg(any(windows, test))]
pub(crate) struct RdpBridge;

#[cfg(any(windows, test))]
impl Bridge for RdpBridge {
    fn run(&self, job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(super::rdp::run(
            job.sid,
            job.tx,
            job.login,
            job.quality,
            job.fps,
            job.cancel,
            job.input_rx,
            job.host,
            job.progress,
        ))
    }
}

/// What the VNC manager of one agent stream runs on.
#[derive(Clone)]
pub(crate) struct VncPlatform {
    pub(super) capture: Arc<dyn Capture>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(super) host: Arc<dyn HostProvider>,
    /// The RDP bridge a login starts (see [`Bridge`]); [`RdpBridge`] in the agent.
    #[cfg(any(windows, test))]
    pub(super) bridge: Arc<dyn Bridge>,
    /// Whether a `rdp_login` is understood by this build (the bridge is compiled in): what the
    /// capability hello says (hello.rs). The bridge is part of a Windows build and of nothing
    /// else, so [`VncPlatform::new`] takes it from the target; a test platform that drives the
    /// login path on any OS says so with [`VncPlatform::with_rdp_bridge`].
    rdp_bridge: bool,
}

impl VncPlatform {
    pub(crate) fn new(capture: Arc<dyn Capture>, host: Arc<dyn HostProvider>) -> Self {
        Self {
            capture,
            host,
            #[cfg(any(windows, test))]
            bridge: Arc::new(RdpBridge),
            rdp_bridge: cfg!(windows),
        }
    }

    /// The same platform with another bridge (a test's scripted one).
    #[cfg(test)]
    pub(crate) fn with_bridge(mut self, bridge: Arc<dyn Bridge>) -> Self {
        self.bridge = bridge;
        self
    }

    /// The same platform, saying whether it has the bridge (see the field).
    #[cfg(test)]
    pub(crate) fn with_rdp_bridge(mut self, rdp_bridge: bool) -> Self {
        self.rdp_bridge = rdp_bridge;
        self
    }

    /// What a session on this platform can show, as the viewer's probe is answered.
    pub(super) fn capabilities(&self) -> super::hello::Capabilities {
        super::hello::Capabilities {
            capture: self.capture.available(),
            rdp_bridge: self.rdp_bridge,
        }
    }

    /// The platform of the running agent: the live screen capture and, on Windows, the real
    /// registry and service manager. Reaches the machine, so only the composition point of the
    /// stream calls it; tests build a platform from `vnc::testing`.
    pub(crate) fn production() -> Self {
        #[cfg(windows)]
        let host: Arc<dyn HostProvider> = Arc::new(super::rdp_host::LocalHostProvider::real());
        #[cfg(not(windows))]
        let host: Arc<dyn HostProvider> = Arc::new(NoRdpHost);
        Self::new(Arc::new(LiveCapture), host)
    }
}
