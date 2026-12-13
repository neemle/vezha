//! The doubles of the platform seam (VEZHA-26 R4a): what a test builds a `VncManager` on instead
//! of the real machine. Nothing here touches the registry, a service, a socket or the screen.
//!
//! The only way to the real machine is `VncPlatform::production()`, which `VncManager::new`
//! calls; the constructors below never do, so a manager made with them cannot reach the host
//! (the tests of `platform_tests` assert what it does reach).

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::platform::Capture;
use super::rdp_host::{HostGuard, HostProvider};
use super::*;

/// One start of the legacy capture, as the double saw it.
pub(crate) struct CaptureStart {
    pub sid: String,
    pub quality: u8,
    pub fps: u32,
    pub cancel: CancellationToken,
}

/// A capture that starts nothing and records every start. It answers like the live capture does
/// on a machine WITH a screen (a loop was started) unless it is built as a service-like one.
pub(crate) struct RecordingCapture {
    starts: Mutex<Vec<CaptureStart>>,
    /// what `start` answers: true = "a capture loop was started"
    answers: bool,
}

impl RecordingCapture {
    /// A machine with a screen: every start answers that a loop was started.
    pub(crate) fn with_screen() -> Self {
        Self {
            starts: Mutex::new(Vec::new()),
            answers: true,
        }
    }

    /// A machine with NO screen (the agent as a Windows service): every start answers that no
    /// loop was started, so the session is an RDP-bridge session from the beginning.
    pub(crate) fn without_screen() -> Self {
        Self {
            answers: false,
            ..Self::with_screen()
        }
    }

    pub(crate) fn starts(&self) -> usize {
        self.starts.lock().unwrap().len()
    }

    /// (session id, quality, fps) of every start, in order.
    pub(crate) fn started(&self) -> Vec<(String, u8, u32)> {
        self.starts
            .lock()
            .unwrap()
            .iter()
            .map(|s| (s.sid.clone(), s.quality, s.fps))
            .collect()
    }

    /// How many capture loops RUN now: started on a machine with a screen and not cancelled
    /// (VEZHA-26 E-VIEW-2).
    pub(crate) fn running(&self) -> usize {
        self.starts
            .lock()
            .unwrap()
            .iter()
            .filter(|s| self.answers && !s.cancel.is_cancelled())
            .count()
    }

    /// The token handed to the capture of the `n`th start.
    pub(crate) fn token(&self, n: usize) -> CancellationToken {
        self.starts.lock().unwrap()[n].cancel.clone()
    }
}

impl Capture for RecordingCapture {
    fn available(&self) -> bool {
        self.answers
    }

    fn start(
        &self,
        sid: String,
        _tx: mpsc::Sender<AgentToServer>,
        quality: u8,
        fps: u32,
        cancel: CancellationToken,
    ) -> bool {
        self.starts.lock().unwrap().push(CaptureStart {
            sid,
            quality,
            fps,
            cancel,
        });
        self.answers
    }
}

/// A host provider that refuses every guard with `message` and counts how often it was asked.
pub(crate) struct RefusingHost {
    message: String,
    asked: AtomicUsize,
}

impl RefusingHost {
    pub(crate) fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl HostProvider for RefusingHost {
    fn acquire(&self) -> Pin<Box<dyn Future<Output = Result<HostGuard, String>> + Send>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let message = self.message.clone();
        Box::pin(async move { Err(message) })
    }
}

/// The doubles a test platform was built from.
pub(crate) struct Doubles {
    pub capture: Arc<RecordingCapture>,
    pub host: Arc<RefusingHost>,
}

/// The text the refusing host answers with.
pub(crate) const FAKE_HOST_REFUSAL: &str = "the host of this test is a fake";

/// A platform of doubles: a recording capture (of a machine with a screen) and a host that
/// refuses.
pub(crate) fn platform() -> (VncPlatform, Doubles) {
    platform_of(RecordingCapture::with_screen())
}

/// [`platform`] of a machine with no screen: the agent as a Windows service.
pub(crate) fn service_platform() -> (VncPlatform, Doubles) {
    platform_of(RecordingCapture::without_screen())
}

fn platform_of(capture: RecordingCapture) -> (VncPlatform, Doubles) {
    let capture = Arc::new(capture);
    let host = Arc::new(RefusingHost {
        message: FAKE_HOST_REFUSAL.to_owned(),
        asked: AtomicUsize::new(0),
    });
    (
        VncPlatform::new(capture.clone(), host.clone()),
        Doubles { capture, host },
    )
}

impl VncManager {
    /// A manager on doubles, with NO heartbeat (the reaper tests count the messages of a session).
    pub(crate) fn for_test(tx: mpsc::Sender<AgentToServer>) -> Self {
        Self::for_test_with(tx, IdlePolicy::default(), platform().0)
    }

    /// The same manager with other bounds for the input queue of its bridges (E-STALL-2): a test
    /// of the session that floods input and needs every message delivered as sent.
    pub(crate) fn with_input_limits(mut self, limits: input_queue::Limits) -> Self {
        self.input_limits = limits;
        self
    }

    /// A manager on `platform` and `policy`, with no heartbeat.
    pub(crate) fn for_test_with(
        tx: mpsc::Sender<AgentToServer>,
        policy: IdlePolicy,
        platform: VncPlatform,
    ) -> Self {
        let mut mgr = Self::with_platform(tx, policy, platform);
        mgr.heartbeat_every = None;
        mgr
    }
}

// ----- VEZHA-26 E-VIEW-2: a bridge the test scripts ---------------------------------------------

use super::platform::{Bridge, BridgeJob};
use std::sync::atomic::AtomicBool;

/// How a scripted bridge ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BridgeScript {
    /// The login fails at once: `rdp_connecting`, then an `rdp_error`. The bridge never connects
    /// (a wrong password, a host that refuses, a connect that times out).
    NeverConnects,
    /// `rdp_connecting`, `rdp_connected`, then it holds the session until the test calls
    /// [`ScriptedBridge::end`] (the server closing the connection), which says `rdp_error` and
    /// ends it.
    ConnectsThenEnds,
}

/// A bridge that plays a [`BridgeScript`] and says what it did. It sends the same statuses as
/// `rdp.rs` (`[0x03] + JSON`), so the frames a test reads are the ones a viewer would.
pub(crate) struct ScriptedBridge {
    script: BridgeScript,
    runs: AtomicUsize,
    connected: AtomicBool,
    end: tokio::sync::Notify,
    ended: AtomicUsize,
}

impl ScriptedBridge {
    pub(crate) fn new(script: BridgeScript) -> Arc<Self> {
        Arc::new(Self {
            script,
            runs: AtomicUsize::new(0),
            connected: AtomicBool::new(false),
            end: tokio::sync::Notify::new(),
            ended: AtomicUsize::new(0),
        })
    }

    /// How many bridges were started.
    pub(crate) fn runs(&self) -> usize {
        self.runs.load(Ordering::SeqCst)
    }

    /// A bridge has said `rdp_connected` and not ended yet.
    pub(crate) fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// How many bridges have ended.
    pub(crate) fn ended(&self) -> usize {
        self.ended.load(Ordering::SeqCst)
    }

    /// The server closes the connection of a connected bridge.
    pub(crate) fn end(&self) {
        self.end.notify_one();
    }
}

fn status_frame(sid: &str, json: serde_json::Value) -> AgentToServer {
    let mut data = vec![0x03];
    data.extend_from_slice(json.to_string().as_bytes());
    AgentToServer {
        payload: Some(agent_to_server::Payload::VncData(VncData {
            session_id: sid.to_owned(),
            data,
            action: VncAction::Frame.into(),
        })),
    }
}

impl Bridge for ScriptedBridge {
    fn run(&self, job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            self.runs.fetch_add(1, Ordering::SeqCst);
            // the input receiver is held to the end of the run, as the real bridge does: a route
            // that reads as closed while the bridge runs would be a different bridge (QA F-QA-11;
            // with `..` alone the future captures only the named fields and the receiver is dropped
            // when `run` returns)
            let BridgeJob {
                sid,
                tx,
                cancel,
                input_rx: _keep_alive,
                ..
            } = job;
            let _ = tx
                .send(status_frame(
                    &sid,
                    serde_json::json!({"type": "rdp_connecting"}),
                ))
                .await;
            match self.script {
                BridgeScript::NeverConnects => {
                    let _ = tx
                        .send(status_frame(
                            &sid,
                            serde_json::json!({"type": "rdp_error", "message": "Login failed: the scripted login"}),
                        ))
                        .await;
                }
                BridgeScript::ConnectsThenEnds => {
                    let _ = tx
                        .send(status_frame(
                            &sid,
                            serde_json::json!({"type": "rdp_connected", "width": 800, "height": 600}),
                        ))
                        .await;
                    self.connected.store(true, Ordering::SeqCst);
                    tokio::select! {
                        _ = cancel.cancelled() => {}
                        _ = self.end.notified() => {
                            let _ = tx
                                .send(status_frame(
                                    &sid,
                                    serde_json::json!({"type": "rdp_error", "message": "Remote Desktop connection closed"}),
                                ))
                                .await;
                        }
                    }
                    self.connected.store(false, Ordering::SeqCst);
                }
            }
            self.ended.fetch_add(1, Ordering::SeqCst);
        })
    }
}

/// A platform whose bridge plays `script`, on a machine with a screen (`with_screen`) or none.
pub(crate) fn scripted_platform(
    script: BridgeScript,
    with_screen: bool,
) -> (VncPlatform, Arc<RecordingCapture>, Arc<ScriptedBridge>) {
    let (platform, doubles) = if with_screen {
        platform()
    } else {
        service_platform()
    };
    let bridge = ScriptedBridge::new(script);
    (
        platform.with_bridge(bridge.clone()).with_rdp_bridge(true),
        doubles.capture,
        bridge,
    )
}
