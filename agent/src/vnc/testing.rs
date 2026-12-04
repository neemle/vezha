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
