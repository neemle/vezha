mod capture;
// Desktop-following + resolution helpers for the Windows grabber. The
// resolution half is used by the console-mode work that follows.
#[cfg(windows)]
#[allow(dead_code)]
mod win_desktop;
// Loopback RDP bridge: a real RDP session (own virtual display, resize,
// audio) instead of screen-scraping the console. See rdp.rs. Nothing in the
// two modules is a Windows API except `rdp_host::RealSystem` (cfg(windows)
// inside), so the tests compile and run them on every platform (VEZHA-26 R1);
// release builds off Windows do not contain the bridge (`rdp`). `rdp_host`
// (the setting's guard, its provider seam and the restore marker) is portable
// and compiled everywhere; off Windows nothing uses it.
#[cfg(any(windows, test))]
mod rdp;
mod rdp_host;
// The seam to the machine (capture, host) the manager is built with, the
// heartbeat of a session and the wiped password of a login (VEZHA-26 R4a).
mod heartbeat;
// The capability hello a viewer asks for (VEZHA-26 E-VIEW): what the session shows, said by the agent.
mod hello;
// The bounded queue of a bridge's input: stall, backlog and message limits (VEZHA-26 E-STALL-2).
mod input_queue;
mod platform;
mod secret;
#[cfg(feature = "enigo")]
mod input;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};
// tokio's Instant is std's in production; the tests pause and advance it
// (`start_paused`), so the 30-minute bound is exercised without real waiting.
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::grpc::proto::{agent_to_server, AgentToServer, VncData, VncAction};
#[cfg(any(windows, test))]
use crate::thread_heap;

use heartbeat::VNC_HEARTBEAT_INTERVAL;
pub(crate) use platform::VncPlatform;

/// Windows: the start-up half of the RDP setting's restore (rdp_host.rs, "Providers and the
/// restore marker"). Called first thing by `main` (the `run` and
/// `service` arms).
#[cfg(windows)]
pub fn restore_rdp_on_start() {
    rdp_host::restore_on_start();
}

/// Manages VNC remote-desktop sessions tunneled through the agent gRPC stream.
///
/// # macOS screen sharing compliance
///
/// task.md requires "macOS: use OS built-in screen sharing/VNC (enabled only
/// during session)" and "tunneled through the existing agent gRPC connection.
/// Do not expose port 5900 publicly."
///
/// This implementation satisfies both requirements:
///   - Frames are captured via the `scrap` crate (cross-platform, including
///     macOS) and JPEG-encoded in `capture::capture_loop`.
///   - Encoded frames are sent over the existing bidirectional gRPC stream as
///     `VncData` messages — port 5900 is never opened or exposed.
///   - Each session has an explicit lifecycle: `start_session` begins capture
///     and sends a `VncAction::Started` notification; `stop_session` cancels
///     the capture loop and sends `VncAction::Stopped`.
///   - `stop_all` tears down every active session on agent shutdown.
///
/// Because the VNC data travels inside the gRPC tunnel (mTLS-authenticated),
/// no additional network port is required and the OS-level VNC server
/// (port 5900) remains disabled.
/// One row per active VNC session. The `_wake` guard holds a
/// process-wide wake-lock count so the host doesn't sleep while a
/// VNC stream is in flight; it releases on Drop when the session is
/// removed from the map.
struct VncSessionEntry {
    cancel: CancellationToken,
    /// Child of `cancel` that stops only the legacy screen-capture loop,
    /// so a viewer that logs in over RDP can replace it. Read only by the
    /// Windows RDP bridge (and by the tests).
    #[cfg_attr(not(windows), allow(dead_code))]
    capture_cancel: CancellationToken,
    /// Set while an RDP bridge session is running for this viewer; input
    /// bytes are forwarded to it instead of the local injector.
    #[cfg_attr(not(windows), allow(dead_code))]
    rdp_input: Option<input_queue::InputTx>,
    quality: u8,
    fps: u32,
    /// Last time the backend sent anything for this session (the start, or an
    /// `Input` message: key, mouse, wheel, resize, RDP login and RDP bytes).
    /// The idle reaper ends sessions whose last activity is older than the
    /// idle bound (VEZHA-222).
    last_activity: Instant,
    /// Whether the session already has its heartbeat task (heartbeat.rs): set when it is started,
    /// so a session gets one at most.
    heartbeating: bool,
    /// The progress stamp of the RDP bridge that is running for this session, if one is (set by
    /// `start_rdp`, cleared with `rdp_input` when that bridge ends). Shared with the session's
    /// heartbeat, which goes quiet when the stamp of a running bridge is old (F4b).
    bridge: Arc<heartbeat::BridgeSlot>,
    _wake: crate::wake_lock::Guard,
}

/// How long a VNC session may go without ANY inbound message from the backend
/// before the agent considers it orphaned and ends it (VEZHA-222), exactly like
/// terminal / exec sessions (`terminal::IDLE_EVICT_AFTER`).
///
/// Why 30 minutes and not something shorter: the protocol offers the agent no
/// liveness signal other than input. The viewer sends no heartbeat (the SPA
/// disables its empty-frame keepalive for VNC because every binary frame is an
/// input event), the backend does not forward the browser's WebSocket ping/pong
/// to the agent, and frames sent by the agent prove nothing: `tx.send` succeeds
/// for as long as the gRPC stream is up, whether or not a viewer is attached.
/// So a viewer who only watches the screen (an RDP desktop that never changes)
/// looks identical to an orphan, and a short bound would cut off a legitimate
/// session. 30 minutes is far beyond any reconnect window (seconds) while
/// bounding the leak of a capture loop / RDP bridge and the host wake-lock.
pub(crate) const VNC_IDLE_EVICT_AFTER: Duration = Duration::from_secs(30 * 60);
/// How often the reaper looks for idle sessions.
pub(crate) const VNC_IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// The idle bound and sweep period of one manager. Production uses the
/// constants above; tests build their own to run in milliseconds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IdlePolicy {
    pub evict_after: Duration,
    pub sweep_every: Duration,
}

impl Default for IdlePolicy {
    fn default() -> Self {
        Self {
            evict_after: VNC_IDLE_EVICT_AFTER,
            sweep_every: VNC_IDLE_SWEEP_INTERVAL,
        }
    }
}

pub struct VncManager {
    sessions: Arc<RwLock<HashMap<String, VncSessionEntry>>>,
    tx: mpsc::Sender<AgentToServer>,
    /// Cancelled when the manager is dropped, so the reaper task ends with the
    /// gRPC stream it belongs to instead of lingering until its next tick.
    shutdown: CancellationToken,
    /// The machine this manager runs on: the legacy capture and the host guard of the RDP
    /// bridge (see platform.rs). Fixed at construction.
    platform: VncPlatform,
    /// How often every session sends its empty heartbeat frame (heartbeat.rs); `None` = none.
    heartbeat_every: Option<Duration>,
    /// The bounds of the input queue of every RDP bridge this manager starts (VEZHA-26
    /// E-STALL-2): the production ones; a test that needs every message delivered as sent builds
    /// the manager with [`input_queue::Limits::exact`].
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    input_limits: input_queue::Limits,
    /// What the thread of every RDP bridge this manager starts calls as it ends, to give its allocator
    /// heap back (VEZHA-26 E-VIEW-5, `thread_heap`): production passes `release_thread_heap`; a test
    /// that needs to see the call replaces it.
    #[cfg(any(windows, test))]
    heap_done: fn(),
}

impl VncManager {
    /// The manager on `platform`, with the production idle policy and heartbeat. There is no
    /// constructor without a platform: the agent passes `VncPlatform::production()` (one call,
    /// `adapters::commands::build`), a test passes the doubles of `vnc::testing`.
    pub(crate) fn on_platform(tx: mpsc::Sender<AgentToServer>, platform: VncPlatform) -> Self {
        Self::with_platform(tx, IdlePolicy::default(), platform)
    }

    /// `new` on an explicit platform and idle policy. Must be called inside a tokio runtime: it
    /// spawns the single reaper task of this registry.
    pub(crate) fn with_platform(
        tx: mpsc::Sender<AgentToServer>,
        policy: IdlePolicy,
        platform: VncPlatform,
    ) -> Self {
        let mgr = Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            tx,
            shutdown: CancellationToken::new(),
            platform,
            heartbeat_every: Some(VNC_HEARTBEAT_INTERVAL),
            input_limits: input_queue::Limits::production(),
            #[cfg(any(windows, test))]
            heap_done: thread_heap::release_thread_heap,
        };
        mgr.spawn_idle_reaper(policy);
        mgr
    }

    /// One task per registry. It ends when the manager is dropped or when the
    /// outbound channel is closed (the gRPC stream is gone), so it never
    /// outlives a reconnect.
    fn spawn_idle_reaper(&self, policy: IdlePolicy) {
        let sessions = self.sessions.clone();
        let tx = self.tx.clone();
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(policy.sweep_every);
            loop {
                // `biased`: a manager that was dropped never gets one more pass
                // (and so never a `Stopped` after its stream is gone), even when
                // the tick is due in the same wake-up as the shutdown.
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                if tx.is_closed() {
                    break;
                }
                reap_idle(&sessions, &tx, Instant::now(), policy.evict_after).await;
            }
        });
    }

    pub async fn start_session(&self, session_id: &str, quality: u8, fps: u32) {
        let (_, capture_cancel) = self.register_session(session_id, quality, fps).await;
        self.start_registered(session_id, quality, fps, capture_cancel)
            .await;
    }

    /// The rest of [`Self::start_session`], for a session that is registered: say `Started`, then
    /// start its capture loop on `capture_cancel`, unless that token is cancelled already (E-VIEW-4:
    /// a login that came in while `Started` was being sent has stopped the capture loop that was
    /// not started yet, and its bridge may already have handed a NEW loop back; starting this one
    /// then would run two loops, the overlap the strict capture of the resume tests counts). The
    /// same for a session stopped or replaced meanwhile. The check and the start are one step under
    /// the registry lock, which every cancel of a capture token (`start_rdp`) also takes.
    async fn start_registered(
        &self,
        session_id: &str,
        quality: u8,
        fps: u32,
        capture_cancel: CancellationToken,
    ) {
        let tx = self.tx.clone();
        let sid = session_id.to_string();

        // Notify started
        let _ = tx.send(AgentToServer {
            payload: Some(agent_to_server::Payload::VncData(VncData {
                session_id: sid.clone(),
                data: Vec::new(),
                action: VncAction::Started.into(),
            })),
        }).await;
        // Only a session that will be used through the RDP bridge is given the heartbeat
        // (VEZHA-26 R4a-2, F4): one with no capture loop on this machine (a Windows service) from
        // the start, any other when the bridge takes it over (`start_rdp`). A session with a
        // running capture loop gets none, so a dead loop goes quiet and the viewer's 15 s stall
        // watchdog reconnects it, as before R4a.
        let captured = {
            let _registry = self.sessions.read().await;
            if capture_cancel.is_cancelled() {
                return;
            }
            self.run_capture(sid.clone(), quality, fps, capture_cancel)
        };
        if !captured {
            self.begin_heartbeat(&sid).await;
        }
    }

    /// Start the heartbeat of session `sid` unless it already has one (a service-mode session that
    /// then logs in over RDP must not get a second). Tied to the SESSION token (read from the
    /// registry entry, so it is the token of the session that is registered NOW), not to the
    /// capture's: the bridge cancels the capture token when it takes over, and the heartbeat goes
    /// on while the viewer sits at the login form between two bridges. No heartbeat when the
    /// manager has none (`heartbeat_every` is None: the tests that count the messages of a session).
    async fn begin_heartbeat(&self, sid: &str) {
        let Some(every) = self.heartbeat_every else {
            return;
        };
        let (session_cancel, bridge) = {
            let mut sessions = self.sessions.write().await;
            let Some(entry) = sessions.get_mut(sid) else {
                return;
            };
            if std::mem::replace(&mut entry.heartbeating, true) {
                return;
            }
            (entry.cancel.clone(), entry.bridge.clone())
        };
        // fire and forget: it ends with the session's token or the channel
        drop(heartbeat::spawn_watching(
            self.tx.clone(),
            sid.to_owned(),
            every,
            session_cancel,
            bridge,
        ));
    }

    /// Put a new session in the registry (replacing and tearing down a running
    /// one with the same id) and return the token of the session and the token that
    /// stops its capture loop (a child of the first).
    /// Starts nothing: the tests build sessions with it that have no capture.
    async fn register_session(
        &self,
        session_id: &str,
        quality: u8,
        fps: u32,
    ) -> (CancellationToken, CancellationToken) {
        let cancel = CancellationToken::new();
        let capture_cancel = cancel.child_token();
        let mut sessions = self.sessions.write().await;
        let replaced = sessions.insert(
            session_id.to_string(),
            VncSessionEntry {
                cancel: cancel.clone(),
                capture_cancel: capture_cancel.clone(),
                rdp_input: None,
                quality,
                fps,
                last_activity: Instant::now(),
                heartbeating: false,
                bridge: Arc::new(heartbeat::BridgeSlot::default()),
                _wake: crate::wake_lock::Guard::new(),
            },
        );
        // A start for an id that is already registered replaces the session (the
        // terminals do the same: the old PTY is dropped and killed). The old one
        // MUST be torn down: its capture loop and RDP bridge hang off its token,
        // which nothing else holds, so dropping the entry alone would orphan them
        // for good (VEZHA-222 QA). No `Stopped` for it: the id lives on in the
        // new session and the backend would take that for the new one ending.
        //
        // The token is cancelled BEFORE the registry lock is released (VEZHA-26 E-VIEW-5, E4-2):
        // `start_registered` decides under that lock whether its capture token is still alive, and a
        // session that is out of the registry (replaced here) with a token that is not cancelled
        // yet is a window in which a start of the OLD session starts a loop next to the new one's.
        if let Some(old) = replaced {
            tracing::warn!(
                "VNC session {} started again: replacing the running one",
                session_id
            );
            teardown(old);
        }
        drop(sessions);
        (cancel, capture_cancel)
    }

    /// Start the legacy screen-capture loop of a registered session, on this
    /// manager's platform (the live grabber in the agent; a recording double in
    /// the tests, so a test never reads the screen or starts the GDI grabber).
    /// True when a capture loop was started (see [`platform::Capture::start`]).
    fn run_capture(
        &self,
        sid: String,
        quality: u8,
        fps: u32,
        capture_cancel: CancellationToken,
    ) -> bool {
        self.platform
            .capture
            .start(sid, self.tx.clone(), quality, fps, capture_cancel)
    }

    /// Windows: start the loopback RDP bridge for this viewer after it sent
    /// an `rdp_login`. Replaces the legacy capture loop for the session.
    ///
    /// `raw` is the message `login` was parsed from. `handle_input` looked for a running bridge
    /// under a READ lock and found none; another login of the same session can have started one
    /// before this call got the WRITE lock below (VEZHA-26 E-VIEW-3, QA F-QA-2). The route is
    /// looked at AGAIN under the write lock, and a login that finds a bridge is routed to it like
    /// any message that comes while one runs (the live bridge handles one login).
    #[cfg(any(windows, test))]
    async fn start_rdp(&self, session_id: &str, login: rdp::Login, raw: &[u8]) {
        let (rdp_tx, rdp_rx) = input_queue::channel_with(self.input_limits);
        // Identifies THIS bridge when it ends (see `clear_rdp_input`); weak, so it
        // does not keep the input channel open.
        let bridge = rdp_tx.downgrade();
        // The bridge's progress stamp (F4b): the heartbeat of the session reads it, the bridge
        // writes it. Created and published in the same step as the input route, so a bridge that
        // never gets to run is a stamp that goes old.
        let progress = heartbeat::BridgeStamp::new();
        let (cancel, quality, fps) = {
            let mut sessions = self.sessions.write().await;
            let Some(entry) = sessions.get_mut(session_id) else { return };
            // a closed route is no route (QA F-QA-6): its bridge thread is over and only its end
            // is not handled yet, so the login replaces it, and `bridge_ended` of the dead bridge
            // then finds a route that is not its own and does nothing
            if let Some(running) = entry.rdp_input.as_ref().filter(|tx| !tx.is_closed()) {
                self.deliver_to_bridge(session_id, running, raw);
                return;
            }
            entry.capture_cancel.cancel();
            entry.rdp_input = Some(rdp_tx);
            entry.bridge.set(progress.clone());
            (entry.cancel.child_token(), entry.quality, entry.fps)
        };
        // E-STALL-2: ends the session when the bridge stops taking the viewer's input for the
        // stall limit (a bridge parked in a write to a peer that stopped reading). Ends with the
        // bridge's token, or when the bridge's queue is gone.
        tokio::spawn(watch_input_stall(
            self.sessions.clone(),
            self.tx.clone(),
            session_id.to_string(),
            bridge.clone(),
            cancel.clone(),
        ));
        // From now on this session is an RDP-bridge session: a desktop that does not change sends
        // no frame, so the heartbeat keeps the viewer's 120 s watchdog and the NATS tunnel alive
        // (a no-op when the session already has one). It stays after the bridge ends, also when
        // the capture loop comes back (below): the viewer's own watchdog for a stream that went
        // silent while the agent said `capture: legacy` is what notices a loop that died.
        self.begin_heartbeat(session_id).await;

        let tx = self.tx.clone();
        let sid = session_id.to_string();
        let host = self.platform.host.clone();
        let bridge_run = self.platform.bridge.clone();
        // The end of the bridge (whatever it is: the login failed, the connection dropped, the
        // viewer left, the thread panicked or never started) frees the viewer to try another
        // login on the same WebSocket and gives it the desktop stream back. The guard is made
        // HERE, before the thread exists, and moved into it: it runs when the thread's closure is
        // dropped, which is on every way out, including a thread that cannot be spawned (VEZHA-26
        // E-VIEW-3, QA F-QA-1).
        let end = EndOfBridge {
            // the capture loop it restarts must be spawned on the agent's runtime: the bridge
            // thread's own runtime is gone when the thread ends
            agent_rt: tokio::runtime::Handle::current(),
            sessions: self.sessions.clone(),
            sid: sid.clone(),
            bridge,
            capture: self.platform.capture.clone(),
            tx: tx.clone(),
        };
        // ironrdp's futures are not `Send`, so the bridge cannot go through
        // `tokio::spawn`. Give each bridge its own thread with a current-thread
        // runtime; tokio's channels and locks work across runtimes, so it
        // talks to the gRPC stream normally. The thread gives its allocator heap back when it
        // ends (E-VIEW-5, E4-1: the bridge encodes JPEG frames too, and the windows-gnu build
        // never does it by itself; see `thread_heap`).
        let spawned = spawn_bridge_thread(end, self.heap_done, move || async move {
            bridge_run
                .run(platform::BridgeJob {
                    sid,
                    tx,
                    login,
                    quality,
                    fps,
                    cancel,
                    input_rx: rdp_rx,
                    host,
                    progress,
                })
                .await;
        });
        if let Err(e) = spawned {
            // the closure was dropped with its guard: the end of the bridge is being handled
            tracing::error!("Could not start RDP bridge thread: {}", e);
        }
    }

    /// Record that the backend just spoke for this session, so the idle reaper
    /// leaves it alone. Returns false when the session is not (or no longer)
    /// registered. Takes the write lock, which the reaper also takes for its
    /// check-and-remove, so a refresh and a reap of the same session are ordered.
    async fn touch_at(&self, session_id: &str, at: Instant) -> bool {
        match self.sessions.write().await.get_mut(session_id) {
            Some(entry) => {
                // Never move the stamp backwards (an injected clock in tests).
                if at > entry.last_activity {
                    entry.last_activity = at;
                }
                true
            }
            None => false,
        }
    }

    pub async fn handle_input(&self, session_id: &str, data: &[u8]) {
        // Every inbound message counts as liveness, on every platform and path
        // below (RDP bytes, RDP login, local injection, even when injection is
        // compiled out): the viewer is there if it is sending.
        if !self.touch_at(session_id, Instant::now()).await {
            return;
        }
        // An empty frame is the viewer's keepalive (the SPA sends one every 20 s,
        // like the terminals): it has stamped the activity above and is not an
        // input event, so it goes no further: not to a running RDP bridge, not to
        // the local injector.
        if data.is_empty() {
            return;
        }
        // The viewer's capability probe (VEZHA-26 E-VIEW, hello.rs): answered from here, before the
        // bridge and the injector, so it is answered whatever the session is doing and never
        // reaches either of them.
        if hello::is_probe(data) {
            self.send_hello(session_id).await;
            return;
        }
        #[cfg(any(windows, test))]
        {
            // Route to a running RDP bridge, or start one on `rdp_login`.
            let existing = {
                let sessions = self.sessions.read().await;
                match sessions.get(session_id) {
                    None => return,
                    // a closed route (the bridge thread is over, its end not handled yet) is
                    // no route: the login starts a bridge (QA F-QA-6)
                    Some(entry) => entry.rdp_input.clone().filter(|tx| !tx.is_closed()),
                }
            };
            if let Some(queue) = existing {
                self.deliver_to_bridge(session_id, &queue, data);
                return;
            }
            if data.first() == Some(&b'{') {
                if let Some(login) = rdp::parse_login(data) {
                    self.start_rdp(session_id, login, data).await;
                    return;
                }
            }
        }
        #[cfg(feature = "enigo")]
        {
            let sessions = self.sessions.read().await;
            if sessions.contains_key(session_id) {
                if let Err(e) = input::inject_input(data) {
                    tracing::debug!("Failed to inject input for {}: {}", session_id, e);
                }
            }
        }
        #[cfg(not(feature = "enigo"))]
        {
            let _ = (session_id, data);
            tracing::debug!("VNC input injection not available (enigo feature disabled)");
        }
    }

    /// Hand one viewer message to the running bridge of `session_id` through its input `queue`:
    /// the route of every message that comes while a bridge runs, and of the `rdp_login` that
    /// `start_rdp` finds a bridge for (E-VIEW-3, QA F-QA-2). A queue that refuses for good ends the
    /// session (E-STALL-2), from a task of its own: the teardown awaits the uplink, and this runs
    /// in the command loop of every session (and, from `start_rdp`, under the registry lock).
    #[cfg(any(windows, test))]
    fn deliver_to_bridge(&self, session_id: &str, queue: &input_queue::InputTx, data: &[u8]) {
        match queue.push(data) {
            Ok(_) => {}
            // the bridge is gone, or this queue's end was already reported
            Err(input_queue::Refusal::Closed) => {}
            Err(refusal) => {
                let end = match refusal {
                    input_queue::Refusal::TooLarge => rdp::InputEnd::TooLarge,
                    _ => rdp::InputEnd::Backlog,
                };
                let (sessions, tx) = (self.sessions.clone(), self.tx.clone());
                let (sid, bridge) = (session_id.to_string(), queue.downgrade());
                tokio::spawn(async move {
                    end_for_input(&sessions, &tx, sid, bridge, end).await;
                });
            }
        }
    }

    /// Answer the viewer's probe: one `[0x03] + {"type":"vnc_hello", ...}` frame for `session_id`,
    /// saying what a session of THIS machine shows (its capture, whether the bridge is built in).
    /// Nothing for an id that is not registered (the probe can overtake the start of its session;
    /// the viewer asks again). A full or closed stream loses the hello and the viewer asks again.
    async fn send_hello(&self, session_id: &str) {
        if !self.sessions.read().await.contains_key(session_id) {
            return;
        }
        let frame = hello::hello_frame(self.platform.capabilities());
        // `try_send`, like the heartbeat: this runs in the command loop, which must not wait for
        // room in an uplink that is backed up (QA F1); the viewer asks again.
        let _ = self.tx.try_send(AgentToServer {
            payload: Some(agent_to_server::Payload::VncData(VncData {
                session_id: session_id.to_owned(),
                data: frame,
                action: VncAction::Frame.into(),
            })),
        });
    }

    /// Explicit stop (the backend's `VncStop` command). Idempotent: only the
    /// call that removes the entry tears it down and notifies; a repeated stop,
    /// or a stop that lost the race with the reaper, does nothing.
    pub async fn stop_session(&self, session_id: &str) {
        let removed = take_session(&mut *self.sessions.write().await, session_id);
        if let Some(entry) = removed {
            end_session(&self.tx, session_id, entry, "stopped").await;
        }
    }

    pub async fn stop_all(&self) {
        let mut sessions = self.sessions.write().await;
        for (id, entry) in sessions.drain() {
            entry.cancel.cancel();
            tracing::info!("VNC session stopped (cleanup): {}", id);
        }
    }
}

/// The ONE teardown of a session that has already been removed from the
/// registry, shared by the explicit stop and the idle reaper: cancelling
/// `cancel` stops the capture loop (its child token) and the RDP bridge (its
/// child token), dropping the entry releases the wake-lock guard, and the
/// backend is told the session ended.
async fn end_session(
    tx: &mpsc::Sender<AgentToServer>,
    session_id: &str,
    entry: VncSessionEntry,
    how: &str,
) {
    // Release the wake-lock (the guard is a field of the entry) before the
    // notification below, which can wait on a full outbound channel.
    teardown(entry);
    tracing::info!("VNC session {}: {}", how, session_id);
    notify_stopped(tx, session_id).await;
}

/// A bridge that ended frees its viewer to log in again by clearing the
/// session's `rdp_input`, but only if that is still the sender of THIS bridge.
/// A start for the same id replaces the session (`register_session`), and the
/// old bridge thread can end after the replacement has started a bridge of its
/// own: clearing unconditionally would cut the replacement's input route
/// (VEZHA-222 TL). `bridge` is a weak handle to the bridge's own sender.
#[cfg_attr(not(windows), allow(dead_code))]
fn clear_rdp_input(
    sessions: &mut HashMap<String, VncSessionEntry>,
    session_id: &str,
    bridge: &input_queue::WeakInputTx,
) -> bool {
    let Some(entry) = sessions.get_mut(session_id) else {
        return false;
    };
    let ours = match (&entry.rdp_input, bridge.upgrade()) {
        (Some(current), Some(mine)) => current.same_channel(&mine),
        _ => false,
    };
    if ours {
        entry.rdp_input = None;
        // no bridge is running now: the heartbeat has nothing to watch (F4b)
        entry.bridge.clear();
    }
    ours
}

/// What the manager does when the bridge of a session has ended, WHATEVER the way it ended
/// (VEZHA-26 E-VIEW-2, QA F3): the login failed or was cancelled or timed out (the bridge never
/// connected), or it connected and then the server closed the connection or the viewer's
/// bridge ended on its own. The viewer is freed to log in again, and the session goes back to the
/// legacy path: the capture loop that `start_rdp` stopped when the login came in is started again,
/// with a fresh token, on the machine's capture. On a machine with no screen (a Windows service)
/// the capture starts nothing and the session stays a bridge-only one, as before.
///
/// Only the bridge that is STILL the session's own does this: a session that was stopped, reaped
/// or replaced under the same id while the bridge was ending has no entry of that bridge any more,
/// and a session that is being torn down (its token cancelled) starts nothing.
#[cfg_attr(not(windows), allow(dead_code))]
async fn bridge_ended(
    sessions: &RwLock<HashMap<String, VncSessionEntry>>,
    session_id: &str,
    bridge: &input_queue::WeakInputTx,
    capture: &dyn platform::Capture,
    tx: &mpsc::Sender<AgentToServer>,
) {
    let mut map = sessions.write().await;
    if !clear_rdp_input(&mut map, session_id, bridge) {
        return;
    }
    let Some(entry) = map.get_mut(session_id) else {
        return;
    };
    if entry.cancel.is_cancelled() {
        return;
    }
    let token = entry.cancel.child_token();
    if capture.start(
        session_id.to_owned(),
        tx.clone(),
        entry.quality,
        entry.fps,
        token.clone(),
    ) {
        // a login that comes next stops THIS loop (`start_rdp` cancels `capture_cancel`)
        entry.capture_cancel = token;
        tracing::info!("VNC session {}: the desktop stream is back", session_id);
    }
}

/// What must happen when the thread of an RDP bridge is over, BY ANY ROUTE: `bridge_ended`, on the
/// agent's runtime (VEZHA-26 E-VIEW-3, QA F-QA-1). The call used to follow `block_on` on the bridge
/// thread, so a bridge that panicked unwound past it, and the two early returns (a runtime that
/// could not be built, a thread that could not be spawned) skipped it: the session kept a dead
/// input route (every later login went into a closed channel and was lost) and the capture loop
/// never came back. This guard runs it from `Drop`, which runs on a normal end, on an unwind, on an
/// early return and when the closure that owns it is dropped unrun (a failed spawn): once, because
/// a value is dropped once.
#[cfg(any(windows, test))]
struct EndOfBridge {
    agent_rt: tokio::runtime::Handle,
    sessions: Arc<RwLock<HashMap<String, VncSessionEntry>>>,
    sid: String,
    bridge: input_queue::WeakInputTx,
    capture: Arc<dyn platform::Capture>,
    tx: mpsc::Sender<AgentToServer>,
}

#[cfg(any(windows, test))]
impl Drop for EndOfBridge {
    fn drop(&mut self) {
        let (sessions, sid, bridge, capture, tx) = (
            self.sessions.clone(),
            std::mem::take(&mut self.sid),
            self.bridge.clone(),
            self.capture.clone(),
            self.tx.clone(),
        );
        // `Handle::spawn` never panics, also when the runtime is shutting down (the task is then
        // dropped: the agent is going away and so is its registry)
        self.agent_rt.spawn(async move {
            bridge_ended(&sessions, &sid, &bridge, capture.as_ref(), &tx).await;
        });
    }
}

/// The runtime of a bridge thread: one thread, its own. Its blocking threads give their allocator
/// heap back as they stop (`thread_heap`). The agent builds it through [`spawn_bridge_thread`]
/// (which passes the manager's hook); this is the production-hook form the tests of
/// [`bridge_thread_main`] use.
#[cfg(test)]
fn build_bridge_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    build_bridge_runtime_with(thread_heap::release_thread_heap)
}

/// [`build_bridge_runtime`] with the heap hook of the caller's (a test passes a recorder).
#[cfg(any(windows, test))]
fn build_bridge_runtime_with(heap_done: fn()) -> std::io::Result<tokio::runtime::Runtime> {
    thread_heap::current_thread_builder_with(heap_done).build()
}

/// The body of a bridge thread: build the runtime, run the bridge on it to its end. The end of the
/// bridge is handled whether this returns, returns early or unwinds, and BEFORE the thread's runtime
/// is torn down, as the call was before E-VIEW-3 (QA F-QA-7): a runtime waits for its blocking
/// tasks when it is dropped, and a blocking task that outlives the bridge's future must not hold up
/// the freeing of the route and the restart of the stream. `end` is a parameter (dropped with the
/// call when the runtime cannot be built, or `build_runtime` unwinds) and, once the runtime exists,
/// moves into a local declared AFTER `rt`, which locals drop first. `build_runtime` and `run` are
/// parameters so that each way out can be played by a test (the agent passes
/// `build_bridge_runtime` and the bridge's own future, built on this thread: it is not `Send`).
#[cfg(any(windows, test))]
fn bridge_thread_main<F: std::future::Future<Output = ()>>(
    end: EndOfBridge,
    build_runtime: impl FnOnce() -> std::io::Result<tokio::runtime::Runtime>,
    run: impl FnOnce() -> F,
) {
    let rt = match build_runtime() {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!("RDP bridge runtime: {}", e);
            return;
        }
    };
    let _end = end; // declared after `rt`: dropped before it
    rt.block_on(run());
}

/// Start the thread of one bridge: a plain thread of its own (named `vezha-rdp`) that runs
/// [`bridge_thread_main`] on [`build_bridge_runtime_with`] and gives its allocator heap back through
/// `heap_done` when it ends, whatever way it ends (VEZHA-26 E-VIEW-5, E4-1; the windows-gnu build
/// never does it by itself and a bridge's JPEG encode grows the heap by about 10 MiB). The thread is
/// started by [`thread_heap::spawn_named_guarded`], whose [`thread_heap::ThreadHeap`] guard is the
/// FIRST local of the thread, so it drops last: after the runtime, and after the end of the bridge
/// was handed to the agent's runtime. When the thread cannot be started the closure is dropped
/// unrun, with `end` in it.
#[cfg(any(windows, test))]
fn spawn_bridge_thread<F: std::future::Future<Output = ()>>(
    end: EndOfBridge,
    heap_done: fn(),
    run: impl FnOnce() -> F + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    // the guard of `spawn_named_guarded` is the first local of the thread (see `thread_heap`)
    thread_heap::spawn_named_guarded("vezha-rdp", heap_done, move || {
        bridge_thread_main(end, move || build_bridge_runtime_with(heap_done), run)
    })
}

/// The watchdog of one bridge's input queue (VEZHA-26 E-STALL-2): looks at the queue's clock every
/// [`input_queue::WATCH_EVERY`] and, when the queue holds input that the bridge has not taken for
/// the stall limit, ends the session ([`end_for_input`]). It ends by itself with the bridge's token
/// or when the queue is gone or has ended. It never sleeps in a way a test cannot pause: it is a
/// plain tokio timer.
#[cfg(any(windows, test))]
async fn watch_input_stall(
    sessions: Arc<RwLock<HashMap<String, VncSessionEntry>>>,
    tx: mpsc::Sender<AgentToServer>,
    session_id: String,
    bridge: input_queue::WeakInputTx,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(input_queue::WATCH_EVERY) => {}
        }
        match bridge.watch(Instant::now()) {
            input_queue::Watch::Gone => return,
            input_queue::Watch::Healthy => {}
            input_queue::Watch::Stalled => {
                // The stall is decided AGAIN, and the queue ended, under one lock of the queue
                // (E-VIEW-5, QA F2): the bridge may have taken a message since `watch` looked. The
                // first cause to end the queue reports it (a refusal may have won).
                if bridge.end_if_stalled(Instant::now()) {
                    end_for_input(&sessions, &tx, session_id, bridge, rdp::InputEnd::Stalled).await;
                    return;
                }
                // recovered in between, or ended by another cause: the next look says which
                // (Healthy: keep watching; Gone: this task is over)
            }
        }
    }
}

/// End the session of `bridge` because of its input queue (a stall, a backlog, an oversized
/// message): the whole `stop_session` teardown (VEZHA-26 E-STALL-2). The session is removed from
/// the registry, its token is cancelled (which ends the bridge, restores the Remote Desktop setting
/// and closes the socket), the wake-lock is released with the entry, the viewer is told why with an
/// `rdp_error` status that carries the error class (`code`), and the backend is told `Stopped`.
///
/// Only the bridge that is STILL the session's own ends it (a session replaced under the same id
/// has a bridge of its own, which must not be cut by the old one's queue). The notifications wait
/// for room on the uplink, so this runs on a task of its own, after the teardown.
#[cfg(any(windows, test))]
async fn end_for_input(
    sessions: &RwLock<HashMap<String, VncSessionEntry>>,
    tx: &mpsc::Sender<AgentToServer>,
    session_id: String,
    bridge: input_queue::WeakInputTx,
    end: rdp::InputEnd,
) {
    let removed = {
        let mut map = sessions.write().await;
        let ours = map
            .get(&session_id)
            .and_then(|entry| entry.rdp_input.as_ref())
            .is_some_and(|current| bridge.points_to(current));
        if ours {
            // removed and cancelled under the lock (E-VIEW-5, E4-2: see `take_session`)
            take_session(&mut map, &session_id)
        } else {
            None
        }
    };
    let Some(entry) = removed else {
        return;
    };
    teardown(entry);
    tracing::warn!(
        "VNC session {}: ended because of its input queue ({})",
        session_id,
        end.code()
    );
    let _ = tx
        .send(AgentToServer {
            payload: Some(agent_to_server::Payload::VncData(VncData {
                session_id: session_id.clone(),
                data: rdp::build_input_ended(end),
                action: VncAction::Frame.into(),
            })),
        })
        .await;
    notify_stopped(tx, &session_id).await;
}

/// Take a session out of the registry AND cancel its token, in one step: the caller holds the
/// registry's write lock for both (VEZHA-26 E-VIEW-5, E4-2). Everything that decides under the
/// registry lock whether a session's capture token is alive (`start_registered`) must never see a
/// session that has left the registry with a token that is not cancelled yet: cancelling after the
/// lock was released (what `teardown` of a removed entry did) left that window, and a start of the
/// removed session started a capture loop in it (2 runs in 2 500 of
/// `replacing_the_session_between_logins_never_overlaps_two_capture_loops` under load). The rest
/// of the teardown (the wake-lock released with the entry) follows in [`teardown`], which cancels
/// again (idempotent).
fn take_session(
    sessions: &mut HashMap<String, VncSessionEntry>,
    session_id: &str,
) -> Option<VncSessionEntry> {
    let entry = sessions.remove(session_id)?;
    entry.cancel.cancel();
    Some(entry)
}

/// The synchronous half of ending a session: stop the capture loop and the RDP
/// bridge (children of `cancel`) and release the wake-lock (dropping the entry).
fn teardown(entry: VncSessionEntry) {
    entry.cancel.cancel();
    drop(entry);
}

async fn notify_stopped(tx: &mpsc::Sender<AgentToServer>, session_id: &str) {
    let _ = tx
        .send(AgentToServer {
            payload: Some(agent_to_server::Payload::VncData(VncData {
                session_id: session_id.to_string(),
                data: Vec::new(),
                action: VncAction::Stopped.into(),
            })),
        })
        .await;
}

/// One reaper pass at `now`: end every session whose last activity is older
/// than `evict_after`. The idle check and the removal happen under one write
/// lock, so a session that was refreshed (or explicitly stopped) a moment ago
/// can neither be reaped nor torn down twice. Returns the reaped ids.
async fn reap_idle(
    sessions: &RwLock<HashMap<String, VncSessionEntry>>,
    tx: &mpsc::Sender<AgentToServer>,
    now: Instant,
    evict_after: Duration,
) -> Vec<String> {
    let reaped: Vec<(String, VncSessionEntry)> = {
        let mut map = sessions.write().await;
        let idle: Vec<String> = map
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.last_activity) > evict_after)
            .map(|(id, _)| id.clone())
            .collect();
        // removed and cancelled under the lock (E-VIEW-5, E4-2: see `take_session`)
        idle.into_iter()
            .filter_map(|id| take_session(&mut map, &id).map(|e| (id, e)))
            .collect()
    };
    // Tear every reaped session down FIRST, then notify: a notification waits on
    // the outbound channel when it is full, and a session that is already out of
    // the registry must not keep its capture loop and wake-lock until the
    // sessions before it have been announced (or forever, with a stalled stream).
    let mut ids = Vec::with_capacity(reaped.len());
    for (id, entry) in reaped {
        tracing::warn!(
            "VNC session reaped (no input from the backend for more than {}s): {}",
            evict_after.as_secs(),
            id,
        );
        teardown(entry);
        ids.push(id);
    }
    for id in &ids {
        tracing::info!("VNC session ended (idle): {}", id);
        notify_stopped(tx, id).await;
    }
    ids
}

impl Drop for VncManager {
    /// TASK-038-D — symmetric with the v1.11.12 `CollectorManager`
    /// Drop fix. When the gRPC stream tears down, the manager is
    /// dropped; without explicit cancellation here, capture tasks
    /// only notice "the world has ended" on their next `tx.send`
    /// which can be up to a frame interval later (≈100 ms at
    /// 10 fps). Cancelling each token immediately closes the
    /// `cancel.is_cancelled()` check at the top of `capture_loop`.
    fn drop(&mut self) {
        self.shutdown.cancel();
        // Drop runs synchronously, so we use try_write — the lock is
        // uncontested at tear-down. If somehow held (a stop_session
        // call racing with the manager's own Drop), the loop will
        // exit on its next tx.send anyway.
        if let Ok(mut sessions) = self.sessions.try_write() {
            for (_, entry) in sessions.drain() {
                entry.cancel.cancel();
            }
        }
    }
}

#[cfg(test)]
mod idle_tests;

// VEZHA-26 R4a: the doubles of the platform seam, and the tests of what the seam made reachable
// (the `rdp_login` path against a fake host, the heartbeat, the wiring of the real provider).
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod platform_tests;
#[cfg(test)]
mod heartbeat_tests;
#[cfg(test)]
mod secret_tests;

// VEZHA-26 R4a-2: which sessions get the heartbeat (F4).
#[cfg(test)]
mod heartbeat_r4a2_tests;

// VEZHA-26 R4a QA: the heartbeat beyond the slice's cases and the pins of the seam.
#[cfg(test)]
mod r4aqa_tests;

// VEZHA-26 R4a-2 QA: the heartbeat rules (a stop racing the takeover, a wedged bridge) and the live capture pin.
#[cfg(test)]
mod heartbeat_r4a2qa_tests;

// VEZHA-26 R4a-3: a wedged RDP bridge goes quiet (F4b).
#[cfg(test)]
mod heartbeat_r4a3_tests;

// VEZHA-26 E-VIEW: the capability hello, for both capture modes.
#[cfg(test)]
mod hello_tests;

// VEZHA-26 E-VIEW QA: the hello under a backed-up uplink, a flood, races and near-probes.
#[cfg(test)]
mod hello_qa_tests;

// VEZHA-26 E-VIEW-2 (QA F3): the desktop stream comes back when the bridge of a session ends.
#[cfg(test)]
mod bridge_resume_tests;

// VEZHA-26 E-VIEW-2 QA: the restart under a login storm, races, the one-loop invariant and a panicking bridge.
#[cfg(test)]
mod bridge_resume_qa_tests;

// VEZHA-26 E-VIEW-3 (QA F-QA-1, F-QA-2): the end of a bridge is handled on every way out of its thread; one bridge per session.
#[cfg(test)]
mod bridge_guard_tests;

// VEZHA-26 E-VIEW-3 QA: the guard where the agent's runtime is gone, a storm of concurrent logins, two red repros (F-QA-6, F-QA-7).
#[cfg(test)]
mod bridge_guard_qa_tests;

// VEZHA-26 E-VIEW-3 QA: attacks on `DesktopFollower::drop`, native Windows only.
#[cfg(all(test, windows))]
mod bridge_guard_win_qa_tests;

// VEZHA-26 E-VIEW-2 QA, E-VIEW-3: the restart with the REAL capture, native Windows only (handles, threads, GDI; the long rhythm runs are ignored).
#[cfg(all(test, windows))]
mod bridge_resume_win_qa_tests;

// VEZHA-26 E-VIEW-5 (E4-1): the native measurements of the heap hook: the real GDI capture on the hooked runtime and on a bridge thread, the bursts, the controls; native Windows only.
#[cfg(all(test, windows))]
mod heap_hook_win_qa_tests;

// VEZHA-26 E-VIEW-4 QA: the flaky-race fix (`start_registered`): check under the lock, no deadlock, every start path.
#[cfg(test)]
mod start_registered_qa_tests;

// VEZHA-26 E-VIEW-5 (E4-2): a session that leaves the registry is cancelled inside the registry lock (replace, stop, reap, input-queue end).
#[cfg(test)]
mod cancel_under_lock_tests;

// VEZHA-26 E-VIEW-5 QA: the merge seams (`is_closed`, the weak sender, the replayed login through `deliver_to_bridge`, `bridge_ended`) and the interleaved start and removal paths.
#[cfg(test)]
mod eview5_qa_tests;

// VEZHA-26 E-VIEW-5 QA: the heap hook on the threads the dev did not measure (unhooked runtimes, a pool that shrinks, a runtime recreated), the safety of `mi_thread_done` from every place, the exit modes of the process, and the pre-existing two-followers handle count taken apart; native Windows only.
#[cfg(all(test, windows))]
mod eview5_qa_win_tests;
