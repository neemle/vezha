//! VEZHA-36 O5c: the TUNNELS of the local link, `LocalAgentLink::open_tunnel`: the browser sessions (terminal, VNC, docker exec) whose agent's
//! stream is on THIS node, behind the application's port ([`app::Tunnel`]). They lived in `http/ws.rs` and `http/ws_terminal.rs`
//! (`run_tunnel_local`, `run_docker_exec_local`, `run_terminal_local_with_audit`, `AgentStopOnDrop::local`); the loop that relays to the
//! browser's socket is the handler's (one loop over a [`app::Tunnel`]), what is here is the agent's half.
//!
//! The order of the open is the one of before (O-3 of the O5a QA, VEZHA-199): the tunnel is REGISTERED on the hub (it records the generation of
//! the stream the agent is on), the stop is ARMED, and only then is the start sent, on that generation: a start can never reach a newer stream
//! than the one the tunnel belongs to.
//!
//! The stop rule of the port ([`app::TunnelTx::close`]) is the rule of `agent_stream_ended()` of before: ONE stop for a session this side
//! ends, none for one the agent's side ended (the stream took the session with it, a stop now would reach a newer stream), none added to the
//! one the hub queued itself when it cut a stalled consumer. A tunnel whose start failed is closed by the same rule (the old tail ran it
//! too), and a tunnel dropped without a close (the watchdog cancelled the session's future) sends its stop from the drop, whatever the flag
//! says, as `AgentStopOnDrop` did.
//!
//! The stall wake is the hub's `closed` flag (level-triggered), not the `Notify` permit of the guard: the port needs "stalled" to stay
//! resolved for every later call (VEZHA-36 O5a QA, F-2).

use std::sync::PoisonError;

use async_trait::async_trait;
use bytes::Bytes;
use vezha_application as app;

use super::*;

/// The channel of one tunnel: sized for sustained high-throughput agent output (`tail -f` on a busy access log, `tcpdump`): 2048 frames of
/// up to ~4 KiB is the 8 MiB ceiling per session that was chosen when a smaller one froze the user's command under load.
const TUNNEL_CHANNEL_CAPACITY: usize = 2048;

/// The start and the stop command of each kind of session.
fn commands_of(kind: app::TunnelKind) -> Option<(i32, i32)> {
    match kind {
        app::TunnelKind::Terminal => Some((
            grpc::CommandType::TerminalStart as i32,
            grpc::CommandType::TerminalStop as i32,
        )),
        app::TunnelKind::Vnc => Some((
            grpc::CommandType::VncStart as i32,
            grpc::CommandType::VncStop as i32,
        )),
        app::TunnelKind::DockerExec => Some((
            grpc::CommandType::DockerExecStart as i32,
            grpc::CommandType::DockerExecStop as i32,
        )),
        app::TunnelKind::Other => None,
    }
}

/// What the three halves of one tunnel share.
struct Shared {
    hub: Arc<AgentHub>,
    server: Uuid,
    session: String,
    stop_cmd: i32,
    /// The entry's flag (the guard's [`TunnelGuard::agent_stream_ended`]): the hub sets it BEFORE it drops the sender when the stream ended,
    /// the session was ended by the agent, or the consumer was cut for a stall; it is also set when no stream was registered.
    stream_ended: Arc<AtomicBool>,
    stall: Arc<StallSignal>,
    input_mode: Arc<AtomicU8>,
    /// This side ended the tunnel (a close, or the drop of the sending half).
    closed: AtomicBool,
    /// The stop of a session whose future is cancelled: armed from the open until a close has sent the stop.
    armed: AtomicBool,
    /// The registration on the hub: dropping it removes the entry (the session is not counted any more).
    guard: std::sync::Mutex<Option<TunnelGuard>>,
}

impl Shared {
    fn stop_params(&self) -> HashMap<String, String> {
        HashMap::from([("session_id".to_string(), self.session.clone())])
    }

    /// The end of a tunnel this side causes: ONE stop unless the agent's side ended it already, then the entry goes.
    async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        // no stop to a stream that never ran the session (VEZHA-199): the agent stopped its sessions with it, and a stop sent now would go
        // to a newer stream
        if !self.stream_ended.load(Ordering::SeqCst) {
            let _ = self
                .hub
                .fire_command(self.server, self.stop_cmd, self.stop_params())
                .await;
        }
        self.armed.store(false, Ordering::SeqCst);
        self.release();
    }

    /// Removes the entry from the hub's registry (the guard's drop).
    fn release(&self) {
        drop(
            self.guard
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }

    /// Why a channel the hub closed ended: the consumer was cut (checked first, as the loop of before did), the agent ended the session, or the
    /// stream ended.
    fn end_of_agent_side(&self) -> app::TunnelEnd {
        if self.stall.closed.load(Ordering::SeqCst) {
            app::TunnelEnd::Stalled
        } else if self.stall.session_over.load(Ordering::SeqCst) {
            app::TunnelEnd::AgentEndedSession
        } else {
            app::TunnelEnd::AgentStreamEnded
        }
    }
}

struct LocalTx {
    shared: Arc<Shared>,
}

#[async_trait]
impl app::TunnelTx for LocalTx {
    async fn send(&self, frame: app::TunnelFrame) -> Result<(), app::GatewayError> {
        let shared = &self.shared;
        // nothing is sent to a session that ended (the port: no send after the end); before O5c the loop simply ended first
        if shared.closed.load(Ordering::SeqCst) || shared.stream_ended.load(Ordering::SeqCst) {
            return Err(super::local_link::hub_error(HUB_SEND_FAILED.to_string()));
        }
        let data = frame.payload.to_vec();
        match frame.kind {
            app::FrameKind::TerminalData => {
                shared
                    .hub
                    .send_terminal_data(shared.server, &shared.session, data, 1)
                    .await
            }
            app::FrameKind::TerminalResize => {
                shared
                    .hub
                    .send_terminal_data(shared.server, &shared.session, data, 2)
                    .await
            }
            app::FrameKind::Vnc => {
                shared
                    .hub
                    .send_vnc_data(shared.server, &shared.session, data, 2)
                    .await
            }
        }
        .map_err(super::local_link::hub_error)
    }

    async fn close(&self) -> Result<(), app::GatewayError> {
        self.shared.close().await;
        Ok(())
    }
}

impl Drop for LocalTx {
    fn drop(&mut self) {
        let shared = &self.shared;
        shared.closed.store(true, Ordering::SeqCst);
        shared.release();
        // a session whose future was cancelled (the watchdog ended it): the agent keeps the shell, the desktop capture or the exec process of
        // a revoked user unless it is told. The stop goes whatever `agent_stream_ended` says, as `AgentStopOnDrop::local` always did.
        if shared.armed.swap(false, Ordering::SeqCst)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let hub = shared.hub.clone();
            let (server, stop_cmd, params) = (shared.server, shared.stop_cmd, shared.stop_params());
            runtime.spawn(async move {
                let _ = hub.fire_command(server, stop_cmd, params).await;
            });
        }
    }
}

struct LocalRx {
    shared: Arc<Shared>,
    frames: mpsc::Receiver<Vec<u8>>,
    /// What the agent's bytes are: PTY bytes of a terminal or a docker exec, or VNC traffic.
    kind: app::FrameKind,
    /// The first end reason, kept: every later call answers it.
    end: Option<app::TunnelEnd>,
}

#[async_trait]
impl app::TunnelRx for LocalRx {
    async fn recv(&mut self) -> Result<app::TunnelFrame, app::TunnelEnd> {
        if let Some(end) = self.end {
            return Err(end);
        }
        if self.shared.closed.load(Ordering::SeqCst) {
            self.end = Some(app::TunnelEnd::Closed);
            return Err(app::TunnelEnd::Closed);
        }
        match self.frames.recv().await {
            Some(bytes) => Ok(app::TunnelFrame {
                kind: self.kind,
                payload: Bytes::from(bytes),
            }),
            None => {
                // read after the channel closed: the hub sets the flags BEFORE it drops the sender
                let end = self.shared.end_of_agent_side();
                self.end = Some(end);
                Err(end)
            }
        }
    }
}

struct LocalWatch {
    shared: Arc<Shared>,
}

#[async_trait]
impl app::TunnelWatch for LocalWatch {
    async fn stalled(&self) {
        // the flag the hub sets BEFORE it signals: level-triggered, so every call after the cut resolves (the guard's own `stalled` is a single
        // permit of a `Notify`). A permit kept for a cut that happened before the first poll wakes the wait; the flag is read again after it.
        loop {
            if self.shared.stall.closed.load(Ordering::SeqCst) {
                return;
            }
            self.shared.stall.wake.notified().await;
        }
    }

    fn input_mode(&self) -> app::InputMode {
        app::InputMode::from_byte(self.shared.input_mode.load(Ordering::SeqCst))
    }
}

/// Opens a tunnel to the agent of `server` that is on this node (the registration of the tunnel, then the start, in that order).
pub(super) async fn open(
    hub: &Arc<AgentHub>,
    server: Uuid,
    session: app::SessionId,
    kind: app::TunnelKind,
    start: Bytes,
) -> Result<app::Tunnel, app::GatewayError> {
    let Some((start_cmd, stop_cmd)) = commands_of(kind) else {
        return Err(app::GatewayError {
            kind: app::GatewayErrorKind::Other,
            route: app::Route::Local,
            message: "No such kind of tunnel".to_string(),
        });
    };
    let (frames_tx, frames) = mpsc::channel::<Vec<u8>>(TUNNEL_CHANNEL_CAPACITY);
    // RAII guard: the entry of the hub's registry goes when it is dropped (a close, a drop, an unwind)
    let guard = hub
        .register_tunnel_with_stop(server, session.0.clone(), frames_tx, Some(stop_cmd))
        .await;
    let shared = Arc::new(Shared {
        hub: hub.clone(),
        server,
        session: session.0.clone(),
        stop_cmd,
        stream_ended: guard.stream_ended.clone(),
        stall: guard.stall.clone(),
        input_mode: guard.input_mode.clone(),
        closed: AtomicBool::new(false),
        armed: AtomicBool::new(true),
        guard: std::sync::Mutex::new(None),
    });
    // from here on a cancelled open sends the stop (the half's drop), as the armed guard of before did
    let tx = LocalTx {
        shared: shared.clone(),
    };
    let mut params = HashMap::from([("session_id".to_string(), session.0.clone())]);
    if kind == app::TunnelKind::DockerExec {
        params.insert(
            "container_id".to_string(),
            String::from_utf8_lossy(&start).into_owned(),
        );
    }
    // (to the stream the tunnel was recorded on, or to nobody: no stream recorded, or the stream ended or was replaced since: nothing is
    // started, and the close below sends no stop to a stream that never ran the session)
    if let Err(text) = hub.fire_command_on_tunnel(&guard, start_cmd, params).await {
        shared.close().await;
        drop(guard);
        drop(tx);
        return Err(super::local_link::hub_error(text));
    }
    *shared.guard.lock().unwrap_or_else(PoisonError::into_inner) = Some(guard);
    let frame_kind = match kind {
        app::TunnelKind::Vnc => app::FrameKind::Vnc,
        _ => app::FrameKind::TerminalData,
    };
    Ok(app::Tunnel {
        session,
        tx: Box::new(tx),
        rx: Box::new(LocalRx {
            shared: shared.clone(),
            frames,
            kind: frame_kind,
            end: None,
        }),
        watch: Arc::new(LocalWatch { shared }),
    })
}

/// The owner gate of the browser node's RELAYED tunnels (VEZHA-36 O5c, decision Q3): the relay (`agent_relay`, layer `adapters`) names no backend
/// type, so it asks this trait, and the hub answers with its own decision and counters ([`AgentHub::classify_tunnel_out`]). The counters, the switch
/// `VEZHA_TUNNEL_OUT_REQUIRE_OWNER` and the bounded warnings stay on the hub, where `/metrics` reads them. (Here and not in `hub_tunnels.rs`,
/// whose audited members are the hub's methods: this is the hub seen by the relay, next to the hub seen by the local link.)
impl crate::agent_relay::TunnelOutGate for AgentHub {
    fn classify(
        &self,
        subject: &str,
        session: &str,
        expected_server: Uuid,
        payload_len: usize,
    ) -> crate::agent_relay::OutVerdict {
        match self.classify_tunnel_out(subject, session, expected_server, payload_len) {
            TunnelOutVerdict::Refused => crate::agent_relay::OutVerdict::Refused,
            TunnelOutVerdict::Closed => crate::agent_relay::OutVerdict::Closed,
            TunnelOutVerdict::Ended => crate::agent_relay::OutVerdict::Ended,
            TunnelOutVerdict::Payload => crate::agent_relay::OutVerdict::Payload,
        }
    }
}
