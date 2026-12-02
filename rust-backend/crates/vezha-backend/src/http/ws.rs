// VEZHA-37: the WebSocket tunnels and the session tick (slice H10).

use bytes::Bytes;
use vezha_application::{
    AgentGateway, FrameKind, SessionId, Tunnel, TunnelEnd, TunnelFrame, TunnelKind, TunnelTx,
    TunnelWatch,
};

use crate::*;

/// The gate of the three remote-control sessions (terminal, VNC, docker exec; VEZHA-146, an
/// orchestrator default pending owner veto, see TESTING.md): the server must not be paused by the
/// platform (403 `0x000B000F`) and its effective licence must be in force (403 `0x000B0010`: no
/// active licence is the Free level, which has no remote control). It runs after the role gate
/// and the input checks and BEFORE the upgrade, so a refused attempt starts nothing, registers
/// nothing and writes no audit open row. Decided by the same resolver as the agent handshake
/// (`try_effective_license_level`) and the stored `servers.platform_paused`; a lookup that FAILS
/// is a 503 (`ERR_REMOTE_SESSION_GATE_UNAVAILABLE`), never an open session. No account is exempt
/// (a platform admin passes the role gate as before, not this one: the Total gate of the
/// forensics routes has no exemption either). A pool that cannot give a connection answers its
/// 503 (`pool_unavailable`).
pub(crate) async fn require_remote_session_allowed(
    state: &AppState,
    server_id: Uuid,
) -> Result<(), ApiError> {
    // VEZHA-35 PG2c-2: both facts are read through the access port (the directory pool: one checkout per read, no connection of the
    // in-tree pool held, so the watchdog's tick and the upgrade of a tunnel no longer wait for the in-tree pool as well). A read that
    // fails is the same 503 as before for every cause but one: a pool that could not give a connection is the pool's own 503
    // `0x00090001` (it was the in-tree pool's refusal of the checkout); a failed read is NEVER "not paused" and NEVER "licensed".
    let unavailable = || {
        ApiError::service_unavailable(
            ERR_REMOTE_SESSION_GATE_UNAVAILABLE,
            "remote-control availability temporarily unavailable",
        )
    };
    let paused = match state.ports.cluster_access.server_paused(server_id).await {
        Ok(Some(paused)) => paused,
        Ok(None) => {
            return Err(ApiError::not_found(
                codes::ERR_SERVER_NOT_FOUND,
                "Server not found",
            ));
        }
        Err(vezha_application::RepoError::Unavailable(_)) => {
            return Err(ApiError::pool_unavailable());
        }
        Err(err) => {
            warn!(%server_id, error = %err, "paused lookup failed; answering 503");
            return Err(unavailable());
        }
    };
    if paused {
        return Err(ApiError::forbidden(
            codes::ERR_REMOTE_SESSION_SERVER_PAUSED,
            "Remote-control sessions are not available on a paused server",
        ));
    }
    match licence_level_through_port(state, server_id).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(ApiError::forbidden(
            codes::ERR_REMOTE_SESSION_NO_LICENCE,
            "An active license is required for remote-control sessions on this server",
        )),
        Err(vezha_application::RepoError::Unavailable(_)) => Err(ApiError::pool_unavailable()),
        Err(err) => {
            warn!(%server_id, error = %err, "license lookup failed; answering 503");
            Err(unavailable())
        }
    }
}

// ───── WebSocket: Terminal ─────

pub(crate) async fn ws_terminal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
    Query(query): Query<StreamingTokenQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // VEZHA-144: the Origin first, before the credential is read (one check, four upgrade routes).
    require_allowed_ws_origin(&state, &headers)?;
    let token = extract_streaming_token(&headers, &query.token)
        .ok_or_else(|| ApiError::unauthorized(0x000B0001, "missing token"))?;
    let auth = require_user_from_token(&state, token).await?;
    // The `{cluster_id}` of the path must be the cluster that OWNS the server, else the
    // answer is the one of an unknown server and nothing is audited or started (VEZHA-145;
    // a malformed id is no owner either: it used to be a 400 after the role gate).
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Remote control requires Admin/Owner per product policy.
    let server_cluster = verify_server_admin_access(&state, server_id, &auth).await?;
    // VEZHA-146: a paused or unlicensed server opens no session; before the upgrade, so before
    // the TerminalOpen row too.
    require_remote_session_allowed(&state, server_id).await?;
    // VEZHA-22 (G): one of the user's `STREAM_MAX_PER_USER` slots; released when the upgrade
    // closure (or the session it starts) is dropped, whatever ends it.
    let stream_permit = state.abuse.acquire_stream(auth.user_id)?;
    let watchdog_state = state.clone();
    // the way to the agent (VEZHA-36 O5c): the local hub or the relay over the bus, chosen when the tunnel is opened
    let gateway = state.ports.agents.clone();
    let audit_input_policy = state.audit_input_policy;
    let unknown_mode_rows = state.metrics.unknown_mode_rows.clone();
    // The audit rows go to the cluster that OWNS the server (VEZHA-138): the typed lines of
    // a server of cluster A must never land in the audit log of another cluster B, whose
    // Owner and Admins would read them (the audit read is Admin-only since VEZHA-138).
    let cluster_uuid = server_cluster;
    let user_id = auth.user_id;
    let ip = extract_client_ip(&headers);
    let biz_pool: PgPool = state.business_db.clone();
    let recheck = SessionRecheck::RemoteControl { server_id, auth };
    // The watchdog wraps ONLY the relay: the audit rows around it must survive the watchdog
    // ending the session (a cancelled future never reaches its tail: a session ended by a
    // revocation used to leave a TerminalOpen row with no TerminalClose).
    Ok(ws.on_upgrade(move |mut socket| {
        async move {
            let _stream_permit = stream_permit;
            // Resolve user email for audit metadata
            let user_email = match biz_pool.get().await {
                Ok(db) => db
                    .query_opt("SELECT email FROM app_users WHERE id = $1", &[&user_id])
                    .await
                    .ok()
                    .flatten()
                    .map(|r| r.get::<_, String>("email"))
                    .unwrap_or_else(|| user_id.to_string()),
                Err(_) => user_id.to_string(),
            };
            let mut audit_input = terminal_audit_mode::InputAudit::new(audit_input_policy);
            audit_input.bind_unknown_counter(unknown_mode_rows);
            let mut audit_ctx = TerminalAuditCtx {
                pool: Some(biz_pool.clone()),
                cluster_id: cluster_uuid,
                user_id,
                server_id,
                ip: ip.clone(),
                user_email: user_email.clone(),
                cmd_buf: String::new(),
                cmd_over: Default::default(),
                in_escape: false,
                writer: None,
                input: audit_input,
            };
            let open_meta = serde_json::json!({"user_email": &user_email}).to_string();
            write_audit_log_on_pool(
                &biz_pool,
                cluster_uuid,
                user_id,
                "TerminalOpen",
                "Server",
                Some(server_id),
                Some(&open_meta),
                ip.as_deref(),
            )
            .await;
            let ended = run_ws_with_session_watchdog(
                watchdog_state,
                user_id,
                recheck,
                run_terminal_session_with_audit(gateway, server_id, &mut socket, &mut audit_ctx),
            )
            .await;
            // VEZHA-22 (fix batch 2): the maximum age is told to the browser (close frame 1008,
            // "max session age") and marked on the close row
            if ended == abuse_limits::SessionEnd::MaxAge {
                abuse_limits::tell_browser_max_age(&mut socket).await;
            }
            // Every queued command row is written before the TerminalClose row, also when the
            // watchdog ended the session (the cancelled relay never reaches a tail of its own,
            // so the drain is here, with the close row, and the context is only borrowed)
            audit_ctx.finish().await;
            let close_meta = abuse_limits::with_end_reason(
                serde_json::json!({"user_email": &user_email}),
                ended,
            )
            .to_string();
            write_audit_log_on_pool(
                &biz_pool,
                cluster_uuid,
                user_id,
                "TerminalClose",
                "Server",
                Some(server_id),
                Some(&close_meta),
                ip.as_deref(),
            )
            .await;
        }
    }))
}

// ───── WebSocket: VNC ─────

pub(crate) async fn ws_vnc(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
    Query(query): Query<StreamingTokenQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // VEZHA-144: the Origin first, before the credential is read (one check, four upgrade routes).
    require_allowed_ws_origin(&state, &headers)?;
    let token = extract_streaming_token(&headers, &query.token)
        .ok_or_else(|| ApiError::unauthorized(0x000B0002, "missing token"))?;
    let auth = require_user_from_token(&state, token).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Remote control requires Admin/Owner per product policy.
    let cluster_id = verify_server_admin_access(&state, server_id, &auth).await?;
    // VEZHA-146: a paused or unlicensed server opens no session; before the upgrade, so before
    // the VncOpen row too.
    require_remote_session_allowed(&state, server_id).await?;
    let stream_permit = state.abuse.acquire_stream(auth.user_id)?;
    let user_id = auth.user_id;
    let watchdog_state = state.clone();
    let gateway = state.ports.agents.clone();
    let has_bus = state.nats().is_some();
    let audit = RemoteSessionAudit::new(&state, &headers, cluster_id, &auth, server_id);
    let recheck = SessionRecheck::RemoteControl { server_id, auth };
    Ok(ws.on_upgrade(move |mut socket| async move {
        let _stream_permit = stream_permit;
        let audited = remote_session_has_agent(&*gateway, has_bus, server_id).await;
        audit.open(audited, "VncOpen", serde_json::json!({})).await;
        let ended = run_ws_with_session_watchdog(
            watchdog_state,
            user_id,
            recheck,
            run_tunnel_session(gateway, server_id, &mut socket, TunnelKind::Vnc),
        )
        .await;
        if ended == abuse_limits::SessionEnd::MaxAge {
            abuse_limits::tell_browser_max_age(&mut socket).await;
        }
        // After the watchdog (a session it ended must still leave its close row, as for the
        // terminal).
        audit
            .close(
                audited,
                "VncClose",
                abuse_limits::with_end_reason(serde_json::json!({}), ended),
            )
            .await;
    }))
}

/// What a remote-control session that has no audit rows of its own writes (VEZHA-217, the
/// policy of VEZHA-142): one open and one close row through `audit_server_write`, metadata
/// only (never what is typed or shown), under the cluster that owns the server. The
/// terminal keeps its own, richer rows.
pub(crate) struct RemoteSessionAudit {
    pub(crate) state: Arc<AppState>,
    pub(crate) headers: HeaderMap,
    pub(crate) cluster_id: Uuid,
    pub(crate) auth: AuthContext,
    pub(crate) server_id: Uuid,
}

impl RemoteSessionAudit {
    pub(crate) fn new(
        state: &Arc<AppState>,
        headers: &HeaderMap,
        cluster_id: Uuid,
        auth: &AuthContext,
        server_id: Uuid,
    ) -> Self {
        Self {
            state: state.clone(),
            headers: headers.clone(),
            cluster_id,
            auth: auth.clone(),
            server_id,
        }
    }

    pub(crate) async fn write(&self, action: &str, metadata: serde_json::Value) {
        audit_server_write(
            &self.state,
            &self.headers,
            self.cluster_id,
            &self.auth,
            self.server_id,
            action,
            metadata,
        )
        .await;
    }

    /// `audited` is false when no agent can be reached: the socket closes at once and no
    /// session ever ran, so nothing is recorded.
    pub(crate) async fn open(&self, audited: bool, action: &str, metadata: serde_json::Value) {
        if audited {
            self.write(action, metadata).await;
        }
    }

    pub(crate) async fn close(&self, audited: bool, action: &str, metadata: serde_json::Value) {
        if audited {
            self.write(action, metadata).await;
        }
    }
}

/// Whether `run_tunnel_session` / `run_docker_exec_session` will really start a session: the
/// agent is on this node, or another node can relay to it. Otherwise the socket is closed at
/// once and the upgrade, which already succeeded, did not open anything.
pub(crate) async fn remote_session_has_agent(
    gateway: &dyn AgentGateway,
    has_nats: bool,
    server_id: Uuid,
) -> bool {
    gateway.is_online(server_id).await || has_nats
}

// ───── WebSocket: Docker Exec ─────

pub(crate) async fn ws_docker_exec(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, container_id)): ApiPath<(String, Uuid, String)>,
    Query(query): Query<StreamingTokenQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // VEZHA-144: the Origin first, before the credential is read (one check, four upgrade routes).
    require_allowed_ws_origin(&state, &headers)?;
    let token = extract_streaming_token(&headers, &query.token)
        .ok_or_else(|| ApiError::unauthorized(0x000B0003, "missing token"))?;
    let auth = require_user_from_token(&state, token).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Remote control requires Admin/Owner per product policy.
    let cluster_id = verify_server_admin_access(&state, server_id, &auth).await?;
    // After the role, BEFORE the upgrade: a bad id is a plain 400 answer to the handshake (as
    // every other refusal of this route is), and no session, no start command and no NATS
    // message exists for it. The id becomes an argument of `docker exec` on the host (VEZHA-196).
    validate_container_id(&container_id)?;
    // VEZHA-146: a paused or unlicensed server opens no session; after the input check (a bad id
    // keeps its 400), before the upgrade, so before the DockerExecOpen row too.
    require_remote_session_allowed(&state, server_id).await?;
    let stream_permit = state.abuse.acquire_stream(auth.user_id)?;
    let user_id = auth.user_id;
    let watchdog_state = state.clone();
    let gateway = state.ports.agents.clone();
    let has_bus = state.nats().is_some();
    let audit = RemoteSessionAudit::new(&state, &headers, cluster_id, &auth, server_id);
    let audited_id = audit_container_id(&container_id);
    let recheck = SessionRecheck::RemoteControl { server_id, auth };
    Ok(ws.on_upgrade(move |mut socket| async move {
        let _stream_permit = stream_permit;
        let audited = remote_session_has_agent(&*gateway, has_bus, server_id).await;
        let metadata = serde_json::json!({ "container_id": audited_id });
        audit
            .open(audited, "DockerExecOpen", metadata.clone())
            .await;
        let ended = run_ws_with_session_watchdog(
            watchdog_state,
            user_id,
            recheck,
            run_docker_exec_session(gateway, server_id, container_id, &mut socket),
        )
        .await;
        if ended == abuse_limits::SessionEnd::MaxAge {
            abuse_limits::tell_browser_max_age(&mut socket).await;
        }
        audit
            .close(
                audited,
                "DockerExecClose",
                abuse_limits::with_end_reason(metadata, ended),
            )
            .await;
    }))
}

// ───── Tunnel session helpers ─────
//
// VEZHA-36 O5c: ONE loop for the three browser tunnels (terminal, VNC, docker exec) on both shapes of the agent gateway (the agent's stream
// on this node, or on another one behind the bus). The code of before had six near copies of it (`run_tunnel_local`,
// `run_docker_exec_local`, `run_terminal_local_with_audit`, `run_tunnel_via_nats`, `run_terminal_nats_with_audit` and two relay loops); what
// differed between the shapes (the registration of the tunnel, the start, the owner gate, the silence watchdog, the stop, the counts) is
// `AgentGateway::open_tunnel` now (`grpc_modes::local_tunnel`, `agent_relay::tunnel`), and what the loop reads is `Tunnel`.

/// The way a session of `kind` reaches its agent is the gateway's: this is the loop that carries it between the browser's socket and the
/// tunnel. `start` is the payload of the start message (the container id of a docker exec, empty for the others); `audit` is the terminal's
/// command audit (the typed lines, VEZHA-156 / VEZHA-205), `None` for the sessions that have none.
///
/// The end of the session is told to the browser by why it ended (the close frames of VEZHA-147 / 240 / 241), the stop reaches the agent by the
/// rule of the port (`TunnelTx::close`), and a session whose future is dropped (the watchdog ended it) stops the agent from the drop of the
/// tunnel: the tail of this function is never reached then.
pub(crate) async fn run_browser_session(
    gateway: Arc<dyn AgentGateway>,
    server_id: Uuid,
    socket: &mut WebSocket,
    kind: TunnelKind,
    start: Bytes,
    mut audit: Option<&mut TerminalAuditCtx>,
) {
    let session = SessionId(Uuid::new_v4().to_string());
    tracing::info!(%server_id, ?kind, "ws: dispatching session");
    let tunnel = match gateway
        .open_tunnel(server_id, session.clone(), kind, start)
        .await
    {
        Ok(tunnel) => tunnel,
        Err(error) => {
            // no agent on this node and no bus, or a tunnel that could not be made: the upgrade succeeded already, so the socket just closes
            // (the FE sees a very fast close; this line is the correlation with the hub's state)
            tracing::warn!(
                %server_id, session = %session.0, ?kind, %error,
                "ws: closing socket: the tunnel could not be opened",
            );
            let _ = socket.close().await;
            return;
        }
    };
    let Tunnel {
        tx, mut rx, watch, ..
    } = tunnel;
    // the echo mode of the PTY as the AGENT reports it (VEZHA-205): the audit parser reads it from the tunnel
    if let Some(audit) = audit.as_deref_mut() {
        audit.input.bind_watch(watch.clone());
    }
    // 10 s keeps us comfortably under a 60 s L7 ingress idle timeout. Browsers auto-Pong these, so it doesn't surface to the user: it
    // resets the middle-box read timer on both legs of the hop.
    let mut ping_interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
    ping_interval.tick().await; // skip immediate first tick
    // why the tunnel ended, when the agent's side (or the way to it) ended it
    let mut end: Option<TunnelEnd> = None;
    // Reason that broke us out of the loop: set right before each `break` and logged once, a single greppable cause line
    #[allow(unused_assignments)]
    let mut break_reason: &'static str = "(unset)";
    loop {
        tokio::select! {
            frame = rx.recv() => {
                match frame {
                    Ok(frame) => {
                        match relay_send(socket, Message::Binary(frame.payload), &*watch).await {
                            RelaySend::Sent => {}
                            RelaySend::Failed(error) => {
                                tracing::debug!(
                                    %server_id, session = %session.0, %error,
                                    "ws: socket.send to client failed",
                                );
                                break_reason = "socket.send-failed";
                                break;
                            }
                            RelaySend::Stalled => {
                                break_reason = "tunnel-stalled";
                                break;
                            }
                        }
                    }
                    Err(why) => {
                        break_reason = "tunnel-ended";
                        end = Some(why);
                        break;
                    }
                }
            }
            msg = socket.next() => {
                if !handle_ws_to_tunnel(&*tx, kind, msg, audit.as_deref_mut()).await {
                    break_reason = "client-closed-or-input-failed";
                    break;
                }
            }
            _ = ping_interval.tick() => {
                if !matches!(
                    relay_send(socket, Message::Ping(Vec::new().into()), &*watch).await,
                    RelaySend::Sent
                ) {
                    break_reason = "ping-send-failed";
                    break;
                }
            }
        }
    }
    tracing::info!(
        %server_id, session = %session.0, reason = break_reason,
        "ws: relay loop exited",
    );
    // the browser is told why it ended: a consumer the gateway cut because this browser stopped reading first (VEZHA-241: the flag, which stays
    // set), then the agent's side (VEZHA-240: the stream ended, the frontend reconnects; VEZHA-147: the agent ended the session, it does not).
    // A tunnel the relay lost, or this side closed, says nothing beyond the close.
    if futures_util::FutureExt::now_or_never(watch.stalled()).is_some() {
        tell_stalled_browser(socket).await;
    } else {
        match end {
            Some(TunnelEnd::AgentStreamEnded) => tell_browser_agent_gone(socket).await,
            Some(TunnelEnd::AgentEndedSession) => tell_browser_session_ended(socket).await,
            Some(TunnelEnd::Stalled) => tell_stalled_browser(socket).await,
            Some(TunnelEnd::Closed | TunnelEnd::Lost) | None => {}
        }
    }
    // the stop goes by the rule of the port, then the tunnel's drop removes what it holds
    let _ = tx.close().await;
}

/// A VNC session (the remote desktop of `ws_vnc`): no start payload, no audit of its own.
pub(crate) async fn run_tunnel_session(
    gateway: Arc<dyn AgentGateway>,
    server_id: Uuid,
    socket: impl std::borrow::BorrowMut<WebSocket>,
    kind: TunnelKind,
) {
    let mut socket = socket;
    let socket: &mut WebSocket = socket.borrow_mut();
    run_browser_session(gateway, server_id, socket, kind, Bytes::new(), None).await;
}

/// A shell in a container: the start payload is the container id (already validated by the route: it becomes an argument of `docker exec`
/// on the host, VEZHA-196).
pub(crate) async fn run_docker_exec_session(
    gateway: Arc<dyn AgentGateway>,
    server_id: Uuid,
    container_id: String,
    socket: impl std::borrow::BorrowMut<WebSocket>,
) {
    let mut socket = socket;
    let socket: &mut WebSocket = socket.borrow_mut();
    run_browser_session(
        gateway,
        server_id,
        socket,
        TunnelKind::DockerExec,
        Bytes::from(container_id),
        None,
    )
    .await;
}

/// How a send to the browser ended (see [`relay_send`]).
pub(crate) enum RelaySend {
    Sent,
    /// The socket is gone or broken.
    Failed(axum::Error),
    /// The gateway cut the tunnel because the browser stopped reading while this send was
    /// waiting for it (VEZHA-241); the message was not sent.
    Stalled,
}

/// Sends `message` to the browser, or gives up when the gateway cuts the tunnel for a stall
/// (VEZHA-241). A browser that has stopped reading holds `socket.send` for good once the kernel
/// buffers are full, and the dropped sender of the channel cannot interrupt a send that is
/// already in progress: without this the relay task and the socket stayed until the browser read
/// again (the QA of VEZHA-241 saw no exit for 70 s). A send that is dropped half way leaves its
/// frame whole in the WebSocket's write buffer, so a close frame can still follow it. A relayed
/// tunnel never cuts its consumer (its `stalled` stays pending), so for it this is a plain send.
pub(crate) async fn relay_send(
    socket: &mut WebSocket,
    message: Message,
    watch: &dyn TunnelWatch,
) -> RelaySend {
    tokio::select! {
        sent = socket.send(message) => match sent {
            Ok(()) => RelaySend::Sent,
            Err(error) => RelaySend::Failed(error),
        },
        () = watch.stalled() => RelaySend::Stalled,
    }
}

/// The close code the browser of a stalled tunnel is told (RFC 6455 1013, "try again later"): the
/// session was closed because its output was not read, and a new one may be opened.
pub(crate) const STALLED_TUNNEL_CLOSE_CODE: u16 = 1013;

/// The reason of that close frame.
pub(crate) const STALLED_TUNNEL_CLOSE_REASON: &str =
    "the session was closed: its output was not being read";

/// How long the relay of a stalled tunnel waits for the socket to take that close frame. A browser
/// that really stopped reading has a full socket, so the frame mostly does not fit and the
/// socket is dropped after this (the browser then sees the end of the connection); a browser
/// that was cut off while still reading, or that reads again at once, gets the frame.
pub(crate) const STALLED_TUNNEL_CLOSE_WAIT: StdDuration = StdDuration::from_secs(1);

/// Tells the browser of a tunnel the hub closed for a stall that the session ended, then lets the
/// socket go (the caller returns and drops it): bounded, never waits for the browser.
pub(crate) async fn tell_stalled_browser(socket: &mut WebSocket) {
    let frame = axum::extract::ws::CloseFrame {
        code: STALLED_TUNNEL_CLOSE_CODE,
        reason: STALLED_TUNNEL_CLOSE_REASON.into(),
    };
    let _ = tokio::time::timeout(
        STALLED_TUNNEL_CLOSE_WAIT,
        socket.send(Message::Close(Some(frame))),
    )
    .await;
}

/// The close code the browser of a NATS-relayed tunnel is told when the node that held the agent's
/// stream says the stream ended (VEZHA-240): RFC 6455 1000, a normal close (the session is over;
/// nothing went wrong on the browser's side).
pub(crate) const AGENT_GONE_CLOSE_CODE: u16 = 1000;

/// The reason of that close frame.
pub(crate) const AGENT_GONE_CLOSE_REASON: &str = "the agent's connection ended";

/// Tells the browser of a tunnel whose agent's STREAM ended (a NATS-relayed tunnel, VEZHA-240; a
/// local tunnel whose channel the hub closed, VEZHA-147) with a normal close frame and the reason
/// the frontend reconnects on; a session the agent ended has its own reason
/// ([`tell_browser_session_ended`]). Bounded like [`tell_stalled_browser`] (the caller then leaves its loop, runs the same
/// cleanup as for a stop and drops the socket).
pub(crate) async fn tell_browser_agent_gone(socket: &mut WebSocket) {
    tell_browser_close(socket, AGENT_GONE_CLOSE_REASON).await;
}

/// The same close frame with the reason of a session the AGENT reported over (VEZHA-147): the
/// frontend reconnects after any other close, never after this one (a shell that exited must not
/// respawn in a loop).
pub(crate) async fn tell_browser_session_ended(socket: &mut WebSocket) {
    tell_browser_close(socket, grpc_modes::SESSION_ENDED_CLOSE_REASON).await;
}

pub(crate) async fn tell_browser_close(socket: &mut WebSocket, reason: &'static str) {
    let frame = axum::extract::ws::CloseFrame {
        code: AGENT_GONE_CLOSE_CODE,
        reason: reason.into(),
    };
    let _ = tokio::time::timeout(
        STALLED_TUNNEL_CLOSE_WAIT,
        socket.send(Message::Close(Some(frame))),
    )
    .await;
}

/// One message of the browser, carried to the agent through the tunnel: input is a frame by its kind, a resize (a JSON text, in a binary or a
/// text message) is a resize frame, a VNC message is VNC traffic whatever it looks like. `false` ends the session: the browser closed or broke
/// the socket, or a DATA frame could not be sent (the agent is gone, or the frame is over the limit of the port, which every shape refuses
/// alike since O5c). A resize or a text message that could not be sent is ignored.
pub(crate) async fn handle_ws_to_tunnel(
    tx: &dyn TunnelTx,
    kind: TunnelKind,
    msg: Option<Result<Message, axum::Error>>,
    audit: Option<&mut TerminalAuditCtx>,
) -> bool {
    match msg {
        Some(Ok(Message::Binary(data))) => {
            if kind == TunnelKind::Vnc {
                tx.send(TunnelFrame {
                    kind: FrameKind::Vnc,
                    payload: data,
                })
                .await
                .is_ok()
            } else if is_resize_json(&data) {
                let _ = tx
                    .send(TunnelFrame {
                        kind: FrameKind::TerminalResize,
                        payload: data,
                    })
                    .await;
                true
            } else {
                // the audit of the typed line, before the bytes go (a terminal only: the other kinds have none)
                if let Some(audit) = audit {
                    audit.feed(&data);
                }
                tx.send(TunnelFrame {
                    kind: FrameKind::TerminalData,
                    payload: data,
                })
                .await
                .is_ok()
            }
        }
        Some(Ok(Message::Text(text))) => handle_ws_text_to_tunnel(tx, kind, &text).await,
        Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => true,
        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => false,
    }
}

/// A text message of the browser: VNC traffic as it is; for a terminal only a resize command is carried, anything else is ignored. The session
/// goes on whatever the send answered.
pub(crate) async fn handle_ws_text_to_tunnel(
    tx: &dyn TunnelTx,
    kind: TunnelKind,
    text: &str,
) -> bool {
    if kind == TunnelKind::Vnc {
        let _ = tx
            .send(TunnelFrame {
                kind: FrameKind::Vnc,
                payload: Bytes::copy_from_slice(text.as_bytes()),
            })
            .await;
    } else if let Ok(r) = serde_json::from_str::<ResizeCommand>(text) {
        if r.action == "resize" {
            let _ = tx
                .send(TunnelFrame {
                    kind: FrameKind::TerminalResize,
                    payload: Bytes::copy_from_slice(text.as_bytes()),
                })
                .await;
        }
    }
    true
}

/// WebSocket / SSE auth — cookie + Authorization header only
/// (TASK-039-D, closed in v1.11.30). The legacy `?token=` query
/// string fallback was removed because access tokens in URL query
/// strings land in browser history, access logs, and referrer
/// headers. The `query_token` argument is still threaded so the
/// route signatures don't need to change, but it's intentionally
/// ignored.
pub(crate) fn extract_streaming_token<'a>(
    headers: &'a HeaderMap,
    _query_token: &'a Option<String>,
) -> Option<&'a str> {
    extract_bearer_token(headers)
}

/// The text of that refusal: fixed, it never repeats the `Origin` it refuses.
pub(crate) const WS_ORIGIN_REFUSED_TEXT: &str = "WebSocket origin is not allowed";

/// With `INSECURE_DEV_COOKIES` (development only): the origins of the frontend dev server
/// (`ng serve`, port 4200, `frontend/proxy.conf.json` forwards `/api` with `ws: true` and keeps
/// the browser's `Origin`), in the normalised form of [`parse_public_base_url`].
pub(crate) const WS_DEV_ORIGINS: &[&str] = &["http://localhost:4200", "http://127.0.0.1:4200"];

/// May a WebSocket handshake with these headers go on (VEZHA-144, cross-site WebSocket
/// hijacking)?
///
/// * no `Origin` header: yes, as before. Browsers always send one on a WebSocket handshake, so a
///   request without it is not a page of another site: it is an agent, curl or a test;
/// * more than one `Origin` header, a value that is not visible ASCII, `null`, anything that is
///   not exactly `scheme://host[:port]` (a path, a query, user info, a trailing slash, white
///   space): no;
/// * otherwise the origin, normalised by [`parse_public_base_url`] (the parser of
///   `PUBLIC_BASE_URL`: lower-case host, default port dropped), must EQUAL the origin of
///   `public_base_url` (compared whole: `https://app.example.com.evil.test` and prefixes do not
///   pass). Without a `PUBLIC_BASE_URL` (it is optional, the stack ships it commented out) the
///   origin must be `http(s)` on the host of the request's own `Host` header, which a browser
///   of another site cannot forge. With `dev_origins` (`INSECURE_DEV_COOKIES`) the dev server
///   origins of [`WS_DEV_ORIGINS`] pass as well.
pub(crate) fn ws_origin_allowed(
    headers: &HeaderMap,
    public_base_url: Option<&str>,
    dev_origins: bool,
) -> bool {
    let mut values = headers.get_all(header::ORIGIN).iter();
    let Some(first) = values.next() else {
        return true;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    // (the URL parser is lenient about `https:/host`, `https:host` and `https:///host`, and about a
    // trailing slash: a browser sends none of them, so none passes)
    let Some((_, rest)) = raw.split_once("://") else {
        return false;
    };
    if raw != raw.trim() || raw.ends_with('/') || rest.starts_with(['/', '\\']) {
        return false;
    }
    let Ok(origin) = parse_public_base_url(raw) else {
        return false;
    };
    // (VEZHA-144 QA) A browser serialises an origin canonically: lower-case scheme and host, the
    // default port left out, an IP address in its canonical spelling. The URL parser is more
    // lenient than that (`app%2eexample.com`, `host:`, `host:0443`, `127.1`, `2130706433`, an
    // IPv6 address written long), and the check is "exactly the normalised origin": the header
    // must BE the normalised origin (any case), or that origin with its default port spelled out.
    let lowered = raw.to_ascii_lowercase();
    let default_port = if origin.starts_with("https:") {
        443
    } else {
        80
    };
    if lowered != origin && lowered != format!("{origin}:{default_port}") {
        return false;
    }
    if dev_origins && WS_DEV_ORIGINS.contains(&origin.as_str()) {
        return true;
    }
    match public_base_url {
        Some(base) => origin == base,
        None => {
            let mut hosts = headers.get_all(header::HOST).iter();
            let (Some(host), None) = (hosts.next(), hosts.next()) else {
                return false;
            };
            let Ok(host) = host.to_str() else {
                return false;
            };
            ["https", "http"].iter().any(|scheme| {
                parse_public_base_url(&format!("{scheme}://{host}")).is_ok_and(|own| own == origin)
            })
        }
    }
}

/// The Origin check every WebSocket upgrade handler calls FIRST, before the credential is read and
/// before anything is audited, registered or started (VEZHA-144): a handshake from a page of
/// another site is a 403 here, nothing upgraded. The rule is [`ws_origin_allowed`].
pub(crate) fn require_allowed_ws_origin(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    if ws_origin_allowed(
        headers,
        state.public_base_url.as_deref(),
        state.ws_dev_origins,
    ) {
        Ok(())
    } else {
        // 0x000B0004: the refusal of a WebSocket handshake whose `Origin` is not the application's
        // own (VEZHA-144), one code for the four upgrade routes. A literal, like every other 403
        // code of this file, so the role-refusal inventory can classify it (it is not a role
        // gate: NOT_A_ROLE_GATE in role_refusal_log_tests.rs).
        Err(ApiError::forbidden(0x000B0004, WS_ORIGIN_REFUSED_TEXT))
    }
}
