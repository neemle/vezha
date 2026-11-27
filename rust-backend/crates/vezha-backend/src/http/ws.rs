// VEZHA-37: the WebSocket tunnels and the session tick (slice H10).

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
    let pool = &state.business_db;
    let client_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*client_guard;
    let unavailable = || {
        ApiError::service_unavailable(
            ERR_REMOTE_SESSION_GATE_UNAVAILABLE,
            "remote-control availability temporarily unavailable",
        )
    };
    let paused = match client
        .query_opt(
            "SELECT platform_paused FROM servers WHERE id = $1",
            &[&server_id],
        )
        .await
    {
        Ok(Some(row)) => row.get::<_, bool>("platform_paused"),
        Ok(None) => {
            return Err(ApiError::not_found(
                codes::ERR_SERVER_NOT_FOUND,
                "Server not found",
            ));
        }
        Err(err) => {
            warn!(%server_id, error = %error_chain(&err), "paused lookup failed; answering 503");
            return Err(unavailable());
        }
    };
    if paused {
        return Err(ApiError::forbidden(
            codes::ERR_REMOTE_SESSION_SERVER_PAUSED,
            "Remote-control sessions are not available on a paused server",
        ));
    }
    match try_effective_license_level(client, server_id).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(ApiError::forbidden(
            codes::ERR_REMOTE_SESSION_NO_LICENCE,
            "An active license is required for remote-control sessions on this server",
        )),
        Err(err) => {
            warn!(%server_id, error = %error_chain(&err), "license lookup failed; answering 503");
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
    let hub = state.agent_hub.clone();
    let nats = state.nats_client.clone();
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
                run_terminal_session_with_audit(hub, nats, server_id, &mut socket, &mut audit_ctx),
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
    let hub = state.agent_hub.clone();
    let nats = state.nats_client.clone();
    let audit = RemoteSessionAudit::new(&state, &headers, cluster_id, &auth, server_id);
    let recheck = SessionRecheck::RemoteControl { server_id, auth };
    Ok(ws.on_upgrade(move |mut socket| async move {
        let _stream_permit = stream_permit;
        let audited = remote_session_has_agent(&hub, nats.is_some(), server_id).await;
        audit.open(audited, "VncOpen", serde_json::json!({})).await;
        let ended = run_ws_with_session_watchdog(
            watchdog_state,
            user_id,
            recheck,
            run_tunnel_session(hub, nats, server_id, &mut socket, 3, 4, "vnc"),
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
    hub: &grpc_modes::AgentHub,
    has_nats: bool,
    server_id: Uuid,
) -> bool {
    hub.is_online(server_id).await || has_nats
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
    let hub = state.agent_hub.clone();
    let nats = state.nats_client.clone();
    let audit = RemoteSessionAudit::new(&state, &headers, cluster_id, &auth, server_id);
    let audited_id = audit_container_id(&container_id);
    let recheck = SessionRecheck::RemoteControl { server_id, auth };
    Ok(ws.on_upgrade(move |mut socket| async move {
        let _stream_permit = stream_permit;
        let audited = remote_session_has_agent(&hub, nats.is_some(), server_id).await;
        let metadata = serde_json::json!({ "container_id": audited_id });
        audit
            .open(audited, "DockerExecOpen", metadata.clone())
            .await;
        let ended = run_ws_with_session_watchdog(
            watchdog_state,
            user_id,
            recheck,
            run_docker_exec_session(hub, nats, server_id, container_id, &mut socket),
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

pub(crate) async fn run_tunnel_session(
    hub: Arc<grpc_modes::AgentHub>,
    nats: Option<async_nats::Client>,
    server_id: Uuid,
    socket: impl std::borrow::BorrowMut<WebSocket>,
    start_cmd: i32,
    stop_cmd: i32,
    kind: &str,
) {
    let mut socket = socket;
    let socket: &mut WebSocket = socket.borrow_mut();
    if hub.is_online(server_id).await {
        run_tunnel_local(&hub, server_id, socket, start_cmd, stop_cmd, kind).await;
    } else if let Some(nats) = nats {
        let start_kind = nats_start_kind(start_cmd);
        let stop_kind = nats_stop_kind(stop_cmd);
        run_tunnel_via_nats(
            &hub,
            &nats,
            server_id,
            socket,
            kind,
            start_kind,
            stop_kind,
            &[],
        )
        .await;
    } else {
        let _ = socket.close().await;
    }
}

pub(crate) fn nats_start_kind(cmd: i32) -> &'static str {
    match cmd {
        3 => "start-vnc",
        16 => "start-docker-exec",
        _ => "start-terminal",
    }
}

pub(crate) fn nats_stop_kind(cmd: i32) -> &'static str {
    match cmd {
        4 => "stop-vnc",
        17 => "stop-docker-exec",
        _ => "stop-terminal",
    }
}

pub(crate) async fn run_tunnel_local(
    hub: &Arc<grpc_modes::AgentHub>,
    server_id: Uuid,
    socket: &mut WebSocket,
    start_cmd: i32,
    stop_cmd: i32,
    kind: &str,
) {
    let session_id = Uuid::new_v4().to_string();
    // See run_terminal_local_with_audit for buffer-size rationale.
    let (tunnel_tx, tunnel_rx) = mpsc::channel::<Vec<u8>>(2048);
    // RAII guard: see run_terminal_local_with_audit for rationale.
    let tunnel_guard = hub
        .register_tunnel_with_stop(server_id, session_id.clone(), tunnel_tx, Some(stop_cmd))
        .await;
    let mut stop_guard = AgentStopOnDrop::local(hub, server_id, stop_cmd, &session_id);
    let params = HashMap::from([("session_id".to_string(), session_id.clone())]);
    // (to the stream the tunnel was recorded on, or to nobody: see run_terminal_local_with_audit)
    if hub
        .fire_command_on_tunnel(&tunnel_guard, start_cmd, params)
        .await
        .is_err()
    {
        let _ = socket.close().await;
    } else {
        relay_local_loop(
            hub,
            server_id,
            &session_id,
            socket,
            tunnel_rx,
            kind,
            &tunnel_guard,
        )
        .await;
    }
    // no stop to a stream that never ran the session (see run_terminal_local_with_audit)
    if !tunnel_guard.agent_stream_ended() {
        let stop_params = HashMap::from([("session_id".to_string(), session_id.clone())]);
        let _ = hub.fire_command(server_id, stop_cmd, stop_params).await;
    }
    stop_guard.disarm();
    // tunnel_guard's Drop deregisters the tunnel as it goes out of scope.
}

pub(crate) async fn relay_local_loop(
    hub: &grpc_modes::AgentHub,
    server_id: Uuid,
    session_id: &str,
    socket: &mut WebSocket,
    mut tunnel_rx: mpsc::Receiver<Vec<u8>>,
    kind: &str,
    tunnel_guard: &grpc_modes::TunnelGuard,
) {
    // 10 s keeps us comfortably under a 60 s L7 ingress idle timeout.
    let mut ping_interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
    ping_interval.tick().await; // skip immediate first tick
    // the hub closed the channel: the agent's stream ended or the agent reported the session over
    // (VEZHA-147)
    let mut agent_side_over = false;
    loop {
        tokio::select! {
            data = tunnel_rx.recv() => {
                match data {
                    Some(bytes) => {
                        if !matches!(
                            relay_send(socket, Message::Binary(bytes.into()), tunnel_guard).await,
                            RelaySend::Sent
                        ) {
                            break;
                        }
                    }
                    None => {
                        agent_side_over = true;
                        break;
                    }
                }
            }
            msg = socket.next() => {
                if !handle_ws_to_local(hub, server_id, session_id, msg, kind).await { break; }
            }
            _ = ping_interval.tick() => {
                if !matches!(
                    relay_send(socket, Message::Ping(Vec::new().into()), tunnel_guard).await,
                    RelaySend::Sent
                ) {
                    break;
                }
            }
        }
    }
    // the hub closed the tunnel because this browser stopped reading (VEZHA-241): tell it
    if tunnel_guard.closed_for_stall() {
        tell_stalled_browser(socket).await;
    } else if agent_side_over {
        tell_browser_agent_side_over(socket, tunnel_guard.agent_ended_session()).await;
    }
}

/// How a send to the browser ended (see [`relay_send`]).
pub(crate) enum RelaySend {
    Sent,
    /// The socket is gone or broken.
    Failed(axum::Error),
    /// The hub closed the tunnel because the browser stopped reading while this send was
    /// waiting for it (VEZHA-241); the message was not sent.
    Stalled,
}

/// Sends `message` to the browser, or gives up when the hub closes the tunnel for a stall
/// (VEZHA-241). A browser that has stopped reading holds `socket.send` for good once the kernel
/// buffers are full, and the dropped sender of the channel cannot interrupt a send that is
/// already in progress: without this the relay task and the socket stayed until the browser read
/// again (the QA of VEZHA-241 saw no exit for 70 s). A send that is dropped half way leaves its
/// frame whole in the WebSocket's write buffer, so a close frame can still follow it.
pub(crate) async fn relay_send(
    socket: &mut WebSocket,
    message: Message,
    tunnel_guard: &grpc_modes::TunnelGuard,
) -> RelaySend {
    tokio::select! {
        sent = socket.send(message) => match sent {
            Ok(()) => RelaySend::Sent,
            Err(error) => RelaySend::Failed(error),
        },
        () = tunnel_guard.stalled() => RelaySend::Stalled,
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

/// The close frame of a local tunnel whose channel the hub closed (VEZHA-147): the session-ended
/// one when the agent reported the session over, the stream-end one otherwise.
pub(crate) async fn tell_browser_agent_side_over(socket: &mut WebSocket, session_ended: bool) {
    if session_ended {
        tell_browser_session_ended(socket).await;
    } else {
        tell_browser_agent_gone(socket).await;
    }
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

pub(crate) async fn handle_ws_to_local(
    hub: &grpc_modes::AgentHub,
    server_id: Uuid,
    session_id: &str,
    msg: Option<Result<Message, axum::Error>>,
    kind: &str,
) -> bool {
    match msg {
        Some(Ok(Message::Binary(data))) => {
            if kind == "vnc" {
                hub.send_vnc_data(server_id, session_id, data.to_vec(), 2)
                    .await
                    .is_ok()
            } else if is_resize_json(&data) {
                let _ = hub
                    .send_terminal_data(server_id, session_id, data.to_vec(), 2)
                    .await;
                true
            } else {
                hub.send_terminal_data(server_id, session_id, data.to_vec(), 1)
                    .await
                    .is_ok()
            }
        }
        Some(Ok(Message::Text(text))) => {
            handle_ws_text_to_local(hub, server_id, session_id, &text, kind).await
        }
        Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => true,
        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => false,
    }
}

pub(crate) async fn handle_ws_text_to_local(
    hub: &grpc_modes::AgentHub,
    server_id: Uuid,
    session_id: &str,
    text: &str,
    kind: &str,
) -> bool {
    if kind == "vnc" {
        let _ = hub
            .send_vnc_data(server_id, session_id, text.as_bytes().to_vec(), 2)
            .await;
    } else if let Ok(r) = serde_json::from_str::<ResizeCommand>(text) {
        if r.action == "resize" {
            let _ = hub
                .send_terminal_data(server_id, session_id, text.as_bytes().to_vec(), 2)
                .await;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_tunnel_via_nats(
    hub: &grpc_modes::AgentHub,
    nats: &async_nats::Client,
    server_id: Uuid,
    socket: &mut WebSocket,
    kind: &str,
    start_kind: &str,
    stop_kind: &str,
    start_payload: &[u8],
) {
    let session_id = Uuid::new_v4().to_string();
    let out_subject = format!("vezha.tunnel-out.{session_id}.>");
    let Ok(mut sub) = nats.subscribe(out_subject.clone()).await else {
        let _ = socket.close().await;
        return;
    };
    let start_subj = format!("vezha.tunnel.{server_id}.to-agent.{session_id}.{start_kind}");
    if nats_auth::publish(nats, start_subj, start_payload.to_vec())
        .await
        .is_err()
    {
        let _ = sub.unsubscribe().await;
        let _ = socket.close().await;
        return;
    }
    let stop_subj = format!("vezha.tunnel.{server_id}.to-agent.{session_id}.{stop_kind}");
    let mut stop_guard = AgentStopOnDrop::nats(nats, stop_subj.clone());
    // counted by the dashboard until this function returns, however it ends (VEZHA-149)
    let _live_session = hub.track_remote_session(
        server_id,
        grpc_modes::TunnelKind::from_nats_stop_kind(stop_kind),
    );
    let final_sub = relay_nats_loop(
        hub,
        nats,
        server_id,
        &session_id,
        kind,
        socket,
        sub,
        out_subject,
    )
    .await;
    let _ = nats_auth::publish(nats, stop_subj, Vec::new()).await;
    stop_guard.disarm();
    if let Some(mut s) = final_sub {
        let _ = s.unsubscribe().await;
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_nats_loop(
    hub: &grpc_modes::AgentHub,
    nats: &async_nats::Client,
    server_id: Uuid,
    session_id: &str,
    kind: &str,
    socket: &mut WebSocket,
    mut sub: async_nats::Subscriber,
    out_subject: String,
) -> Option<async_nats::Subscriber> {
    // 10 s keeps us comfortably under a 60 s L7 ingress idle timeout.
    let mut ping_interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
    ping_interval.tick().await;
    // Re-subscribe if the NATS tunnel-out subject goes quiet — same
    // reason as run_terminal_nats_with_audit (non-JetStream publishes
    // during a NATS reconnect are dropped). Terminal agents emit a
    // heartbeat every 15 s, VNC fires ~10 fps; 25 s of silence on
    // either is evidence the sub missed traffic.
    let mut refresh_interval = tokio::time::interval(tokio::time::Duration::from_secs(5));
    refresh_interval.tick().await;
    let mut last_rx_at = std::time::Instant::now();
    let silence_threshold = std::time::Duration::from_secs(25);
    // See run_terminal_nats_with_audit for the rationale on backoff.
    let mut resub_attempts: u32 = 0;
    const RESUB_MAX_ATTEMPTS: u32 = 6;
    loop {
        tokio::select! {
            msg = sub.next() => {
                match msg {
                    Some(msg) => {
                        // VEZHA-174: see run_terminal_nats_with_audit
                        // VEZHA-210: a frame that does not verify is dropped (one bounded warn)
                        let Some(payload) = nats_auth::open(msg.subject.as_str(), &msg.payload) else { continue };
                        match hub.classify_tunnel_out(
                            msg.subject.as_str(), session_id, server_id, payload.len(),
                        ) {
                            grpc_modes::TunnelOutVerdict::Refused => continue,
                            // VEZHA-240: see run_terminal_nats_with_audit
                            grpc_modes::TunnelOutVerdict::Closed => {
                                tell_browser_agent_gone(socket).await;
                                break;
                            }
                            // VEZHA-147: the agent reported the session over: the close
                            // reason the frontend does not reconnect on
                            grpc_modes::TunnelOutVerdict::Ended => {
                                tell_browser_session_ended(socket).await;
                                break;
                            }
                            grpc_modes::TunnelOutVerdict::Payload => {}
                        }
                        last_rx_at = std::time::Instant::now();
                        resub_attempts = 0;
                        if socket.send(Message::Binary(payload.to_vec().into())).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        if resub_attempts >= RESUB_MAX_ATTEMPTS { break; }
                        let delay = resub_backoff(resub_attempts);
                        resub_attempts += 1;
                        tokio::time::sleep(delay).await;
                        match nats.subscribe(out_subject.clone()).await {
                            Ok(new_sub) => {
                                sub = new_sub;
                                last_rx_at = std::time::Instant::now();
                            }
                            Err(_) => continue,
                        }
                    }
                }
            }
            ws_msg = socket.next() => {
                if !handle_ws_to_nats(nats, server_id, session_id, kind, ws_msg).await { break; }
            }
            _ = ping_interval.tick() => {
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() { break; }
            }
            _ = refresh_interval.tick() => {
                if last_rx_at.elapsed() > silence_threshold {
                    if resub_attempts >= RESUB_MAX_ATTEMPTS { break; }
                    let _ = sub.unsubscribe().await;
                    let delay = resub_backoff(resub_attempts);
                    resub_attempts += 1;
                    tokio::time::sleep(delay).await;
                    match nats.subscribe(out_subject.clone()).await {
                        Ok(new_sub) => {
                            sub = new_sub;
                            last_rx_at = std::time::Instant::now();
                            tracing::warn!(
                                %session_id, %kind,
                                "tunnel NATS sub re-subscribed after {}s silence",
                                silence_threshold.as_secs()
                            );
                        }
                        Err(e) => {
                            tracing::warn!(%session_id, %kind, %e, "tunnel NATS re-subscribe failed");
                            break;
                        }
                    }
                }
            }
        }
    }
    Some(sub)
}

/// Exponential backoff for NATS sub.next()→None resubscribe attempts.
/// 0 → 0s (first attempt is immediate), then 250 ms doubling to a 5 s cap.
/// Total wait through 6 attempts ≈ 0+0.25+0.5+1+2+4 = ~7.75 s, which is
/// long enough to bridge a typical NATS reconnect without spinning the
/// CPU when the connection is genuinely down.
pub(crate) fn resub_backoff(attempt: u32) -> std::time::Duration {
    if attempt == 0 {
        return std::time::Duration::ZERO;
    }
    let ms = 250u64.saturating_mul(1u64 << (attempt - 1).min(5));
    std::time::Duration::from_millis(ms.min(5_000))
}

pub(crate) async fn handle_ws_to_nats(
    nats: &async_nats::Client,
    server_id: Uuid,
    session_id: &str,
    kind: &str,
    msg: Option<Result<Message, axum::Error>>,
) -> bool {
    match msg {
        Some(Ok(Message::Binary(data))) => {
            let suffix = if kind == "terminal" {
                if is_resize_json(&data) {
                    "terminal-resize"
                } else {
                    "terminal-data"
                }
            } else {
                kind
            };
            let subj = format!("vezha.tunnel.{server_id}.to-agent.{session_id}.{suffix}");
            nats_auth::publish(nats, subj, data.to_vec()).await.is_ok()
        }
        Some(Ok(Message::Text(text))) => {
            handle_ws_text_to_nats(nats, server_id, session_id, kind, &text).await
        }
        Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => true,
        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => false,
    }
}

pub(crate) async fn handle_ws_text_to_nats(
    nats: &async_nats::Client,
    server_id: Uuid,
    session_id: &str,
    kind: &str,
    text: &str,
) -> bool {
    if kind == "terminal" {
        if let Ok(r) = serde_json::from_str::<ResizeCommand>(text) {
            if r.action == "resize" {
                let subj =
                    format!("vezha.tunnel.{server_id}.to-agent.{session_id}.terminal-resize");
                let _ = nats_auth::publish(nats, subj, text.as_bytes().to_vec()).await;
            }
        }
    } else {
        let subj = format!("vezha.tunnel.{server_id}.to-agent.{session_id}.{kind}");
        let _ = nats_auth::publish(nats, subj, text.as_bytes().to_vec()).await;
    }
    true
}

pub(crate) async fn run_docker_exec_session(
    hub: Arc<grpc_modes::AgentHub>,
    nats: Option<async_nats::Client>,
    server_id: Uuid,
    container_id: String,
    socket: impl std::borrow::BorrowMut<WebSocket>,
) {
    let mut socket = socket;
    let socket: &mut WebSocket = socket.borrow_mut();
    if hub.is_online(server_id).await {
        run_docker_exec_local(&hub, server_id, container_id, socket).await;
    } else if let Some(nats) = nats {
        run_tunnel_via_nats(
            &hub,
            &nats,
            server_id,
            socket,
            "terminal",
            "start-docker-exec",
            "stop-docker-exec",
            container_id.as_bytes(),
        )
        .await;
    } else {
        let _ = socket.close().await;
    }
}

pub(crate) async fn run_docker_exec_local(
    hub: &Arc<grpc_modes::AgentHub>,
    server_id: Uuid,
    container_id: String,
    socket: &mut WebSocket,
) {
    let session_id = Uuid::new_v4().to_string();
    // See run_terminal_local_with_audit for buffer-size rationale.
    let (tunnel_tx, tunnel_rx) = mpsc::channel::<Vec<u8>>(2048);
    // RAII guard: see run_terminal_local_with_audit for rationale.
    let tunnel_guard = hub
        .register_tunnel_with_stop(server_id, session_id.clone(), tunnel_tx, Some(17))
        .await;
    let mut stop_guard = AgentStopOnDrop::local(hub, server_id, 17, &session_id);
    let params = HashMap::from([
        ("session_id".to_string(), session_id.clone()),
        ("container_id".to_string(), container_id),
    ]);
    if hub
        .fire_command_on_tunnel(&tunnel_guard, 16, params)
        .await
        .is_err()
    {
        let _ = socket.close().await;
    } else {
        relay_local_loop(
            hub,
            server_id,
            &session_id,
            socket,
            tunnel_rx,
            "terminal",
            &tunnel_guard,
        )
        .await;
    }
    // no stop to a stream that never ran the session (see run_terminal_local_with_audit)
    if !tunnel_guard.agent_stream_ended() {
        let stop_params = HashMap::from([("session_id".to_string(), session_id.clone())]);
        let _ = hub.fire_command(server_id, 17, stop_params).await;
    }
    stop_guard.disarm();
    // tunnel_guard's Drop deregisters the tunnel as it goes out of scope.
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
