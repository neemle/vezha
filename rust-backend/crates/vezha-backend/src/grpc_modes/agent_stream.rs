use super::*;

/// Bounds the refusal warning of [`check_tunnel_frame_size`]: one line per window for the whole
/// process (VEZHA-148 TL).
static TUNNEL_FRAME_REFUSED_WARN: crate::log_gate::LogGate = crate::log_gate::LogGate::new();
const TUNNEL_FRAME_REFUSED_WARN_WINDOW: StdDuration = StdDuration::from_secs(60);

/// Refuses a tunnel frame the agent could not read ([`TUNNEL_FRAME_MAX_BYTES`]). Nothing is
/// queued and the content is never logged (it is the user's keystrokes or input), only its size.
pub(super) fn check_tunnel_frame_size(len: usize) -> Result<(), String> {
    if len > TUNNEL_FRAME_MAX_BYTES {
        // The NATS path and the resize-shaped frames of the WebSocket path ignore the error and
        // keep the session open, so a sender could make this one line per frame: one line per
        // window for the whole process, counting what it held back (the `LogGate` of
        // VEZHA-213, as in `owner_gate`).
        if let Some(held_back) = TUNNEL_FRAME_REFUSED_WARN
            .admit(std::time::Instant::now(), TUNNEL_FRAME_REFUSED_WARN_WINDOW)
        {
            warn!(
                bytes = len,
                limit = TUNNEL_FRAME_MAX_BYTES,
                similar_refusals_held_back = held_back,
                "tunnel frame for an agent refused: it is larger than one agent message may be"
            );
        }
        return Err(format!(
            "Tunnel frame too large: {len} bytes, at most {TUNNEL_FRAME_MAX_BYTES}"
        ));
    }
    Ok(())
}

pub(super) fn extract_hello(message: grpc::AgentToServer) -> Result<grpc::Hello, Status> {
    let Some(payload) = message.payload else {
        return Err(fixed(Code::InvalidArgument, "[0x000C0005] missing payload"));
    };
    match payload {
        grpc::agent_to_server::Payload::Hello(hello) => Ok(hello),
        _ => Err(fixed(
            Code::InvalidArgument,
            "[0x000C0006] first message must be hello payload",
        )),
    }
}

pub(super) async fn read_first_message(
    inbound: &mut tonic::Streaming<grpc::AgentToServer>,
) -> Result<Option<grpc::AgentToServer>, Status> {
    inbound.message().await.map_err(|cause| {
        // The peer is not authenticated yet. What it gets is one fixed text (VEZHA-176): the
        // tonic status of a decode failure carries the decoder's own words, the size it found and
        // the limit, which say nothing to an agent and a lot about the build. The server log gets
        // the gRPC code of the failure only: the decoder's text holds values the peer chose.
        warn!(
            grpc_code = ?cause.code(),
            "agent stream: the first message could not be read (undecodable, over the size limit or cut off)"
        );
        fixed(Code::Internal, "[0x000C0007] failed to read first message")
    })
}

/// The address stored in `servers.last_ip` (shown to the owner, never used for a decision): the
/// agent's own report when it is an address, else the address the ingress resolved
/// (`TrustedProxies::client_address`). VEZHA-161: the geo blocks no longer read the agent's report
/// at all, see `load_geo_facts` and `lookup_geo_place`.
pub(super) fn effective_ip_for_record(
    hello: &grpc::Hello,
    client_ip: Option<IpAddr>,
) -> Option<String> {
    if !hello.agent_public_ip.is_empty() && hello.agent_public_ip.parse::<IpAddr>().is_ok() {
        return Some(hello.agent_public_ip.clone());
    }
    client_ip.map(|ip| ip.to_string())
}

pub(super) async fn resolve_admission(
    db: &Client,
    hello: &grpc::Hello,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    replay: &crate::nonce_cache::ReplayGuard,
    // the two ports of the hello: the MCP store (the capabilities) and the agent runtime (the policy, the licence, the pin, the hello)
    (mcp_store, runtime): (
        &dyn vezha_application::McpStore,
        &dyn vezha_application::AgentRuntime,
    ),
    client_cert: Option<(&GrpcRuntimeState, &axum::http::HeaderMap)>,
) -> Result<(Option<Uuid>, grpc::Welcome), Status> {
    let Some(server_id) = Uuid::parse_str(&hello.server_id).ok() else {
        return Ok((None, rejected_welcome("Invalid server_id")));
    };

    // TASK-039-A residual — verify the agent's HMAC over the Hello
    // payload. If the server has a secret recorded (it ran
    // mint_cert at least once on a v0.8.24+ agent), the HMAC is
    // mandatory. Otherwise (legacy agent, no secret stored yet),
    // we accept the Hello unverified for backward compat, but only
    // when the server has been seen before (VEZHA-158: a never-seen,
    // secret-less server is refused like an unknown one).
    //
    // VEZHA-176: this is ALSO the lookup of the server (one query, whether the id exists or
    // not), and every way of failing it is one answer: the peer is not told whether the id
    // exists or which part of the proof was wrong. The real cause is logged, with the id only.
    let identity =
        verify_hello_identity(db, server_id, hello, LegacyHelloPolicy::from_env()).await?;
    if let HelloIdentity::Refused(cause) = identity {
        log_identity_refusal(
            &UNKNOWN_SERVER_HELLO_WARN,
            std::time::Instant::now(),
            UNKNOWN_SERVER_HELLO_WARN_WINDOW,
            server_id,
            cause,
        );
        return Ok((None, identity_refusal()));
    }
    // VEZHA-177: the forwarded client certificate, a second factor (`CLIENT_CERT_MODE`; `None`
    // when it is `off`). Counted in `observe`, refused in `enforce` with the answer of every
    // identity failure; before the nonce is remembered, so a refused hello burns no proof.
    if let Some((state, headers)) = client_cert
        && !state
            .client_cert_admits(headers, server_id, "Hello")
            .await
            .admitted
    {
        log_identity_refusal(
            &UNKNOWN_SERVER_HELLO_WARN,
            std::time::Instant::now(),
            UNKNOWN_SERVER_HELLO_WARN_WINDOW,
            server_id,
            IdentityCause::ClientCertRefused,
        );
        return Ok((None, identity_refusal()));
    }
    // VEZHA-159: a proof is good ONCE. The nonce of a proof that verified is remembered, and a
    // second hello with the same (server, nonce) is refused with the answer of a wrong proof
    // (it must not be told apart). A legacy hello proved nothing and remembers nothing. This
    // comes BEFORE the owner gate below: a replayed capture must not learn "cluster disabled"
    // (that answer is only for a hello whose proof is still fresh).
    if matches!(
        identity,
        HelloIdentity::Proven | HelloIdentity::ProvenPending(_)
    ) && replay
        .admit(
            server_id,
            &hello.identity_nonce_hex,
            hello.identity_timestamp,
        )
        .await
        .is_err()
    {
        log_identity_refusal(
            &UNKNOWN_SERVER_HELLO_WARN,
            std::time::Instant::now(),
            UNKNOWN_SERVER_HELLO_WARN_WINDOW,
            server_id,
            IdentityCause::Replayed,
        );
        return Ok((None, identity_refusal()));
    }
    // the owner gate (VEZHA-163): before anything is written for this hello
    if !server_owner_may_run_agents(db, server_id).await? {
        return Ok((None, cluster_disabled_welcome()));
    }
    // VEZHA-181: the first proof with the pending secret of a renewal is its acknowledgement: the
    // secret becomes the current one and the old one is retired. A promotion that finds nothing to
    // promote (the pending secret expired or was replaced since the proof was checked) refuses
    // the hello like a wrong proof; the agent's old secret, if it was not retired, is still good.
    if let HelloIdentity::ProvenPending(secret) = &identity
        && !identity_rotation::promote(db, server_id, secret, identity_rotation::Via::Hello).await?
    {
        log_identity_refusal(
            &UNKNOWN_SERVER_HELLO_WARN,
            std::time::Instant::now(),
            UNKNOWN_SERVER_HELLO_WARN_WINDOW,
            server_id,
            IdentityCause::ProofMismatch,
        );
        return Ok((None, identity_refusal()));
    }
    // The policy (licence, pause, geo blocks) is decided BEFORE the hello is written to the
    // server row: a hello refused because its geo check cannot be made (VEZHA-161) leaves no
    // version, address or `last_seen_at` behind.
    let mut policy = resolve_hello_policy(runtime, server_id, client_ip, geoip).await?;
    // Record agent version, arch, last_ip, and last_seen_at from Hello.
    // Best-effort: ignore errors (column may not exist yet on very old schemas).
    //
    // The client's text is bounded and cleaned here, AFTER the HMAC above was checked over the
    // raw signed bytes, and never logged (VEZHA-169); nothing left means "not sent".
    let agent_ver: Option<String> =
        stored_hello_text(&hello.agent_version, AGENT_VERSION_MAX_BYTES);
    let arch: Option<String> = stored_hello_text(&hello.arch, OTHER_TEXT_MAX_BYTES);
    // `last_ip` is shown to the owner: the agent's own report when it is an address, else the
    // resolved client address. It decides nothing (VEZHA-161).
    let record_ip: Option<String> = effective_ip_for_record(hello, client_ip);
    // `has_gui` — the agent always sends a concrete bool, but legacy
    // agents still send the proto default (false). We don't have a
    // way to distinguish "no GUI" from "old agent", so the UI treats
    // a NULL column as "unknown → show the Remote Desktop button as
    // before". Persist as Some(b) and let the column stay non-null
    // once a modern agent connects.
    let has_gui: bool = hello.has_gui;
    let _ = runtime
        .record_hello(
            server_id,
            vezha_application::HelloRecord {
                agent_version: agent_ver,
                arch,
                last_ip: record_ip,
                has_gui,
            },
        )
        .await;
    // VEZHA-25 A3 (N2): the capabilities, BOUNDED (at most 32 entries of at most 64 bytes), in a
    // statement of their own so that a database without the column loses nothing above
    crate::mcp::capabilities::record_hello_capabilities(mcp_store, server_id, &hello.capabilities)
        .await;
    // VEZHA-1: the hello is admitted (any refusal returned above): its address is pinned when
    // that can change anything (F5) and the policy did not ignore it for a geo block (F3), and the
    // mode is decided again against the pin that STANDS afterwards, so that of two hellos racing
    // for the first pin of a server only the winner is Active (F7).
    settle_hello_pin(runtime, server_id, client_ip, &mut policy).await;
    let welcome = grpc::Welcome {
        admission: 1,
        rejection_reason: 0,
        rejection_message: String::new(),
        ingest_mode: policy.ingest_mode,
        ignore_reasons: policy.ignore_reasons,
        effective_license: policy.effective_license,
        license_expires_at: policy.license_expires_at,
        ip_mismatch_policy: policy.ip_mismatch_policy,
        effective_ip: policy.effective_ip,
        pinned_ip: policy.pinned_ip,
        metric_config: Some(grpc::MetricConfig {
            topn_size: parse_env_i32("VEZHA_TOPN_DEFAULT", 50),
            metric_windows: HashMap::new(),
            watches: Vec::new(),
            watch_ttl_seconds: 0,
            process_entry_limit: parse_env_i32("VEZHA_PROCESS_ENTRY_LIMIT", 200),
            favorite_cmdlines: Vec::new(),
            active_collectors: Vec::new(), // empty = collect all (initial state)
        }),
    };
    Ok((Some(server_id), welcome))
}

pub(super) async fn send_welcome(
    tx: &mpsc::Sender<Result<grpc::ServerToAgent, Status>>,
    welcome: grpc::Welcome,
) -> Result<(), Status> {
    let msg = grpc::ServerToAgent {
        payload: Some(grpc::server_to_agent::Payload::Welcome(welcome)),
    };
    tx.send(Ok(msg))
        .await
        .map_err(|_| fixed(Code::Internal, "[0x000C0008] send failed"))
}

pub(super) fn wrap_stream(
    rx: mpsc::Receiver<Result<grpc::ServerToAgent, Status>>,
) -> Response<AgentStreamResponse> {
    Response::new(Box::pin(ReceiverStream::new(rx)))
}

/// Keeps the stream of a REJECTED hello open for the linger (`IngressLimits::reject_linger`, a few
/// seconds) so the rejected `Welcome` that is queued reaches the agent, reads and drops whatever the
/// agent sends meanwhile, and then closes it (the response ends cleanly: the agent already handles
/// the end of a stream). It ends sooner when the agent closes its side first. Before VEZHA-170 this
/// held the stream open for as long as the client cared to (40 of 40 after an hour of stream time).
/// The permit is released with the task, on every way out.
pub(super) fn close_rejected_stream(
    tx: mpsc::Sender<Result<grpc::ServerToAgent, Status>>,
    mut inbound: tonic::Streaming<grpc::AgentToServer>,
    permit: StreamPermit,
    ingress: Arc<IngressGuard>,
) {
    let linger = ingress.limits().reject_linger;
    tokio::spawn(async move {
        let _permit = permit;
        let _hold = tx;
        let drain = async {
            loop {
                match inbound.message().await {
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
        };
        if tokio::time::timeout(linger, drain).await.is_err() {
            ingress.note_reject_closed_by_linger();
        }
    });
}

/// The read loop of one agent stream. It ends when the agent's stream ends or fails, and (VEZHA-175)
/// when `evicted` is cancelled: a newer stream of the same server replaced this one in the hub
/// and told it. The cancel is observed while waiting for the next message AND while handling one
/// (a handler stuck on a stalled tunnel consumer must not keep an evicted stream alive), so an
/// evicted stream can no longer store telemetry, publish or deliver tunnel bytes after its
/// current await; a message handled in the window before the cancel is seen is still refused by
/// the generation guard of [`AgentHub::store_telemetry`].
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_agent_loop(
    hub: &AgentHub,
    server_id: Uuid,
    generation: StreamGeneration,
    evicted: tokio_util::sync::CancellationToken,
    mut inbound: tonic::Streaming<grpc::AgentToServer>,
    to_agent: mpsc::Sender<Result<grpc::ServerToAgent, Status>>,
    cache: crate::SharedCache,
    nats: Option<crate::SharedBus>,
    runtime: Arc<dyn vezha_application::AgentRuntime>,
) {
    // The validation state of THIS stream (VEZHA-172): a reconnect is a new stream and starts
    // with a full bucket and no sequence expectation.
    let mut ingest = StreamIngest::new(tokio::time::Instant::now());
    // The presence refresh of THIS stream (VEZHA-173): `servers.last_seen_at` moves at most once
    // per window while accepted telemetry or heartbeats arrive; never awaited here.
    let mut last_seen = LastSeenRefresher::new(runtime, server_id, hub.agent_frames.clone());
    loop {
        let message = tokio::select! {
            biased;
            _ = evicted.cancelled() => {
                info!(%server_id, generation, "agent stream cancelled (evicted by a newer stream, or its owner is out): read loop ends");
                break;
            }
            message = inbound.message() => message,
        };
        match message {
            Ok(Some(mut msg)) => {
                // A telemetry frame that fails the ingress rules is dropped here, counted and
                // logged; the stream itself is never closed for it.
                if let Some(grpc::agent_to_server::Payload::Telemetry(sample)) =
                    msg.payload.as_mut()
                    && !screen_telemetry(hub, server_id, generation, sample, &mut ingest)
                {
                    continue;
                }
                // an accepted sample or a heartbeat: the agent is alive (VEZHA-173)
                if matches!(
                    msg.payload,
                    Some(
                        grpc::agent_to_server::Payload::Telemetry(_)
                            | grpc::agent_to_server::Payload::Heartbeat(_)
                    )
                ) {
                    last_seen.alive();
                }
                tokio::select! {
                    biased;
                    _ = evicted.cancelled() => {
                        info!(%server_id, generation, "agent stream cancelled (evicted by a newer stream, or its owner is out): read loop ends");
                        break;
                    }
                    _ = handle_agent_message(hub, server_id, generation, msg, &cache, &nats) => {}
                }
            }
            Ok(None) => break,
            Err(err) => {
                // A message that cannot be read in the middle of the stream (not protobuf, cut
                // off, over the size limit): the agent is told one fixed status instead of an
                // end with no reason (VEZHA-173, the style of VEZHA-176). The cause goes to the
                // log as the gRPC code only: the decoder's text carries values the peer chose.
                // A connection that FAILED (a reset, a broken pipe) is not a message that cannot
                // be read: it is counted apart and the stream ends as it always did, with no
                // status. `try_send`: an agent that stopped reading (a full channel) is not
                // waited for.
                if hub
                    .agent_frames
                    .note_read_failure(server_id, generation, &err)
                {
                    let _ = to_agent.try_send(Err(fixed(
                        Code::Internal,
                        "[0x000C0018] agent message could not be read",
                    )));
                }
                break;
            }
        }
    }
}

/// Runs the ingress rules of VEZHA-172 ([`crate::telemetry_ingest`]) on one telemetry sample of a
/// stream: rate, then sequence, then the content (non-finite values and the reserved `license.*`
/// names are removed from the sample in place). Returns `false` when the whole frame is dropped.
/// The drop is counted in the hub's counters and written to the log as numbers only (never a
/// metric name or value: both are agent-controlled), at most one line per window per stream.
/// Whatever the answer, the stream stays open.
fn screen_telemetry(
    hub: &AgentHub,
    server_id: Uuid,
    generation: StreamGeneration,
    sample: &mut grpc::TelemetrySample,
    ingest: &mut StreamIngest,
) -> bool {
    let (admission, log) = ingest.admit(sample, tokio::time::Instant::now(), &hub.telemetry_ingest);
    if let Some(dropped) = log {
        warn!(
            %server_id,
            generation,
            rate_limited = dropped.rate_limited,
            duplicate_seq = dropped.duplicate,
            replayed_seq = dropped.replayed,
            non_finite_values = dropped.non_finite,
            reserved_license_metrics = dropped.reserved,
            malformed_entries = dropped.malformed,
            over_limit_entries = dropped.over_limit,
            "agent telemetry dropped at ingress since the last line of this stream (counts only)"
        );
    }
    admission == Admission::Accept
}

pub(super) async fn handle_agent_message(
    hub: &AgentHub,
    server_id: Uuid,
    generation: StreamGeneration,
    msg: grpc::AgentToServer,
    cache: &crate::SharedCache,
    nats: &Option<crate::SharedBus>,
) {
    // No catch-all arm below (VEZHA-173): a frame kind added to the proto must be decided here,
    // and one nothing uses is COUNTED, never silently dropped.
    let Some(payload) = msg.payload else {
        hub.agent_frames
            .note_unconsumed(server_id, UnconsumedFrame::Empty);
        return;
    };
    match payload {
        grpc::agent_to_server::Payload::Telemetry(mut sample) => {
            // TEST ONLY (VEZHA-200): the planted panic of the stream task
            #[cfg(test)]
            if hub.panic_on_telemetry.load(Ordering::SeqCst) {
                panic!("planted panic in the agent stream task (VEZHA-200 test)");
            }
            // VEZHA-160: a stream whose ingest mode is not Active (paused, unlicensed, ignored,
            // geo-blocked: the mode it was told at the hello or at the last refresh) neither
            // stores nor publishes its telemetry, whatever its agent does; the drop is counted.
            // Heartbeats, events and command results of the stream do not come through here.
            if let Some(reason) = hub.ingest_drop_reason(server_id, generation) {
                hub.ingest_mode_drops.record(reason);
                return;
            }
            // The sample was screened by `screen_telemetry` in the read loop: whatever licence
            // metric the agent reported is already gone (VEZHA-172), so this one, computed by
            // the backend, is the only `license.*` the sample carries.
            // Inject cached license metric into the telemetry
            if let Some(days) = hub.get_license_days(server_id).await {
                sample.metrics.push(grpc::MetricPoint {
                    metric_key: "license.days_until_expiry".to_string(),
                    labels: HashMap::new(),
                    value: days,
                });
            }
            if hub
                .store_telemetry(server_id, generation, sample.clone())
                .await
            {
                publish_telemetry_to_redis(hub, cache, server_id, &sample).await;
                publish_telemetry_to_nats(hub, nats, server_id, &sample).await;
            }
        }
        grpc::agent_to_server::Payload::CommandResult(result) => {
            let cid = result.command_id.clone();
            // server_id is the authenticated identity of the inbound
            // agent stream — passed through so the hub can verify the
            // result is coming from the agent the command was sent to.
            hub.deliver_command_result(&cid, result, server_id).await;
        }
        // VEZHA-147: the frame that says the session is over (`Exited` of a terminal or a docker
        // exec; `Stopped` of a VNC capture, the end of the session its agent started) relays the
        // payload it carries, if any, and then ends the session so that the browser's socket
        // closes. A VNC `Error` is only a notice (the agent keeps the session), so it is traffic.
        grpc::agent_to_server::Payload::TerminalData(td) => {
            let over = td.action == grpc::TerminalAction::Exited as i32;
            // the echo mode the agent reports (VEZHA-205) is recorded BEFORE the frame's bytes
            // are relayed: the prompt and the mode that goes with it reach the browser side
            // in that order. The field is never relayed as bytes.
            if !over {
                note_terminal_input_mode(
                    hub,
                    nats,
                    (server_id, generation),
                    &td.session_id,
                    td.input_mode,
                )
                .await;
            }
            relay_agent_tunnel_frame(
                hub,
                nats,
                (server_id, generation),
                &td.session_id,
                "terminal",
                td.data,
                over,
            )
            .await;
        }
        grpc::agent_to_server::Payload::VncData(vd) => {
            let over = vd.action == grpc::VncAction::Stopped as i32;
            relay_agent_tunnel_frame(
                hub,
                nats,
                (server_id, generation),
                &vd.session_id,
                "vnc",
                vd.data,
                over,
            )
            .await;
        }
        // The heartbeat refreshed `last_seen_at` in the read loop (`LastSeenRefresher`); the
        // product has no store or view for it, nor for the two event kinds (see `agent_frames`).
        grpc::agent_to_server::Payload::Heartbeat(_) => hub
            .agent_frames
            .note_unconsumed(server_id, UnconsumedFrame::Heartbeat),
        grpc::agent_to_server::Payload::UserSessionEvent(_) => hub
            .agent_frames
            .note_unconsumed(server_id, UnconsumedFrame::UserSession),
        grpc::agent_to_server::Payload::RemovableStorageEvent(_) => hub
            .agent_frames
            .note_unconsumed(server_id, UnconsumedFrame::RemovableStorage),
        // the stream's Hello was read before this loop: nothing a later one says is used
        grpc::agent_to_server::Payload::Hello(_) => hub
            .agent_frames
            .note_unconsumed(server_id, UnconsumedFrame::RepeatedHello),
    }
}

/// One `TerminalData` / `VncData` frame of an agent: relayed to the NATS browser nodes and to the
/// local tunnel of the session, as before. `session_over` (the frame is the agent's `Exited` /
/// `Stopped`, VEZHA-147): the payload is relayed only when there is one (an empty message is no
/// traffic: the browser got an empty message and a socket that stayed open), then the session
/// ends ([`AgentHub::end_session_of_agent`]). A frame that ends nothing and relays nothing is
/// still counted as one that named no session, as every frame was.
async fn relay_agent_tunnel_frame(
    hub: &AgentHub,
    nats: &Option<crate::SharedBus>,
    (server_id, generation): (Uuid, StreamGeneration),
    session_id: &str,
    kind: &str,
    data: Vec<u8>,
    session_over: bool,
) {
    let silent_end = session_over && data.is_empty();
    if !silent_end {
        relay_tunnel_to_nats(hub, nats, (server_id, generation), session_id, kind, &data).await;
        hub.deliver_tunnel_data_from(session_id, data, server_id, generation)
            .await;
    }
    if session_over
        && !hub
            .end_session_of_agent(session_id, server_id, generation, nats)
            .await
        && silent_end
    {
        hub.agent_frames.note_unrouted_tunnel_frame();
    }
}

/// Records the echo mode a `TerminalData` frame carries ([`AgentHub::note_input_mode`]) and, when
/// the session is relayed over NATS and the mode CHANGED, publishes it for the browser node on
/// `vezha.tunnel-mode.<session>.<server id>` (a 1-byte body: 0 unknown, 1 echo, 2 no echo). The
/// subject is NOT under `vezha.tunnel-out.*`: an older browser node relays everything there to
/// the browser as terminal output. The server id is the authenticated identity of the stream,
/// never a field of the frame. An agent that never reports a mode (absent field = unknown, no
/// change) publishes nothing.
async fn note_terminal_input_mode(
    hub: &AgentHub,
    nats: &Option<crate::SharedBus>,
    (server_id, generation): (Uuid, StreamGeneration),
    session_id: &str,
    input_mode: i32,
) {
    let mode = crate::terminal_audit_mode::InputMode::from_wire(input_mode);
    let Some(changed) = hub
        .note_input_mode(session_id, server_id, generation, mode)
        .await
    else {
        return;
    };
    let Some(nats) = nats else { return };
    // bounded (VEZHA-171): a wedged NATS must not hold the agent's loop
    let published = hub
        .publish_to_nats_bounded("tunnel input mode", async {
            crate::nats_calls::publish_tunnel_mode(
                &**nats,
                session_id,
                server_id,
                vec![changed.as_u8()],
            )
            .await
            .is_ok()
        })
        .await;
    if !published {
        // dropped (wedged or paused NATS): the record forgets what it published, so that the
        // next frame of the agent (every output frame carries the mode) publishes it again
        hub.forget_published_input_mode(session_id, server_id).await;
    }
}

/// One round of the periodic re-publish (VEZHA-205 F4): the CURRENT mode of every NATS session of
/// `server_id` whose mode is known, one byte on the session's mode subject, bounded like the
/// publish of a change. Nothing is published for a session whose mode is unknown, so an agent that
/// reports no mode (every fielded agent) causes no message at all. Returns how many were published.
pub(crate) async fn republish_input_modes(
    hub: &AgentHub,
    nats: &crate::SharedBus,
    server_id: Uuid,
) -> usize {
    let mut published = 0;
    for (session_id, mode) in hub.known_input_modes(server_id).await {
        let sent = hub
            .publish_to_nats_bounded("tunnel input mode repeat", async {
                crate::nats_calls::publish_tunnel_mode(
                    &**nats,
                    &session_id,
                    server_id,
                    vec![mode.as_u8()],
                )
                .await
                .is_ok()
            })
            .await;
        published += usize::from(sent);
    }
    published
}

/// The ticker of [`republish_input_modes`] for one agent (started with the agent's NATS listener,
/// ends with it): every `every`, until `cancel`.
pub(super) async fn run_mode_republisher(
    nats: crate::SharedBus,
    hub: Arc<AgentHub>,
    server_id: Uuid,
    every: StdDuration,
    cancel: tokio_util::sync::CancellationToken,
) {
    let mut ticker = tokio::time::interval(every);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = ticker.tick() => {
                republish_input_modes(&hub, &nats, server_id).await;
            }
        }
    }
}

#[cfg(test)]
mod qa_g1e_stream_target_tests;
