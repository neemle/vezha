use super::*;

/// How long a telemetry sample stays in the cache (the key's time to live): the agent sends one every second or so, a server that
/// stops sending is "no sample" half a minute later.
const TELEMETRY_CACHE_TTL: StdDuration = StdDuration::from_secs(30);

/// The gate of the warning for a telemetry `SET` that FAILED: one line per 30 s per hub, with the count it held back (VEZHA-36 O2b: a
/// cache that is down fails at once, so without it every sample of every agent would log). A function here, not an expression in the
/// hub's constructor, to keep the root file at its size.
pub(super) fn redis_failed_log_gate() -> crate::log_gate::IntervalGate {
    crate::log_gate::IntervalGate::new(StdDuration::from_secs(30))
}

/// Stores the sample as the latest one of `server_id` in the cache (VEZHA-36 O2b: through the `CacheStore` port; the command is
/// `SET vezha:telemetry:{server} <protobuf> EX 30`, which the adapter owns).
pub(super) async fn publish_telemetry_to_redis(
    hub: &AgentHub,
    cache: &crate::SharedCache,
    server_id: Uuid,
    sample: &grpc::TelemetrySample,
) {
    use prost::Message;
    let snapshot = bytes::Bytes::from(sample.encode_to_vec());
    // bounded (VEZHA-171): the adapter has a backstop of its own (2 s), and a Redis that never answers must not hold the agent's loop
    // for longer than the gate's bound; the sample is stored in the hub whatever Redis does
    hub.publish_to_redis_bounded(async {
        match cache
            .put_latest_telemetry(server_id, snapshot, TELEMETRY_CACHE_TTL)
            .await
        {
            Ok(()) => true,
            // no cache in this deployment (`REDIS_CONNECTION` unset): nothing to publish, nothing to say (the sample is in the hub)
            Err(vezha_application::CacheError::NotConfigured) => true,
            Err(e) => {
                if let Some(held_back) = hub.redis_publish_failed_log.due(std::time::Instant::now())
                {
                    warn!(%e, %server_id, held_back, "failed to publish telemetry to Redis");
                }
                false
            }
        }
    })
    .await;
}

/// Publish telemetry to NATS for the AlertEvaluator to consume.
/// Serialises the protobuf sample as JSON with server_id and session metadata.
pub(super) async fn publish_telemetry_to_nats(
    hub: &AgentHub,
    nats: &Option<async_nats::Client>,
    server_id: Uuid,
    sample: &grpc::TelemetrySample,
) {
    let Some(nats) = nats else { return };
    let metrics: Vec<serde_json::Value> = sample
        .metrics
        .iter()
        .map(|m| {
            serde_json::json!({
                "metric_key": m.metric_key,
                "labels": m.labels,
                "value": m.value,
            })
        })
        .collect();
    let payload = serde_json::json!({
        "server_id": server_id,
        "session_id": sample.session_id,
        "seq": sample.seq,
        "metrics": metrics,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    // bounded (VEZHA-171): a wedged NATS must not hold the agent's loop, the sample is stored
    hub.publish_to_nats_bounded("telemetry", async {
        nats.publish("vezha.telemetry.accepted", bytes.into())
            .await
            .is_ok()
    })
    .await;
}

/// Publishes a tunnel frame of the agent behind `server_id` for the browser node of the session,
/// on `vezha.tunnel-out.<session>.<kind>.<server id>` (VEZHA-174), but only for a session that
/// browser node opened for THIS agent ([`AgentHub::route_agent_tunnel_frame`]): a session id
/// the agent merely names (another agent's, one that does not exist, one with dots or
/// wildcards in it) publishes nothing. The server id is the authenticated identity of the
/// stream, never a field of the frame. The browser node's `vezha.tunnel-out.<session>.>`
/// subscription also matches the older `<session>.<kind>` subject, so the extra token needs no
/// change of subscription (rolling upgrade).
pub(super) async fn relay_tunnel_to_nats(
    hub: &AgentHub,
    nats: &Option<async_nats::Client>,
    (server_id, generation): (Uuid, StreamGeneration),
    session_id: &str,
    kind: &str,
    data: &[u8],
) {
    let Some(nats) = nats else { return };
    if hub
        .route_agent_tunnel_frame(session_id, server_id, generation, kind, data.len())
        .await
        != TunnelFrameRoute::Publish
    {
        return;
    }
    let subject = format!("vezha.tunnel-out.{session_id}.{kind}.{server_id}");
    // bounded (VEZHA-171): a wedged NATS must not hold the agent's loop; the frame is dropped
    if hub
        .publish_to_nats_bounded("tunnel frame", async {
            crate::nats_auth::publish(nats, subject, data.to_vec())
                .await
                .is_ok()
        })
        .await
    {
        hub.tunnel_relay.published.fetch_add(1, Ordering::Relaxed);
    }
}

/// Runs in ingress mode: listens for command and tunnel requests from
/// business-api via NATS, forwards them to the locally connected agent.
pub(super) async fn run_nats_command_listener(
    nats: Option<async_nats::Client>,
    hub: Arc<AgentHub>,
    server_id: Uuid,
    cancel: tokio_util::sync::CancellationToken,
) {
    let Some(nats) = nats else {
        info!(%server_id, "NATS relay disabled (no client)");
        return;
    };
    let cmd_cancel = cancel.clone();
    let cfg_cancel = cancel.clone();
    let mode_cancel = cancel.clone();
    let cmd_task = tokio::spawn(run_nats_cmd_sub(
        nats.clone(),
        hub.clone(),
        server_id,
        cmd_cancel,
    ));
    let tun_task = tokio::spawn(run_nats_tunnel_sub(
        nats.clone(),
        hub.clone(),
        server_id,
        cancel,
    ));
    let mode_task = tokio::spawn(run_mode_republisher(
        nats.clone(),
        hub.clone(),
        server_id,
        INPUT_MODE_REPUBLISH_INTERVAL,
        mode_cancel,
    ));
    let cfg_task = tokio::spawn(run_nats_config_sub(nats, hub, server_id, cfg_cancel));
    let _ = cmd_task.await;
    let _ = tun_task.await;
    let _ = cfg_task.await;
    let _ = mode_task.await;
}

async fn run_nats_cmd_sub(
    nats: async_nats::Client,
    hub: Arc<AgentHub>,
    server_id: Uuid,
    cancel: tokio_util::sync::CancellationToken,
) {
    let subject = format!("vezha.cmd.{server_id}");
    let Ok(mut sub) = nats.subscribe(subject.clone()).await else {
        warn!(%server_id, "failed to subscribe to NATS cmd subject");
        return;
    };
    info!(%server_id, %subject, "NATS cmd relay active");
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            msg = sub.next() => {
                let Some(msg) = msg else { break };
                debug!(%server_id, "received NATS cmd message");
                handle_nats_command(&hub, server_id, msg, &nats).await;
            }
        }
    }
    info!(%server_id, "NATS cmd relay stopped");
    let _ = sub.unsubscribe().await;
}

async fn run_nats_tunnel_sub(
    nats: async_nats::Client,
    hub: Arc<AgentHub>,
    server_id: Uuid,
    cancel: tokio_util::sync::CancellationToken,
) {
    let subject = format!("vezha.tunnel.{server_id}.>");
    let Ok(mut sub) = nats.subscribe(subject.clone()).await else {
        warn!(%server_id, "failed to subscribe to NATS tunnel subject");
        return;
    };
    info!(%server_id, %subject, "NATS tunnel relay active");
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            msg = sub.next() => {
                let Some(msg) = msg else { break };
                handle_nats_tunnel(&hub, server_id, msg, &nats).await;
            }
        }
    }
    info!(%server_id, "NATS tunnel relay stopped");
    let _ = sub.unsubscribe().await;
}

/// Subscribe to `vezha.config.{server_id}` for config updates from business-api.
/// Forwards as ConfigUpdate to the agent via gRPC.
pub(super) async fn run_nats_config_sub(
    nats: async_nats::Client,
    hub: Arc<AgentHub>,
    server_id: Uuid,
    cancel: tokio_util::sync::CancellationToken,
) {
    let subject = format!("vezha.config.{server_id}");
    let Ok(mut sub) = nats.subscribe(subject.clone()).await else {
        warn!(%server_id, "failed to subscribe to NATS config subject");
        return;
    };
    info!(%server_id, %subject, "NATS config relay active");
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            msg = sub.next() => {
                let Some(msg) = msg else { break };
                // VEZHA-210: a push that does not verify is dropped (one bounded warn)
                let Some(body) = crate::nats_auth::open(msg.subject.as_str(), &msg.payload) else {
                    continue;
                };
                // Parse the JSON payload: { "active_collectors": [10, 11, 12, 1, ...] }
                if let Ok(payload) = serde_json::from_slice::<serde_json::Value>(body) {
                    let active: Vec<i32> = payload
                        .get("active_collectors")
                        .and_then(|v| v.as_array())
                        .map(|arr| arr.iter().filter_map(|v| v.as_i64().map(|n| n as i32)).collect())
                        .unwrap_or_default();
                    let proc_limit = payload
                        .get("process_entry_limit")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0) as i32;

                    // Cache the remote on-demand config so the policy loop
                    // merges it instead of overwriting with zeros.
                    {
                        // Extract on-demand features (Processes=1, Containers=2, Services=3)
                        let mut on_demand_features: Vec<i32> = active.iter()
                            .filter(|&&f| f == grpc::CollectionFeature::Processes as i32
                                || f == grpc::CollectionFeature::Containers as i32
                                || f == grpc::CollectionFeature::Services as i32)
                            .copied()
                            .collect();
                        // The web collectors (WebStats=16) are a system collector in the list
                        // above, so a viewer of them has a field of its own (VEZHA-155).
                        if payload
                            .get("web_stats_viewers")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                        {
                            on_demand_features.push(grpc::CollectionFeature::WebStats as i32);
                        }
                        let mut remote = hub.remote_on_demand.write().await;
                        remote.insert(server_id, RemoteOnDemand {
                            process_entry_limit: proc_limit,
                            active_features: on_demand_features,
                        });
                    }

                    // Push merged config (policy loop system metrics + remote on-demand)
                    hub.push_collection_config(server_id).await;
                }
            }
        }
    }
    info!(%server_id, "NATS config relay stopped");
    let _ = sub.unsubscribe().await;
}

pub(super) async fn handle_nats_command(
    hub: &AgentHub,
    server_id: Uuid,
    msg: async_nats::Message,
    nats: &async_nats::Client,
) {
    handle_nats_command_with(crate::nats_auth::global(), hub, server_id, msg, nats).await;
}

/// [`handle_nats_command`] with the message authentication given (VEZHA-210): with a key, a
/// message that is not signed for this subject, fresh and not seen before never reaches the agent
/// (dropped, one bounded warn); the reply is signed for the reply subject.
pub(crate) async fn handle_nats_command_with(
    auth: Option<&crate::nats_auth::NatsAuth>,
    hub: &AgentHub,
    server_id: Uuid,
    msg: async_nats::Message,
    nats: &async_nats::Client,
) {
    #[derive(serde::Deserialize)]
    struct CmdReq {
        command_type: i32,
        #[serde(default)]
        params: HashMap<String, String>,
    }
    // the reply subject the command arrived with is part of the MAC: a command re-published with
    // another inbox (to redirect the answer) does not verify
    let Some(body) = crate::nats_auth::open_reply_with(
        auth,
        msg.subject.as_str(),
        msg.reply.as_ref().map(|r| r.as_str()),
        &msg.payload,
    ) else {
        return;
    };
    let Ok(req) = serde_json::from_slice::<CmdReq>(body) else {
        return;
    };
    let result = hub
        .send_command(server_id, req.command_type, req.params)
        .await;
    let reply_json = command_reply_json(result);
    let bytes = serde_json::to_vec(&reply_json).unwrap_or_default();
    if let Some(reply_to) = msg.reply {
        let body = crate::nats_auth::seal_with(auth, reply_to.as_str(), bytes);
        let _ = nats.publish(reply_to, body).await;
    }
}

/// The body of the reply to a relayed command. The agent's own answer keeps its three fields. A
/// hub error (no agent here, the wait ended, the send failed, the waiter was dropped) is a
/// TRANSPORT failure, not a command the agent ran and failed: it carries `transport_error` (a
/// [`HubErrorKind::wire`] word) next to the old fields, so the business node answers it as it
/// answers the local hub's errors (502 / 504). The old fields stay (`success: false`, the text in
/// `error`), so a business node of the version before this field reads the reply as it always did
/// (a domain failure), and a reply of an old ingress node, which has no field, stays one.
pub(crate) fn command_reply_json(result: Result<grpc::CommandResult, String>) -> serde_json::Value {
    match result {
        Ok(r) => serde_json::json!({
            "success": r.success, "output": r.output, "error": r.error,
        }),
        Err(e) => serde_json::json!({
            "success": false, "output": "", "error": e,
            "transport_error": HubErrorKind::classify(&e).wire(),
        }),
    }
}

pub(super) async fn handle_nats_tunnel(
    hub: &AgentHub,
    server_id: Uuid,
    msg: async_nats::Message,
    nats: &async_nats::Client,
) {
    handle_nats_tunnel_with(crate::nats_auth::global(), hub, server_id, msg, nats).await;
}

/// [`handle_nats_tunnel`] with the message authentication given (VEZHA-210): a tunnel message
/// that does not verify opens, feeds or closes nothing.
pub(crate) async fn handle_nats_tunnel_with(
    auth: Option<&crate::nats_auth::NatsAuth>,
    hub: &AgentHub,
    server_id: Uuid,
    msg: async_nats::Message,
    _nats: &async_nats::Client,
) {
    let Some(body) = crate::nats_auth::open_with(auth, msg.subject.as_str(), &msg.payload) else {
        return;
    };
    // Subject: vezha.tunnel.{server_id}.to-agent.{session_id}.{kind}
    let parts: Vec<&str> = msg.subject.as_str().split('.').collect();
    if parts.len() < 6 {
        return;
    }
    if parts[3] != "to-agent" {
        return;
    }
    let session_id = parts[4];
    let kind = parts[5];
    dispatch_tunnel_action(hub, server_id, session_id, kind, body.to_vec()).await;
}

pub(super) async fn dispatch_tunnel_action(
    hub: &AgentHub,
    server_id: Uuid,
    session_id: &str,
    kind: &str,
    payload: Vec<u8>,
) {
    match kind {
        "terminal-data" => {
            let _ = hub
                .send_terminal_data(server_id, session_id, payload, 1)
                .await;
        }
        "terminal-resize" => {
            let _ = hub
                .send_terminal_data(server_id, session_id, payload, 2)
                .await;
        }
        "vnc" => {
            let _ = hub.send_vnc_data(server_id, session_id, payload, 2).await;
        }
        _ => dispatch_tunnel_command(hub, server_id, session_id, kind, payload).await,
    }
}

async fn dispatch_tunnel_command(
    hub: &AgentHub,
    server_id: Uuid,
    session_id: &str,
    kind: &str,
    payload: Vec<u8>,
) {
    let cmd = match kind {
        "start-terminal" => 8,
        "stop-terminal" => 9,
        "start-vnc" => 3,
        "stop-vnc" => 4,
        "start-docker-exec" => 16,
        "stop-docker-exec" => 17,
        _ => return,
    };
    let mut params = HashMap::from([("session_id".to_string(), session_id.to_string())]);
    if cmd == 16 {
        // The payload is the container id a publisher on `vezha.tunnel.*` chose (VEZHA-210: who
        // can publish there is not decided here). Check it with the rule the HTTP routes use
        // (VEZHA-196) before it reaches the agent: defence in depth, the agent checks it too.
        // A missing, non-UTF-8 or invalid id starts nothing.
        let valid = std::str::from_utf8(&payload)
            .ok()
            .filter(|id| vezha_domain::validation::is_valid_container_id(id));
        let Some(cid) = valid else {
            warn!(
                %server_id,
                session_id,
                payload_len = payload.len(),
                payload = ?String::from_utf8_lossy(&payload).chars().take(64).collect::<String>(),
                "dropped a start-docker-exec tunnel command: the container id is missing or invalid"
            );
            return;
        };
        params.insert("container_id".to_string(), cid.to_string());
    }
    // The session the browser node names is the one this agent may feed from now on, and only
    // until its stop (VEZHA-174): the agent-to-NATS direction publishes frames of recorded
    // sessions only. Nothing is started for a session that cannot be recorded.
    if matches!(cmd, 3 | 8 | 16) {
        match hub.record_nats_session(server_id, session_id).await {
            NatsSessionRecord::Recorded => {}
            // no stream here (a relay that outlived its agent, or the agent is on another
            // node): the start would have reached nobody, as before
            NatsSessionRecord::Offline => return,
            record => {
                let total = hub
                    .tunnel_relay
                    .start_refused
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                if let Some(suppressed) =
                    hub.tunnel_relay.log_start.permit(std::time::Instant::now())
                {
                    warn!(
                        %server_id, kind, ?record, total, suppressed,
                        session_id = ?log_session_id(session_id),
                        "dropped a tunnel start: its session cannot be recorded for this agent"
                    );
                }
                return;
            }
        }
    } else {
        hub.forget_nats_session(server_id, session_id).await;
    }
    let _ = hub.fire_command(server_id, cmd, params).await;
}

#[cfg(test)]
mod qa_g1d_target_tests;

/// VEZHA-36 O2b: the golden of the three Redis call sites, written before they moved onto the CacheStore port (plain, against the scripted
/// RESP server; the real-Redis twin carries `real_redis` in its names and is run by scripts/ci/adapter-redis-tests.sh).
#[cfg(test)]
mod redis_golden_tests;

#[cfg(test)]
mod redis_golden_real_tests;

/// VEZHA-36 O2b QA: the differential of the three call sites against the transcript of the code before O2b (the seam, the scripted server,
/// the golden; see the header of the test file).
#[cfg(test)]
mod qa_o2b_diff_seam_tests;

#[cfg(test)]
mod qa_o2b_diff_tests;

/// The same against a REAL Redis (ignored; `real_redis` in the names: run by scripts/ci/adapter-redis-tests.sh).
#[cfg(test)]
mod qa_o2b_real_diff_tests;

/// VEZHA-36 O1b: the golden of the NATS sites of this file (and of the hub's config push) as they behaved before they moved onto the
/// `EventBus` port.
#[cfg(test)]
mod o1b_golden_tests;

/// The same sites against a REAL server end to end (ignored; `real_nats` in the names: run by scripts/ci/adapter-nats-tests.sh).
#[cfg(test)]
mod o1b_real_tests;
