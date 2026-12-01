use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use uuid::Uuid;

use super::proto::{
    agent_control_client::AgentControlClient,
    agent_to_server, server_to_agent,
    AgentToServer, Hello, HeartbeatEvent, IngestMode,
    CommandResult, CommandType, ProcessWatch, TerminalAction,
};
use crate::config::AgentConfig;
use crate::metrics;
use crate::events;
use crate::terminal::TerminalManager;
use crate::vnc::VncManager;

pub async fn run_agent_loop(config: AgentConfig) -> Result<(), Box<dyn std::error::Error>> {
    // One attempt = the certificate check, then one stream to its end. The pacing between attempts
    // (VEZHA-250) lives in `reconnect`: a pure policy plus the loop with an injectable clock.
    let config = &config;
    let attempt = || async move {
        check_cert_renewal(config).await;
        connect_once(&AgentConfig::data_dir(), |secret| {
            run_stream(config, secret)
        })
        .await
    };
    let jitter = || rand::Rng::random::<f64>(&mut rand::rng());
    match super::reconnect::reconnect_loop(attempt, jitter).await {}
}

/// One connection attempt as the loop makes it: `open` is one stream (the Hello signed with the
/// secret it is given, then the stream behind it). A Hello refused for identity is tried once more
/// with the pending secret of an unacknowledged rotation, when there is one (VEZHA-178 TL F1,
/// [`super::renewal::with_pending_fallback`]). The seam of the tests: they give an `open` that
/// signs and answers a Hello without a network.
async fn connect_once<T, F, Fut>(
    data_dir: &std::path::Path,
    open: F,
) -> Result<T, Box<dyn std::error::Error>>
where
    F: FnMut(super::renewal::HelloSecret) -> Fut,
    Fut: std::future::Future<Output = Result<T, Box<dyn std::error::Error>>>,
{
    super::renewal::with_pending_fallback(data_dir, open).await
}

async fn check_cert_renewal(config: &AgentConfig) {
    tracing::debug!("Checking certificate renewal status");
    if let Err(e) = try_renew_cert(config).await {
        tracing::warn!("Certificate renewal check failed: {}", e);
    }
}

/// The renewal check of every connection attempt (VEZHA-178 / VEZHA-181), with the process's
/// pacing state: the logic is [`super::renewal::renewal_check`] (the tests run it with a state of
/// their own).
async fn try_renew_cert(config: &AgentConfig) -> Result<(), Box<dyn std::error::Error>> {
    let api = super::client::EnrollmentApi { config };
    super::renewal::renewal_check(
        &api,
        &AgentConfig::data_dir(),
        &config.server_id,
        crate::clock::unix_now(),
        std::time::Instant::now(),
        &super::renewal::ACK_BACKOFF,
        &super::renewal::BACKOFF,
    )
    .await
}

/// TLS config of the agent stream channel, or `None` for a plaintext `http://` endpoint without
/// credentials. `creds` is the minted (certificate, key, CA chain) when the agent is enrolled.
///
/// Trust set (unchanged from tonic 0.11): the bundled webpki roots, plus the custom CA when one
/// could be read, otherwise plus the CA chain minted at enrollment. tonic 0.11 added the webpki
/// roots implicitly (`tls-webpki-roots` feature); tonic 0.14 needs them asked for. tonic 0.11 had
/// ONE `ca_certificate` slot (the second call replaced the first); tonic 0.14 accumulates them,
/// hence exactly one of the two CAs is added. An unreadable custom CA counts as "not
/// configured" (see `read_custom_ca`).
fn stream_tls(
    url: &str,
    creds: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    custom_ca: Option<Vec<u8>>,
) -> Option<tonic::transport::ClientTlsConfig> {
    let tls = tonic::transport::ClientTlsConfig::new().with_webpki_roots();
    match creds {
        Some((cert, key, ca)) => {
            let anchor = custom_ca.unwrap_or(ca);
            Some(
                tls.identity(tonic::transport::Identity::from_pem(&cert, &key))
                    .ca_certificate(tonic::transport::Certificate::from_pem(anchor)),
            )
        }
        // No mTLS creds yet but the endpoint requires TLS (e.g. behind Traefik)
        None if crate::enrol::is_https(url) => Some(tls),
        None => None,
    }
}

async fn build_channel(
    config: &AgentConfig,
    url: &str,
) -> Result<Channel, Box<dyn std::error::Error>> {
    // VEZHA-61 slice B: the running agent never dials a plaintext endpoint without the persisted
    // opt-in (`allow_insecure_transport`); refused here before any socket is opened.
    config.check_run_transport()?;
    let mut endpoint = Channel::from_shared(url.to_string())?
        // h2 flow-control windows. Defaults (64 KiB) cause stalls on
        // the agent's bidirectional stream because VNC frames
        // (50-150 KB JPEG each) exceed the per-stream window before
        // a WINDOW_UPDATE arrives → backpressure → stream stalls →
        // server eventually RST_STREAMs with "h2 protocol error:
        // unexpected internal error". Bumping to MiB-scale absorbs
        // bursts and keeps frames flowing.
        .initial_stream_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        // Detect dead connections quickly so the agent reconnects
        // instead of burning bytes into a half-closed pipe.
        .tcp_keepalive(Some(std::time::Duration::from_secs(30)))
        .http2_keep_alive_interval(std::time::Duration::from_secs(30))
        .keep_alive_timeout(std::time::Duration::from_secs(10))
        .keep_alive_while_idle(true);

    let creds = crate::tls::load_credentials().ok();
    let custom_ca = super::client::read_custom_ca(&config.tls.custom_ca_path);
    if let Some(tls) = stream_tls(url, creds, custom_ca) {
        endpoint = endpoint.tls_config(tls)?;
    }

    // Note: gRPC proxy support in tonic uses system env vars
    // (http_proxy / https_proxy). No additional config needed here.

    Ok(endpoint.connect().await?)
}

/// What the agent does with the server's answer to its Hello (VEZHA-178 TL F1 and re-review). The
/// part of `run_stream` that decides on the credentials, apart from the network so that the tests
/// run it with real `Welcome` values:
///
/// * a rejection for `InvalidCert` (the one answer for an unknown id, a stale secret, a bad clock...)
///   is the [`super::renewal::IdentityRefused`] marker, which makes [`connect_once`] try once more
///   with the pending secret of an unacknowledged rotation;
/// * any other rejection is a plain error;
/// * an admission under the PENDING secret means that the server has promoted it (a Hello signed
///   with it is its acknowledgement): it becomes the current secret on disk too
///   ([`super::renewal::note_admitted_with_pending`]);
/// * an admission under the CURRENT secret drops a pending secret whose expiry has passed
///   ([`super::renewal::note_admitted_with_current`]).
fn handle_welcome(
    welcome: &super::proto::Welcome,
    hello_secret: &super::renewal::HelloSecret,
    data_dir: &std::path::Path,
    now_unix: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    if welcome.admission() == super::proto::AdmissionStatus::Rejected {
        tracing::error!(
            "Connection rejected: {:?} - {}",
            welcome.rejection_reason(),
            welcome.rejection_message
        );
        if welcome.rejection_reason() == super::proto::RejectionReason::InvalidCert {
            return Err(Box::new(super::renewal::IdentityRefused));
        }
        return Err("Connection rejected".into());
    }
    match hello_secret {
        super::renewal::HelloSecret::Pending(_) => {
            super::renewal::note_admitted_with_pending(data_dir)
        }
        super::renewal::HelloSecret::Current => {
            super::renewal::note_admitted_with_current(data_dir, now_unix)
        }
    }
    Ok(())
}

/// What `run_stream` measures about the host for its `Hello` (everything else is read from the
/// configuration or the build).
struct HelloFacts {
    local_ips: Vec<String>,
    has_gui: bool,
    /// The signature of the Hello: `(hmac_hex, nonce_hex, timestamp)` from `sign_hello_identity`.
    identity: (String, String, i64),
}

/// The first message of every stream. One function so that a test can build the real thing from a
/// configuration and read what the agent advertises.
fn build_hello(config: &AgentConfig, session_id: &str, facts: HelloFacts) -> Hello {
    let (identity_hmac_hex, identity_nonce_hex, identity_timestamp) = facts.identity;
    // TASK-040-D — public IP is no longer self-discovered. The cloud
    // derives it from `x-forwarded-for` (Traefik / any reverse proxy)
    // with a fallback to the gRPC peer address (`effective_ip_for_*`
    // in grpc_modes.rs). Sending empty string here lets the existing
    // backend fallback chain take over. Stops the agent leaking its
    // public IP to a third-party SaaS (api.ipify.org) and respects
    // operator proxy configs that don't want any direct egress to
    // unrelated origins.
    let agent_public_ip = String::new();
    Hello {
        server_id: config.server_id.clone(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        hostname: hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_default(),
        os: std::env::consts::OS.to_string(),
        os_version: sysinfo::System::long_os_version().unwrap_or_default(),
        arch: std::env::consts::ARCH.to_string(),
        proxy_in_use: config.proxy.enabled,
        proxy_type: config.proxy.proxy_type.clone(),
        agent_public_ip,
        local_ips: facts.local_ips,
        session_id: session_id.to_string(),
        has_gui: facts.has_gui,
        identity_hmac_hex,
        identity_nonce_hex,
        identity_timestamp,
        // "mcp_fs_v1" only while the file commands are really active on this host
        capabilities: crate::mcp::capabilities(&config.mcp_fs),
    }
}

/// Upper bound of the process entry limit (`run_stream` applies it to the Welcome, `serve_messages`
/// to every ConfigUpdate).
const MAX_PROCESS_ENTRIES: u32 = 2000;

async fn run_stream(
    config: &AgentConfig,
    hello_secret: super::renewal::HelloSecret,
) -> Result<super::reconnect::StreamEnd, Box<dyn std::error::Error>> {
    let ingress_url = if config.ingress_endpoint.is_empty() {
        &config.endpoint
    } else {
        &config.ingress_endpoint
    };
    let channel = build_channel(config, ingress_url).await?;

    let mut client = AgentControlClient::new(channel);
    let session_id = Uuid::new_v4().to_string();

    // Outbound channel for everything the agent sends to the backend —
    // telemetry samples, terminal/exec/VNC data, command results,
    // event watches. 256 was too small for sustained high-throughput
    // PTY output (tail -f on a busy log): the channel filled, PTY
    // reader blocked, the user saw the terminal "freeze" at ~30 s
    // even though the WS itself was still healthy. 2048 holds ~2000
    // typical messages of a couple hundred bytes each (~500 KiB
    // headroom) and absorbs bursts without changing steady-state
    // memory.
    let (tx, rx) = mpsc::channel::<AgentToServer>(2048);
    let request_stream = ReceiverStream::new(rx);

    // Send Hello as first message
    let local_ips = get_local_ips();
    let has_gui = detect_gui_available();

    // TASK-039-A residual — sign the Hello with the per-agent
    // secret if we have one. Older agents / backends with no secret
    // leave these fields empty and the backend's admission falls
    // through to the legacy unproven path.
    let (identity_hmac_hex, identity_nonce_hex, identity_timestamp) = sign_hello_identity(
        &config.server_id,
        &session_id,
        &hello_secret,
        &AgentConfig::data_dir(),
    );

    let hello = build_hello(
        config,
        &session_id,
        HelloFacts {
            local_ips,
            has_gui,
            identity: (identity_hmac_hex, identity_nonce_hex, identity_timestamp),
        },
    );
    tx.send(AgentToServer {
        payload: Some(agent_to_server::Payload::Hello(hello)),
    })
    .await?;

    let response = client.agent_stream(request_stream).await?;
    let mut stream = response.into_inner();

    // Read Welcome
    let welcome_msg = stream.message().await?;
    let welcome = match welcome_msg {
        Some(msg) => match msg.payload {
            Some(server_to_agent::Payload::Welcome(w)) => w,
            _ => return Err("First server message is not Welcome".into()),
        },
        None => return Err("Stream closed before Welcome".into()),
    };

    handle_welcome(
        &welcome,
        &hello_secret,
        &AgentConfig::data_dir(),
        crate::clock::unix_now(),
    )?;

    let initial_ingest = welcome.ingest_mode();
    tracing::info!(
        "Connected: ingest_mode={:?}, license={:?}",
        initial_ingest,
        welcome.effective_license()
    );

    // Shared TOPN size: updated by ConfigUpdate, read by telemetry loop
    let initial_topn = welcome
        .metric_config
        .as_ref()
        .map(|c| c.topn_size as u32)
        .filter(|&v| v > 0)
        .unwrap_or(config.topn_size as u32);
    let shared_topn = Arc::new(AtomicU32::new(initial_topn));

    // Shared process entry limit: 0 means "use default"
    let initial_entry_limit = welcome
        .metric_config
        .as_ref()
        .map(|c| c.process_entry_limit as u32)
        .filter(|&v| v > 0)
        .unwrap_or(200)
        .min(MAX_PROCESS_ENTRIES);
    let shared_entry_limit = Arc::new(AtomicU32::new(initial_entry_limit));

    // Shared ingest mode: updated by PolicyUpdate, read by telemetry loop
    let shared_ingest = Arc::new(AtomicI32::new(initial_ingest as i32));

    // Shared watches: updated by ConfigUpdate, read by telemetry loop
    let initial_watches = welcome
        .metric_config
        .as_ref()
        .map(|c| c.watches.clone())
        .unwrap_or_default();
    let shared_watches: Arc<Mutex<Vec<ProcessWatch>>> =
        Arc::new(Mutex::new(initial_watches));

    // Shared favorite cmdline patterns: updated by ConfigUpdate
    let initial_favorites = welcome
        .metric_config
        .as_ref()
        .map(|c| c.favorite_cmdlines.clone())
        .unwrap_or_default();
    let shared_favorites: Arc<Mutex<Vec<String>>> =
        Arc::new(Mutex::new(initial_favorites));

    // Create terminal and VNC managers
    let terminal_mgr = TerminalManager::new(tx.clone());
    let vnc_mgr = VncManager::new(tx.clone());

    // Create collector manager for on-demand collection
    let collector_mgr = Arc::new(metrics::CollectorManager::new());

    // Apply initial config (start all collectors by default)
    if let Some(ref cfg) = welcome.metric_config {
        collector_mgr.apply_active_collectors(&cfg.active_collectors);
    } else {
        // No config = start everything
        collector_mgr.apply_active_collectors(&[]);
    }

    // Spawn telemetry/heartbeat sender
    let tx_clone = tx.clone();
    let server_id = config.server_id.clone();
    let sid = session_id.clone();
    let topn_handle = Arc::clone(&shared_topn);
    let ingest_handle = Arc::clone(&shared_ingest);
    let watches_handle = Arc::clone(&shared_watches);
    let entry_limit_handle = Arc::clone(&shared_entry_limit);
    let favorites_handle = Arc::clone(&shared_favorites);
    let shared_active_features: Arc<Mutex<Vec<i32>>> = Arc::new(Mutex::new(
        welcome.metric_config.as_ref()
            .map(|c| c.active_collectors.clone())
            .unwrap_or_default(),
    ));
    let features_handle = Arc::clone(&shared_active_features);

    tokio::spawn(async move {
        let mut seq: u64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            interval.tick().await;
            seq += 1;

            let mode = IngestMode::try_from(ingest_handle.load(Ordering::Relaxed))
                .unwrap_or(IngestMode::Ignore);

            if mode == IngestMode::Active {
                let topn = topn_handle.load(Ordering::Relaxed) as usize;
                let entry_limit = entry_limit_handle.load(Ordering::Relaxed) as usize;
                let active_watches = {
                    let guard = watches_handle.lock().unwrap_or_else(|e| e.into_inner());
                    guard.clone()
                };
                let active_favorites = {
                    let guard = favorites_handle.lock().unwrap_or_else(|e| e.into_inner());
                    guard.clone()
                };
                let active_features = {
                    let guard = features_handle.lock().unwrap_or_else(|e| e.into_inner());
                    guard.clone()
                };
                let sample = metrics::collect_telemetry_sample(
                    &server_id, &sid, seq, topn, &active_watches,
                    entry_limit, &active_favorites, &active_features,
                );

                if tx_clone
                    .send(AgentToServer {
                        payload: Some(agent_to_server::Payload::Telemetry(sample)),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            } else if seq % 10 == 0 {
                // Heartbeat every 10 seconds in IGNORE mode
                if tx_clone
                    .send(AgentToServer {
                        payload: Some(agent_to_server::Payload::Heartbeat(HeartbeatEvent {
                            server_id: server_id.clone(),
                            session_id: sid.clone(),
                            seq,
                            timestamp: Some(prost_types::Timestamp::from(std::time::SystemTime::now())),
                        })),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    });

    // Spawn event watcher
    let tx_events = tx.clone();
    let server_id_events = config.server_id.clone();
    let sid_events = session_id.clone();
    tokio::spawn(async move {
        events::watch_events(tx_events, &server_id_events, &sid_events).await;
    });

    // Narrowing is live (VEZHA-25 A2, R3): the file commands follow `agent.toml` as it is now, never
    // wider than the configuration this agent started with.
    crate::mcp::live::follow(Some(AgentConfig::active_config_path()));
    // the host roots are pinned now: a root that is replaced later is refused (VEZHA-25 QA-F1)
    crate::mcp::pin_startup(&config.mcp_fs);
    serve_messages(
        &mut stream,
        StreamSession {
            tx,
            terminal_mgr,
            vnc_mgr,
            shared_topn,
            shared_entry_limit,
            shared_ingest,
            shared_watches,
            shared_favorites,
            shared_active_features,
            collector_mgr,
            mcp_fs: config.mcp_fs.clone(),
        },
    )
    .await
}

/// What the message loop of one stream works on: everything `run_stream` set up before it.
struct StreamSession {
    tx: mpsc::Sender<AgentToServer>,
    terminal_mgr: TerminalManager,
    vnc_mgr: VncManager,
    shared_topn: Arc<AtomicU32>,
    shared_entry_limit: Arc<AtomicU32>,
    shared_ingest: Arc<AtomicI32>,
    shared_watches: Arc<Mutex<Vec<ProcessWatch>>>,
    shared_favorites: Arc<Mutex<Vec<String>>>,
    shared_active_features: Arc<Mutex<Vec<i32>>>,
    collector_mgr: Arc<metrics::CollectorManager>,
    /// The `[mcp_fs]` policy of this agent (VEZHA-25): the read-only file commands follow it.
    mcp_fs: crate::mcp::McpFsConfig,
}

/// Process the server-to-agent messages of one stream until it ends. Generic over the message
/// source (a `tonic::Streaming` in production) so a test can feed it messages (VEZHA-250: the
/// `SessionEvicted` arm must end the stream as `Evicted`, which paces the reconnect).
async fn serve_messages<S>(
    stream: &mut S,
    session: StreamSession,
) -> Result<super::reconnect::StreamEnd, Box<dyn std::error::Error>>
where
    S: tokio_stream::Stream<Item = Result<super::proto::ServerToAgent, tonic::Status>> + Unpin,
{
    let StreamSession {
        tx,
        terminal_mgr,
        vnc_mgr,
        shared_topn,
        shared_entry_limit,
        shared_ingest,
        shared_watches,
        shared_favorites,
        shared_active_features,
        collector_mgr,
        mcp_fs,
    } = session;

    // Process server-to-agent messages
    while let Some(msg) = tokio_stream::StreamExt::next(stream).await.transpose()? {
        match msg.payload {
            Some(server_to_agent::Payload::PolicyUpdate(update)) => {
                let new_mode = update.ingest_mode();
                tracing::info!("Policy update: ingest_mode={:?}", new_mode);
                shared_ingest.store(new_mode as i32, Ordering::Relaxed);
            }
            Some(server_to_agent::Payload::ConfigUpdate(update)) => {
                tracing::info!("Config update received");
                if let Some(cfg) = update.metric_config {
                    let new_topn = cfg.topn_size as u32;
                    tracing::info!("TOPN size updated: {}", new_topn);
                    shared_topn.store(new_topn, Ordering::Relaxed);

                    let new_limit = (cfg.process_entry_limit as u32).min(MAX_PROCESS_ENTRIES);
                    shared_entry_limit.store(new_limit, Ordering::Relaxed);
                    tracing::info!("Process entry limit updated: {}", new_limit);

                    let watch_count = cfg.watches.len();
                    {
                        let mut guard = shared_watches.lock().unwrap_or_else(|e| e.into_inner());
                        *guard = cfg.watches;
                    }
                    tracing::info!("Watches updated: {} active", watch_count);

                    let fav_count = cfg.favorite_cmdlines.len();
                    {
                        let mut guard = shared_favorites.lock().unwrap_or_else(|e| e.into_inner());
                        *guard = cfg.favorite_cmdlines;
                    }
                    tracing::info!("Favorite cmdlines updated: {} patterns", fav_count);

                    // Apply active collectors (start/stop on-demand collectors)
                    tracing::info!(
                        "Active collectors updated: {:?}",
                        cfg.active_collectors,
                    );
                    collector_mgr.apply_active_collectors(&cfg.active_collectors);
                    {
                        let mut guard = shared_active_features.lock()
                            .unwrap_or_else(|e| e.into_inner());
                        *guard = cfg.active_collectors;
                    }
                }
            }
            Some(server_to_agent::Payload::Command(cmd)) => {
                tracing::info!("Command received: {:?} id={}", cmd.command_type(), cmd.command_id);
                match cmd.command_type() {
                    CommandType::TerminalStart => {
                        let sess_id = cmd.params.get("session_id")
                            .map(|s| s.as_str())
                            .unwrap_or(&cmd.command_id);
                        terminal_mgr.start_session(sess_id).await;
                    }
                    CommandType::TerminalStop => {
                        let sess_id = cmd.params.get("session_id")
                            .map(|s| s.as_str())
                            .unwrap_or(&cmd.command_id);
                        terminal_mgr.stop_session(sess_id).await;
                    }
                    CommandType::VncStart => {
                        let sess_id = cmd.params.get("session_id")
                            .map(|s| s.as_str())
                            .unwrap_or(&cmd.command_id);
                        let quality: u8 = cmd.params.get("quality")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(50);
                        let fps: u32 = cmd.params.get("fps")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(10);
                        vnc_mgr.start_session(sess_id, quality, fps).await;
                    }
                    CommandType::VncStop => {
                        let sess_id = cmd.params.get("session_id")
                            .map(|s| s.as_str())
                            .unwrap_or(&cmd.command_id);
                        vnc_mgr.stop_session(sess_id).await;
                    }
                    CommandType::DockerContainerStart
                    | CommandType::DockerContainerStop
                    | CommandType::DockerContainerRestart => {
                        let action = match cmd.command_type() {
                            CommandType::DockerContainerStart => "start",
                            CommandType::DockerContainerStop => "stop",
                            _ => "restart",
                        };
                        let cid = cmd.params.get("container_id")
                            .cloned().unwrap_or_default();
                        let cmd_id = cmd.command_id.clone();
                        let tx_cmd = tx.clone();
                        tokio::spawn(async move {
                            let result = match crate::process::docker::docker_action(&cid, action).await {
                                Ok(_) => CommandResult {
                                    command_id: cmd_id,
                                    success: true,
                                    output: format!("Container {} successful", action),
                                    ..Default::default()
                                },
                                Err(e) => CommandResult {
                                    command_id: cmd_id,
                                    success: false,
                                    error: e.to_string(),
                                    ..Default::default()
                                },
                            };
                            let _ = tx_cmd.send(AgentToServer {
                                payload: Some(agent_to_server::Payload::CommandResult(result)),
                            }).await;
                        });
                    }
                    CommandType::DockerContainerLogs => {
                        let cid = cmd.params.get("container_id")
                            .cloned().unwrap_or_default();
                        let tail: u32 = cmd.params.get("tail")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(1000);
                        let cmd_id = cmd.command_id.clone();
                        let tx_cmd = tx.clone();
                        tokio::spawn(async move {
                            let result = match crate::process::docker::docker_logs(&cid, tail).await {
                                Ok(logs) => CommandResult {
                                    command_id: cmd_id,
                                    success: true,
                                    output: logs,
                                    ..Default::default()
                                },
                                Err(e) => CommandResult {
                                    command_id: cmd_id,
                                    success: false,
                                    error: e.to_string(),
                                    ..Default::default()
                                },
                            };
                            let _ = tx_cmd.send(AgentToServer {
                                payload: Some(agent_to_server::Payload::CommandResult(result)),
                            }).await;
                        });
                    }
                    CommandType::DockerExecStart => {
                        let sess_id = cmd.params.get("session_id")
                            .map(|s| s.as_str())
                            .unwrap_or(&cmd.command_id);
                        let cid = cmd.params.get("container_id")
                            .map(|s| s.as_str())
                            .unwrap_or_default();
                        terminal_mgr.start_docker_exec_session(sess_id, cid).await;
                    }
                    CommandType::DockerExecStop => {
                        let sess_id = cmd.params.get("session_id")
                            .map(|s| s.as_str())
                            .unwrap_or(&cmd.command_id);
                        terminal_mgr.stop_session(sess_id).await;
                    }
                    CommandType::DockerImagePrune => {
                        let cmd_id = cmd.command_id.clone();
                        let tx_cmd = tx.clone();
                        tokio::spawn(async move {
                            let result = match crate::process::docker::docker_image_prune().await {
                                Ok(output) => CommandResult {
                                    command_id: cmd_id,
                                    success: true,
                                    output,
                                    ..Default::default()
                                },
                                Err(e) => CommandResult {
                                    command_id: cmd_id,
                                    success: false,
                                    error: e.to_string(),
                                    ..Default::default()
                                },
                            };
                            let _ = tx_cmd.send(AgentToServer {
                                payload: Some(agent_to_server::Payload::CommandResult(result)),
                            }).await;
                        });
                    }
                    CommandType::UpgradeAgent => {
                        let url = cmd.params.get("download_url").cloned().unwrap_or_default();
                        let sha = cmd
                            .params
                            .get("expected_sha256")
                            .cloned()
                            .unwrap_or_default();
                        let ver = cmd
                            .params
                            .get("target_version")
                            .cloned()
                            .unwrap_or_default();
                        let sig = cmd.params.get("signature_b64").cloned().unwrap_or_default();
                        // The size of the binary, from the backend (VEZHA-225); an older backend
                        // sends none, and the download is then bounded by the named cap.
                        let size = crate::upgrade::expected_size_param(&cmd.params);
                        // platform and expiry the signature covers (VEZHA-23 item 6; used only
                        // by a build that embeds the signing key)
                        let scope = crate::upgrade::scope_from_params(&cmd.params);
                        let cmd_id = cmd.command_id.clone();
                        let tx_cmd = tx.clone();
                        tokio::spawn(async move {
                            let result =
                                match crate::upgrade::perform_upgrade_scoped(
                                    &url, &sha, &ver, &sig, size, &scope,
                                )
                                    .await
                                {
                                    Ok(_) => CommandResult {
                                        command_id: cmd_id,
                                        success: true,
                                        output: crate::upgrade::upgrade_started_output(&ver),
                                        ..Default::default()
                                    },
                                    Err(e) => {
                                        // The reason also goes to the backend in the result, but
                                        // an operator reading this host's log needs it here.
                                        tracing::warn!("Upgrade refused or failed: {e}");
                                        CommandResult {
                                            command_id: cmd_id,
                                            success: false,
                                            error: e.to_string(),
                                            ..Default::default()
                                        }
                                    }
                                };
                            let _ = tx_cmd
                                .send(AgentToServer {
                                    payload: Some(agent_to_server::Payload::CommandResult(result)),
                                })
                                .await;
                        });
                    }
                    CommandType::WebForensicStart => {
                        let days: u32 = cmd.params.get("days")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(7);
                        let cmd_id = cmd.command_id.clone();
                        let tx_cmd = tx.clone();
                        // Returns immediately with a report_id; scan runs in
                        // a background OS thread so the command-budget is not
                        // tied to log volume.
                        tokio::spawn(async move {
                            let json = tokio::task::spawn_blocking(move || {
                                crate::metrics::webstats::start_forensic_scan(days)
                            }).await.unwrap_or_else(|e| serde_json::json!({"error": e.to_string()}));
                            let result = CommandResult {
                                command_id: cmd_id,
                                success: true,
                                output: json.to_string(),
                                ..Default::default()
                            };
                            let _ = tx_cmd.send(AgentToServer {
                                payload: Some(agent_to_server::Payload::CommandResult(result)),
                            }).await;
                        });
                    }
                    CommandType::WebForensicStatus => {
                        let report_id = cmd.params.get("report_id").cloned().unwrap_or_default();
                        let cmd_id = cmd.command_id.clone();
                        let tx_cmd = tx.clone();
                        tokio::spawn(async move {
                            let json = crate::metrics::webstats::forensic_status(&report_id);
                            let result = CommandResult {
                                command_id: cmd_id,
                                success: true,
                                output: json.to_string(),
                                ..Default::default()
                            };
                            let _ = tx_cmd.send(AgentToServer {
                                payload: Some(agent_to_server::Payload::CommandResult(result)),
                            }).await;
                        });
                    }
                    CommandType::WebForensicFetch => {
                        let report_id = cmd.params.get("report_id").cloned().unwrap_or_default();
                        let offset: u64 = cmd.params.get("offset")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        let max_bytes: usize = cmd.params.get("max_bytes")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(256 * 1024);
                        let cmd_id = cmd.command_id.clone();
                        let tx_cmd = tx.clone();
                        tokio::spawn(async move {
                            let json = tokio::task::spawn_blocking(move || {
                                crate::metrics::webstats::forensic_fetch(
                                    &report_id, offset, max_bytes,
                                )
                            }).await.unwrap_or_else(|e| serde_json::json!({"error": e.to_string()}));
                            let result = CommandResult {
                                command_id: cmd_id,
                                success: true,
                                output: json.to_string(),
                                ..Default::default()
                            };
                            let _ = tx_cmd.send(AgentToServer {
                                payload: Some(agent_to_server::Payload::CommandResult(result)),
                            }).await;
                        });
                    }
                    CommandType::WebForensicDelete => {
                        let report_id = cmd.params.get("report_id").cloned().unwrap_or_default();
                        let cmd_id = cmd.command_id.clone();
                        let tx_cmd = tx.clone();
                        tokio::spawn(async move {
                            let json = crate::metrics::webstats::forensic_delete(&report_id);
                            let result = CommandResult {
                                command_id: cmd_id,
                                success: true,
                                output: json.to_string(),
                                ..Default::default()
                            };
                            let _ = tx_cmd.send(AgentToServer {
                                payload: Some(agent_to_server::Payload::CommandResult(result)),
                            }).await;
                        });
                    }
                    // ── Directory integrity (Total plan, multi-watch) ──
                    CommandType::DirWatchList => {
                        let json = crate::integrity::cmd_watch_list();
                        send_cmd_json(&tx, cmd.command_id.clone(), json).await;
                    }
                    CommandType::DirWatchGet => {
                        let watch_id = cmd.params.get("watch_id").cloned().unwrap_or_default();
                        let json = crate::integrity::cmd_watch_get(&watch_id);
                        send_cmd_json(&tx, cmd.command_id.clone(), json).await;
                    }
                    CommandType::DirWatchSet => {
                        let watch_id = cmd.params.get("watch_id").cloned().unwrap_or_default();
                        let path = cmd.params.get("path").cloned().unwrap_or_default();
                        let name = cmd.params.get("name").cloned().unwrap_or_default();
                        let includes = cmd.params.get("includes").cloned().unwrap_or_default();
                        let excludes = cmd.params.get("excludes").cloned().unwrap_or_default();
                        let cmd_id = cmd.command_id.clone();
                        let tx_cmd = tx.clone();
                        tokio::spawn(async move {
                            let json = tokio::task::spawn_blocking(move || {
                                crate::integrity::cmd_watch_set(
                                    &watch_id, &path, &name, &includes, &excludes,
                                )
                            }).await.unwrap_or_else(|e| serde_json::json!({"error": e.to_string()}));
                            send_cmd_json(&tx_cmd, cmd_id, json).await;
                        });
                    }
                    CommandType::DirWatchDelete => {
                        let watch_id = cmd.params.get("watch_id").cloned().unwrap_or_default();
                        let json = crate::integrity::cmd_watch_delete(&watch_id);
                        send_cmd_json(&tx, cmd.command_id.clone(), json).await;
                    }
                    CommandType::DirWatchResetBaseline => {
                        let watch_id = cmd.params.get("watch_id").cloned().unwrap_or_default();
                        let json = crate::integrity::cmd_watch_reset_baseline(&watch_id);
                        send_cmd_json(&tx, cmd.command_id.clone(), json).await;
                    }
                    CommandType::DirSnapshotList => {
                        let watch_id = cmd.params.get("watch_id").cloned().unwrap_or_default();
                        let json = crate::integrity::cmd_snapshot_list(&watch_id);
                        send_cmd_json(&tx, cmd.command_id.clone(), json).await;
                    }
                    CommandType::DirSnapshotRunNow => {
                        let watch_id = cmd.params.get("watch_id").cloned().unwrap_or_default();
                        let json = crate::integrity::cmd_snapshot_run_now(&watch_id);
                        send_cmd_json(&tx, cmd.command_id.clone(), json).await;
                    }
                    CommandType::DirDiffStart => {
                        let watch_id = cmd.params.get("watch_id").cloned().unwrap_or_default();
                        let from_ts = cmd.params.get("from_ts").cloned().unwrap_or_default();
                        let to_ts = cmd.params.get("to_ts").cloned().unwrap_or_default();
                        let cmd_id = cmd.command_id.clone();
                        let tx_cmd = tx.clone();
                        tokio::spawn(async move {
                            let json = tokio::task::spawn_blocking(move || {
                                crate::integrity::cmd_diff_start(&watch_id, &from_ts, &to_ts)
                            }).await.unwrap_or_else(|e| serde_json::json!({"error": e.to_string()}));
                            send_cmd_json(&tx_cmd, cmd_id, json).await;
                        });
                    }
                    CommandType::DirDiffStatus => {
                        let report_id = cmd.params.get("report_id").cloned().unwrap_or_default();
                        let json = crate::integrity::cmd_diff_status(&report_id);
                        send_cmd_json(&tx, cmd.command_id.clone(), json).await;
                    }
                    CommandType::DirDiffFetch => {
                        let report_id = cmd.params.get("report_id").cloned().unwrap_or_default();
                        let offset: u64 = cmd.params.get("offset")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        let max_bytes: usize = cmd.params.get("max_bytes")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(256 * 1024);
                        let cmd_id = cmd.command_id.clone();
                        let tx_cmd = tx.clone();
                        tokio::spawn(async move {
                            let json = tokio::task::spawn_blocking(move || {
                                crate::integrity::cmd_diff_fetch(&report_id, offset, max_bytes)
                            }).await.unwrap_or_else(|e| serde_json::json!({"error": e.to_string()}));
                            send_cmd_json(&tx_cmd, cmd_id, json).await;
                        });
                    }
                    CommandType::DirDiffDelete => {
                        let report_id = cmd.params.get("report_id").cloned().unwrap_or_default();
                        let json = crate::integrity::cmd_diff_delete(&report_id);
                        send_cmd_json(&tx, cmd.command_id.clone(), json).await;
                    }
                    // VEZHA-25 wave A: the read-only file commands. Always answered (a silent agent
                    // makes the backend wait out its command budget); `mcp_fs_disabled` unless the
                    // operator enabled the feature in agent.toml.
                    CommandType::FsList
                    | CommandType::FsStat
                    | CommandType::FsRead
                    | CommandType::McpProbe => {
                        // The file work never runs in this loop (a hung read of an NFS mount or a
                        // FIFO would stop the heartbeats, the terminals and every other command):
                        // a task per command, the work on the blocking pool under the limits of
                        // `mcp::runner` (VEZHA-25 A2, R1).
                        let tx_cmd = tx.clone();
                        let startup = mcp_fs.clone();
                        tokio::spawn(async move {
                            if let Some(result) =
                                crate::mcp::handle_command_async(&startup, cmd).await
                            {
                                send_command_result(&tx_cmd, result).await;
                            }
                        });
                    }
                    _ => {}
                }
            }
            Some(server_to_agent::Payload::TerminalData(term_data)) => {
                match TerminalAction::try_from(term_data.action) {
                    Ok(TerminalAction::Data) => {
                        terminal_mgr.write_input(&term_data.session_id, &term_data.data).await;
                    }
                    Ok(TerminalAction::Resize) => {
                        // Parse resize JSON from data
                        if let Ok(resize) = serde_json::from_slice::<serde_json::Value>(&term_data.data) {
                            let rows = resize.get("rows").and_then(|v| v.as_u64()).unwrap_or(24) as u16;
                            let cols = resize.get("cols").and_then(|v| v.as_u64()).unwrap_or(80) as u16;
                            terminal_mgr.resize(&term_data.session_id, rows, cols).await;
                        }
                    }
                    _ => {}
                }
            }
            Some(server_to_agent::Payload::VncData(vnc_data)) => {
                if super::proto::VncAction::try_from(vnc_data.action) == Ok(super::proto::VncAction::Input) {
                    vnc_mgr.handle_input(&vnc_data.session_id, &vnc_data.data).await;
                }
            }
            Some(server_to_agent::Payload::SessionEvicted(evicted)) => {
                tracing::warn!("Session evicted: {}", evicted.reason);
                terminal_mgr.stop_all().await;
                vnc_mgr.stop_all().await;
                return Ok(super::reconnect::StreamEnd::Evicted);
            }
            _ => {}
        }
    }

    // Cleanup on disconnect
    terminal_mgr.stop_all().await;
    vnc_mgr.stop_all().await;

    Ok(super::reconnect::StreamEnd::Closed)
}

/// Helper for the many integrity-command handlers: wrap a JSON document
/// as the `output` of a successful CommandResult and send it upstream.
/// Keeps the command match arms short and uniform.
async fn send_cmd_json(
    tx: &mpsc::Sender<AgentToServer>,
    command_id: String,
    json: serde_json::Value,
) {
    let result = CommandResult {
        command_id,
        success: true,
        output: json.to_string(),
        ..Default::default()
    };
    let _ = tx.send(AgentToServer {
        payload: Some(agent_to_server::Payload::CommandResult(result)),
    }).await;
}

/// Sends a ready-made `CommandResult` (the file commands of the `mcp` module build their own).
async fn send_command_result(tx: &mpsc::Sender<AgentToServer>, result: CommandResult) {
    let _ = tx
        .send(AgentToServer {
            payload: Some(agent_to_server::Payload::CommandResult(result)),
        })
        .await;
}

fn get_local_ips() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(addrs) = local_ip_address::list_afinet_netifas() {
        for (_, ip) in addrs {
            ips.push(ip.to_string());
        }
    }
    ips
}

// TASK-040-D — `discover_public_ip` (the api.ipify.org call) was
// removed in v1.11.19. The cloud derives the agent's public IP from
// the gRPC peer address / x-forwarded-for header instead, and that
// has been the actual source of truth for ages anyway (the ipify
// value loses to the forwarded-for header in
// `effective_ip_for_record`). Removing the egress also stops a
// proxy-bypass surprise where `.no_proxy()` defeated the operator's
// configured proxy.

/// TASK-039-A residual — compute HMAC-SHA256 over a canonical Hello
/// payload using the agent's persisted identity secret. Returns
/// (hmac_hex, nonce_hex, unix_seconds) or empty strings + 0 when no
/// secret is stored (the agent runs in legacy unsigned mode).
///
/// Payload format:
///   identity_v1|{server_id}|{session_id}|{nonce_hex}|{timestamp}
///
/// Backend mirrors this exactly in `verify_hello_identity`.
fn sign_hello_identity(
    server_id: &str,
    session_id: &str,
    hello_secret: &super::renewal::HelloSecret,
    data_dir: &std::path::Path,
) -> (String, String, i64) {
    let Some(secret) = secret_for(hello_secret, data_dir) else {
        return (String::new(), String::new(), 0);
    };
    sign_hello_with_secret(&secret, server_id, session_id, crate::clock::unix_now())
}

/// The secret a Hello is signed with: the CURRENT one on disk, or, for the second attempt after a
/// Hello was refused for identity, the PENDING secret of an unacknowledged rotation that the
/// caller read (the server accepts it and promotes it; VEZHA-178 TL F1). `None`: an agent with no
/// identity secret (legacy), whose Hello is unsigned.
fn secret_for(
    hello_secret: &super::renewal::HelloSecret,
    data_dir: &std::path::Path,
) -> Option<Vec<u8>> {
    match hello_secret {
        super::renewal::HelloSecret::Pending(secret) => Some(secret.clone()),
        super::renewal::HelloSecret::Current => crate::tls::load_identity_secret_from(data_dir),
    }
}

/// [`sign_hello_identity`] with the secret and the clock given (the body is unchanged: a seam
/// for the test that every signing draws a fresh nonce, VEZHA-159 QA).
pub(crate) fn sign_hello_with_secret(
    secret: &[u8],
    server_id: &str,
    session_id: &str,
    timestamp: i64,
) -> (String, String, i64) {
    sign_with_prefix("identity_v1", secret, server_id, session_id, timestamp)
}

/// The proof of an ENROLMENT call (the renewal's `MintCert`, `AcknowledgeIdentityRotation`):
/// the Hello's scheme under its own payload prefix, `identity_mint_v1|{server_id}|{purpose}|
/// {nonce}|{timestamp}` (VEZHA-178 TL F4), so that a Hello is no enrolment proof and the other
/// way round.
pub(crate) fn sign_enrolment_with_secret(
    secret: &[u8],
    server_id: &str,
    purpose: &str,
    timestamp: i64,
) -> (String, String, i64) {
    sign_with_prefix("identity_mint_v1", secret, server_id, purpose, timestamp)
}

fn sign_with_prefix(
    prefix: &str,
    secret: &[u8],
    server_id: &str,
    session_id: &str,
    timestamp: i64,
) -> (String, String, i64) {
    // 16 random bytes per Hello — prevents trivial replay even
    // within the ±120 s window if someone captures a single Hello
    // and reissues it from a different session_id.
    let mut nonce_bytes = [0u8; 16];
    use rand::RngCore;
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce_hex = nonce_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let payload = format!("{prefix}|{server_id}|{session_id}|{nonce_hex}|{timestamp}");
    use hmac::{Hmac, Mac};
    let mut mac = match Hmac::<sha2::Sha256>::new_from_slice(secret) {
        Ok(m) => m,
        Err(_) => return (String::new(), nonce_hex, timestamp),
    };
    mac.update(payload.as_bytes());
    let hmac_hex = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    (hmac_hex, nonce_hex, timestamp)
}

/// Does this host have a running graphical session?
///
/// The UI uses this to decide whether to offer the "Remote Desktop"
/// button — headless servers have no display to mirror, and showing
/// the button just leads to a blank VNC window.
///
/// Heuristics per OS:
///  * **Windows / macOS** — assume true. Windows Server Core is rare
///    and usually administered head-less via RDP, which we don't
///    expose anyway; macOS always has WindowServer.
///  * **Linux** — true if any of these are present:
///      - `DISPLAY` environment variable (X11 already running for us)
///      - `WAYLAND_DISPLAY` environment variable
///      - `/tmp/.X11-unix` exists and is non-empty (X server socket)
///      - `systemctl get-default` returns `graphical.target`
///    Otherwise assume headless.
fn detect_gui_available() -> bool {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        true
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if std::env::var_os("DISPLAY").is_some() {
            return true;
        }
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            return true;
        }
        if let Ok(mut read) = std::fs::read_dir("/tmp/.X11-unix") {
            if read.next().is_some() {
                return true;
            }
        }
        // Last-resort: ask systemd what the default boot target is.
        // This works even when the agent daemon itself runs without
        // DISPLAY inherited (typical for a systemd service unit).
        if let Ok(out) = std::process::Command::new("systemctl")
            .arg("get-default")
            .output()
        {
            if out.status.success() {
                let target = String::from_utf8_lossy(&out.stdout);
                if target.trim() == "graphical.target" {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod hello_signing_tests {
    use super::sign_hello_with_secret;
    use hmac::{Hmac, Mac};

    const SECRET: [u8; 32] = [7; 32];

    /// VEZHA-159: the backend refuses a hello whose nonce it has seen, so a reconnecting agent
    /// must draw a new nonce for EVERY hello, also within the same second and for the same
    /// session id: two calls with identical inputs differ, and each proof still verifies.
    #[test]
    fn two_signings_of_the_same_inputs_have_different_nonces_and_proofs() {
        let (hmac_a, nonce_a, ts_a) = sign_hello_with_secret(&SECRET, "srv", "sess", 1_800_000_000);
        let (hmac_b, nonce_b, ts_b) = sign_hello_with_secret(&SECRET, "srv", "sess", 1_800_000_000);
        assert_eq!(ts_a, ts_b);
        assert_ne!(
            nonce_a, nonce_b,
            "the same nonce twice: a reconnect would be refused"
        );
        assert_ne!(hmac_a, hmac_b);
        for (hmac_hex, nonce) in [(hmac_a, nonce_a), (hmac_b, nonce_b)] {
            assert_eq!(nonce.len(), 32);
            assert!(nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&SECRET).unwrap();
            mac.update(format!("identity_v1|srv|sess|{nonce}|1800000000").as_bytes());
            let expected: String = mac
                .finalize()
                .into_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(hmac_hex, expected);
        }
    }

    #[test]
    fn a_thousand_signings_never_repeat_a_nonce() {
        let nonces: std::collections::HashSet<String> = (0..1_000)
            .map(|_| sign_hello_with_secret(&SECRET, "srv", "sess", 1_800_000_000).1)
            .collect();
        assert_eq!(nonces.len(), 1_000);
    }
}

/// VEZHA-250 QA: the message loop of a stream, fed from a list instead of a server. What ends the
/// stream decides the reconnect pacing (`reconnect`): `SessionEvicted` must end it as `Evicted`,
/// every other end as `Closed`.
#[cfg(test)]
mod serve_tests {
    use super::super::proto::{
        server_to_agent, IngestMode, PolicyUpdate, ServerToAgent, SessionEvicted,
    };
    use super::super::reconnect::StreamEnd;
    use super::{serve_messages, StreamSession};
    use crate::metrics::CollectorManager;
    use crate::terminal::TerminalManager;
    use crate::vnc::VncManager;
    use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    fn msg(payload: server_to_agent::Payload) -> Result<ServerToAgent, tonic::Status> {
        Ok(ServerToAgent {
            payload: Some(payload),
        })
    }

    fn policy(mode: IngestMode) -> Result<ServerToAgent, tonic::Status> {
        msg(server_to_agent::Payload::PolicyUpdate(PolicyUpdate {
            ingest_mode: mode as i32,
            ..Default::default()
        }))
    }

    fn evicted() -> Result<ServerToAgent, tonic::Status> {
        msg(server_to_agent::Payload::SessionEvicted(SessionEvicted {
            reason: "replaced by a newer stream".into(),
        }))
    }

    /// A session with the ingest mode starting at `Active`; returns it with the shared mode cell.
    fn session() -> (StreamSession, Arc<AtomicI32>) {
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let ingest = Arc::new(AtomicI32::new(IngestMode::Active as i32));
        let session = StreamSession {
            tx: tx.clone(),
            terminal_mgr: TerminalManager::new(tx.clone()),
            vnc_mgr: VncManager::new(tx),
            shared_topn: Arc::new(AtomicU32::new(10)),
            shared_entry_limit: Arc::new(AtomicU32::new(200)),
            shared_ingest: ingest.clone(),
            shared_watches: Arc::new(Mutex::new(Vec::new())),
            shared_favorites: Arc::new(Mutex::new(Vec::new())),
            shared_active_features: Arc::new(Mutex::new(Vec::new())),
            collector_mgr: Arc::new(CollectorManager::new()),
            mcp_fs: Default::default(),
        };
        (session, ingest)
    }

    async fn serve(
        items: Vec<Result<ServerToAgent, tonic::Status>>,
    ) -> (Result<StreamEnd, String>, i32) {
        let (session, ingest) = session();
        let mut stream = tokio_stream::iter(items);
        let end = serve_messages(&mut stream, session)
            .await
            .map_err(|e| e.to_string());
        (end, ingest.load(Ordering::Relaxed))
    }

    /// A `SessionEvicted` message ends the stream as `Evicted` (the pacing of the next
    /// connection depends on it: mapping it to `Closed` brings back the fixed 5 s wait).
    #[tokio::test]
    async fn session_evicted_ends_the_stream_as_evicted() {
        let (end, _) = serve(vec![evicted()]).await;
        assert_eq!(end, Ok(StreamEnd::Evicted));
    }

    /// Messages before the eviction are processed, the eviction stops the loop: nothing after it
    /// is read.
    #[tokio::test]
    async fn the_eviction_stops_the_loop_after_the_messages_before_it() {
        let (end, ingest) = serve(vec![
            policy(IngestMode::Ignore),
            evicted(),
            policy(IngestMode::Active),
        ])
        .await;
        assert_eq!(end, Ok(StreamEnd::Evicted));
        assert_eq!(
            ingest,
            IngestMode::Ignore as i32,
            "the first policy applied, the one after the eviction did not"
        );
    }

    /// A stream the server just closes ends as `Closed`, after its messages were processed.
    #[tokio::test]
    async fn a_closed_stream_ends_as_closed() {
        let (end, ingest) = serve(vec![policy(IngestMode::Ignore)]).await;
        assert_eq!(end, Ok(StreamEnd::Closed));
        assert_eq!(ingest, IngestMode::Ignore as i32);
        let (end, _) = serve(vec![]).await;
        assert_eq!(end, Ok(StreamEnd::Closed));
    }

    /// A message without a payload (or one the loop does not handle) is skipped, it does not end
    /// the stream as an eviction.
    #[tokio::test]
    async fn an_empty_message_is_skipped() {
        let (end, _) = serve(vec![Ok(ServerToAgent { payload: None })]).await;
        assert_eq!(end, Ok(StreamEnd::Closed));
    }

    /// A transport error is an error (the reconnect loop counts it as an ordinary end), not an
    /// eviction; messages before it were processed.
    #[tokio::test]
    async fn a_transport_error_is_an_error_not_an_eviction() {
        let (end, ingest) = serve(vec![
            policy(IngestMode::Ignore),
            Err(tonic::Status::unavailable("connection reset")),
            evicted(),
        ])
        .await;
        let err = end.expect_err("a stream error must come back as an error");
        assert!(err.contains("connection reset"), "{err}");
        assert_eq!(ingest, IngestMode::Ignore as i32);
    }
}

#[cfg(test)]
mod welcome_tests;

#[cfg(test)]
mod transport_tests;

#[cfg(test)]
mod mcp_tests;

#[cfg(test)]
mod dispatch_golden_tests;
