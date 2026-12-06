use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use uuid::Uuid;

use super::ingest_notice;
use super::proto::{
    agent_control_client::AgentControlClient,
    agent_to_server, server_to_agent,
    AgentToServer, Hello,
    CommandResult, IngestMode,
};
use crate::config::AgentConfig;
use crate::events;
use crate::ports::command::{CommandExecutor, Outcome, SessionFrame};
use crate::ports::config::ConfigStore;
use crate::ports::metric::MetricSink;
use crate::ports::platform::PlatformProbe;
use crate::ports::registry::CollectorRegistry;
use crate::ports::scheduler::Scheduler;
use crate::sampling::LoopKnobs;

pub async fn run_agent_loop(config: AgentConfig) -> Result<(), Box<dyn std::error::Error>> {
    // One attempt = the certificate check, then one stream to its end. The pacing between attempts
    // (VEZHA-250) lives in `reconnect`: a pure policy plus the loop with an injectable clock.
    let config = &config;
    // The probe of this host lives as long as the process: its library handles (the previous reading
    // of the CPU, the interfaces) go on across a reconnect, as the process-wide handles they replace did.
    let probe: Arc<dyn PlatformProbe> = Arc::new(crate::adapters::platform::HostProbe::native());
    let attempt = || {
        let probe = Arc::clone(&probe);
        async move {
            check_cert_renewal(config).await;
            connect_once(&config_store().data_dir(), |secret| {
                run_stream(config, secret, Arc::clone(&probe))
            })
            .await
        }
    };
    let jitter = || rand::Rng::random::<f64>(&mut rand::rng());
    match super::reconnect::reconnect_loop(attempt, jitter).await {}
}

/// Where the agent keeps its files (the platform paths of `crate::config`).
fn config_store() -> crate::adapters::config::FileConfigStore {
    crate::adapters::config::FileConfigStore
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
        &config_store().data_dir(),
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
    probe: Arc<dyn PlatformProbe>,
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
        &config_store().data_dir(),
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
        &config_store().data_dir(),
        crate::clock::unix_now(),
    )?;

    let initial_ingest = welcome.ingest_mode();
    tracing::info!(
        "Connected: ingest_mode={:?}, license={:?}",
        initial_ingest,
        welcome.effective_license()
    );
    // VEZHA-208 E-UX1: an agent told to ignore its stream says why it sends no telemetry
    if let Some(notice) = ingest_notice::ingest_notice(initial_ingest, &welcome.ignore_reasons) {
        tracing::warn!("{notice}");
    }

    // The cells the telemetry loop reads and the message loop updates (ConfigUpdate, PolicyUpdate)
    let knobs = initial_knobs(&welcome, config.topn_size as u32);

    // The handlers of every command family (terminal and VNC sessions, docker, forensics,
    // directory watches, file commands, upgrade) behind the CommandExecutor port
    let commands = crate::adapters::commands::build(tx.clone(), config.mcp_fs.clone());

    // The collectors of this stream, behind the Collector port, and which of them the backend wants
    // (no config = start everything: an empty list)
    let collectors = crate::adapters::collectors::native_registry(probe);
    collectors.apply_features(&initial_features(&welcome));
    // The declarative collectors of the operator's configuration (VEZHA-208 S2): registered here, switched
    // on only by `enabled = true` in a local `[collectors.<id>]` table, never by the backend's feature list
    crate::adapters::declarative::register(&collectors, &config_store());

    // Spawn telemetry/heartbeat sender
    let sink: Arc<dyn MetricSink> = Arc::new(crate::adapters::sink::ChannelSink::new(tx.clone()));
    tokio::spawn(crate::sampling::run(
        sink,
        config.server_id.clone(),
        session_id.clone(),
        knobs.clone(),
        Scheduler::new(
            Arc::clone(&collectors),
            Arc::new(crate::adapters::scheduling::MonotonicClock::new()),
        ),
    ));

    // Spawn event watcher
    let tx_events = tx.clone();
    let server_id_events = config.server_id.clone();
    let sid_events = session_id.clone();
    tokio::spawn(async move {
        events::watch_events(tx_events, &server_id_events, &sid_events).await;
    });

    // The file commands follow `agent.toml` as it is now, never wider than the configuration this
    // agent started with (VEZHA-25 A2, R3), and the host roots are pinned (VEZHA-25 QA-F1)
    crate::adapters::commands::fs::arm(&config.mcp_fs, config_store().config_path());
    serve_messages(
        &mut stream,
        stream_session(&welcome, tx, commands, knobs, collectors),
    )
    .await
}

/// The cells the telemetry loop reads and the message loop writes, as the Welcome sets them: the
/// top-N size (the agent's own setting when the backend sends none), the process entry limit (0 or
/// none: 200, never above `MAX_PROCESS_ENTRIES`), the ingest mode, the watches and the favourite
/// command lines. A function of its own so that the wiring of each cell is a test (QA of VEZHA-208 S0,
/// F-3: a swapped cell was not caught by any test).
fn initial_knobs(welcome: &super::proto::Welcome, configured_topn: u32) -> LoopKnobs {
    let metric_config = welcome.metric_config.as_ref();
    // Shared TOPN size: updated by ConfigUpdate, read by telemetry loop
    let topn = metric_config
        .map(|c| c.topn_size as u32)
        .filter(|&v| v > 0)
        .unwrap_or(configured_topn);
    // Shared process entry limit: 0 means "use default"
    let entry_limit = metric_config
        .map(|c| c.process_entry_limit as u32)
        .filter(|&v| v > 0)
        .unwrap_or(200)
        .min(MAX_PROCESS_ENTRIES);
    LoopKnobs {
        topn: Arc::new(AtomicU32::new(topn)),
        // Shared ingest mode: updated by PolicyUpdate, read by telemetry loop
        ingest: Arc::new(AtomicI32::new(welcome.ingest_mode() as i32)),
        // Shared watches: updated by ConfigUpdate, read by telemetry loop
        watches: Arc::new(Mutex::new(
            metric_config.map(|c| c.watches.clone()).unwrap_or_default(),
        )),
        entry_limit: Arc::new(AtomicU32::new(entry_limit)),
        // Shared favorite cmdline patterns: updated by ConfigUpdate
        favorites: Arc::new(Mutex::new(
            metric_config
                .map(|c| c.favorite_cmdlines.clone())
                .unwrap_or_default(),
        )),
    }
}

/// The collection features the Welcome asks for; none (or no config) = every collector.
fn initial_features(welcome: &super::proto::Welcome) -> Vec<i32> {
    welcome
        .metric_config
        .as_ref()
        .map(|c| c.active_collectors.clone())
        .unwrap_or_default()
}

/// What the message loop of one stream works on: everything `run_stream` set up before it.
struct StreamSession {
    tx: mpsc::Sender<AgentToServer>,
    /// Where the commands and the session frames of the backend go (the handlers of every family).
    commands: Arc<dyn CommandExecutor>,
    /// The cells shared with the telemetry loop.
    knobs: LoopKnobs,
    /// The collectors of the stream: a ConfigUpdate switches them on and off.
    collectors: Arc<CollectorRegistry>,
    /// The sentence the Welcome logged about an ignored stream (`None`: it started Active). The
    /// message loop remembers it as the last thing said, so that a refresh that repeats it is
    /// silent and a change of the reasons is a line of its own (VEZHA-208 E-UX2, F-1).
    welcome_notice: Option<String>,
}

/// The session of the message loop of a stream that the given Welcome opened: the one place that
/// carries what the Welcome said into the loop (the notice of an ignored stream).
fn stream_session(
    welcome: &super::proto::Welcome,
    tx: mpsc::Sender<AgentToServer>,
    commands: Arc<dyn CommandExecutor>,
    knobs: LoopKnobs,
    collectors: Arc<CollectorRegistry>,
) -> StreamSession {
    StreamSession {
        tx,
        commands,
        knobs,
        collectors,
        welcome_notice: ingest_notice::ingest_notice(
            welcome.ingest_mode(),
            &welcome.ignore_reasons,
        ),
    }
}

/// Switches every collector off when the message loop of a stream ends, however it ends (the end of
/// the stream, an error, the future being dropped): a stream that is over must not leave collector
/// threads behind (what dropping the old `CollectorManager` did).
struct StopCollectors(Arc<CollectorRegistry>);

impl Drop for StopCollectors {
    fn drop(&mut self) {
        self.0.disable_all();
    }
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
        commands,
        knobs,
        collectors,
        welcome_notice,
    } = session;
    let _stop_collectors = StopCollectors(Arc::clone(&collectors));

    // The sentence last logged about an ignored stream (VEZHA-208 E-UX1): the Welcome's own when
    // the stream started ignored (E-UX2, F-1)
    let mut last_ingest_notice: Option<String> = welcome_notice;

    // Process server-to-agent messages
    loop {
        let msg = match tokio_stream::StreamExt::next(stream).await {
            Some(Ok(msg)) => msg,
            // A transport error ends the stream as a clean close does: the sessions are stopped
            // first, then the error goes to the reconnect loop. (It used to return at once, with a
            // shell and a VNC session alive on the agent for up to a minute, until the idle sweeper
            // of the session managers noticed that the outbound channel was gone: VEZHA-208 S0 QA,
            // F-6, measured 59.99 s.)
            Some(Err(status)) => {
                commands.stop_all().await;
                return Err(status.into());
            }
            None => break,
        };
        match msg.payload {
            Some(server_to_agent::Payload::PolicyUpdate(update)) => {
                let new_mode = update.ingest_mode();
                tracing::info!("Policy update: ingest_mode={:?}", new_mode);
                // VEZHA-208 E-UX1: a refresh comes every 30 s; only a change of what the agent
                // does, or of why, is a line of its own
                let previous_mode = IngestMode::try_from(knobs.ingest.load(Ordering::Relaxed))
                    .unwrap_or(IngestMode::Ignore);
                match ingest_notice::policy_log(
                    previous_mode,
                    last_ingest_notice.as_deref(),
                    new_mode,
                    &update.ignore_reasons,
                ) {
                    ingest_notice::PolicyLog::Silent => {}
                    ingest_notice::PolicyLog::Ignored(notice) => {
                        tracing::warn!("{notice}");
                        last_ingest_notice = Some(notice);
                    }
                    ingest_notice::PolicyLog::SendingAgain => {
                        tracing::info!("The server told this agent to send telemetry again.");
                        last_ingest_notice = None;
                    }
                }
                knobs.ingest.store(new_mode as i32, Ordering::Relaxed);
            }
            Some(server_to_agent::Payload::ConfigUpdate(update)) => {
                tracing::info!("Config update received");
                if let Some(cfg) = update.metric_config {
                    let new_topn = cfg.topn_size as u32;
                    tracing::info!("TOPN size updated: {}", new_topn);
                    knobs.topn.store(new_topn, Ordering::Relaxed);

                    let new_limit = (cfg.process_entry_limit as u32).min(MAX_PROCESS_ENTRIES);
                    knobs.entry_limit.store(new_limit, Ordering::Relaxed);
                    tracing::info!("Process entry limit updated: {}", new_limit);

                    let watch_count = cfg.watches.len();
                    {
                        let mut guard = knobs.watches.lock().unwrap_or_else(|e| e.into_inner());
                        *guard = cfg.watches;
                    }
                    tracing::info!("Watches updated: {} active", watch_count);

                    let fav_count = cfg.favorite_cmdlines.len();
                    {
                        let mut guard = knobs.favorites.lock().unwrap_or_else(|e| e.into_inner());
                        *guard = cfg.favorite_cmdlines;
                    }
                    tracing::info!("Favorite cmdlines updated: {} patterns", fav_count);

                    // Apply active collectors (start/stop on-demand collectors)
                    tracing::info!(
                        "Active collectors updated: {:?}",
                        cfg.active_collectors,
                    );
                    collectors.apply_features(&cfg.active_collectors);
                }
            }
            Some(server_to_agent::Payload::Command(cmd)) => {
                tracing::info!("Command received: {:?} id={}", cmd.command_type(), cmd.command_id);
                match commands.handle(cmd).await {
                    // no handler claims the type: skipped without an answer, as it always was
                    Outcome::Unhandled | Outcome::Done => {}
                    Outcome::Reply(result) => send_command_result(&tx, result).await,
                    Outcome::Deferred(work) => {
                        let tx_cmd = tx.clone();
                        tokio::spawn(async move {
                            if let Some(result) = work.await {
                                send_command_result(&tx_cmd, result).await;
                            }
                        });
                    }
                }
            }
            Some(server_to_agent::Payload::TerminalData(term_data)) => {
                commands.session_frame(SessionFrame::Terminal(term_data)).await;
            }
            Some(server_to_agent::Payload::VncData(vnc_data)) => {
                commands.session_frame(SessionFrame::Vnc(vnc_data)).await;
            }
            Some(server_to_agent::Payload::SessionEvicted(evicted)) => {
                tracing::warn!("Session evicted: {}", evicted.reason);
                commands.stop_all().await;
                return Ok(super::reconnect::StreamEnd::Evicted);
            }
            _ => {}
        }
    }

    // Cleanup on disconnect
    commands.stop_all().await;

    Ok(super::reconnect::StreamEnd::Closed)
}

/// Sends a `CommandResult` upstream (the answer of a handler of the command port).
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
mod test_support;

#[cfg(test)]
mod hello_signing_tests;

#[cfg(test)]
mod serve_tests;

#[cfg(test)]
mod executor_tests;

#[cfg(test)]
mod welcome_tests;

#[cfg(test)]
mod transport_tests;

#[cfg(test)]
mod mcp_tests;

#[cfg(test)]
mod dispatch_golden_tests;

#[cfg(test)]
mod qa_probe_tests;

#[cfg(test)]
mod knobs_tests;

#[cfg(test)]
mod collectors_tests;

#[cfg(test)]
mod ingest_wiring_tests;
