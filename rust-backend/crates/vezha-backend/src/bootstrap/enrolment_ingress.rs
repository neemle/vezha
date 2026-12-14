// VEZHA-37: the enrolment and ingress modes (slice H2).

use crate::*;

pub(crate) async fn run_enrollment_mode() -> Result<()> {
    let bind_addr = resolve_bind_addr()?;
    // VEZHA-230: the lock-out protection of the enrolment codes, from the environment; a value
    // that is not a number in range stops the start, before the database is touched.
    let guard = enrolment_guard_from_lookup(&env_lookup).map_err(|message| anyhow!(message))?;
    let state = build_grpc_runtime_state(Some(guard), None).await?;
    grpc_modes::run_enrollment_server(bind_addr, state, shutdown_signal()).await
}

/// The enrolment lock-out protection (`ENROLMENT_LOCK_COOLDOWN_SECONDS`,
/// `ENROLMENT_PEER_FAILURE_LIMIT`, `ENROLMENT_PEER_FAILURE_WINDOW_SECONDS`, and the
/// `TRUSTED_PROXY_COUNT` that decides who a peer is) and what it says about it at start.
pub(crate) fn enrolment_guard_from_lookup(
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Arc<grpc_modes::EnrolmentGuard>, String> {
    let limits = grpc_modes::EnrolmentLimits::from_lookup(lookup)?;
    let trusted_proxy_count =
        client_ip::parse_trusted_proxy_count(lookup("TRUSTED_PROXY_COUNT").as_deref())?;
    info!(
        lock_cooldown_seconds = limits.lock_cooldown_seconds,
        peer_failure_limit = limits.peer_failure_limit,
        peer_window_seconds = limits.peer_window_seconds,
        trusted_proxy_count,
        "enrolment code lock-out protection"
    );
    if trusted_proxy_count == 0 && limits.peer_failure_limit != 0 {
        warn!(
            "TRUSTED_PROXY_COUNT is 0 (unset) on the enrollment service: behind a reverse proxy the \
             callers cannot be told apart, so the per-peer limit on wrong enrolment codes is skipped \
             for every request that carries X-Forwarded-For and only the per-code cooldown protects \
             the codes. Set TRUSTED_PROXY_COUNT to the number of proxy hops (stack/DEPLOY.md)"
        );
    }
    Ok(Arc::new(grpc_modes::EnrolmentGuard::new(
        limits,
        trusted_proxy_count,
    )))
}

pub(crate) async fn run_ingress_mode() -> Result<()> {
    let bind_addr = resolve_bind_addr()?;
    // VEZHA-170: the hello deadline and the per-peer stream limits; a value that is not a number
    // in range stops the start, before the database is touched.
    let guard = ingress_guard_from_lookup(&env_lookup).map_err(|message| anyhow!(message))?;
    let state = build_grpc_runtime_state(None, Some(guard)).await?;
    grpc_modes::run_ingress_server(bind_addr, state, shutdown_signal()).await
}

/// The ingress protection (`INGRESS_MAX_UNAUTHENTICATED_STREAMS_PER_PEER`,
/// `INGRESS_MAX_STREAMS_PER_PEER`, and the `TRUSTED_PROXY_COUNT` that decides who a peer is) and
/// what it says about it at start.
pub(crate) fn ingress_guard_from_lookup(
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Arc<grpc_modes::IngressGuard>, String> {
    let limits = grpc_modes::IngressLimits::from_lookup(lookup)?;
    let trusted_proxy_count =
        client_ip::parse_trusted_proxy_count(lookup("TRUSTED_PROXY_COUNT").as_deref())?;
    info!(
        hello_timeout_seconds = limits.hello_timeout.as_secs(),
        reject_linger_seconds = limits.reject_linger.as_secs(),
        max_unauthenticated_streams_per_peer = limits.max_unauthenticated,
        max_streams_per_peer = limits.max_streams,
        trusted_proxy_count,
        "agent ingress protection"
    );
    if trusted_proxy_count == 0 {
        warn!(
            "TRUSTED_PROXY_COUNT is 0 (unset) on the ingress service: behind a reverse proxy the \
             callers cannot be told apart, so the per-peer stream limits are skipped for every \
             call that carries X-Forwarded-For and only the hello deadline protects the ingress. \
             Set TRUSTED_PROXY_COUNT to the number of proxy hops (stack/DEPLOY.md)"
        );
    }
    Ok(Arc::new(grpc_modes::IngressGuard::new(
        limits,
        trusted_proxy_count,
    )))
}

/// The reverse proxies whose `X-Forwarded-For` the agent ingress believes when it places a hello
/// (`TRUSTED_PROXY_CIDRS`, VEZHA-161: unset or blank is loopback + RFC 1918 + the IPv6 unique-local
/// range, `none` trusts nobody, a malformed value stops the start) and what it says about it.
pub(crate) fn trusted_proxies_from_lookup(
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Arc<client_ip::TrustedProxies>, String> {
    let proxies = client_ip::TrustedProxies::from_env_value(
        lookup(client_ip::TRUSTED_PROXY_CIDRS_KEY).as_deref(),
    )?;
    info!(
        trusted_proxy_networks = proxies.len(),
        "agent ingress: the client address of a hello is the TCP peer, or behind a trusted proxy the right-most untrusted X-Forwarded-For entry"
    );
    // one line each, at start (VEZHA-161 TL review, F3 and F4): an operator who trusts a public
    // network, or who runs a proxy chain on the default networks, should see it
    if let Some(line) = proxies.public_networks_warning() {
        warn!("{line}");
    }
    if let Some(line) = proxy_chain_warning_from_lookup(lookup) {
        warn!("{line}");
    }
    Ok(Arc::new(proxies))
}

/// [`client_ip::proxy_chain_warning`] for the environment's `TRUSTED_PROXY_COUNT` and
/// `TRUSTED_PROXY_CIDRS`. A malformed count is reported by the guards that own it: no line here.
pub(crate) fn proxy_chain_warning_from_lookup(
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let count =
        client_ip::parse_trusted_proxy_count(lookup("TRUSTED_PROXY_COUNT").as_deref()).unwrap_or(0);
    client_ip::proxy_chain_warning(count, lookup(client_ip::TRUSTED_PROXY_CIDRS_KEY).as_deref())
}

/// The runtime of `MODE=enrollment` (`ingress_guard` is `None`) and of `MODE=ingress`. Only the
/// ingress places a hello, so only the ingress reads `TRUSTED_PROXY_CIDRS` (VEZHA-161 TL review,
/// F5): the enrolment service does not use it and does not stop on a malformed value. The one
/// builder both modes go through, so that a test starts it as the process does.
#[allow(clippy::too_many_arguments)]
pub(crate) fn grpc_runtime_from_parts(
    pool: PgPool,
    agent_hub: Arc<grpc_modes::AgentHub>,
    geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    cache: SharedCache,
    nats_client: Option<SharedBus>,
    enrolment_guard: Option<Arc<grpc_modes::EnrolmentGuard>>,
    ingress_guard: Option<Arc<grpc_modes::IngressGuard>>,
    mcp_store: Arc<dyn vezha_application::McpStore>,
    agent_runtime: Arc<dyn vezha_application::AgentRuntime>,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<grpc_modes::GrpcRuntimeState, String> {
    // VEZHA-177: both gRPC modes read the forwarded-certificate settings (CLIENT_CERT_MODE,
    // CLIENT_CERT_PROXY_SECRET); an unreadable value is `off` with an ERROR, never a refusal,
    // unless CLIENT_CERT_STRICT_START=1 (then an `enforce` that cannot be honoured stops the start)
    let client_cert = client_cert_header::ClientCertConfig::from_lookup_checked(lookup)?;
    let mut state =
        grpc_modes::GrpcRuntimeState::new(pool, agent_hub, geoip_reader, cache, nats_client)
            .with_mcp_store(mcp_store)
            .with_agent_runtime(agent_runtime)
            .with_client_cert(Arc::new(client_cert_header::ClientCertRuntime::new(
                client_cert,
                Default::default(),
            )));
    if let Some(guard) = enrolment_guard {
        state = state.with_enrolment_guard(guard);
    }
    if let Some(guard) = ingress_guard {
        state = state
            .with_ingress_guard(guard)
            .with_trusted_proxies(trusted_proxies_from_lookup(lookup)?);
    }
    Ok(state)
}

pub(crate) async fn build_grpc_runtime_state(
    enrolment_guard: Option<Arc<grpc_modes::EnrolmentGuard>>,
    ingress_guard: Option<Arc<grpc_modes::IngressGuard>>,
) -> Result<Arc<grpc_modes::GrpcRuntimeState>> {
    let business_conn = required_business_connection_string()?;
    startup::apply_business_schema_at_start(&business_conn).await?;
    let pool = PgPool::new(&business_conn, "business")
        .await
        .map_err(|e| startup::unreachable_at_start("business", e))?;
    let agent_hub = grpc_modes::AgentHub::new();
    let geoip_reader = load_geoip_reader();
    let cache = cache_from_env().await;
    let nats_settings = load_nats_settings()?;
    // the bus of the process (VEZHA-36 O1b: the process-wide sealer, the bounded start; `None` for no NATS, as before)
    let nats_client = configured(&crate::bootstrap::bus::compose_bus(&nats_settings).await.bus);
    // VEZHA-29 S-RAW-3: the Hello admission records the capabilities of an agent through the MCP store (a lazy pool of the favourites
    // class, nothing dialled until the first hello)
    let mcp_store =
        crate::bootstrap::config::open_mcp_store(&business_conn, pool.stats().max_size)?;
    // VEZHA-29 S-RAW-7: the hello, the policy, the bootstrap tokens and the CA are the agent runtime's (a lazy pool of the agent class)
    let agent_runtime =
        crate::bootstrap::config::open_agent_runtime(&business_conn, pool.stats().max_size)?;
    let state = grpc_runtime_from_parts(
        pool,
        agent_hub,
        geoip_reader,
        cache,
        nats_client,
        enrolment_guard,
        ingress_guard,
        mcp_store,
        agent_runtime,
        &env_lookup,
    )
    .map_err(|m| anyhow!(m))?;
    Ok(Arc::new(state))
}

pub(crate) async fn start_embedded_grpc(
    state: &Arc<AppState>,
    agent_hub: Arc<grpc_modes::AgentHub>,
) -> Result<()> {
    let pool = state.business_db.clone();
    let grpc_port: u16 = env::var("VEZHA_GRPC_PORT")
        .unwrap_or_else(|_| "5002".to_string())
        .parse()
        .unwrap_or(5002);
    let grpc_addr = SocketAddr::from(([0, 0, 0, 0], grpc_port));
    // the embedded ingress reads the same INGRESS_MAX_* overrides as MODE=ingress (a value that is
    // not a number in range stops the start) and decides who a peer is as the HTTP API of this
    // process does (its TRUSTED_PROXY_COUNT)
    let limits =
        grpc_modes::IngressLimits::from_lookup(&env_lookup).map_err(|message| anyhow!(message))?;
    let ingress_guard = Arc::new(grpc_modes::IngressGuard::new(
        limits,
        state.client_ip.trusted_proxy_count(),
    ));
    let grpc_state = Arc::new(
        grpc_runtime_from_parts(
            pool,
            agent_hub,
            state.geoip_reader.clone(),
            state.ports.cache.clone(),
            state.nats(),
            None,
            Some(ingress_guard),
            state.ports.mcp_store.clone(),
            state.ports.agent_runtime.clone(),
            &env_lookup,
        )
        .map_err(|message| anyhow!(message))?
        // VEZHA-177: the embedded ingress counts into this process's scrape registry
        .with_client_cert_outcomes(state.metrics.client_cert.clone()),
    );
    tokio::spawn(async move {
        if let Err(e) =
            grpc_modes::run_ingress_server(grpc_addr, grpc_state, shutdown_signal()).await
        {
            error!(?e, "embedded gRPC ingress server failed");
        }
    });
    info!(%grpc_addr, "embedded gRPC ingress server started");
    Ok(())
}
