// VEZHA-37: run_business_api and its start-up (slice H2).

use crate::*;

pub(crate) async fn run_business_api() -> Result<()> {
    let bind_addr = resolve_bind_addr()?;
    let web_root = resolve_web_root();
    let agent_hub = grpc_modes::AgentHub::new();
    let state = build_app_state(web_root, agent_hub.clone()).await?;
    // Set NATS client on hub for config relay (business-api → ingress)
    if let Some(ref nats) = state.nats_client {
        agent_hub.set_nats_for_config(nats.clone()).await;
    }
    start_embedded_grpc(&state, agent_hub).await?;
    // Spawn a background task that reconciles app_users with Keycloak,
    // tombstoning rows whose Keycloak user has been deleted out-of-band.
    {
        let state = state.clone();
        tokio::spawn(async move {
            sync_keycloak_users_loop(state).await;
        });
    }
    // VEZHA-206: the retention of audit_log rows (AUDIT_DB_RETENTION_DAYS; default 30, 0 = off).
    // Several business-api replicas run it side by side harmlessly (SKIP LOCKED batches).
    // TL-V25-04: the duration of its run on the `Mcp` rows is exported by `vezha_mcp_retention_run_seconds`,
    // only while MCP is on (with it off the scrape has no `vezha_mcp_*` line).
    if state.mcp.enabled() {
        crate::metrics::install_mcp_retention_sink(state.metrics.mcp.clone());
    }
    audit_retention::spawn_from_lookup(state.business_db.clone(), &env_lookup);
    let expose_swagger = should_expose_swagger_ui();
    let trusted_proxy_count = state.client_ip.trusted_proxy_count();
    // PRODUCTION unset exposes the swagger UI, so `!expose_swagger` is "PRODUCTION is set".
    if let Some(advice) = client_ip::startup_advice(!expose_swagger, trusted_proxy_count) {
        warn!("{advice}");
    }
    // VEZHA-22 (fix batch 2): without the proxy count the per-address download limit degenerates
    if let Some(advice) =
        abuse_limits::download_startup_warning(&state.abuse.settings, trusted_proxy_count)
    {
        warn!("{advice}");
    }
    if let Some(note) = state
        .verification_mail
        .limits()
        .startup_note(trusted_proxy_count)
    {
        info!("{note}");
    }

    let app = build_router(state, expose_swagger);

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;

    info!(%bind_addr, trusted_proxy_count, "business-api mode started");
    // With connect info, so the TCP peer is known to the client-address layer (VEZHA-209).
    let service = app.into_make_service_with_connect_info::<SocketAddr>();
    // the browsers' WebSockets (terminal, VNC, docker exec) run on these connections: see browser_socket.rs
    axum::serve(browser_socket::browser_listener(listener), service)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("business-api server terminated with error")
}

pub(crate) async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            warn!(?err, "failed to register CTRL+C signal handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                warn!(?err, "failed to register SIGTERM signal handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
