// VEZHA-37: ServiceMode, the auxiliary modes and the MODE dispatch (slice H2).

use crate::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceMode {
    BusinessApi,
    Enrollment,
    Ingress,
    LiveView,
    AlertEvaluator,
    Notifications,
    AuditExport,
    DbMigrator,
}

#[derive(Clone)]
pub(crate) struct AuxModeState {
    pub(crate) mode: &'static str,
    pub(crate) description: &'static str,
    pub(crate) startup_checks: Vec<AuxModeCheck>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuxModeCheck {
    pub(crate) name: String,
    pub(crate) status: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuxModeInfoResponse {
    pub(crate) mode: &'static str,
    pub(crate) description: &'static str,
    pub(crate) startup_checks: Vec<AuxModeCheck>,
}

#[derive(Clone, Copy)]
pub(crate) struct AuxModeProfile {
    pub(crate) description: &'static str,
    pub(crate) requires_business_db: bool,
    pub(crate) requires_metrics_db: bool,
    pub(crate) required_env: &'static [&'static str],
}

pub(crate) async fn run_mode(mode: ServiceMode) -> Result<()> {
    match mode {
        ServiceMode::BusinessApi => run_business_api().await,
        ServiceMode::Enrollment => run_enrollment_mode().await,
        ServiceMode::Ingress => run_ingress_mode().await,
        ServiceMode::DbMigrator => run_db_migrator_mode().await,
        _ => run_aux_mode(mode).await,
    }
}

pub(crate) async fn run_aux_mode(mode: ServiceMode) -> Result<()> {
    let bind_addr = resolve_bind_addr()?;
    if matches!(mode, ServiceMode::AlertEvaluator) {
        // VEZHA-116: the host of the incident link; a value that is not a base URL stops the start
        notify::incident_link::configure(&env_lookup).map_err(|message| anyhow!(message))?;
    }
    let aux_state = Arc::new(build_aux_mode_state(mode).await?);
    let mode_name = aux_state.mode;

    // Spawn mode-specific background workers
    spawn_aux_workers(mode).await?;

    let app = build_aux_router(aux_state.clone());

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;

    info!(mode = mode_name, %bind_addr, checks = ?aux_state.startup_checks, "auxiliary mode started");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .with_context(|| format!("auxiliary mode {mode_name} terminated with error"))
}

/// The router of the six auxiliary modes (VEZHA-64 (10): its own function so that the route
/// inventory and the characterisation tests can build it without binding a port). It has no
/// authentication, no CSRF guard and no client-address layer: the aux ports are not published
/// by the production stack.
pub(crate) fn build_aux_router(aux_state: Arc<AuxModeState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/health", get(healthz))
        .route("/readyz", get(aux_mode_readyz))
        .route("/metrics", get(metrics_empty))
        .route("/", get(aux_mode_info))
        .with_state(aux_state)
}

/// Starts the background workers of a mode. VEZHA-33 T-START: a worker that needs a database the
/// process cannot reach ENDS THE START with an error (the process exits and its supervisor restarts
/// it), as the schema step before it does; it used to log the error and leave an auxiliary process
/// that answered `ready` and did nothing.
pub(crate) async fn spawn_aux_workers(mode: ServiceMode) -> Result<()> {
    match mode {
        ServiceMode::AlertEvaluator => {
            let business_conn = required_business_connection_string()
                .context("AlertEvaluator: missing business DB")?;
            let metrics_conn = required_metrics_connection_string()
                .context("AlertEvaluator: missing metrics DB")?;
            let business_db = PgPool::new(&business_conn, "alert-business")
                .await
                .map_err(|e| startup::unreachable_at_start("business", e))?;
            let metrics_db = PgPool::new(&metrics_conn, "alert-metrics")
                .await
                .map_err(|e| startup::unreachable_at_start("metrics", e))?;
            let nats = match crate::bootstrap::bus::worker_bus().await {
                Some(c) => c,
                None => {
                    error!("AlertEvaluator: failed to connect NATS");
                    return Ok(());
                }
            };
            // no Redis here since VEZHA-21: the sliding windows are in this process (alert_window)
            // E-INC-4: whether an adoption of the incidents of the release before the keys can still be needed, from
            // the start-up read of the one-open index (the schema step of this mode ran just before); a failure reads
            // `Possible`
            let adoption = match business_db.get().await {
                Ok(mut conn) => {
                    let adoption = legacy_adoption_at_start(&conn).await;
                    // E-INC-5 (N-1): the read is bounded; a read that ran out may still wait on the server, so this
                    // connection is closed, never put back busy
                    conn.discard();
                    adoption
                }
                Err(_) => alert_eval::LegacyAdoption::Possible,
            };
            tokio::spawn(alert_eval::run(business_db, metrics_db, nats, adoption));
            info!("AlertEvaluator worker spawned");
        }
        ServiceMode::Notifications => {
            let business_conn = required_business_connection_string()
                .context("Notifications: missing business DB")?;
            let business_db = PgPool::new(&business_conn, "notify-business")
                .await
                .map_err(|e| startup::unreachable_at_start("business", e))?;
            let nats = match crate::bootstrap::bus::worker_bus().await {
                Some(c) => c,
                None => {
                    error!("Notifications: failed to connect NATS");
                    return Ok(());
                }
            };
            // The notification worker builds no `Ports`: it composes its own mailer, from the same `SMTP_*` reader as `business-api`
            // (VEZHA-36 O4b; before, a second reader here kept the quotes of `SMTP_FROM`, so every alert mail of a deployment with a
            // quoted sender failed while the verification mail worked)
            let mailer = crate::bootstrap::mail::notification_mailer(&env_lookup);
            let tg_token = std::env::var("TELEGRAM_BOT_TOKEN").ok();
            let tg_token2 = tg_token.clone();

            // Spawn dispatcher
            let notify_pool = business_db.clone();
            tokio::spawn(notify::run(business_db, nats, mailer, tg_token));

            // Spawn Telegram poller (shares the same PgPool)
            if tg_token2.is_some() {
                tokio::spawn(notify::telegram_poll(notify_pool, tg_token2));
            }
            info!("Notifications workers spawned");
        }
        _ => {}
    }
    Ok(())
}

pub(crate) async fn aux_mode_readyz() -> &'static str {
    "ready"
}

pub(crate) async fn aux_mode_info(
    State(state): State<Arc<AuxModeState>>,
) -> Json<AuxModeInfoResponse> {
    Json(AuxModeInfoResponse {
        mode: state.mode,
        description: state.description,
        startup_checks: state.startup_checks.clone(),
    })
}

pub(crate) async fn build_aux_mode_state(mode: ServiceMode) -> Result<AuxModeState> {
    let profile = aux_mode_profile(mode)?;
    let mut startup_checks = Vec::new();

    for key in profile.required_env {
        let _ = required_env_var(key)?;
        startup_checks.push(AuxModeCheck {
            name: format!("env:{key}"),
            status: "configured".to_string(),
        });
    }

    if profile.requires_business_db {
        let business_conn = required_business_connection_string()?;
        startup::apply_business_schema_at_start(&business_conn).await?;
        startup_checks.push(AuxModeCheck {
            name: "business-db".to_string(),
            status: "ready".to_string(),
        });
    }

    if profile.requires_metrics_db {
        let metrics_conn = required_metrics_connection_string()?;
        apply_migration(&metrics_conn, METRICS_SCHEMA_SQL, "metrics").await?;
        startup_checks.push(AuxModeCheck {
            name: "metrics-db".to_string(),
            status: "ready".to_string(),
        });
    }

    Ok(AuxModeState {
        mode: mode.as_env_value(),
        description: profile.description,
        startup_checks,
    })
}

pub(crate) fn aux_mode_profile(mode: ServiceMode) -> Result<AuxModeProfile> {
    let profile = match mode {
        ServiceMode::Enrollment => AuxModeProfile {
            description: "OTP enrollment and reconnect gateway",
            requires_business_db: true,
            requires_metrics_db: false,
            required_env: &[],
        },
        ServiceMode::Ingress => AuxModeProfile {
            description: "Agent ingress and telemetry forwarder",
            requires_business_db: true,
            requires_metrics_db: false,
            required_env: &["REDIS_CONNECTION", "NATS_URL"],
        },
        ServiceMode::LiveView => AuxModeProfile {
            description: "Live-view stream aggregator",
            requires_business_db: true,
            requires_metrics_db: false,
            required_env: &["REDIS_CONNECTION"],
        },
        ServiceMode::AlertEvaluator => AuxModeProfile {
            description: "Alert evaluation worker",
            requires_business_db: true,
            requires_metrics_db: true,
            // no REDIS_CONNECTION since VEZHA-21: the windows are in this process. A stack that
            // still passes it (`stack/stack.yml` does) is not refused; nothing reads it.
            required_env: &["NATS_URL"],
        },
        ServiceMode::Notifications => AuxModeProfile {
            description: "Notification dispatch worker",
            requires_business_db: true,
            requires_metrics_db: false,
            required_env: &["NATS_URL"],
        },
        ServiceMode::AuditExport => AuxModeProfile {
            description: "Audit export worker",
            requires_business_db: true,
            requires_metrics_db: false,
            required_env: &[
                "NATS_URL",
                "S3_ENDPOINT",
                "S3_ACCESS_KEY",
                "S3_SECRET_KEY",
                "S3_AUDIT_BUCKET",
            ],
        },
        _ => bail!("unsupported auxiliary mode {}", mode.as_env_value()),
    };

    Ok(profile)
}

pub(crate) fn required_env_var(name: &str) -> Result<String> {
    let value = env::var(name)
        .with_context(|| format!("missing required environment variable {name}"))?
        .trim()
        .to_string();

    if value.is_empty() {
        bail!("required environment variable {name} is empty");
    }

    Ok(value)
}

impl ServiceMode {
    pub(crate) fn from_env() -> Result<Self> {
        if let Ok(value) = env::var("MODE") {
            let normalized = value.trim();
            if !normalized.is_empty() {
                return Self::parse_mode_name(normalized);
            }
        }

        if let Ok(value) = env::var("SERVICE_NAME") {
            let normalized = value.trim();
            if !normalized.is_empty() {
                return Self::parse_mode_name(normalized);
            }
        }

        Ok(Self::BusinessApi)
    }

    pub(crate) fn parse_mode_name(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "business-api" | "businessapi" | "vezha.businessapi" => Ok(Self::BusinessApi),
            "enrollment" | "vezha.enrollment" => Ok(Self::Enrollment),
            "ingress" | "vezha.ingress" => Ok(Self::Ingress),
            "live-view" | "liveview" | "vezha.liveview" => Ok(Self::LiveView),
            "alert-evaluator" | "alertevaluator" | "vezha.alertevaluator" => {
                Ok(Self::AlertEvaluator)
            }
            "notifications" | "vezha.notifications" => Ok(Self::Notifications),
            "audit-export" | "auditexport" | "vezha.auditexport" => Ok(Self::AuditExport),
            "db-migrator" | "dbmigrator" | "vezha.dbmigrator" => Ok(Self::DbMigrator),
            _ => bail!(
                "unsupported mode value '{value}', allowed values: business-api, enrollment, ingress, \
                 live-view, alert-evaluator, notifications, audit-export, db-migrator"
            ),
        }
    }

    pub(crate) fn as_env_value(self) -> &'static str {
        match self {
            Self::BusinessApi => "business-api",
            Self::Enrollment => "enrollment",
            Self::Ingress => "ingress",
            Self::LiveView => "live-view",
            Self::AlertEvaluator => "alert-evaluator",
            Self::Notifications => "notifications",
            Self::AuditExport => "audit-export",
            Self::DbMigrator => "db-migrator",
        }
    }
}
