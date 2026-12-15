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
    let (aux_state, start_up_read) = build_aux_mode_state(mode).await?;
    let aux_state = Arc::new(aux_state);
    let mode_name = aux_state.mode;

    // Spawn mode-specific background workers (E-INC-6, N-1: the start-up read of the indexes the schema step made)
    spawn_aux_workers(mode, start_up_read).await?;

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
pub(crate) async fn spawn_aux_workers(mode: ServiceMode, start_up_read: StartUpRead) -> Result<()> {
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
            // the start-up read of the one-open index; E-INC-6 (N-1): the read the schema step of this mode made
            // (ONE bounded read, there is no second one here), and an unreadable one reads `Possible`
            let adoption = adoption_of(start_up_read);
            // E-INC-8: the evaluator's reads that are not in its transaction (the legacy-incident lookup, the database's
            // clock) are the adapter's, configured from the same string: a string the adapter cannot use (it asks for
            // TLS) ENDS THE START, as it does for the repositories of the business API, rather than leave an evaluator
            // that stays quiet for every new condition and reads no clock
            business_db.incident_reads().context(
                "AlertEvaluator: the incident reads cannot be configured from the business DB connection string",
            )?;
            // VEZHA-29 S-RAW-7b (QF-7 of the S-RAW-7 QA): the licence of a server is read through the agent runtime on a lazy pool of the
            // adapter's own (`PgPool::agent_runtime`), built from the same string; a string the adapter cannot configure ENDS THE START
            // here too, where it used to make the licence metric -1 for every server without a word at the start
            business_db.agent_runtime().context(
                "AlertEvaluator: the agent runtime cannot be configured from the business DB connection string",
            )?;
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

            // VEZHA-29 S-RAW-12: the dead letters and the `/link` redemption are the `PersonalChannels` port's, on the adapter's favourites
            // pool (lazy, at most 2 connections); the in-tree pool above stays as the START CHECK that the business database answers
            // (the start of this mode still ends, naming the database, when it does not) and is given back here: nothing of this mode
            // reads through it any more.
            let channels = crate::bootstrap::config::open_personal_channels(
                &business_conn,
                business_db.stats().max_size,
            )?;
            drop(business_db);

            // Spawn dispatcher
            tokio::spawn(notify::run(channels.clone(), nats, mailer, tg_token));

            // Spawn Telegram poller (shares the same store)
            if tg_token2.is_some() {
                tokio::spawn(notify::telegram_poll(channels, tg_token2));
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

/// The state of an auxiliary mode and the ONE start-up read of the indexes its schema step made (`None` for a mode with
/// no business database, or when the read could not be made): `spawn_aux_workers` takes the evaluator's adoption flag
/// from it (E-INC-6, N-1).
pub(crate) async fn build_aux_mode_state(mode: ServiceMode) -> Result<(AuxModeState, StartUpRead)> {
    let profile = aux_mode_profile(mode)?;
    let mut startup_checks = Vec::new();
    let mut start_up_read = None;

    for key in profile.required_env {
        let _ = required_env_var(key)?;
        startup_checks.push(AuxModeCheck {
            name: format!("env:{key}"),
            status: "configured".to_string(),
        });
    }

    if profile.requires_business_db {
        let business_conn = required_business_connection_string()?;
        start_up_read = startup::apply_business_schema_at_start(&business_conn).await?;
        startup_checks.push(AuxModeCheck {
            name: "business-db".to_string(),
            status: "ready".to_string(),
        });
    }

    if profile.requires_metrics_db {
        let metrics_conn = required_metrics_connection_string()?;
        startup::apply_metrics_schema_at_start(&metrics_conn).await?;
        startup_checks.push(AuxModeCheck {
            name: "metrics-db".to_string(),
            status: "ready".to_string(),
        });
    }

    Ok((
        AuxModeState {
            mode: mode.as_env_value(),
            description: profile.description,
            startup_checks,
        },
        start_up_read,
    ))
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
