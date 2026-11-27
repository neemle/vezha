// VEZHA-37: AppConfig, build_app_state (slice H2).

use crate::*;

/// Environment keys for the two database connection strings, in
/// precedence order. Shared by the `*_connection_string` helpers and by
/// `AppConfig::from_lookup` so the lists cannot drift apart.
pub(crate) const BUSINESS_DB_KEYS: &[&str] =
    &["ConnectionStrings__BusinessDb", "BUSINESS_DB_CONNECTION"];

pub(crate) const METRICS_DB_KEYS: &[&str] =
    &["ConnectionStrings__MetricsDb", "METRICS_DB_CONNECTION"];

/// The message of every refusal to start without a business database string: names both
/// variables, never a value.
pub(crate) const MISSING_BUSINESS_DB_MESSAGE: &str = "missing business DB connection string; set ConnectionStrings__BusinessDb or BUSINESS_DB_CONNECTION";

pub(crate) fn required_business_connection_string() -> Result<String> {
    first_present_env(BUSINESS_DB_KEYS).ok_or_else(|| anyhow!(MISSING_BUSINESS_DB_MESSAGE))
}

/// The business connection string of an [`AppConfig`], or the start-up refusal (VEZHA-33 F2): a
/// blank value counts as absent, and the error names the variables and prints no value.
pub(crate) fn require_business_connection(url: Option<String>) -> Result<String> {
    url.map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow!(MISSING_BUSINESS_DB_MESSAGE))
}

pub(crate) fn required_metrics_connection_string() -> Result<String> {
    first_present_env(METRICS_DB_KEYS).ok_or_else(|| {
        anyhow!(
            "missing metrics DB connection string; set ConnectionStrings__MetricsDb or METRICS_DB_CONNECTION"
        )
    })
}

pub(crate) fn optional_metrics_connection_string() -> Option<String> {
    first_present_env(METRICS_DB_KEYS)
}

/// Everything `build_app_state` needs from the outside world, as plain
/// data. `AppConfig::from_lookup(&env_lookup)` is the production path;
/// tests build one directly (or from a map) and never touch the process
/// environment. `None` for an optional service means "not configured".
pub(crate) struct AppConfig {
    pub(crate) oidc: OidcSettings,
    pub(crate) business_db_url: Option<String>,
    pub(crate) metrics_db_url: Option<String>,
    pub(crate) redis_addr: Option<String>,
    pub(crate) nats_url: Option<String>,
    /// The NATS key, credentials and TLS settings (VEZHA-210); `nats.url` repeats `nats_url`.
    pub(crate) nats: nats_auth::NatsSettings,
    pub(crate) smtp: Option<SmtpConfig>,
    pub(crate) geoip_path: Option<String>,
    pub(crate) agent_binary_dir: PathBuf,
    /// `PUBLIC_BASE_URL`, validated and normalised (see [`parse_public_base_url`]); `None` when
    /// unset or blank.
    pub(crate) public_base_url: Option<String>,
    /// `INSECURE_DEV_UPGRADE_URL_FROM_HEADERS`, already false under `PRODUCTION`.
    pub(crate) dev_upgrade_url_from_headers: bool,
    /// `INSECURE_DEV_COOKIES`, already false under `PRODUCTION` (VEZHA-144).
    pub(crate) ws_dev_origins: bool,
    /// Any spelling of `PRODUCTION` says so (see [`PRODUCTION_KEYS`]).
    pub(crate) production: bool,
    /// `TRUSTED_PROXY_COUNT` (VEZHA-209): the number of reverse proxies in front of the
    /// HTTP API; 0 (the default) trusts no forwarded header.
    pub(crate) trusted_proxy_count: usize,
    /// `SESSION_UNANSWERED_TICK_LIMIT` (VEZHA-214, see [`DEFAULT_SESSION_UNANSWERED_TICK_LIMIT`]):
    /// 5 when unset, 0 = no bound.
    pub(crate) session_unanswered_tick_limit: u32,
    /// `STATE_CHANGE_RATE_PER_MIN`, `STREAM_MAX_PER_USER`, `AGENT_DOWNLOAD_RATE_PER_MIN` and
    /// `WS_MAX_SESSION_SECS` (VEZHA-22 fix batch); a typo stops the start.
    pub(crate) abuse: abuse_limits::AbuseSettings,
    /// `VERIFICATION_MAIL_DAILY_CEILING`, `VERIFICATION_MAIL_PER_IP_PER_HOUR` and
    /// `VERIFICATION_MAIL_PER_DOMAIN_PER_DAY` (VEZHA-235); a typo stops the start.
    pub(crate) verification_mail_limits: verification_mail_guard::VerificationMailLimits,
}

/// What the start-up says about where the agents download their upgrade from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpgradeBaseNotice {
    /// `PUBLIC_BASE_URL` is set (info).
    Configured,
    /// `PUBLIC_BASE_URL` is set, but it is a plain `http` URL in a production deployment (warn):
    /// the binary stays pinned by its SHA-256, but the network in between can read it and cut
    /// the download.
    PlainHttpInProduction,
    /// No base, the development flag is on (warn).
    DevHeaders,
    /// No base: upgrades are refused (warn).
    Unset,
}

pub(crate) fn upgrade_base_notice(
    base: Option<&str>,
    dev_upgrade_url_from_headers: bool,
    production: bool,
) -> UpgradeBaseNotice {
    match base {
        Some(base) if production && base.starts_with("http://") => {
            UpgradeBaseNotice::PlainHttpInProduction
        }
        Some(_) => UpgradeBaseNotice::Configured,
        None if dev_upgrade_url_from_headers => UpgradeBaseNotice::DevHeaders,
        None => UpgradeBaseNotice::Unset,
    }
}

/// Directory the agent binaries are served from (fixed in the image).
pub(crate) const AGENT_BINARY_DIR: &str = "/app/downloads";

/// The keys that mean "this is a production deployment" (the spellings `should_expose_swagger`
/// reads; the stack sets `PRODUCTION`).
pub(crate) const PRODUCTION_KEYS: &[&str] =
    &["produnction", "production", "PRODUNCTION", "PRODUCTION"];

/// `PUBLIC_BASE_URL` as the agents will use it: `http(s)://host[:port]`, no user info, no path
/// (the download route is `/api/downloads/...` at the root of the host), no query, no fragment,
/// no trailing slash. Anything else is an error that names the rule, so a typo stops the
/// start-up with a clear line instead of handing every agent a URL that cannot work (VEZHA-225).
pub(crate) fn parse_public_base_url(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("it must not contain whitespace or control characters".into());
    }
    let url = reqwest::Url::parse(raw)
        .map_err(|e| format!("it is not a URL ({e}); expected e.g. https://app.example.com"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "the scheme must be http or https, not {:?}",
            url.scheme()
        ));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("it has no host".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("it must not carry user info".into());
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(
            "it must be the scheme and host only (no path, query or fragment); \
             the agent binaries are served from /api/downloads at the root of the host"
                .into(),
        );
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

impl AppConfig {
    /// OIDC is read first so that a missing OIDC variable still fails
    /// before any connection is attempted, exactly as before.
    pub(crate) fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self> {
        let oidc = OidcSettings::from_lookup(lookup)?;
        let smtp = match (lookup("SMTP_HOST"), lookup("SMTP_FROM")) {
            (Some(host), Some(from)) => Some(SmtpConfig {
                host,
                port: lookup("SMTP_PORT")
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(587),
                user: lookup("SMTP_USER").unwrap_or_default(),
                pass: lookup("SMTP_PASS").unwrap_or_default(),
                // Docker env files don't strip quotes, so trim them
                from: from.trim_matches('"').to_string(),
            }),
            _ => None,
        };
        let public_base_url = match first_present(lookup, &["PUBLIC_BASE_URL"]) {
            Some(raw) => Some(
                parse_public_base_url(&raw)
                    .map_err(|why| anyhow!("invalid PUBLIC_BASE_URL {raw:?}: {why}"))?,
            ),
            None => None,
        };
        // Production if ANY spelling says so: `first_present` would let a blank-looking or false
        // `production=0` next to `PRODUCTION=true` shadow the true one, and the dev flag would
        // then survive in a production deployment.
        let production = production_by(lookup);
        let dev_upgrade_url_from_headers = !production
            && first_present(lookup, &["INSECURE_DEV_UPGRADE_URL_FROM_HEADERS"])
                .as_deref()
                .is_some_and(is_truthy_env_flag);
        let ws_dev_origins = !production
            && first_present(lookup, &["INSECURE_DEV_COOKIES"])
                .as_deref()
                .is_some_and(is_truthy_env_flag);
        let trusted_proxy_count =
            client_ip::parse_trusted_proxy_count(lookup("TRUSTED_PROXY_COUNT").as_deref())
                .map_err(|message| anyhow!(message))?;
        let session_unanswered_tick_limit =
            parse_session_unanswered_tick_limit(lookup("SESSION_UNANSWERED_TICK_LIMIT").as_deref())
                .map_err(|message| anyhow!(message))?;
        let verification_mail_limits =
            verification_mail_guard::VerificationMailLimits::from_lookup(lookup)
                .map_err(|message| anyhow!(message))?;
        let abuse =
            abuse_limits::AbuseSettings::from_lookup(lookup).map_err(|message| anyhow!(message))?;
        Ok(Self {
            oidc,
            trusted_proxy_count,
            session_unanswered_tick_limit,
            abuse,
            verification_mail_limits,
            business_db_url: first_present(lookup, BUSINESS_DB_KEYS),
            metrics_db_url: first_present(lookup, METRICS_DB_KEYS),
            redis_addr: lookup("REDIS_CONNECTION"),
            nats_url: lookup("NATS_URL"),
            nats: nats_auth::NatsSettings::from_lookup(lookup)
                .map_err(|message| anyhow!(message))?,
            smtp,
            geoip_path: lookup("GEOIP_DB_PATH"),
            agent_binary_dir: PathBuf::from(AGENT_BINARY_DIR),
            public_base_url,
            dev_upgrade_url_from_headers,
            ws_dev_origins,
            production,
        })
    }
}

pub(crate) async fn build_app_state(
    web_root: PathBuf,
    agent_hub: Arc<grpc_modes::AgentHub>,
) -> Result<Arc<AppState>> {
    let config = AppConfig::from_lookup(&env_lookup)?;
    // the process-wide message authentication (VEZHA-210): the production path only, tests build
    // their state with `build_app_state_from` and never touch it
    nats_auth::install(&config.nats).map_err(|message| anyhow!(message))?;
    build_app_state_from(config, web_root, agent_hub).await
}

pub(crate) async fn build_app_state_from(
    config: AppConfig,
    web_root: PathBuf,
    agent_hub: Arc<grpc_modes::AgentHub>,
) -> Result<Arc<AppState>> {
    // VEZHA-33 F2: no business database string, no start (there is no in-memory mode to fall back
    // to). The first thing this function does, so nothing else has been started and no listener
    // exists when the process ends with this error.
    let business_connection = require_business_connection(config.business_db_url.clone())?;
    let business_db = open_business_pool(&business_connection).await?;
    assemble_app_state(config, web_root, agent_hub, business_db).await
}

/// VEZHA-33 T-START: the pool, then the phases of `startup` (schema, legacy-user sync) in
/// transactions behind one advisory lock and bounded; a database that is not there ends the start
/// with a clear error. Nothing is loaded into memory (VEZHA-33 F1 and F2: the database is the
/// only store, every request that needs a row reads it).
pub(crate) async fn open_business_pool(connection: &str) -> Result<PgPool> {
    let pool = PgPool::new(connection, "business")
        .await
        .map_err(|e| startup::unreachable_at_start("business", e))?;
    {
        // the connection is exclusive to this caller, which a transaction needs (`&mut`)
        let mut conn = pool
            .get()
            .await
            .map_err(|_| anyhow!("could not take a connection from the new business pool"))?;
        let limits = startup::StartupLimits::production();
        startup::prepare_business_database(&mut conn, "business", &limits).await?;
    }
    // VEZHA-33 F2 TL review: a pool that starts with one connection meets its first crowd (the
    // dashboards of a restarted deployment) through one connect at a time. Open a few more now:
    // best effort, bounded by the connect timeout, never an error (the database was just proved
    // reachable; what cannot be opened now is opened by the first callers, as before).
    pool.warm(BUSINESS_POOL_WARM).await;
    Ok(pool)
}

/// How many connections the business pool opens at start (at most its size).
pub(crate) const BUSINESS_POOL_WARM: usize = 4;

/// Everything after the business pool: the state of the process around it. Split out so the
/// tests can put a pool of their own (a fault endpoint, one that never connects) under the real
/// state without a database behind it (VEZHA-33 F2).
pub(crate) async fn assemble_app_state(
    config: AppConfig,
    web_root: PathBuf,
    agent_hub: Arc<grpc_modes::AgentHub>,
    business_db: PgPool,
) -> Result<Arc<AppState>> {
    let AppConfig {
        oidc,
        business_db_url: _,
        metrics_db_url,
        redis_addr,
        nats_url,
        nats,
        smtp,
        geoip_path,
        agent_binary_dir,
        public_base_url,
        dev_upgrade_url_from_headers,
        ws_dev_origins,
        production,
        trusted_proxy_count,
        session_unanswered_tick_limit,
        abuse,
        verification_mail_limits,
    } = config;
    let oidc = build_oidc_config_from(oidc)?;
    info!(
        issuer = %oidc.issuer_url,
        client_id = %oidc.client_id,
        "OIDC authentication enabled (local auth disabled)"
    );

    let metrics_db = if let Some(ref conn) = metrics_db_url {
        match PgPool::new(conn, "metrics").await {
            Ok(pool) => Some(pool),
            Err(e) => {
                warn!(%e, "metrics DB connection failed; prometheus endpoint will be unavailable");
                None
            }
        }
    } else {
        None
    };

    let geoip_reader = geoip_path.and_then(load_geoip_reader_from);
    let redis_conn = match redis_addr {
        Some(addr) => connect_redis_at(addr).await,
        None => None,
    };
    let nats_client = match nats_url {
        Some(url) => {
            connect_nats_at(&nats_auth::NatsSettings {
                url: Some(url),
                ..nats
            })
            .await
        }
        None => None,
    };
    let vezha_metrics = metrics::VezhaMetrics::new(agent_hub.ingest_mode_drops());

    let smtp_config = match smtp {
        Some(cfg) => {
            info!(host = %cfg.host, from = %cfg.from, "SMTP configured");
            Some(cfg)
        }
        None => {
            warn!("SMTP env vars not configured; email sending disabled");
            None
        }
    };

    let agent_binary_checksums = compute_agent_binary_checksums_in(&agent_binary_dir);
    for (name, (sha, size)) in &agent_binary_checksums {
        info!(%name, %sha, %size, "agent binary checksum computed");
    }

    match upgrade_base_notice(
        public_base_url.as_deref(),
        dev_upgrade_url_from_headers,
        production,
    ) {
        UpgradeBaseNotice::Configured => {
            info!(base = ?public_base_url, "agent upgrades download from PUBLIC_BASE_URL")
        }
        UpgradeBaseNotice::PlainHttpInProduction => warn!(
            base = ?public_base_url,
            "PUBLIC_BASE_URL is a plain http URL in a production deployment: the agent binary is \
             still pinned by its SHA-256, but the network between the agent and the backend can read \
             it and cut the download; use https"
        ),
        UpgradeBaseNotice::DevHeaders => warn!(
            "PUBLIC_BASE_URL is not set and INSECURE_DEV_UPGRADE_URL_FROM_HEADERS is on: the agent \
             download URL follows the request's X-Forwarded-Host / Host header (development only)"
        ),
        UpgradeBaseNotice::Unset => warn!(
            "PUBLIC_BASE_URL is not set: agent upgrades are refused until it is (the download URL \
             is never taken from a request header)"
        ),
    }

    Ok(Arc::new(AppState {
        web_root,
        oidc,
        business_db,
        metrics_db,
        agent_hub,
        geoip_reader,
        redis_conn,
        nats_client,
        metrics: vezha_metrics,
        smtp_config,
        agent_binary_checksums,
        agent_binary_dir,
        public_base_url,
        dev_upgrade_url_from_headers,
        ws_dev_origins,
        client_ip: Arc::new(client_ip::ClientIpPolicy::new(trusted_proxy_count)),
        session_unanswered_tick_limit,
        abuse: Arc::new(abuse_limits::AbuseLimits::new(abuse)),
        idp_standing: Arc::new(idp_standing::IdpStanding::new()),
        verification_mail: Arc::new(verification_mail_guard::VerificationMailGuard::new(
            verification_mail_limits,
        )),
        otp_sends_in_flight: Arc::default(),
        metrics_vacuum: vacuum_gate::VacuumGate::production(),
        audit_input_policy: terminal_audit_mode::policy_from_lookup(&env_lookup),
    }))
}

/// Compute SHA256 of each agent binary in `/app/downloads/`. Called once at
/// startup; the result is cached in AppState so the upgrade endpoint can
/// hand the digest to the agent without re-hashing the file each request.
pub(crate) fn compute_agent_binary_checksums_in(
    base: &std::path::Path,
) -> HashMap<String, (String, u64)> {
    let mut out: HashMap<String, (String, u64)> = HashMap::new();
    for name in AGENT_BINARY_FILENAMES {
        let path = base.join(name);
        match sha256_and_size_of_file(&path) {
            Ok(found) => {
                out.insert((*name).to_string(), found);
            }
            Err(e) => {
                warn!(%name, error = %e, "agent binary not found; upgrade unavailable for that target");
            }
        }
    }
    out
}

/// SHA-256 (lowercase hex) and size of a file, read a chunk at a time: the binaries are about
/// 190 MB each and are hashed at every start-up, which must not cost their size in memory
/// (VEZHA-225 TL review: the whole-file read peaked at the size of the largest binary).
pub(crate) fn sha256_and_size_of_file(path: &std::path::Path) -> std::io::Result<(String, u64)> {
    use sha2::Digest;
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; AGENT_DOWNLOAD_CHUNK_BYTES];
    let mut size: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((format!("{:x}", hasher.finalize()), size))
}

pub(crate) fn resolve_web_root() -> PathBuf {
    let web_root = env::var("WWWROOT_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./wwwroot"));

    if !web_root.exists() {
        warn!(path=%web_root.display(), "web root path is missing");
    }

    web_root
}

pub(crate) fn resolve_bind_addr() -> Result<SocketAddr> {
    let port = resolve_port().context("failed to resolve HTTP port")?;
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    Ok(addr)
}

pub(crate) fn resolve_port() -> Result<u16> {
    if let Ok(port) = env::var("PORT") {
        return parse_port(&port);
    }

    if let Ok(urls) = env::var("ASPNETCORE_URLS") {
        if let Some(port) = parse_port_from_urls(&urls)? {
            return Ok(port);
        }
    }

    Ok(8080)
}

pub(crate) fn parse_port_from_urls(urls: &str) -> Result<Option<u16>> {
    for raw in urls.split(';') {
        let candidate = raw.trim();
        if candidate.is_empty() {
            continue;
        }

        let port_text = candidate
            .rsplit(':')
            .next()
            .ok_or_else(|| anyhow!("invalid ASPNETCORE_URLS entry: {candidate}"))?;

        if let Ok(port) = parse_port(port_text) {
            return Ok(Some(port));
        }
    }

    Ok(None)
}

pub(crate) fn parse_port(value: &str) -> Result<u16> {
    value
        .parse::<u16>()
        .with_context(|| format!("invalid port: {value}"))
}
