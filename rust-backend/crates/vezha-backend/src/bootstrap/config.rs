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
    /// `MCP_ENABLED` (default off) and the `MCP_*` limits (VEZHA-25 A3); a typo stops the start.
    pub(crate) mcp: mcp::McpSettings,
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
        let mcp = mcp::McpSettings::from_lookup(lookup).map_err(|message| anyhow!(message))?;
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
            mcp,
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
    build_app_state_with_clock(
        config,
        web_root,
        agent_hub,
        Arc::new(vezha_adapter_keycloak::SystemJwksClock),
    )
    .await
}

/// [`build_app_state_from`] with the clock the identity adapter's key-set cache reads its ages from (the monotonic system clock
/// in the process; the test harness hands in one it moves, so the cache can be aged without sleeping).
pub(crate) async fn build_app_state_with_clock(
    config: AppConfig,
    web_root: PathBuf,
    agent_hub: Arc<grpc_modes::AgentHub>,
    jwks_clock: Arc<dyn vezha_adapter_keycloak::JwksClock>,
) -> Result<Arc<AppState>> {
    // VEZHA-33 F2: no business database string, no start (there is no in-memory mode to fall back
    // to). The first thing this function does, so nothing else has been started and no listener
    // exists when the process ends with this error.
    let business_connection = require_business_connection(config.business_db_url.clone())?;
    // VEZHA-35 PG1 QA F-3: the metrics pool of the business API is optional (a database that is down is a warning and no
    // prometheus endpoint), but a metrics string that ASKS for TLS must stop the start like the business string does: it used to
    // be that warning too, and a deployment that wrote `Encrypt=true` there lost its endpoint quietly.
    refuse_tls_metrics_connection(config.metrics_db_url.as_deref())?;
    let business_db = open_business_pool(&business_connection).await?;
    // VEZHA-35 PG1: the process favourites repository (the Postgres adapter, on a pool of its own next to the in-tree one). The
    // pool is lazy (QA F-2): no connection of its own until the first favourites call, the in-tree pool above has just proved the
    // database reachable. A connection string that asks for TLS this build cannot give is refused here as well (QA F2). The
    // backend holds the repository as the application's port: it never names the adapter's pool.
    let favorites = open_process_favorites(&business_connection, business_db.stats().max_size)?;
    assemble_app_state_with(
        config,
        web_root,
        agent_hub,
        business_db,
        favorites,
        jwks_clock,
    )
    .await
}

/// The start refuses a metrics connection string that asks for TLS this build cannot give (naming the key, never a value). Any
/// other problem of the string (malformed, unreachable) is left to the metrics pool, which keeps its warning.
pub(crate) fn refuse_tls_metrics_connection(connection: Option<&str>) -> Result<()> {
    let Some(connection) = connection.map(str::trim).filter(|c| !c.is_empty()) else {
        return Ok(());
    };
    match vezha_adapter_postgres::refuse_tls_requirement_in(connection) {
        Err(e) if e.is_tls_refusal() => Err(anyhow!(
            "the metrics database connection string cannot be used: {e}"
        )),
        _ => Ok(()),
    }
}

/// The most connections the repositories' pool may open (VEZHA-35 PG1). Two pools of one process share one Postgres
/// (`max_connections`, the rule of `PoolConfig::default_max_size`: the sum of the sizes over all replicas stays at 70 or below), and
/// until PG2 moves the rest of the statements the repositories carry the favourites routes only, a handful of calls a minute:
/// the pool is lazy and grows on demand, and this is its ceiling (the adapter has no idle timeout: once a favourites call has
/// opened them, up to this many connections stay, until PG2 makes the in-tree pool and this one a single pool; see TESTING.md). The size of the in-tree pool is the other ceiling
/// (`DB_POOL_MAX_SIZE` makes both smaller).
pub(crate) const REPOSITORY_POOL_MAX_SIZE: usize = 4;

/// The adapter's configuration from the business connection string: the in-tree string, the in-tree bounds, at most
/// [`REPOSITORY_POOL_MAX_SIZE`] (and at most the in-tree pool's size) connections. A string the adapter cannot honour (it asks for
/// TLS) is a start-up error that names the key and no value.
pub(crate) fn repository_pool_config(
    connection: &str,
    business_pool_size: usize,
) -> Result<vezha_adapter_postgres::PgConfig> {
    vezha_adapter_postgres::PgConfig::new(
        connection,
        business_pool_size.min(REPOSITORY_POOL_MAX_SIZE),
    )
    .map_err(|e| anyhow!("the business database connection string cannot be used: {e}"))
}

/// The process favourites repository on a pool of its own, held as the application's port. The pool is LAZY (PG1 QA F-2, closed at
/// the PG1 integration): it dials nothing until the first favourites call, as the old code did (the favourites routes took their
/// connection from the in-tree business pool, which the start had already proved reachable; the repository's pool added one
/// connection at start and kept up to four forever, per business-api replica). A string the adapter cannot honour (TLS) is
/// still refused HERE, at construction, naming the key (QA F2): `repository_pool_config` is the adapter's own configuration check.
pub(crate) fn open_process_favorites(
    connection: &str,
    business_pool_size: usize,
) -> Result<Arc<dyn vezha_application::ProcessFavorites>> {
    let config = repository_pool_config(connection, business_pool_size)?;
    let repository = vezha_adapter_postgres::PgProcessFavorites::lazy(&config)
        .map_err(|e| anyhow!("the repository pool cannot be built: {e}"))?;
    Ok(Arc::new(repository))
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
#[cfg(test)]
pub(crate) async fn assemble_app_state(
    config: AppConfig,
    web_root: PathBuf,
    agent_hub: Arc<grpc_modes::AgentHub>,
    business_db: PgPool,
    jwks_clock: Arc<dyn vezha_adapter_keycloak::JwksClock>,
) -> Result<Arc<AppState>> {
    // the tests put a pool of their own under the state (a fault endpoint, a database of the test, one that never connects):
    // the repositories' pool is built from the same connection string WITHOUT dialling, so the first call goes to the same
    // place. A pool that never connects has no string at all: its repositories go to a port that refuses.
    let connection = if business_db.conn_str.is_empty() {
        "postgres://nobody@127.0.0.1:1/nothing"
    } else {
        business_db.conn_str.as_str()
    };
    let favorites = vezha_adapter_postgres::PgProcessFavorites::lazy(&repository_pool_config(
        connection,
        business_db.stats().max_size,
    )?)
    .map_err(|e| anyhow!("the repository pool cannot be built: {e}"))?;
    assemble_app_state_with(
        config,
        web_root,
        agent_hub,
        business_db,
        Arc::new(favorites),
        jwks_clock,
    )
    .await
}

/// The state of the process around the in-tree pool and the favourites repository (the production start opened the latter
/// with a lazy pool, [`open_process_favorites`]). `jwks_clock` is where the identity adapter's key-set cache reads its ages from:
/// the system clock in the production start, one a test moves in the harness.
pub(crate) async fn assemble_app_state_with(
    config: AppConfig,
    web_root: PathBuf,
    agent_hub: Arc<grpc_modes::AgentHub>,
    business_db: PgPool,
    favorites: Arc<dyn vezha_application::ProcessFavorites>,
    jwks_clock: Arc<dyn vezha_adapter_keycloak::JwksClock>,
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
        mcp,
    } = config;
    // The identity provider is built ONCE, here: the adapter goes into both identity ports of `Ports`, the handlers' view of the
    // configuration into `AppState::oidc`.
    let OidcWiring { oidc, identity } = build_oidc_with_clock(oidc, jwks_clock)?;
    // The cache is built ONCE here (VEZHA-36 O2b): a `RedisCache` when `REDIS_CONNECTION` names a server, a `DisabledCache` when it is
    // unset. It never waits for Redis (see `cache_from_addr`), and the embedded gRPC ingress takes it from `Ports`.
    let cache = cache_from_addr(redis_addr).await;
    let ports = crate::app_state::business_ports(crate::app_state::BusinessAdapters {
        favorites,
        identity,
        cache,
    });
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
    // (the `vezha_mcp_*` families are registered only while MCP is on: with it off the scrape is the one of
    // before wave A, headers included)
    let vezha_metrics =
        metrics::VezhaMetrics::new_with_mcp(agent_hub.ingest_mode_drops(), mcp.enabled);
    let mcp_metrics = vezha_metrics.mcp.clone();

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
        mcp: Arc::new(mcp::McpRuntime::new(mcp).with_metrics(mcp_metrics)),
        ports,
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

/// Explicit OIDC / Keycloak settings. Every field maps 1:1 to one
/// environment variable (`OIDC_*`, `KEYCLOAK_*`); optional URLs fall back
/// to the issuer-derived defaults inside `build_oidc_with_clock`.
pub(crate) struct OidcSettings {
    pub(crate) issuer_url: String,
    pub(crate) client_id: String,
    pub(crate) client_secret: Option<String>,
    pub(crate) scope: String,
    pub(crate) external_issuer_url: Option<String>,
    pub(crate) token_url: Option<String>,
    pub(crate) userinfo_url: Option<String>,
    pub(crate) jwks_url: Option<String>,
    pub(crate) service_client_id: Option<String>,
    pub(crate) service_client_secret: Option<String>,
    pub(crate) admin_username: String,
    pub(crate) admin_password: String,
    /// `OIDC_AUDIENCE` (comma-separated); empty = the audience is not checked.
    pub(crate) audiences: Vec<String>,
    /// `OIDC_JWKS_TTL_SECONDS`, clamped to 60..=3600 s; default 300 s.
    pub(crate) jwks_ttl: StdDuration,
}

impl OidcSettings {
    /// Reads the settings through `lookup` (the process environment in
    /// production, a plain map in tests). The two required-variable checks
    /// keep their original order and wording.
    pub(crate) fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self> {
        let issuer_url = first_present(lookup, &["OIDC_ISSUER_URL"])
            .ok_or_else(|| anyhow!("missing OIDC_ISSUER_URL (Keycloak issuer URL)"))?;
        let client_id = first_present(lookup, &["OIDC_CLIENT_ID"])
            .ok_or_else(|| anyhow!("missing OIDC_CLIENT_ID"))?;
        Ok(Self {
            issuer_url,
            client_id,
            client_secret: first_present(lookup, &["OIDC_CLIENT_SECRET"]),
            scope: first_present(lookup, &["OIDC_SCOPE"])
                .unwrap_or_else(|| "openid profile email".to_string()),
            external_issuer_url: first_present(lookup, &["OIDC_EXTERNAL_ISSUER_URL"]),
            token_url: first_present(lookup, &["OIDC_TOKEN_URL"]),
            userinfo_url: first_present(lookup, &["OIDC_USERINFO_URL"]),
            jwks_url: first_present(lookup, &["OIDC_JWKS_URL"]),
            service_client_id: first_present(lookup, &["KEYCLOAK_SERVICE_CLIENT_ID"]),
            service_client_secret: first_present(lookup, &["KEYCLOAK_SERVICE_CLIENT_SECRET"]),
            admin_username: first_present(lookup, &["KEYCLOAK_ADMIN"]).unwrap_or_default(),
            admin_password: first_present(lookup, &["KEYCLOAK_ADMIN_PASSWORD"]).unwrap_or_default(),
            audiences: vezha_adapter_keycloak::audiences_from_setting(
                first_present(lookup, &["OIDC_AUDIENCE"]).as_deref(),
            ),
            jwks_ttl: vezha_adapter_keycloak::jwks_ttl_from_setting(
                first_present(lookup, &["OIDC_JWKS_TTL_SECONDS"]).as_deref(),
            ),
        })
    }
}

/// The identity provider of the process, built ONCE from the settings (VEZHA-36 O3b): what the handlers read
/// ([`OidcConfig`]) and the Keycloak adapter that implements both identity ports. The composition root puts the SAME `Arc` into
/// `Ports::identity_admin` and `Ports::token_verifier` ([`crate::app_state::business_ports`]).
pub(crate) struct OidcWiring {
    pub(crate) oidc: Arc<OidcConfig>,
    pub(crate) identity: Arc<vezha_adapter_keycloak::KeycloakIdentity>,
}

/// The settings of the adapter are the `OidcSettings` field for field (`http_timeout` is [`OIDC_HTTP_TIMEOUT`], 300 s in a test
/// process; the `exp` leeway of the local token check is the library's 60 s, stated here and not left to a default). A
/// configuration with neither a service client nor an admin user is refused with the text it has always had. `clock` is where the
/// key-set cache reads its ages from (a test hands in one it moves).
pub(crate) fn build_oidc_with_clock(
    settings: OidcSettings,
    clock: Arc<dyn vezha_adapter_keycloak::JwksClock>,
) -> Result<OidcWiring> {
    let OidcSettings {
        issuer_url,
        client_id,
        client_secret,
        scope,
        external_issuer_url,
        token_url,
        userinfo_url,
        jwks_url,
        service_client_id,
        service_client_secret,
        admin_username,
        admin_password,
        audiences,
        jwks_ttl,
    } = settings;
    // Once per process (this is built once at startup): say that the admin role is verified
    // without looking at the token's audience until OIDC_AUDIENCE is set (VEZHA-55).
    let audience_unset = audiences.is_empty();

    let mut adapter = vezha_adapter_keycloak::KeycloakSettings::new(issuer_url, client_id.clone());
    adapter.client_secret = client_secret;
    adapter.external_issuer_url = external_issuer_url;
    adapter.token_url = token_url;
    adapter.userinfo_url = userinfo_url;
    adapter.jwks_url = jwks_url;
    adapter.service_client_id = service_client_id;
    adapter.service_client_secret = service_client_secret;
    adapter.admin_username = admin_username;
    adapter.admin_password = admin_password;
    adapter.audiences = audiences;
    adapter.jwks_ttl = jwks_ttl;
    adapter.http_timeout = OIDC_HTTP_TIMEOUT;
    adapter.token_leeway = vezha_adapter_keycloak::DEFAULT_TOKEN_LEEWAY;
    let config = vezha_adapter_keycloak::KeycloakConfig::from_settings(adapter)?;

    if audience_unset {
        warn!(
            "OIDC_AUDIENCE is not set: the admin role is verified (signature, issuer, expiry, \
             role) but the token's audience (aud/azp) is NOT checked"
        );
    }

    let oidc = Arc::new(OidcConfig {
        issuer_url: config.issuer_url().to_string(),
        external_issuer_url: config.external_issuer_url().to_string(),
        client_id,
        scope,
        acceptance_failed_warn: Arc::new(LogGate::new()),
    });
    let identity = vezha_adapter_keycloak::KeycloakIdentity::with_cache_clock(config, clock)
        .context("failed to build OIDC HTTP client")?;
    Ok(OidcWiring {
        oidc,
        identity: Arc::new(identity),
    })
}

pub(crate) fn env_lookup(key: &str) -> Option<String> {
    env::var(key).ok()
}

/// First of `keys` whose value (via `lookup`) is non-blank, trimmed.
pub(crate) fn first_present(
    lookup: &dyn Fn(&str) -> Option<String>,
    keys: &[&str],
) -> Option<String> {
    for key in keys {
        if let Some(value) = lookup(key) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

pub(crate) fn first_present_env(keys: &[&str]) -> Option<String> {
    first_present(&env_lookup, keys)
}

/// The cache of a process, from the configured address (`REDIS_CONNECTION`), built ONCE per process (VEZHA-36 O2b):
///
/// * no address: a `DisabledCache` (every call is `NotConfigured`: the callers do without, as they did with `redis_conn: None`);
/// * an address the client cannot parse: the same (the adapter logged why: "Redis address is not usable"), as it was `None` before;
/// * an address: a `RedisCache`, whatever Redis is doing. **This never waits for Redis** beyond one bounded attempt (2 s): a Redis that
///   is down, unresolvable, blackholed or mute at start gives a cache that answers `Unavailable` at once and connects in the
///   background as soon as the server is there, with no restart. Before O2b this call waited for the client's own retries (473 s per
///   attempt on a refused port, 1415 s on a blackholed one, for ever on a mute one: F1 of `## VEZHA-36 O2 QA and TL review`) and the
///   process listened to nothing meanwhile (`## VEZHA-36 O2b`, section "Start-up and reconnect").
pub(crate) async fn cache_from_addr(addr: Option<String>) -> SharedCache {
    let Some(addr) = addr else {
        return Arc::new(vezha_adapter_redis::DisabledCache);
    };
    match vezha_adapter_redis::RedisCache::connect(&addr).await {
        Some(cache) => Arc::new(cache),
        None => Arc::new(vezha_adapter_redis::DisabledCache),
    }
}

/// [`cache_from_addr`] for the process environment (`MODE=enrollment` and `MODE=ingress`, which have no `AppConfig`).
pub(crate) async fn cache_from_env() -> SharedCache {
    cache_from_addr(env::var("REDIS_CONNECTION").ok()).await
}


/// The NATS settings of the process environment, and the process-wide message authentication
/// installed from them (VEZHA-210). Fails (a startup failure) on an unusable value, and when
/// `NATS_REQUIRE_SIGNED` is on without a key.
pub(crate) fn load_nats_settings() -> Result<nats_auth::NatsSettings> {
    let settings = nats_auth::NatsSettings::from_lookup(&env_lookup).map_err(|e| anyhow!(e))?;
    nats_auth::install(&settings).map_err(|e| anyhow!(e))?;
    Ok(settings)
}

/// For the workers that start without a `Result` (they log and do not start on `None`).
pub(crate) async fn connect_nats() -> Option<async_nats::Client> {
    let settings = match load_nats_settings() {
        Ok(settings) => settings,
        Err(e) => {
            error!(%e, "NATS configuration is unusable");
            return None;
        }
    };
    connect_nats_at(&settings).await
}

/// The pauses between the initial connect attempts of a NATS client.
pub(crate) const NATS_CONNECT_BACKOFF_SECS: [u64; 4] = [1, 2, 5, 10];

/// Logs a failed connect attempt WITHOUT the error value. The error's `Debug` and `Display` carry
/// a source (an I/O, DNS or TLS error, and the client's parse errors) whose text this code does
/// not control and which may one day quote the server URL, userinfo included; only the error
/// KIND (a fixed description) is logged, with the URL stripped of its userinfo (VEZHA-210).
pub(crate) fn warn_nats_connect_failed(
    shown: &str,
    backoff_secs: u64,
    e: &async_nats::ConnectError,
) {
    warn!(error_kind = %e.kind(), url = %shown, backoff_secs, "NATS connect failed; retrying");
}

pub(crate) async fn connect_nats_at(
    settings: &nats_auth::NatsSettings,
) -> Option<async_nats::Client> {
    connect_nats_with_backoff(settings, &NATS_CONNECT_BACKOFF_SECS).await
}

pub(crate) async fn connect_nats_with_backoff(
    settings: &nats_auth::NatsSettings,
    backoff: &[u64],
) -> Option<async_nats::Client> {
    let url = settings.url.clone()?;
    // the URL may carry credentials: only the stripped form is ever logged (VEZHA-210)
    let shown = nats_auth::strip_userinfo(&url);
    let options = match settings.connect_options().await {
        Ok(options) => options,
        Err(e) => {
            error!(%e, url = %shown, "NATS credentials or TLS settings are unusable; command relay disabled");
            return None;
        }
    };
    // Retry the initial connect a few times — NATS may be slower to
    // come up than this binary during compose/k8s redeploys, and we
    // don't want to silently disable command relay for the whole
    // process lifetime over a transient startup race. async-nats
    // itself auto-reconnects after a successful initial connect.
    for &backoff_secs in backoff {
        match options.clone().connect(url.as_str()).await {
            Ok(client) => {
                info!(url = %shown, "connected to NATS (auto-reconnecting)");
                return Some(client);
            }
            Err(e) => {
                warn_nats_connect_failed(&shown, backoff_secs, &e);
                tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
            }
        }
    }
    warn!(url = %shown, "NATS connect exhausted retries; command relay disabled");
    None
}

pub(crate) fn normalize_pg_connection_string(raw: &str) -> Result<String> {
    if raw.starts_with("postgres://") || raw.starts_with("postgresql://") {
        return Ok(raw.to_string());
    }

    let kv = parse_dotnet_connection_string(raw)?;
    // VEZHA-35 PG0b QA F2 (PG1): the .NET form used to drop `SSL Mode=Require` / `Encrypt=true` silently and say
    // `sslmode=disable`, so a deployment that asked for an encrypted link ran in clear. This build has no TLS to the database: a
    // string that asks for it is refused at the start, naming the KEY (the rule is the adapter's, one rule for every pool).
    vezha_adapter_postgres::refuse_tls_requirement_in(raw)
        .map_err(|e| anyhow!("the connection string cannot be used: {e}"))?;
    let host = required_connection_value(&kv, "host")?;
    let port = kv
        .get("port")
        .cloned()
        .unwrap_or_else(|| "5432".to_string());
    let dbname = kv
        .get("database")
        .or_else(|| kv.get("dbname"))
        .cloned()
        .ok_or_else(|| anyhow!("missing database in connection string"))?;
    let user = kv
        .get("username")
        .or_else(|| kv.get("user"))
        .cloned()
        .ok_or_else(|| anyhow!("missing username in connection string"))?;

    let mut parts = vec![
        format!("host={}", quote_pg_value(&host)),
        format!("port={}", quote_pg_value(&port)),
        format!("dbname={}", quote_pg_value(&dbname)),
        format!("user={}", quote_pg_value(&user)),
    ];

    if let Some(password) = kv.get("password") {
        parts.push(format!("password={}", quote_pg_value(password)));
    }

    parts.push("sslmode=disable".to_string());
    Ok(parts.join(" "))
}

pub(crate) fn parse_dotnet_connection_string(raw: &str) -> Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();

    for (index, segment) in raw.split(';').enumerate() {
        let part = segment.trim();
        if part.is_empty() {
            continue;
        }

        // VEZHA-253: the error names the POSITION of the segment (1-based, counting every
        // `;`-separated segment, empty ones too) and never any part of the value: a password that
        // itself contains a `;` splits into a segment that is a password fragment, and this error
        // reaches the start-up log (`service startup failed`).
        let (key, value) = part.split_once('=').ok_or_else(|| {
            anyhow!(
                "invalid connection string: segment {} has no `key=value` form",
                index + 1
            )
        })?;
        values.insert(key.trim().to_lowercase(), value.trim().to_string());
    }

    Ok(values)
}

pub(crate) fn required_connection_value(
    map: &BTreeMap<String, String>,
    key: &str,
) -> Result<String> {
    map.get(key)
        .cloned()
        .ok_or_else(|| anyhow!("missing {key} in connection string"))
}

pub(crate) fn quote_pg_value(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('\'', "\\'");
    format!("'{escaped}'")
}

pub(crate) fn load_geoip_reader() -> Option<Arc<maxminddb::Reader<Vec<u8>>>> {
    let path = env::var("GEOIP_DB_PATH").ok()?;
    load_geoip_reader_from(path)
}

pub(crate) fn load_geoip_reader_from(path: String) -> Option<Arc<maxminddb::Reader<Vec<u8>>>> {
    if path.is_empty() {
        return None;
    }
    match maxminddb::Reader::open_readfile(&path) {
        Ok(reader) => {
            info!(path = %path, "loaded GeoIP database");
            Some(Arc::new(reader))
        }
        Err(err) => {
            warn!(path = %path, error = %err, "failed to load GeoIP database");
            None
        }
    }
}
