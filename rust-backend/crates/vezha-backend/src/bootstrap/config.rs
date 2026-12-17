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
    /// `SMTP_*` as the adapter reads them (`SmtpSettings::from_values`): `None` for no mail relay (a blank host or sender included).
    pub(crate) smtp: Option<vezha_adapter_smtp::SmtpSettings>,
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
        // (VEZHA-36 O4b: the ONE reader; the quotes of an env file are dropped and a blank host or sender is no relay, in the adapter)
        let smtp = crate::bootstrap::mail::smtp_settings_from_lookup(lookup);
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
    // VEZHA-35 PG1 / PG2a / PG2c-1: the Postgres repositories (the process favourites; the cluster directory and the access port), on
    // TWO pools of their own next to the in-tree one (the favourites alone on one: the bulkhead). The pools are lazy (PG1 QA F-2): no
    // connection of their own until the first call of a repository on them, the in-tree pool above has just proved the database
    // reachable. A connection string that asks for TLS this build cannot give is
    // refused here as well (QA F2). The backend holds each repository as the application's port: it never names the adapter's pool.
    let repositories = open_pg_adapters(&business_connection, business_db.stats().max_size)?;
    assemble_app_state_with(
        config,
        web_root,
        agent_hub,
        business_db,
        repositories,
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

/// The most connections the DIRECTORY pool may open (VEZHA-35 PG1, PG2a, PG2c-1, PG2c-1b, PG2c-3): the pool of the cluster directory and the
/// access port, the READS every cluster route asks before it does anything (no repository on it writes, so nothing on it waits for a
/// table lock for longer than [`DIRECTORY_LOCK_TIMEOUT`]). Since PG2c-3 the FIRST of those reads is the account standing of every
/// authenticated request (the sign-in family and the session watchdog's tick included): a request makes up to five checkouts one after
/// the other (the account, the cluster, the owner, the member row, the grant: counted by `pg2c3_checkouts`), a remote-control tick eight
/// (the account, the server's cluster, the owner and the member row twice, the pause, the licence), and the pool is the first queue every
/// one of them meets. The pools of one process share one Postgres, whose `max_connections` is the only limit (no code reads a rule about
/// the sum over the replicas; the budget is below). The pool is lazy and grows on demand,
/// and this is its ceiling FOR THE REPOSITORIES ON IT TOGETHER; the adapter has no idle timeout: once calls have opened them, up to this
/// many connections stay, until the in-tree pool and these are a single pool; see TESTING.md). The size of the in-tree pool is the other
/// ceiling (`DB_POOL_MAX_SIZE` makes both smaller). The favourites have a pool of their own ([`FAVORITES_POOL_MAX_SIZE`]): a
/// business-api replica holds at most 10 (in-tree) + 6 + 8 (account, PG2c-4: 2, VEZHA-29 S-RAW-11: 4, S-RAW-11b: 8, [`ACCOUNT_POOL_MAX_SIZE`]) +
/// 2 (favourites) + 2 (notification, VEZHA-208 S7b-2) + 8 (audit, VEZHA-29 S-RAW-13b: [`AUDIT_POOL_MAX_SIZE`]) + 6 (the agent runtime,
/// VEZHA-29 S-RAW-7b: [`vezha_adapter_postgres::AGENT_POOL_MAX_SIZE`], 4 in S-RAW-7) = **42** connections (22 before the audit class, 30 with
/// it, 34 with the agent pool of S-RAW-7 as built, 36 before the account class grew, 38 with it at four). **The server's side
/// of that number, for the owner (VEZHA-29 S-RAW-13c, QF-1 of the S-RAW-13b QA, S-RAW-13d, QC-F4 of the S-RAW-13c QA, S-RAW-7b, QF-7 of the
/// S-RAW-7 QA, and S-RAW-13f, QE-F2 of the S-RAW-13e QA; pinned by `the_doc_of_the_pool_budget_states_the_budget_the_constants_make`, which
/// DERIVES every figure below from the constants, the registries [`ADAPTER_POOL_CLASSES`] and `STANDALONE_POOL_CLASSES` and the list of the
/// modes, with no number typed, so a class or a mode that grows makes this paragraph wrong and that test red): no code reads a rule about the
/// sum over all replicas, the only hard limit is the server's `max_connections` (PostgreSQL's 100 unless the deployment sets another, keeping
/// 3 for superusers). One container of every mode holds, every pool full, at most 31 (the in-tree defaults of the eight modes) + 32 (the
/// business API's adapter pools) + 20 (the pools of the standalone containers, one line each in `STANDALONE_POOL_CLASSES`: the ingress 8
/// (the MCP store's favourites pool 2 + its agent pool of min(6, 6)), the enrolment 6 (2 + min(4, 6)), the alert evaluator 4 (the incident
/// reads 2 + the lazy agent pool of its own, min(2, 6), that reads the licence of every server it evaluates) and the notification worker 2
/// (the personal channels on the favourites class, S-RAW-12: it was in no figure before S-RAW-13f)) = **83**; every further business-api
/// replica adds 42, so on a default server the stack fits ONCE with every pool full and a second business-api replica comes to 125 and fails
/// with `too many clients` under load (the pools are lazy: a quiet replica holds a connection or two per class, the full 42 is the worst case,
/// and the audit and agent pools never shrink once a burst has grown them). The metrics pool of each container (`PgPool::new(.., "metrics")`,
/// at most 4 and at most the mode's default) is on the metrics database, which may be the same server (the stack is the owner's: not verified
/// here) and is NOT in these figures. The owner checks the real replica count and `max_connections` of the stack before this is deployed, then
/// raises `max_connections` (two replicas need 125 + 3 = 128 and headroom, three 167 + 3) or lowers `DB_POOL_MAX_SIZE`, which caps every class.**
///
/// **Six, with two of the eight for the account (PG2c-4, the F-4 of the PG2c-3 QA)**: the account standing has a pool of its own
/// ([`ACCOUNT_POOL_MAX_SIZE`]) carved out of the eight the directory pool had since PG2c-1b (the accounting of that time, 22 per replica, was
/// unchanged by the carve-out; the figure of today is above), so that a lock on the member rows, which fills this pool with gate reads that wait for it, cannot turn away the sign-in.
/// Eight, not four (PG2c-1 QA F-1, measured in `## VEZHA-35 PG2c-1b`): every gate of the platform reads on this pool, up to four
/// checkouts one after the other (the server's cluster, the owner, the member row, the grant: never two held at once, so a pool of ONE
/// serves every gate), and a crowd of 2000 gate calls at once on a host under load refused 40 to 200 of every 500 at a pool of four;
/// the size does not decide under CPU saturation, the acquire bound does (PG2c-1b), and the six are measured in `## VEZHA-35 PG2c-4`.
pub(crate) const REPOSITORY_POOL_MAX_SIZE: usize = 6;

/// The most connections the ACCOUNT pool may open (VEZHA-35 PG2c-4, F-4 of the PG2c-3 QA): the pool of the account standing alone
/// (`ClusterAccess::account_standing`: the first read of every authenticated request, of the sign-in family and of the session
/// watchdog's tick). One statement by the primary key of `app_users`, which never waits for the lock a gate read waits for (the member
/// rows), on connections no gate read can hold. Two connections served that alone: the read lasts a millisecond, and the QA measured 120
/// of 120 sign-ins answered beside a lock held on the member rows with a pool of exactly that size (99 of 120 without it, 84 in PG2c-3's own
/// measurement).
///
/// **Eight since VEZHA-29 S-RAW-11b (D9, measured in `rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-11b`, section 5; four from VEZHA-29
/// S-RAW-11, two before it).** The user lookup of every authenticated request (`Accounts::by_email`, the FIRST statement of the request,
/// which ran on the in-tree pool of ten) joined the standing read on this class, so one request now asks this pool for two statements, not
/// one: a pool of two answered them at a p95 +10 % to +58 % above the old path's from 8 callers on (S-RAW-11's lab). The labs of S-RAW-11 and
/// of the QA ran the test harness's pools, which cap EVERY class at the harness's in-tree size of four (`min(4, size)`), so the old lookup
/// had four connections there, not ten, and "size six" of the QA's crowd lab was four; S-RAW-11b composes the old path as it was (an
/// in-tree pool of TEN for the lookup and two connections for the standing read) and gives the labs the production sizes. Measured so, and
/// against the old tree: four misses the +10 % of D9 (p95 0.83 to 1.34 of the old in the statement lab, 1.11 to 1.27 in the whole-request
/// crowd of 200 and 1000 simultaneous requests), six passes the statement lab (0.52 to 1.08) and misses the crowd's p95 at 1000 (1.16, 1.24
/// at 200), **eight passes both (statement lab 0.50 to 0.98, crowd p95 0.87 and 1.06)**, twelve (the old path's 10 + 2) is 0.70 and 0.95 and
/// is what brings the crowd's p50 to the old tree's (0.97 at 200 and 1.19 at 1000 simultaneous requests at twelve; 1.01 and 1.44 at eight,
/// 1.48 and 1.52 at six): the cost of the move in a crowd is connections, not statements (the statements per request are unchanged, the CPU
/// per request is the old tree's within noise, the serial request is the old tree's). Eight is the
/// smallest size that meets D9 in every cell; no class is added, and the lookup stays on the pool no writer and no gate read can hold (the
/// directory pool, which has the room, is the one a lock on the member rows fills; and since S-RAW-11b the legacy read, which is a
/// sequential scan, is no longer on it).
pub(crate) const ACCOUNT_POOL_MAX_SIZE: usize = 8;

/// The hold-off of the ACCOUNT pool after a failed connect (VEZHA-35 PG2c-4): the pool's own, 1 s (the other repositories' pools hold
/// off 3 s, `DEFAULT_RECONNECT_BACKOFF`). The pool has few connections and its attempts are single-flight, so a database that is down
/// is asked once a second per replica, not once per sign-in; and a connect that failed on a starved host (the QA's measurement: one slow
/// connect of a lazy pool arms the window for everybody) turns away the sign-ins of one second, not three.
pub(crate) const ACCOUNT_RECONNECT_BACKOFF: std::time::Duration = std::time::Duration::from_secs(1);

/// How long a call of the DIRECTORY pool waits for a free connection (and the connect that may follow) before the pool refuses it as
/// `Unavailable`, a 503 to retry. **3 s** (VEZHA-35 PG2c-3, the F-5 of the PG2c-2 QA; it was 2 s since PG2c-1b, PG2c-1 QA F-1: the in-tree
/// default is 5 s per checkout and a gate makes up to four of them, so a refused gate could wait 20 s before it answered).
///
/// Why this number (measured in `## VEZHA-35 PG2c-3`, section 7): the pool is the FIRST queue of every request and a request makes up to
/// five checkouts one after the other (the account, then the gate: `pg2c3_checkouts`), so the bound is the lever of how much a burst is
/// shed. HTTP bursts of 100 to 1000 simultaneous authenticated requests on the production pools were refused by NEITHER bound
/// (0 of 6,000 requests at 2 s and 0 of 6,000 at 3 s, host load 24 to 39: the pool is not the bottleneck, the CPU is), and a crowd of
/// 2000 direct gate calls (8 connections) was refused by neither (3 runs each) at host load 17 to 23; the bound binds only when the host's
/// CPU is saturated (PG2c-2, load 41 to 46: a crowd of 2000 gate calls was refused 1496 to 1764 times at 2 s and 1181 to 1257 times at
/// 3 s, 25 to 30 % fewer), and there the larger bound sheds less. The price is the time a REFUSED request waits: at most five checkouts
/// x 3 s = 15 s (it was 10 s); the watchdog's tick is cut at its own 10 s (`SESSION_TICK_TIMEOUT`) whatever this is. It must exceed
/// [`DIRECTORY_LOCK_TIMEOUT`] (a caller queued behind a wave of reads that wait for a lock is not refused at the very instant the wave
/// ends) and stay under the in-tree pool's 5 s; `pg2b_small_fixes_tests` pins all three.
pub(crate) const DIRECTORY_ACQUIRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// The server-side `lock_timeout` of EVERY connection of the DIRECTORY pool (PG2c-1 QA F-2): the pool only READS, so a lock on a table
/// it reads (a migration's `ACCESS EXCLUSIVE`, a `TRUNCATE`) is never its own and waiting for it is never useful. A read that cannot
/// get its lock in this long ends with SQLSTATE 55P03, the port's `LockNotAvailable`, which a route answers with the pool's 503 and
/// `Retry-After: 5` (within about 4 s: two waves of the in-tree pool in the QA's prototype) instead of the fixed 500 after the 15 s
/// statement bound; the backend of a call that was DROPPED meanwhile ends with it, so the sessions of the pool do not outlive the
/// lock by more than this. The favourites pool does not get it: its writes set their own `lock_timeout` (5 s) in their transaction.
pub(crate) const DIRECTORY_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// The most connections the FAVOURITES pool may open (VEZHA-35 PG2c-1, PG2b QA F-1, the bulkhead): a repository whose WRITES can wait
/// for a table lock holds a connection for the whole `lock_timeout` (5 s) and its callers retry, so it gets a pool no read of another
/// repository waits on. Two is what the favourites routes need (a handful of calls a minute; the QA's prototype ISO3 measured the
/// members list at 43 ms for a 22 s lock with this size). The writes' own throughput under a crowd is lower than on four shared
/// connections: that is the price of the isolation, and the favourites alone pay it.
pub(crate) const FAVORITES_POOL_MAX_SIZE: usize = 2;

/// The adapter's configuration of the DIRECTORY pool from the business connection string: the in-tree string, the in-tree bounds, at
/// most [`REPOSITORY_POOL_MAX_SIZE`] (and at most the in-tree pool's size) connections. A string the adapter cannot honour (it asks
/// for TLS) is a start-up error that names the key and no value. With the production statement bound ([`REPOSITORY_STATEMENT_TIMEOUT`]).
pub(crate) fn repository_pool_config(
    connection: &str,
    business_pool_size: usize,
) -> Result<vezha_adapter_postgres::PgConfig> {
    repository_pool_config_with(connection, business_pool_size, REPOSITORY_STATEMENT_TIMEOUT)
}

/// The configuration of the ACCOUNT pool (VEZHA-35 PG2c-4): the directory pool's string and bounds (a lock bound, the acquire bound), at
/// most [`ACCOUNT_POOL_MAX_SIZE`] connections (and at most the in-tree pool's size), and its own hold-off ([`ACCOUNT_RECONNECT_BACKOFF`]).
pub(crate) fn account_pool_config(
    connection: &str,
    business_pool_size: usize,
) -> Result<vezha_adapter_postgres::PgConfig> {
    account_pool_config_with(connection, business_pool_size, REPOSITORY_STATEMENT_TIMEOUT)
}

/// [`account_pool_config`] with the statement bound given (the seam of the tests).
pub(crate) fn account_pool_config_with(
    connection: &str,
    business_pool_size: usize,
    statement_timeout: std::time::Duration,
) -> Result<vezha_adapter_postgres::PgConfig> {
    let mut config = pool_config_with(
        connection,
        business_pool_size.min(account_class_size()),
        statement_timeout,
        Some(DIRECTORY_LOCK_TIMEOUT),
        "account",
    )?;
    config.acquire_timeout = DIRECTORY_ACQUIRE_TIMEOUT;
    config.reconnect_backoff = ACCOUNT_RECONNECT_BACKOFF;
    Ok(config)
}

/// The size of the account class: [`ACCOUNT_POOL_MAX_SIZE`]. In a TEST build (`cfg!(test)`, a constant the optimiser removes the other
/// branch for) the labs of VEZHA-29 S-RAW-11b may name another size in `SRAW11B_LAB_ACCOUNT_POOL` to measure the same binary at several
/// sizes (the whole-request crowd lab); no test that does not set the variable can see it, and a production build never reads it. (Not a
/// `#[cfg(test)]` item: `sraw2c_tests` takes the production half of this file up to its first such attribute.)
fn account_class_size() -> usize {
    if cfg!(test) {
        std::env::var("SRAW11B_LAB_ACCOUNT_POOL")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|size| *size >= 1)
            .unwrap_or(ACCOUNT_POOL_MAX_SIZE)
    } else {
        ACCOUNT_POOL_MAX_SIZE
    }
}

/// The configuration of the FAVOURITES pool: the same string and bounds as [`repository_pool_config`], at most
/// [`FAVORITES_POOL_MAX_SIZE`] connections (and at most the in-tree pool's size).
pub(crate) fn favorites_pool_config(
    connection: &str,
    business_pool_size: usize,
) -> Result<vezha_adapter_postgres::PgConfig> {
    favorites_pool_config_with(connection, business_pool_size, REPOSITORY_STATEMENT_TIMEOUT)
}

/// The most connections the AUDIT pool may open (VEZHA-29 S-RAW-13b, QF-2 of the S-RAW-13 QA): the pool of the audit log alone, the write
/// of one row for every mutating request, OTP mint, remote session and typed terminal line, and the cluster audit read. A class of its own
/// by the rule of the bulkhead (a write that can wait for a table lock must not hold a connection another repository needs) and because it
/// is the one write of the platform whose rate is set by the CROWD: the favourites class of two connections carried about 300 inserts a
/// second and above that every row waited for the 5 s acquire bound and was lost (counted, fail-open: the policy of the audit pipeline).
/// The number is measured in `rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-13b`, section 2; the per-replica budget is the sum of the
/// classes and of the in-tree pool, a figure this doc does not type (VEZHA-29 S-RAW-11b: it said `= 22 + this + 6 = 36`, a sum that went
/// stale when the account class grew; the figure is the doc of [`REPOSITORY_POOL_MAX_SIZE`]'s and is derived and pinned there); the pool is lazy and opens
/// only what the concurrency asks for, and the in-tree pool, which carried the audit rows before S-RAW-13, no longer does. (The
/// connections of a whole deployment against the server's `max_connections`: see [`REPOSITORY_POOL_MAX_SIZE`].)
pub(crate) const AUDIT_POOL_MAX_SIZE: usize = 8;

/// How many pages of the cluster audit READ may run at once on the audit pool (VEZHA-29 S-RAW-13c, QF-5 of the S-RAW-13b QA): **1** of
/// the [`AUDIT_POOL_MAX_SIZE`] connections, so a crowd of slow pages (a count and a deep `OFFSET` over a table that grows, asked by a
/// cluster Owner or Admin) holds at most one connection and the other seven are the audit WRITES' (8 slow pages on the 8 shared
/// connections took the write p95 of a 1.2 million row cluster from 8.7 ms to 1,824 ms in the QA's measurement). The pages beyond the
/// first wait for a place for at most the pool's acquire bound and are then refused as a 503 to retry. **Measured, `rust-backend/TESTING.md`
/// `## VEZHA-29 S-RAW-13c`, section 3**: on the QA's 1.2 million row cell the write p95 is 5.75 ms with no pages, 5.77 ms (+0.3 %) behind one
/// place and 12.71 ms (+121 %) behind two (a slow page costs the database server's CPU as well as a connection, so the places are the
/// lever, not only the pool's size); and the alternative that was measured and not taken, the pages on the DIRECTORY pool, took the access
/// reads of every cluster route from 4,679 a second to 12 (p50 2 s) while eight pages ran. No connection is added to a replica.
pub(crate) const AUDIT_PAGE_CONCURRENCY: usize = 1;

/// How long an audit WRITE waits for the ANSWER of its insert before the client gives it up as lost (VEZHA-29 S-RAW-13d, QC-F3 of the
/// S-RAW-13c QA): **3 s**. It used to be the pool's statement bound (15.1 s), which held the end of a user's session 15 s in a network
/// black hole, **20 s with typed lines queued behind the close row** (production's 3 s hold-off of a failed connect) and 34 s without the
/// hold-off, because the session paths write their rows BEFORE they release the socket. The write is fail-open and never retried, so the
/// bound is the time a row may take before it is a counted loss; it only matters where the answer never comes (a black hole: nothing the
/// server does can answer) or a healthy insert is slower than the number.
///
/// **Derivation (measured, `rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-13d`, section 4; `sraw13d_lab_the_audit_write_tail_beside_retention_
/// pages_and_checkpoints`): the bound must be well above the slowest HEALTHY insert and far below the 15 s it replaces.** The lab times the
/// whole call (the wait for one of the pool's eight connections included, so an upper bound of the statement's own time) of 64,000 writes by
/// 32 writers that never pause, on a shared 4-CPU host: alone, beside a retention run deleting 2.2 million rows with no pause between its
/// batches, beside a page of a 1.2 million row cluster, beside a `CHECKPOINT` every half second, and all three: **p99.9 0.10 to 0.24 s,
/// the slowest call of any arm 0.92 s, no call over 1 s in 320,000**. 3 s is 3.2 times the slowest healthy call seen and 12 times the worst
/// p99.9, and a lock wait cannot be what it cuts, because nothing in the platform takes a lock that an insert waits for (the retention takes
/// row locks, the readers `ACCESS SHARE`; only DDL or an operator's `LOCK TABLE` does). A write that waits longer than this is a counted loss
/// whose row the SERVER may still store later (a lock wait ends, the statement runs): an over-count, never a duplicate (there is no retry).
///
/// The bound is the CLIENT's, set on the port ([`audit_log_policy`]) and never above the pool's statement bound; the server's own
/// `statement_timeout` (15 s) stays what it was, because the pages of the audit read share the audit pool and are held to it. The wait
/// for a connection (the pool's acquire bound, 5 s) is NOT shortened: a stall of the database of two to five seconds must not turn the
/// rows queued behind it into losses, and what it would save is only the time a session end waits behind a database that has already
/// failed (8 s instead of 5 s with typed lines queued and production's hold-off).
///
/// **What the bound means (S-RAW-13e, QD-F1 of the S-RAW-13d QA; the semantics for the owner).** It releases the CALLER: the insert runs
/// in a task that owns its connection and ends at the server's answer or at the pool's statement bound (15.1 s), whichever comes first.
/// So **a write cut at 3 s is a row the caller counts as lost (`insert failed: ..`) while the statement is still running**: if the
/// server stores it later (a lock on `audit_log` ends, a slow commit finishes) the table holds a row that was counted as lost: an
/// OVER-COUNT, never a duplicate (nothing is retried, so a row is sent once), and never a loss that was not counted (a row told stored is
/// stored). The 3 s cut does **not** throw the connection away: the pool keeps its connections and the server its sessions (what the
/// tree of S-RAW-13d did, and made a lock of 10 s or more on `audit_log` worse than the 15.1 s bound it replaced). A stall that outlasts
/// the cut keeps the pool's connections busy with their cut statements, so the writes behind them wait for a connection for at most the
/// acquire bound (5 s) and are then refused (counted, as `no database connection`): the rows missing are those of the 15.1 s bound.
///
/// **No environment knob, on purpose (QD-F5 of the S-RAW-13d QA).** The number is a compile-time constant like every pool bound of the
/// platform (`REPOSITORY_STATEMENT_TIMEOUT`, the acquire bounds, the verify window): it is derived from the lab's healthy tail with a
/// factor, pinned by `the_write_bound_of_the_audit_port_is_pinned_derived_and_what_the_policy_gives_the_port`, and a knob would let one
/// deployment run a bound no test measured (0 cuts every write at its first await; a value above 15.1 s is the pool's anyway, the port
/// caps it). The port's `with_write_bound` takes zero as given and caps a huge value, pinned by `a_zero_write_bound_is_taken_as_given_and_a_huge_one_is_the_pools`:
/// where a deployment needs another number, it is a rebuild with a new measurement.
pub(crate) const AUDIT_WRITE_BOUND: std::time::Duration = std::time::Duration::from_secs(3);

/// The policy of the composition root on the audit port: the pages behind their gate ([`AUDIT_PAGE_CONCURRENCY`]) and the write held to
/// [`AUDIT_WRITE_BOUND`]. The ONE function both the wiring and the tests use, so that a test of the port tests what production runs.
pub(crate) fn audit_log_policy(
    log: vezha_adapter_postgres::PgAuditLog,
) -> vezha_adapter_postgres::PgAuditLog {
    log.with_page_concurrency(AUDIT_PAGE_CONCURRENCY)
        .with_write_bound(AUDIT_WRITE_BOUND)
}

/// The configuration of the AUDIT pool (VEZHA-29 S-RAW-13b): the same string and bounds as the favourites (the statement bound, the
/// in-tree acquire bound, no lock bound: the audit insert waits for no lock of its own), at most [`AUDIT_POOL_MAX_SIZE`] connections
/// (and at most the in-tree pool's size), built by [`pool_config_with`] like every class, so it carries the plan cache mode, the verify
/// window and the socket guard.
pub(crate) fn audit_pool_config(
    connection: &str,
    business_pool_size: usize,
) -> Result<vezha_adapter_postgres::PgConfig> {
    audit_pool_config_with(connection, business_pool_size, REPOSITORY_STATEMENT_TIMEOUT)
}

/// [`audit_pool_config`] with the statement bound given (the seam of the tests).
pub(crate) fn audit_pool_config_with(
    connection: &str,
    business_pool_size: usize,
    statement_timeout: std::time::Duration,
) -> Result<vezha_adapter_postgres::PgConfig> {
    let mut config = pool_config_with(
        connection,
        business_pool_size.min(AUDIT_POOL_MAX_SIZE),
        statement_timeout,
        None,
        "audit",
    )?;
    config.verify_idle_after = AUDIT_VERIFY_IDLE_AFTER;
    Ok(config)
}

/// How long the audit pool trusts a connection it handed out (VEZHA-29 S-RAW-13b): **1 s**, where the other classes use S-RAW-2c's 5 s
/// ([`vezha_adapter_postgres::config::DEFAULT_VERIFY_IDLE_AFTER`]). A connection handed out again within this window is not verified by a
/// `SELECT 1` (a saturated audit pool re-hands its connections within milliseconds, so the hot path keeps the whole saving: measured at
/// the same p95 as 5 s, `## VEZHA-29 S-RAW-13b`, section 2); every checkout after a quiet second is verified. The shorter window is the
/// answer to the S-RAW-2c QA's QF-2 for the one class whose write sits in the END of a session: the `TerminalClose` row is written before
/// the socket of a revoked terminal is released, and a connection that died in a network black hole a moment earlier, handed out
/// unverified, held the session open for the statement bound (`db_a_blackhole_cannot_hold_the_real_sessions_of_removed_users_past_the_
/// first_tick_that_can_ask` failed on the merged tree with the 5 s window). Never zero: a verify on every checkout cost the 8-writer p95
/// +45 % on the lab (7.62 against 5.15 ms), D9 again.
pub(crate) const AUDIT_VERIFY_IDLE_AFTER: std::time::Duration = std::time::Duration::from_secs(1);

/// The configuration of the NOTIFICATION pool (VEZHA-208 S7b-2, S7b-1 section 5): the same string and bounds as [`repository_pool_config`],
/// at most [`vezha_adapter_postgres::NOTIFICATION_POOL_MAX_SIZE`] (2) connections and at most the in-tree pool's size. It has its OWN
/// pool because its writes can wait for a lock (the delivery log's appends and prune, a start-up schema transaction), the rule of the
/// bulkhead (PG2b QA F-1). **The budget of a business-api replica is [`REPOSITORY_POOL_MAX_SIZE`]'s** (the in-tree pool and the
/// adapter classes, the notification class's 2 among them; the figure a doc once typed here went stale with every class added, and went
/// stale again when the account class grew: it is typed nowhere but there and in `PINNED_BUDGET`): see there for the total and what it
/// means for the server's `max_connections`.
pub(crate) fn notification_pool_config(
    connection: &str,
    business_pool_size: usize,
) -> Result<vezha_adapter_postgres::PgConfig> {
    notification_pool_config_with(connection, business_pool_size, REPOSITORY_STATEMENT_TIMEOUT)
}

/// [`notification_pool_config`] with the statement bound given (the seam of the tests).
pub(crate) fn notification_pool_config_with(
    connection: &str,
    business_pool_size: usize,
    statement_timeout: std::time::Duration,
) -> Result<vezha_adapter_postgres::PgConfig> {
    // (no lock bound and the in-tree acquire bound, like the favourites: this pool's writes can wait for a lock, and a write that has one
    // sets its own `lock_timeout` in its transaction; PG2c-1b gave the lock bound to the directory pool only, whose reads never write)
    pool_config_with(
        connection,
        business_pool_size.min(vezha_adapter_postgres::NOTIFICATION_POOL_MAX_SIZE),
        statement_timeout,
        None,
        "notification",
    )
}

/// The server-side `lock_timeout` of the AGENT pool (VEZHA-29 S-RAW-7b, QF-1 of the S-RAW-7 QA): **1 s**. The agent side's writes
/// (`record_hello`, `pin_address`, `touch_last_seen`) are best-effort and wait for a row lock of `servers` (an admin's open transaction, a
/// DDL step, a delete); with no bound four hellos that waited for four locked rows held all four connections of the pool for the hello's
/// 10 s deadline and every OTHER agent's refresh (bound 1 s) and hello was cut or queued behind them (measured: over 25 s with four rows
/// locked, 136 of 482 refreshes and 36 of 60 hellos served, the old pool of ten 482 and 60; `lock_timeout` 1 s restored 482 and 60). A write
/// that cannot take its lock in a second ends with SQLSTATE 55P03, the connection goes back to the pool healthy (a dropped call would
/// have closed it), and the caller treats it as it treats any failed best-effort write. No statement of the class waits longer on purpose:
/// the server delete, which holds the row lock, is on the FAVOURITES pool, and the bootstrap token's take and issue touch rows no other
/// statement holds for more than the length of one statement. Below the statement bound ([`REPOSITORY_STATEMENT_TIMEOUT`]), so the lock
/// bound is the one that answers; a string that sets `options` itself loses it, and the one start-up WARN names it
/// ([`warn_repositories_disabled_bounds`]: the lock bound is in the set that the line reports, the agent pool is one of the pools it speaks of).
pub(crate) const AGENT_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// How long a call of the AGENT pool waits for a connection (VEZHA-29 S-RAW-7b, QF-2 of the S-RAW-7 QA): **9 s**, where the other classes use
/// the in-tree pool's 5 s (the directory pool's is 3 s, shorter on purpose: it SHEDS a crowd of routes). The agent pool's crowd is a fleet
/// that restarts, 5,000 hellos at the same instant, and the calls of a hello are bounded by the hello's own deadline (10 s, and the policy
/// refresh by its step bound, the `last_seen_at` refresh by its 1 s): a call that waits 5 s in a queue the pool will drain in 7 s is refused
/// while its caller would still have waited, the agent retries and the work that was queued ahead of it is done twice. Measured
/// (`## VEZHA-29 S-RAW-7b`): a restart of 5,000 agents on a pool of six, 9 rounds, same-process alternating arms: the whole crowd served in
/// every round with either bound on a quiet host; on a loaded one (a first series, where the whole crowd drained in 6.3 to 8.1 s) the 5 s
/// bound refused 5 to 47 % of the hellos in 5 of 9 rounds, a drain that a 9 s bound holds. Nothing waits longer than the caller's own bound
/// allows, so this is not a longer hang, it is a queue that is not cut before its caller is; in a database that does not answer, the pool's
/// connect gate (hold-off after a failed connect), the statement bound and the callers' bounds end the calls as before.
pub(crate) const AGENT_ACQUIRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(9);

/// The configuration of the AGENT pool (VEZHA-29 S-RAW-7): the hello, the policy refresh of every live stream and the bounded `last_seen_at`
/// refresh of the agent side, on a pool of their own (`PgAgentRepositories`) of at most [`vezha_adapter_postgres::AGENT_POOL_MAX_SIZE`]
/// connections and at most the in-tree pool's size. The same string and bounds as [`repository_pool_config`] (the statement bound of the
/// repositories), the lock bound [`AGENT_LOCK_TIMEOUT`] (S-RAW-7b: a write that waits for a row lock must not hold the pool), the acquire
/// bound [`AGENT_ACQUIRE_TIMEOUT`] and, like every class, the DATABASE's time zone ([`pool_config_with`]).
pub(crate) fn agent_pool_config(
    connection: &str,
    business_pool_size: usize,
) -> Result<vezha_adapter_postgres::PgConfig> {
    agent_pool_config_with(connection, business_pool_size, REPOSITORY_STATEMENT_TIMEOUT)
}

/// [`agent_pool_config`] with the statement bound given (the seam of the tests).
pub(crate) fn agent_pool_config_with(
    connection: &str,
    business_pool_size: usize,
    statement_timeout: std::time::Duration,
) -> Result<vezha_adapter_postgres::PgConfig> {
    let mut config = pool_config_with(
        connection,
        business_pool_size.min(vezha_adapter_postgres::AGENT_POOL_MAX_SIZE),
        statement_timeout,
        Some(AGENT_LOCK_TIMEOUT),
        "agent",
    )?;
    config.acquire_timeout = AGENT_ACQUIRE_TIMEOUT;
    Ok(config)
}

/// The most connections the INCIDENT READS pool may open (VEZHA-208 E-INC-8): the pool of the alert evaluator's reads that are not in its
/// transaction (the lookup of an incident the release before the keys stored without a key, and the database's clock of the offline
/// pass). Two: the reads are rare (one lookup per condition that has no incident yet, one clock reading per 15 s tick) and short, the
/// evaluator is ONE process (VEZHA-21), and a call that finds both connections taken waits for the in-tree acquire bound and then fails
/// as `Unavailable` (the evaluator keeps the incident quiet on a failed lookup and skips a tick on a failed clock). The pool is built
/// lazily by the first read (`PgPool::incident_reads`) and is the in-tree pool's own, not a repository of the composition root: an
/// evaluator process holds at most its in-tree pool + 2.
pub(crate) const INCIDENT_READS_POOL_MAX_SIZE: usize = 2;

/// The adapter's configuration of the INCIDENT READS pool from the business connection string: the in-tree string, the in-tree bounds,
/// at most [`INCIDENT_READS_POOL_MAX_SIZE`] connections (and at most the in-tree pool's size), the repositories' statement bound.
pub(crate) fn incident_reads_pool_config(
    connection: &str,
    business_pool_size: usize,
) -> Result<vezha_adapter_postgres::PgConfig> {
    pool_config_with(
        connection,
        business_pool_size.min(INCIDENT_READS_POOL_MAX_SIZE),
        REPOSITORY_STATEMENT_TIMEOUT,
        None,
        "incident reads",
    )
}

/// The server-side `statement_timeout` of EVERY connection of the repositories' pool (VEZHA-35 PG2b, PG2a QA F-1): the one bound of a
/// repository READ, which runs in no transaction and so has no `lock_timeout` or `SET LOCAL` of its own. Without it a read waited for
/// ever behind an `ACCESS EXCLUSIVE` lock on its table (a migration, a `TRUNCATE`), and four such reads held the whole pool of the
/// repositories. It is the in-tree pool's own bound for a statement of a transaction (`TxOptions::default`, 15 s). A statement that
/// reaches it ends with SQLSTATE 57014, the port's `Timeout`, which a route answers with its fixed 500 (a retry would meet the same
/// load: `## VEZHA-35 PG2a`, section 2). It is the SERVER's bound: it cannot fire when the packets never arrive. In a network black hole the
/// statement is ended by the kernel's `tcp_user_timeout` of the pools' connections (30 s, [`vezha_adapter_postgres::SocketGuard`]), which is
/// above this bound on purpose, so that a healthy network that merely takes long is never cut by the kernel first (VEZHA-35 PG2c-6; the
/// ladder of the pool deadlines is pinned by `pg2c6_tests`).
pub(crate) const REPOSITORY_STATEMENT_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(15);

/// The server's `plan_cache_mode` of EVERY connection of EVERY adapter pool (VEZHA-29 S-RAW-2c, F-1 of the S-RAW-9 QA): diesel-async keeps
/// the prepared statements of a connection and PostgreSQL plans a statement GENERICALLY from its sixth execution on the same connection
/// (`auto`), which a `server_id = ANY($1)` read of 60,000 ids pays with 10 s instead of 75 ms. The in-tree routes prepared at every call
/// (a custom plan each time); `force_custom_plan` gives the typed statements the same planning. Sent in the startup `options` with the
/// other bounds (no SQL, no round trip), by the ONE function every class goes through ([`pool_config_with`]).
pub(crate) const ADAPTER_PLAN_CACHE_MODE: vezha_adapter_postgres::PlanCacheMode =
    vezha_adapter_postgres::PlanCacheMode::ForceCustomPlan;

/// [`repository_pool_config`] with the statement bound given: the seam of the tests that cannot sleep for 15 s.
///
/// A connection string that already sets `options` (the driver's way to pass a server setting) cannot take the bound too: the adapter
/// refuses to add a second `options`. That must not stop a start that worked before the bound existed, so such a string is used as it
/// is, and `open_pg_adapters` says once that the repositories have no bound of their own then (PG2c-8).
pub(crate) fn repository_pool_config_with(
    connection: &str,
    business_pool_size: usize,
    statement_timeout: std::time::Duration,
) -> Result<vezha_adapter_postgres::PgConfig> {
    // the directory pool only READS: a lock bound of seconds on its connections and an acquire bound shorter than the in-tree 5 s (a
    // gate makes up to four checkouts one after the other: PG2c-1 QA F-1, F-2)
    let mut config = pool_config_with(
        connection,
        business_pool_size.min(REPOSITORY_POOL_MAX_SIZE),
        statement_timeout,
        Some(DIRECTORY_LOCK_TIMEOUT),
        "directory",
    )?;
    config.acquire_timeout = DIRECTORY_ACQUIRE_TIMEOUT;
    Ok(config)
}

/// [`favorites_pool_config`] with the statement bound given (the seam of the tests; the `options` fallback is the directory pool's).
pub(crate) fn favorites_pool_config_with(
    connection: &str,
    business_pool_size: usize,
    statement_timeout: std::time::Duration,
) -> Result<vezha_adapter_postgres::PgConfig> {
    // (no lock bound and the in-tree acquire bound: the favourites' writes set their own `lock_timeout` in their transaction)
    pool_config_with(
        connection,
        business_pool_size.min(FAVORITES_POOL_MAX_SIZE),
        statement_timeout,
        None,
        "favourites",
    )
}

/// What every connection the adapter dials starts from (the ONE builder: a source guard pins that no other function of this file calls
/// `PgConfig::new`, `sraw2c_tests`, which reads the file up to its first `#[cfg(test)]`, so this stays above it): the business string, the
/// production socket guard and the plan cache mode ([`ADAPTER_PLAN_CACHE_MODE`]). A pool class adds its size, its bounds and its verify
/// window on top ([`pool_config_with`]); the retention's run adds nothing (it sets its own bounds on its session).
fn adapter_config(connection: &str, size: usize) -> Result<vezha_adapter_postgres::PgConfig> {
    Ok(vezha_adapter_postgres::PgConfig::new(connection, size)
        .map_err(|e| anyhow!("the business database connection string cannot be used: {e}"))?
        .with_socket_guard(vezha_adapter_postgres::SocketGuard::production())
        .with_plan_cache_mode(ADAPTER_PLAN_CACHE_MODE))
}

/// The one place that builds the adapter's configuration of a repositories' pool: `size` connections at most, the statement bound (and
/// the lock bound, when the pool has one) in the connection string, or, for a string that sets `options` itself, the string as it is and
/// no bound (the one WARN for the four pools is [`warn_repositories_disabled_bounds`]).
fn pool_config_with(
    connection: &str,
    size: usize,
    statement_timeout: std::time::Duration,
    lock_timeout: Option<std::time::Duration>,
    _pool: &str,
) -> Result<vezha_adapter_postgres::PgConfig> {
    // VEZHA-35 PG2c-5 (F-A of the PG2c-4 QA): every connection of every repositories' pool carries the kernel-level guard
    // (`tcp_user_timeout`, keepalive), also for the string that sets `options` itself (the fallback below keeps it)
    let config = adapter_config(connection, size)?
        // (VEZHA-29 S-RAW-2c: no verifying round trip for a connection handed out within the last 5 s, the in-tree pool's own rule)
        .with_verify_idle_after(vezha_adapter_postgres::config::DEFAULT_VERIFY_IDLE_AFTER)
        // VEZHA-29 S-RAW-7b (QF-3 / QF-6 of the S-RAW-7 QA): EVERY class judges a calendar day by the DATABASE's time zone. diesel-async
        // sets every session it opens to UTC, so a typed `CURRENT_DATE` (the licence facts of the access reads and of the agent runtime,
        // the platform administrator's licence labels) was the UTC day in a database whose zone is not UTC, a day away from the licence
        // check the in-tree connection made (VEZHA-180). The reset is one round trip per NEW connection, none per call, and it is
        // independent of `options` (a string that sets its own keeps it).
        .with_database_time_zone();
    let mut bounded = config.clone().with_statement_timeout(statement_timeout);
    if let Some(lock_timeout) = lock_timeout {
        bounded = bounded.with_lock_timeout(lock_timeout);
    }
    if bounded.dial_string().is_ok() {
        return Ok(bounded);
    }
    // (VEZHA-35 PG2c-8: the WARN for this string is ONE line for the four pools, written by `open_pg_adapters` through
    // `warn_repositories_disabled_bounds`, and it names every bound that is lost, the server's dead-client detection included; it used to
    // be one line per pool and named only the statement and lock bounds.)
    Ok(config)
}

/// The bounds the repositories' pools would set that the business connection string disables (VEZHA-35 PG2c-8): what a directory pool
/// carries ([`REPOSITORY_STATEMENT_TIMEOUT`], [`DIRECTORY_LOCK_TIMEOUT`], the production [`vezha_adapter_postgres::SocketGuard`]) measured
/// against the string. The favourites and the notification pool have no lock bound, so the lock bound is reported for the directory and
/// the account pools only, as one line for all four. Names and causes, never a value. A string the adapter refuses has none (the pools'
/// construction says so).
pub(crate) fn repositories_disabled_bounds(
    connection: &str,
) -> Vec<vezha_adapter_postgres::DisabledBound> {
    vezha_adapter_postgres::PgConfig::new(connection, 1)
        .map(|config| {
            config
                .with_socket_guard(vezha_adapter_postgres::SocketGuard::production())
                .with_plan_cache_mode(ADAPTER_PLAN_CACHE_MODE)
                .with_statement_timeout(REPOSITORY_STATEMENT_TIMEOUT)
                .with_lock_timeout(DIRECTORY_LOCK_TIMEOUT)
                .disabled_bounds()
        })
        .unwrap_or_default()
}

/// The ONE start-up WARN of the repositories' pools for `connection` (see [`crate::pg_bounds_warning`]); `gate` and `now` are the seam of the tests.
pub(crate) fn warn_repositories_disabled_bounds(
    connection: &str,
    gate: &crate::pg_bounds_warning::BoundsGate,
    now: std::time::Instant,
) -> bool {
    crate::pg_bounds_warning::warn_disabled_bounds(
        gate,
        now,
        "repositories' pools",
        &repositories_disabled_bounds(connection),
    )
}

/// The bounds the in-tree business pool would set (the kernel guard and the server's dead-client detection of
/// [`vezha_adapter_postgres::SocketGuard::production`], no statement or lock bound) that its connection string disables, and the WARN for
/// them (once per start, as for the repositories' pools). The string is read as the in-tree pool dials it (the .NET form converted).
/// The business API's pool is the `business` label of [`warn_in_tree_pool_disabled_bounds`], the one `PgPool` writes; this wrapper is
/// the tests' name for it.
#[cfg(test)]
pub(crate) fn warn_in_tree_disabled_bounds(
    connection: &str,
    gate: &crate::pg_bounds_warning::BoundsGate,
    now: std::time::Instant,
) -> bool {
    warn_in_tree_pool_disabled_bounds(connection, "business", gate, now)
}

/// [`warn_in_tree_disabled_bounds`] for the in-tree pool `label` (`business`, `metrics`, `alert-business`, `alert-metrics`,
/// `notify-business`: the labels `PgPool::with_config` is given). VEZHA-35 PG2c-9 (F-2 of the PG2c-8 QA): written by `PgPool` itself,
/// before it dials, so that EVERY start of an in-tree pool says it (the PG2c-8 call was in `open_business_pool` alone: the API's metrics
/// pool, the gRPC runtime's business pool and the pools of the alert-evaluator and notification modes dialled with the same guard and the
/// same `options` and stayed silent). The pool kind of the line is `in-tree <label> pool`.
pub(crate) fn warn_in_tree_pool_disabled_bounds(
    connection: &str,
    label: &str,
    gate: &crate::pg_bounds_warning::BoundsGate,
    now: std::time::Instant,
) -> bool {
    let Ok(normalized) = normalize_pg_connection_string(connection) else {
        return false;
    };
    crate::pg_bounds_warning::warn_disabled_bounds(
        gate,
        now,
        &format!("in-tree {label} pool"),
        &vezha_adapter_postgres::disabled_bounds(
            &normalized,
            Some(&vezha_adapter_postgres::SocketGuard::production()),
            None,
            None,
        ),
    )
}

/// The Postgres repositories of the business API, each held as the application's port (the composition root names the adapter here
/// and nowhere else): the process favourites (VEZHA-35 PG1) and the cluster directory (PG2a).
pub(crate) struct PgPorts {
    /// On the favourites pool (PG2c-1: a pool of its own, its writes can wait for a lock).
    pub(crate) favorites: Arc<dyn vezha_application::ProcessFavorites>,
    /// On the directory pool.
    pub(crate) clusters: Arc<dyn vezha_application::ClusterDirectory>,
    /// The facts the access rules read (VEZHA-35 PG2b), on the SAME pool as the cluster directory.
    pub(crate) cluster_access: Arc<dyn vezha_application::ClusterAccess>,
    /// The MCP module's store (VEZHA-29 S-RAW-3), on the FAVOURITES pool (it writes: see `PgRepositories::mcp`).
    pub(crate) mcp_store: Arc<dyn vezha_application::McpStore>,
    /// The legacy per-user Email / Telegram channels (VEZHA-29 S-RAW-12), on the FAVOURITES pool (see `PgRepositories::personal_channels`).
    pub(crate) personal_channels: Arc<dyn vezha_application::PersonalChannels>,
    /// The database side of the verification-mail limits (VEZHA-29 S-RAW-12), on the FAVOURITES pool.
    pub(crate) mail_guard: Arc<dyn vezha_application::MailGuard>,
    /// The servers of the clusters (VEZHA-29 S-RAW-7): the reads on the directory pool, the writes on the favourites pool.
    pub(crate) server_registry: Arc<dyn vezha_application::ServerRegistry>,
    /// The agent runtime (VEZHA-29 S-RAW-7), on the agent pool of its own (`PgAgentRepositories`).
    pub(crate) agent_runtime: Arc<dyn vezha_application::AgentRuntime>,
    /// The audit log (VEZHA-29 S-RAW-13), on the AUDIT pool, a class of its own since S-RAW-13b (it writes the hottest rows of the platform:
    /// see [`AUDIT_POOL_MAX_SIZE`] and `PgAuditRepositories`).
    pub(crate) audit_log: Arc<dyn vezha_application::AuditLog>,
    /// The store side of the audit retention worker (VEZHA-29 S-RAW-13): no pool, a connection of its own for each run.
    pub(crate) audit_retention: Arc<dyn vezha_application::AuditRetention>,
    /// What the platform administrator's lists read (VEZHA-29 S-RAW-9), on the SAME pool as the cluster directory: it only reads. Concrete,
    /// not a trait object: [`assemble_app_state_with`] gives it the pool of the metrics database when the process has one.
    pub(crate) admin_read: vezha_adapter_postgres::PgPlatformAdminRead,
    /// The accounts (VEZHA-29 S-RAW-11): the lookups on the ACCOUNT pool, the provisioning, the admin-flag sync and the invitations on the
    /// FAVOURITES pool (see `PgRepositories::accounts`).
    pub(crate) accounts: Arc<dyn vezha_application::Accounts>,
    /// The licence lifecycle (VEZHA-29 S-RAW-11), on the FAVOURITES pool (see `PgRepositories::licences`).
    pub(crate) licences: Arc<dyn vezha_application::Licences>,
    /// The notification channel use cases of the clusters (VEZHA-208 S7b-2) over the notification repositories on their OWN pool (2
    /// connections), the registry of the HTTP channels, the secret cipher and the clock. Not a port of `Ports` (the registry is not a
    /// port): `AppState::channels` holds it. Built by [`compose_channel_service`](crate::bootstrap::notify_channels::compose_channel_service),
    /// the one call, from the settings read at start.
    pub(crate) channels: Arc<vezha_application::ChannelService>,
}

/// The MCP store of a process that has no repositories of its own (the standalone `MODE=ingress`, whose Hello admission records the
/// capabilities of an agent): the store of the repositories of [`open_pg_adapters`] on their lazy pools (the pools are built by
/// `PgRepositories` and nowhere else; none dials until it is used, and the store is on the FAVOURITES class, at most
/// [`FAVORITES_POOL_MAX_SIZE`] connections).
///
/// VEZHA-35 PG2c-9 x VEZHA-29 S-RAW-3 (batch 15 integration, QF-6 of the S-RAW-3 QA): this start writes the same start-up WARN for the
/// bounds an operator's connection string disables as [`open_pg_adapters`] does (through the process's own gate): the store's pool is
/// one of the repositories' pools, and a standalone `MODE=ingress` process used to hold it with its bounds unreported. The line is the one
/// of the repositories' pools (it names the lock bound of the directory and account pools, which this store does not use, as well:
/// the three lazy pools are built by `PgRepositories` together and nothing is dialled but the favourites pool).
pub(crate) fn open_mcp_store(
    connection: &str,
    business_pool_size: usize,
) -> Result<Arc<dyn vezha_application::McpStore>> {
    open_mcp_store_warning_to(
        connection,
        business_pool_size,
        &crate::pg_bounds_warning::PROCESS_GATE,
    )
}

/// [`open_mcp_store`] with the gate of the start-up WARN given (the seam of the tests, as [`open_pg_adapters_warning_to`]): the
/// configuration of the pools is checked first (a string the adapter refuses is refused before anything is written), the WARN comes next,
/// the lazy pools are built last.
pub(crate) fn open_mcp_store_warning_to(
    connection: &str,
    business_pool_size: usize,
    gate: &crate::pg_bounds_warning::BoundsGate,
) -> Result<Arc<dyn vezha_application::McpStore>> {
    let configs = (
        repository_pool_config(connection, business_pool_size)?,
        favorites_pool_config(connection, business_pool_size)?,
        account_pool_config(connection, business_pool_size)?,
    );
    warn_repositories_disabled_bounds(connection, gate, std::time::Instant::now());
    let repositories = lazy_repositories(&configs.0, &configs.1, &configs.2)?;
    Ok(Arc::new(repositories.mcp))
}

/// The personal-channel store of a process that has no repositories of its own (the notification worker, `MODE=notifications`, which
/// records the dead letters of the deliveries it gave up on and redeems the Telegram `/link` tokens): the store of the repositories of
/// [`open_pg_adapters`] on their lazy pools, on the FAVOURITES class (at most [`FAVORITES_POOL_MAX_SIZE`] connections; the pools are
/// built by `PgRepositories` and nowhere else, none dials until it is used). The WARN for the bounds an operator's connection string
/// disables is written first, through the process's gate, as [`open_mcp_store`] does (S-RAW-3 QA, QF-6).
pub(crate) fn open_personal_channels(
    connection: &str,
    business_pool_size: usize,
) -> Result<Arc<dyn vezha_application::PersonalChannels>> {
    let configs = (
        repository_pool_config(connection, business_pool_size)?,
        favorites_pool_config(connection, business_pool_size)?,
        account_pool_config(connection, business_pool_size)?,
    );
    warn_repositories_disabled_bounds(
        connection,
        &crate::pg_bounds_warning::PROCESS_GATE,
        std::time::Instant::now(),
    );
    let repositories = lazy_repositories(&configs.0, &configs.1, &configs.2)?;
    Ok(Arc::new(repositories.personal_channels))
}

/// The ONE place of the production source that builds `PgRepositories` (a source scan pins it: `qa_pg2a`): [`open_pg_adapters_on`] for the
/// business API and [`open_mcp_store`] for a process that needs a single store both go through it.
fn lazy_repositories(
    directory: &vezha_adapter_postgres::PgConfig,
    favorites: &vezha_adapter_postgres::PgConfig,
    account: &vezha_adapter_postgres::PgConfig,
) -> Result<vezha_adapter_postgres::PgRepositories> {
    vezha_adapter_postgres::PgRepositories::lazy(directory, favorites, account)
        .map_err(|e| anyhow!("the repository pools cannot be built: {e}"))
}

/// The ONE place of the production source that builds the agent runtime's pool (VEZHA-29 S-RAW-7): [`open_pg_adapters_on`] for the business
/// API and [`open_agent_runtime`] for the standalone ingress and enrolment processes both go through it. Lazy: nothing dials until the
/// first hello.
fn lazy_agent_repositories(
    agent: &vezha_adapter_postgres::PgConfig,
) -> Result<vezha_adapter_postgres::PgAgentRepositories> {
    vezha_adapter_postgres::PgAgentRepositories::lazy(agent)
        .map_err(|e| anyhow!("the agent runtime's pool cannot be built: {e}"))
}

/// The agent runtime of a process that has no repositories of its own (the standalone `MODE=ingress` and `MODE=enrollment`, whose hello,
/// policy, bootstrap tokens and certificate authority are the port's): the runtime on its lazy pool (VEZHA-29 S-RAW-7), at most
/// [`vezha_adapter_postgres::AGENT_POOL_MAX_SIZE`] connections. The same start-up WARN for the bounds an operator's connection string
/// disables as [`open_pg_adapters`] writes, through the process's own gate.
pub(crate) fn open_agent_runtime(
    connection: &str,
    business_pool_size: usize,
) -> Result<Arc<dyn vezha_application::AgentRuntime>> {
    let config = agent_pool_config(connection, business_pool_size)?;
    warn_repositories_disabled_bounds(
        connection,
        &crate::pg_bounds_warning::PROCESS_GATE,
        std::time::Instant::now(),
    );
    Ok(Arc::new(lazy_agent_repositories(&config)?.runtime))
}

/// The Postgres repositories on TWO pools (PG2c-1, the bulkhead of the PG2b QA's F-1: `PgRepositories` builds both and gives every
/// repository a clone of its own pool: the favourites a pool of [`FAVORITES_POOL_MAX_SIZE`], the cluster directory and the access port
/// one of [`REPOSITORY_POOL_MAX_SIZE`]), held as the application's ports. The pools are LAZY (PG1 QA F-2, closed at the PG1
/// integration): they dial nothing until the first call of a repository on them, as the old code did (the favourites routes took
/// their connection from the in-tree business pool, which the start had already proved reachable). A string the adapter cannot honour
/// (TLS) is still refused HERE, at construction, naming the key (QA F2): `repository_pool_config` is the adapter's own configuration
/// check.
pub(crate) fn open_pg_adapters(connection: &str, business_pool_size: usize) -> Result<PgPorts> {
    open_pg_adapters_warning_to(
        connection,
        business_pool_size,
        &crate::pg_bounds_warning::PROCESS_GATE,
    )
}

/// [`open_pg_adapters`] with the gate of the start-up WARN given (VEZHA-35 PG2c-8: a connection string that disables the pools' bounds is
/// still accepted, and now says so once; the process's gate is the production one, a test brings its own).
pub(crate) fn open_pg_adapters_warning_to(
    connection: &str,
    business_pool_size: usize,
    gate: &crate::pg_bounds_warning::BoundsGate,
) -> Result<PgPorts> {
    // VEZHA-29 S-RAW-13e (QD-F6 of the S-RAW-13d QA), S-RAW-13f (QE-F2 of the S-RAW-13e QA): the six classes (the agent runtime's of
    // S-RAW-7b is the sixth) are built FROM THE REGISTRY, and the destructuring below has as many names as the registry has lines, so a
    // class added to the registry without a place here (or the other way round) does not compile; the budget of connections
    // (`sraw13d_tests::connection_budget`) is derived from the same registry
    let [directory, favorites, account, notification, audit, agent] =
        adapter_pool_configs(connection, business_pool_size)?;
    let retention = audit_retention_config(connection)?;
    warn_repositories_disabled_bounds(connection, gate, std::time::Instant::now());
    open_pg_adapters_on(
        directory,
        favorites,
        account,
        notification,
        audit,
        retention,
        agent,
    )
}

/// A pool class of the business API's adapters: its name and the function that builds its configuration from the business connection string
/// and the in-tree pool's size.
pub(crate) type PoolClassBuilder = fn(&str, usize) -> Result<vezha_adapter_postgres::PgConfig>;

/// **THE registry of the adapter pool classes a business-api replica opens beside its in-tree pool** (VEZHA-29 S-RAW-13e, QD-F6 of the
/// S-RAW-13d QA: the list the budget of connections is derived from was typed in a test file, so a class added to the composition root
/// without a line there left the pin green). [`open_pg_adapters_warning_to`] builds the configurations of the production start from it, in
/// this order (the order of the parameters of `open_pg_adapters_on`, whose audit retention's configuration, which is no pool class, sits
/// between the audit and the agent parameters), and the pin of the budget (`sraw13d_tests::connection_budget`) reads the size of every
/// class from the configuration its builder gives, so a new class is ONE line here and nothing typed anywhere else. VEZHA-29 S-RAW-13f
/// (QE-F2 of the S-RAW-13e QA): the agent runtime's class of S-RAW-7b is the sixth line, and the pools the OTHER modes open are in
/// `STANDALONE_POOL_CLASSES`.
pub(crate) const ADAPTER_POOL_CLASSES: [(&str, PoolClassBuilder); 6] = [
    ("directory", repository_pool_config),
    ("favourites", favorites_pool_config),
    ("account", account_pool_config),
    ("notification", notification_pool_config),
    ("audit", audit_pool_config),
    ("agent", agent_pool_config),
];

/// **THE registry of the pools a STANDALONE container opens** (VEZHA-29 S-RAW-13f, QE-F2 of the S-RAW-13e QA: the registry above covers the
/// business API only, and the pools of the other modes, opened outside `open_pg_adapters_on`, were in no registry, so the budget typed which
/// modes hold a store and the figure of the standalone containers was a count of two names). One line per pool of a mode: the mode, the
/// class it is, and the builder of its configuration; the size of the line is the `max_size` that builder gives for the in-tree pool of
/// THAT mode (`PoolConfig::default_max_size`), which is what the start passes as `business_pool_size`. The pin of the budget
/// (`sraw13d_tests::connection_budget`) sums the lines, and `sraw13f_tests` scans the production source for every opener of a standalone
/// pool and fails for a call that has no line here and for a line no call serves, so a mode that opens a pool without a line is red:
/// - `MODE=ingress` and `MODE=enrollment` ([`open_mcp_store`], [`open_agent_runtime`], both from `build_grpc_runtime_state`);
/// - `MODE=alert-evaluator` (`PgPool::incident_reads` and `PgPool::agent_runtime`, both from `spawn_aux_workers`);
/// - `MODE=notifications` ([`open_personal_channels`], from `spawn_aux_workers`).
///
/// The business API's own classes are in [`ADAPTER_POOL_CLASSES`]; the in-tree pools of every mode are `PoolConfig::default_max_size`.
///
/// Test build only: the starts of those modes build their pools through the openers above and `PgPool`, which no registry feeds (the
/// business API's does feed its start, so a class without a line does not compile; here the scan is the guard), and a production
/// constant nothing reads is a dead-code warning.
#[cfg(test)]
pub(crate) const STANDALONE_POOL_CLASSES: [(crate::ServiceMode, &str, PoolClassBuilder); 7] = [
    (
        crate::ServiceMode::Ingress,
        "favourites (the MCP store)",
        favorites_pool_config,
    ),
    (crate::ServiceMode::Ingress, "agent", agent_pool_config),
    (
        crate::ServiceMode::Enrollment,
        "favourites (the MCP store)",
        favorites_pool_config,
    ),
    (crate::ServiceMode::Enrollment, "agent", agent_pool_config),
    (
        crate::ServiceMode::AlertEvaluator,
        "incident reads",
        incident_reads_pool_config,
    ),
    (
        crate::ServiceMode::AlertEvaluator,
        "agent",
        agent_pool_config,
    ),
    (
        crate::ServiceMode::Notifications,
        "favourites (the personal channels)",
        favorites_pool_config,
    ),
];

/// The configurations of [`ADAPTER_POOL_CLASSES`], in the order of the registry.
fn adapter_pool_configs(
    connection: &str,
    business_pool_size: usize,
) -> Result<[vezha_adapter_postgres::PgConfig; ADAPTER_POOL_CLASSES.len()]> {
    let configs = ADAPTER_POOL_CLASSES
        .iter()
        .map(|(_, build)| build(connection, business_pool_size))
        .collect::<Result<Vec<_>>>()?;
    configs
        .try_into()
        .map_err(|_| anyhow!("the registry of the adapter pool classes changed while it was read"))
}

/// The configuration the audit retention worker dials with (VEZHA-29 S-RAW-13): the business connection string and the production socket
/// guard, nothing else. The worker holds no pool: each run opens ONE connection of its own and sets the bounds of the run on it
/// (`statement_timeout` and `lock_timeout`, enforced by the database), so the pools' own bounds do not apply and a string that sets
/// `options` itself is used as it is.
///
/// VEZHA-29 S-RAW-13b (QF-4 of the S-RAW-13 QA): the configuration carries the same `plan_cache_mode` as every pool class
/// ([`ADAPTER_PLAN_CACHE_MODE`], in the startup `options` of the connection, so the connection plans with its values from its first
/// statement) and the run asks for it once more on the session (`PINNED_PLAN_CACHE_MODE`), so that a string with `options` of its own
/// cannot take it away from the retention batch: the ordinary batch uses the owner's partial index only under custom plans.
pub(crate) fn audit_retention_config(connection: &str) -> Result<vezha_adapter_postgres::PgConfig> {
    adapter_config(connection, 1)
}

/// [`open_pg_adapters`] with the statement bound given (the seam of the tests that cannot sleep for 15 s).
#[cfg(test)]
pub(crate) fn open_pg_adapters_with(
    connection: &str,
    business_pool_size: usize,
    statement_timeout: std::time::Duration,
) -> Result<PgPorts> {
    open_pg_adapters_on(
        repository_pool_config_with(connection, business_pool_size, statement_timeout)?,
        favorites_pool_config_with(connection, business_pool_size, statement_timeout)?,
        account_pool_config_with(connection, business_pool_size, statement_timeout)?,
        notification_pool_config_with(connection, business_pool_size, statement_timeout)?,
        audit_pool_config_with(connection, business_pool_size, statement_timeout)?,
        audit_retention_config(connection)?,
        agent_pool_config_with(connection, business_pool_size, statement_timeout)?,
    )
}

/// [`open_pg_adapters`] with a connection string of its own for each pool (the seam of the tests that count the connections of one pool
/// on the server: the two pools name their sessions differently).
#[cfg(test)]
pub(crate) fn open_pg_adapters_for_each_pool(
    directory_connection: &str,
    favorites_connection: &str,
    business_pool_size: usize,
) -> Result<PgPorts> {
    open_pg_adapters_on(
        repository_pool_config(directory_connection, business_pool_size)?,
        favorites_pool_config(favorites_connection, business_pool_size)?,
        account_pool_config(directory_connection, business_pool_size)?,
        notification_pool_config(directory_connection, business_pool_size)?,
        audit_pool_config(directory_connection, business_pool_size)?,
        audit_retention_config(directory_connection)?,
        agent_pool_config(directory_connection, business_pool_size)?,
    )
}

/// An adapter pool's configuration of `size` connections, built as every class is built ([`pool_config_with`]: the statement bound, the
/// socket guard, the plan cache mode, the verify window; no lock bound, the in-tree acquire bound): the seam of the pool-class lab
/// (`sraw13b_pool_lab_tests`), which measures sizes the production classes do not have. (After the first `#[cfg(test)]` of the file on
/// purpose: the source guard of `sraw2c_tests` reads the production text up to it.)
#[cfg(test)]
pub(crate) fn lab_pool_config(
    connection: &str,
    size: usize,
) -> Result<vezha_adapter_postgres::PgConfig> {
    pool_config_with(connection, size, REPOSITORY_STATEMENT_TIMEOUT, None, "lab")
}

fn open_pg_adapters_on(
    directory: vezha_adapter_postgres::PgConfig,
    favorites: vezha_adapter_postgres::PgConfig,
    account: vezha_adapter_postgres::PgConfig,
    notification: vezha_adapter_postgres::PgConfig,
    audit: vezha_adapter_postgres::PgConfig,
    retention: vezha_adapter_postgres::PgConfig,
    agent: vezha_adapter_postgres::PgConfig,
) -> Result<PgPorts> {
    let repositories = lazy_repositories(&directory, &favorites, &account)?;
    let agent = lazy_agent_repositories(&agent)?;
    // VEZHA-29 S-RAW-13b (QF-2): the audit log on a pool of its own (see `AUDIT_POOL_MAX_SIZE`)
    let audit_repositories = vezha_adapter_postgres::PgAuditRepositories::lazy(&audit)
        .map_err(|e| anyhow!("the audit pool cannot be built: {e}"))?;
    // VEZHA-208 S7b-2: the notification use cases, on a pool of their own, from the key and the allow-list the deployment configured.
    // A configuration that cannot be used (a key text the ring refuses, a key file that cannot be read, an entry of the allow-list that is
    // no CIDR) ends the start here, naming the problem and never a key.
    let settings = crate::bootstrap::notify_channels::channel_settings_from_env()?;
    let channels = crate::bootstrap::notify_channels::compose_channel_service(
        &notification,
        &settings,
        Arc::new(crate::app_state::BackendClock),
    )?;
    if settings.cipher_configured {
        info!(
            "the secret cipher is configured: notification channels with secret fields can be stored"
        );
    } else {
        info!(
            "no secret keys are configured ({}, {}): notification channels with a secret field cannot be stored (fail closed)",
            crate::bootstrap::notify_channels::SECRET_KEYS_ENV,
            crate::bootstrap::notify_channels::SECRET_KEYS_FILE_ENV
        );
    }
    if !settings.private_networks.is_empty() {
        info!(
            networks = settings.private_networks.len(),
            "notification channels may reach {} private network(s) (NOTIFY_ALLOW_PRIVATE_NETWORKS)",
            settings.private_networks.len()
        );
    }
    let audit_retention = vezha_adapter_postgres::PgAuditRetention::new(&retention)
        .map_err(|e| anyhow!("the audit retention store cannot be built: {e}"))?;
    Ok(PgPorts {
        favorites: Arc::new(repositories.favorites),
        clusters: Arc::new(repositories.clusters),
        cluster_access: Arc::new(repositories.access),
        mcp_store: Arc::new(repositories.mcp),
        personal_channels: Arc::new(repositories.personal_channels),
        mail_guard: Arc::new(repositories.mail_guard),
        server_registry: Arc::new(repositories.servers),
        agent_runtime: Arc::new(agent.runtime),
        // VEZHA-29 S-RAW-13c (QF-5): the pages of the audit read take at most `AUDIT_PAGE_CONCURRENCY` of the class's connections
        // (S-RAW-13d, QC-F3: and the write is held to `AUDIT_WRITE_BOUND`, both through `audit_log_policy`)
        audit_log: Arc::new(audit_log_policy(audit_repositories.audit)),
        audit_retention: Arc::new(audit_retention),
        admin_read: repositories.admin_read,
        accounts: Arc::new(repositories.accounts),
        licences: Arc::new(repositories.licences),
        channels,
    })
}

/// The most connections the pool of the online count may open on the METRICS database (VEZHA-29 S-RAW-9): the count is one statement of a
/// few milliseconds, taken once per tick of an admin dashboard (every 3 s per open dashboard), so two connections serve it; the in-tree
/// metrics pool (4) stays for the routes that have not moved. A replica holds two connections more on the metrics database, none on the
/// business one.
pub(crate) const METRICS_READ_POOL_MAX_SIZE: usize = 2;

/// The adapter's configuration of the pool that reads the metrics database for the admin dashboard: the metrics string, the repositories'
/// statement bound ([`REPOSITORY_STATEMENT_TIMEOUT`]), no lock bound (a read of `metric_samples` waits for nothing a migration holds for
/// long), the directory's acquire bound, at most [`METRICS_READ_POOL_MAX_SIZE`] connections.
pub(crate) fn metrics_read_pool_config(
    connection: &str,
    business_pool_size: usize,
) -> Result<vezha_adapter_postgres::PgConfig> {
    let mut config = pool_config_with(
        connection,
        business_pool_size.min(METRICS_READ_POOL_MAX_SIZE),
        REPOSITORY_STATEMENT_TIMEOUT,
        None,
        "metrics-read",
    )?;
    config.acquire_timeout = DIRECTORY_ACQUIRE_TIMEOUT;
    Ok(config)
}

/// The platform-admin reads over the repositories' directory pool and, when the process has a metrics database, a LAZY pool of its own
/// on it (nothing is dialled until the first online count; a configuration the adapter cannot honour is logged and leaves the count at
/// 0, as an unreachable metrics database always did).
pub(crate) fn platform_admin_read_port(
    admin_read: vezha_adapter_postgres::PgPlatformAdminRead,
    metrics_connection: Option<&str>,
    business_pool_size: usize,
) -> Arc<dyn vezha_application::PlatformAdminRead> {
    let Some(connection) = metrics_connection else {
        return Arc::new(admin_read);
    };
    let with_metrics =
        metrics_read_pool_config(connection, business_pool_size).and_then(|config| {
            admin_read
                .clone()
                .with_metrics_config(&config)
                .map_err(|e| anyhow!("the metrics pool cannot be built: {e}"))
        });
    match with_metrics {
        Ok(read) => Arc::new(read),
        Err(error) => {
            warn!(%error, "the online-server count of the admin dashboard has no metrics pool; it will read 0");
            Arc::new(admin_read)
        }
    }
}

/// VEZHA-33 T-START: the pool, then the phases of `startup` (schema, legacy-user sync) in
/// transactions behind one advisory lock and bounded; a database that is not there ends the start
/// with a clear error. Nothing is loaded into memory (VEZHA-33 F1 and F2: the database is the
/// only store, every request that needs a row reads it).
///
/// ORDER (VEZHA-29 S-RAW-1b, S-RAW-1c): 1. the PG2c-8 / PG2c-9 warning of a connection string that disables the pool's bounds (accepted, as
/// before): since PG2c-9 `PgPool` writes it itself, BEFORE its own first dial, through the process's gate (one line per hour per pool kind
/// and set of settings); since S-RAW-1 the first dial of this start is the MIGRATOR's, which comes before the pool, so the SAME function
/// is called here first, with the same label and the same gate: the line is written before any dial of the process, and the pool's own
/// call, a moment later, is held back by the gate (one line, not two); 2. the schema step, the migrator of the Postgres adapter, once per
/// start, on a connection of its own, BEFORE the pool opens (a pool connection never sees a half-migrated database of this start); 3. the
/// pool. (The S-RAW-1 QA's merge note put 2 before 1; the PG2c-8 test caught it.)
pub(crate) async fn open_business_pool(connection: &str) -> Result<PgPool> {
    warn_in_tree_pool_disabled_bounds(
        connection,
        "business",
        &crate::pg_bounds_warning::PROCESS_GATE,
        std::time::Instant::now(),
    );
    let limits = startup::StartupLimits::production();
    startup::migrate_database(
        connection,
        "business",
        vezha_adapter_postgres::MigrationSet::Business,
        &limits,
    )
    .await?;
    let pool = PgPool::new(connection, "business")
        .await
        .map_err(|e| startup::unreachable_at_start("business", e))?;
    {
        // the connection is exclusive to this caller, which a transaction needs (`&mut`)
        let mut conn = pool
            .get()
            .await
            .map_err(|_| anyhow!("could not take a connection from the new business pool"))?;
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
    let repositories = open_pg_adapters(connection, business_db.stats().max_size)?;
    assemble_app_state_with(
        config,
        web_root,
        agent_hub,
        business_db,
        repositories,
        jwks_clock,
    )
    .await
}

/// The state of the process around the in-tree pool and the Postgres repositories (the production start opened the latter
/// with a lazy pool, [`open_pg_adapters`]). `jwks_clock` is where the identity adapter's key-set cache reads its ages from:
/// the system clock in the production start, one a test moves in the harness.
pub(crate) async fn assemble_app_state_with(
    config: AppConfig,
    web_root: PathBuf,
    agent_hub: Arc<grpc_modes::AgentHub>,
    business_db: PgPool,
    repositories: PgPorts,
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
    // The mailer is composed ONCE, here (VEZHA-36 O4b): the SMTP adapter, or the disabled one when there is no relay.
    let mailer = crate::bootstrap::mail::compose_mailer(smtp);
    // The event bus is composed ONCE here (VEZHA-36 O1b): a `NatsEventBus` over the process-wide sealer when `NATS_URL` names a server,
    // a `DisabledBus` when it is unset. It never waits for NATS beyond the adapter's start-up bound (2.5 s), and the embedded gRPC
    // ingress and the hub's config relay take it from `Ports`.
    let composed_bus = crate::bootstrap::bus::compose_bus(&nats_auth::NatsSettings {
        url: nats_url,
        ..nats
    })
    .await;
    let PgPorts {
        favorites,
        clusters,
        cluster_access,
        mcp_store,
        personal_channels,
        mail_guard,
        server_registry,
        agent_runtime,
        audit_log,
        audit_retention,
        admin_read,
        accounts,
        licences,
        channels,
    } = repositories;
    let platform_admin_read = platform_admin_read_port(
        admin_read,
        metrics_db_url.as_deref(),
        business_db.stats().max_size,
    );
    let ports = crate::app_state::business_ports(crate::app_state::BusinessAdapters {
        favorites,
        clusters,
        cluster_access,
        mcp_store,
        personal_channels,
        mail_guard,
        server_registry,
        agent_runtime,
        audit_log,
        audit_retention,
        platform_admin_read,
        accounts,
        licences,
        identity,
        cache,
        mailer,
        bus: composed_bus.bus.clone(),
        agent_hub: agent_hub.clone(),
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
    // (the `vezha_mcp_*` families are registered only while MCP is on: with it off the scrape is the one of
    // before wave A, headers included)
    // (the counters of the bus - skipped, dropped, slow consumers - are registered only with a NATS bus and read from the adapter at
    // each scrape: F3 of the O1a QA)
    let vezha_metrics = metrics::VezhaMetrics::new_with_bus(
        agent_hub.ingest_mode_drops(),
        mcp.enabled,
        composed_bus.totals_source(),
    );
    let mcp_metrics = vezha_metrics.mcp.clone();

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
        #[cfg(test)]
        agent_hub,
        geoip_reader,
        metrics: vezha_metrics,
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
        channels,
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

pub(crate) fn normalize_pg_connection_string(raw: &str) -> Result<String> {
    if raw.starts_with("postgres://") || raw.starts_with("postgresql://") {
        // VEZHA-35 PG2c-8 (F-2 of the PG2c-7 QA): a URL is the operator's as it is, except for the one setting the driver of this build
        // runs IN CLEAR instead of refusing: `sslnegotiation=direct` (a TLS handshake this build cannot make). It is refused here,
        // before any dial, by the adapter's rule (the same one the repositories' pools apply); the text names the key, never a value.
        vezha_adapter_postgres::refuse_ssl_negotiation_in_url(raw)
            .map_err(|e| anyhow!("the connection string cannot be used: {e}"))?;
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
