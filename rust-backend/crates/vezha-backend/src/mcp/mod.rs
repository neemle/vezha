//! MCP access to managed servers (VEZHA-25), wave A: read-only file access. Slice A3 is the BACKEND
//! FOUNDATION: the tables (`bootstrap/schema.rs`), the token, the per-call authorisation, the audit, the
//! limits, the bound on `Hello.capabilities`, and the routes as stubs. Slice A4 filled the stubs of `admin`
//! (the REST administration: tokens, the per-server mode and roots, the probe); the protocol with its tools
//! (A5) fills `endpoint` and uses what is here; the frontend is A6.
//!
//! The module map (decision Q13: `repo` is the only file with SQL):
//!
//! | file | what |
//! |---|---|
//! | `repo` | every statement on the MCP tables, the audit insert, the capabilities store |
//! | `token` | the `vzm_` token: generation, SHA-256, name and lifetime rules, the header-only reader |
//! | `authz` | the per-call decision (`Denial`, `decide`, `authorize`, `authorize_call`); `Granted` is built only by `decide` |
//! | `audit` | the metadata-only audit: the two-phase row of a performed call (`begin_call` -> `Permit` -> `finish_call`), the final row of a denied one, the coalescer of denied calls |
//! | `limits` | the per-token and the global negative limiter |
//! | `capabilities` | the bound on `Hello.capabilities` (N2) |
//! | `admin` | the REST administration (A4): mint, list, revoke, revoke-all, the settings and the probe of a server |
//! | `endpoint` | the handler of `/mcp` (every method): the switch, the verb, then `protocol` (A5) |
//! | `protocol` | the MCP protocol: dual-era JSON-RPC (revision 2026-07-28 and the legacy ones), the credential, the answers (A5) |
//! | `tools` | the tool registry, the argument rules, the per-server gate, the performed call on the audit's `Permit` (A5) |
//! | `tools/fs` | `list_servers`, `list_directory`, `stat_path`, `read_file`, the reader of the agent's answers, the untrusted envelope (A5) |
//!
//! "Authorise before perform" and "audit before perform" are TYPES, not conventions (TL-A3-01): the one
//! way to a call is `authz::authorize_call` (a `Granted`, private fields, built only by `decide`) ->
//! `audit::begin_call(&Granted)` (writes the intent row, fail closed, and mints the `Permit`) -> the
//! executor of the tool, which takes `&Permit` -> `audit::finish_call(Permit, outcome)` (best effort).
//! Code that has no `Permit` cannot name the executor's argument, so it cannot perform.
//!
//! Four layers must all say yes at every call, and each is read live (nothing is cached): the platform
//! (`MCP_ENABLED`), the server (`server_mcp_settings.mode`), the token (`mcp_token_grants`) and the
//! host (the agent's own `agent.toml`, enforced on the agent whatever the cloud says).
//!
//! `/mcp` is a separate surface from the REST API: its credential is the `vzm_` token in the
//! `Authorization` header only (never the cookie), it is outside `/api`, so `auth_first` and the BR-026
//! abuse limits do not apply and the endpoint carries its own (`limits`).

pub(crate) mod admin;
pub(crate) mod audit;
pub(crate) mod authz;
pub(crate) mod capabilities;
pub(crate) mod endpoint;
pub(crate) mod limits;
pub(crate) mod protocol;
pub(crate) mod repo;
pub(crate) mod token;
pub(crate) mod tools;

// The tests of slice A5 live beside the other `mcp_*_tests.rs` files (outside the source corpus); they
// are declared here, by path, so that `main.rs`, whose module list the other MCP slices also edit, stays
// untouched.
#[cfg(test)]
#[path = "../mcp_protocol_tests.rs"]
mod protocol_tests;
#[cfg(test)]
#[path = "../mcp_tools_tests.rs"]
mod tools_tests;

use std::sync::Arc;
use std::time::{Duration, Instant};

/// The platform switch: `MCP_ENABLED`. Unset, empty, `0`, `false`, `no`, `off` is OFF (the default);
/// `1`, `true`, `yes`, `on` is ON; anything else is an error that stops the start (a typo must not
/// leave a security feature in a state nobody chose).
pub(crate) const ENV_MCP_ENABLED: &str = "MCP_ENABLED";

pub(crate) fn enabled_from_value(raw: Option<&str>) -> Result<bool, String> {
    let Some(value) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(false);
    };
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!(
            "{ENV_MCP_ENABLED} must be true or false (unset = false), got an unrecognised value"
        )),
    }
}

/// The settings of the module, read once at start with the rest of `AppConfig`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct McpSettings {
    pub(crate) enabled: bool,
    pub(crate) limits: limits::LimitSettings,
    /// `MCP_READS_PER_SERVER` (A5): tool calls that may be asking ONE server's agent at the same time;
    /// the next one is answered `busy` without being sent.
    pub(crate) reads_per_server: u32,
    /// `MCP_TOOL_TIMEOUT_SECS` (A5): how long a tool call waits for the agent before it answers
    /// `timeout`. At most 28: the hub's own wait is 30 s, and the answer should be ours.
    pub(crate) tool_timeout_secs: u64,
    /// `MCP_DAILY_CALLS_PER_CLUSTER` (A5, TL-A3-02): tool calls one cluster may make a UTC day; the next is a
    /// 429 and, with the others held back, one `limited` audit row a minute.
    pub(crate) daily_calls_per_cluster: u32,
    /// `MCP_BODY_TIMEOUT_SECS` (QA-9): how long `/mcp` waits for the BODY of a request once its credential
    /// has been accepted; past it the answer is 408 and the connection is let go.
    pub(crate) body_timeout_secs: u64,
}

/// The defaults of the settings of A5.
pub(crate) const READS_PER_SERVER_DEFAULT: u32 = 4;
pub(crate) const TOOL_TIMEOUT_SECS_DEFAULT: u64 = 25;
const TOOL_TIMEOUT_SECS_MAX: u64 = 28;
pub(crate) const DAILY_CALLS_PER_CLUSTER_DEFAULT: u32 = 20_000;
pub(crate) const BODY_TIMEOUT_SECS_DEFAULT: u64 = 10;
/// The longest body wait one can ask for (a tool call is a few hundred bytes: a minute is generous).
const BODY_TIMEOUT_SECS_MAX: u64 = 60;

impl McpSettings {
    pub(crate) fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let reads = limits::read_positive(
            lookup,
            "MCP_READS_PER_SERVER",
            u64::from(READS_PER_SERVER_DEFAULT),
        )?;
        let timeout =
            limits::read_positive(lookup, "MCP_TOOL_TIMEOUT_SECS", TOOL_TIMEOUT_SECS_DEFAULT)?;
        let daily = limits::read_positive(
            lookup,
            "MCP_DAILY_CALLS_PER_CLUSTER",
            u64::from(DAILY_CALLS_PER_CLUSTER_DEFAULT),
        )?;
        if timeout > TOOL_TIMEOUT_SECS_MAX {
            return Err(format!(
                "MCP_TOOL_TIMEOUT_SECS must be at most {TOOL_TIMEOUT_SECS_MAX} (the agent wait is 30 s)"
            ));
        }
        let body_timeout =
            limits::read_positive(lookup, "MCP_BODY_TIMEOUT_SECS", BODY_TIMEOUT_SECS_DEFAULT)?;
        if body_timeout > BODY_TIMEOUT_SECS_MAX {
            return Err(format!(
                "MCP_BODY_TIMEOUT_SECS must be at most {BODY_TIMEOUT_SECS_MAX}"
            ));
        }
        Ok(Self {
            enabled: enabled_from_value(lookup(ENV_MCP_ENABLED).as_deref())?,
            limits: limits::LimitSettings::from_lookup(lookup)?,
            reads_per_server: u32::try_from(reads)
                .map_err(|_| "MCP_READS_PER_SERVER is too large".to_string())?,
            tool_timeout_secs: timeout,
            daily_calls_per_cluster: u32::try_from(daily)
                .map_err(|_| "MCP_DAILY_CALLS_PER_CLUSTER is too large".to_string())?,
            body_timeout_secs: body_timeout,
        })
    }
}

/// The state of the module inside `AppState`: the switch and the in-process limiters (one set per
/// process, owned by the state, so a test has its own).
#[derive(Debug)]
pub(crate) struct McpRuntime {
    enabled: bool,
    pub(crate) negative: limits::NegativeLimiter,
    /// The tokens this process has seen exist: they are never asked of `negative` (QA-3).
    pub(crate) known: limits::KnownTokens,
    pub(crate) tokens: limits::TokenLimiter,
    pub(crate) denials: audit::DenialCoalescer,
    /// The calls asking one server's agent right now (A5).
    pub(crate) reads: Arc<limits::ServerGate>,
    /// How long a tool call waits for the agent (A5).
    pub(crate) tool_timeout: Duration,
    /// The ceiling of tool calls per cluster per day (A5).
    pub(crate) daily: limits::DailyLimiter,
    /// How long the body of a request may take to arrive (QA-9).
    pub(crate) body_timeout: Duration,
    /// The series of the module (TL-V25-04): the handle of the state's `VezhaMetrics` (see `with_metrics`),
    /// or one nobody scrapes.
    pub(crate) metrics: crate::metrics::McpMetrics,
    /// When the gauge of the unfinished calls was last read (at most once a minute, whatever the scrape rate).
    unfinished_read_at: std::sync::Mutex<Option<Instant>>,
}

/// How old a `started` row must be to count as unfinished (the audit read shows it as `unknown` from there).
const UNFINISHED_AFTER_SECS: i64 = audit::STARTED_UNKNOWN_AFTER_SECS;
/// How far back the gauge looks (see `repo::count_unfinished_calls`).
const UNFINISHED_WINDOW_SECS: i64 = 24 * 3600;
/// The gauge is read from the database at most this often.
const UNFINISHED_READ_EVERY: Duration = Duration::from_secs(60);
/// How long the database may spend on that reading (QA-V25H-01: it ran 997 ms at 4.5 million audit rows on the
/// one shared business connection, with no limit). Two seconds is twice the worst measurement and still far
/// below the scrape interval.
const UNFINISHED_STATEMENT_TIMEOUT: Duration = Duration::from_secs(2);

impl McpRuntime {
    /// The runtime of `settings` with a metrics handle nobody scrapes; production wraps it with
    /// [`McpRuntime::with_metrics`] so the series reach the scrape registry.
    pub(crate) fn new(settings: McpSettings) -> Self {
        Self {
            metrics: crate::metrics::McpMetrics::default(),
            unfinished_read_at: std::sync::Mutex::new(None),
            enabled: settings.enabled,
            negative: limits::NegativeLimiter::new(settings.limits, Instant::now()),
            known: limits::KnownTokens::default(),
            tokens: limits::TokenLimiter::new(settings.limits),
            body_timeout: Duration::from_secs(settings.body_timeout_secs),
            denials: audit::DenialCoalescer::default(),
            reads: Arc::new(limits::ServerGate::new(settings.reads_per_server)),
            tool_timeout: Duration::from_secs(settings.tool_timeout_secs),
            daily: limits::DailyLimiter::new(settings.daily_calls_per_cluster),
        }
    }

    /// The same runtime counting on `metrics` (the handle of the state's registry).
    pub(crate) fn with_metrics(mut self, metrics: crate::metrics::McpMetrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// Is MCP switched on for this deployment? Read at every request.
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    /// Is the gauge of the unfinished calls due for a reading at `now`? Yes once a minute at most; the
    /// answer claims the minute.
    fn unfinished_due(&self, now: Instant) -> bool {
        let mut last = self
            .unfinished_read_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|at| now.saturating_duration_since(at) < UNFINISHED_READ_EVERY) {
            return false;
        }
        *last = Some(now);
        true
    }
}

/// Reads the gauge `vezha_mcp_calls_unfinished` for the scrape (TL-V25-04): the `McpCall` rows still
/// `started` after 5 minutes, the calls whose outcome was never recorded. Only while MCP is on (with it off
/// the scrape has no `vezha_mcp_*` series), at most once a minute, one bounded statement on the shared
/// pool under a `statement_timeout` of [`UNFINISHED_STATEMENT_TIMEOUT`] (QA-V25H-01); a failure, a timeout
/// included, keeps the last reading, is counted (`vezha_mcp_unfinished_read_errors_total`) and logged, and the
/// scrape does not depend on it. The minute is claimed before the read, so a slow database is asked again after
/// a minute, not at every scrape.
pub(crate) async fn refresh_unfinished_gauge(state: &crate::AppState) {
    if !state.mcp.enabled() || !state.mcp.unfinished_due(Instant::now()) {
        return;
    }
    read_unfinished_gauge(state, UNFINISHED_STATEMENT_TIMEOUT).await;
}

/// One reading of the gauge, whatever the clock says (the part of [`refresh_unfinished_gauge`] after the
/// once-a-minute claim), with `limit` as the ceiling of the statement. The ceiling is an argument so that a
/// test can plant a statement that cannot finish (a lock held on the table) and wait milliseconds, not seconds.
pub(crate) async fn read_unfinished_gauge(state: &crate::AppState, limit: Duration) {
    let mut guard = match state.business_db.get().await {
        Ok(guard) => guard,
        Err(err) => {
            state.mcp.metrics.unfinished_read_failed();
            tracing::debug!(
                code = format_args!("0x{:08X}", err.code),
                "mcp: no connection to count the unfinished calls"
            );
            return;
        }
    };
    match repo::count_unfinished_calls_within(
        &mut guard,
        UNFINISHED_AFTER_SECS,
        UNFINISHED_WINDOW_SECS,
        limit,
    )
    .await
    {
        Ok(rows) => state.mcp.metrics.set_unfinished(rows),
        Err(err) => {
            state.mcp.metrics.unfinished_read_failed();
            let timed_out = err.code() == Some(&tokio_postgres::error::SqlState::QUERY_CANCELED);
            tracing::warn!(
                timed_out,
                limit_ms = limit.as_millis() as u64,
                error = %crate::error_chain(&err),
                "mcp: the unfinished calls could not be counted; the gauge keeps its last reading"
            );
        }
    }
}

/// Did the agent's answer to a file command fail? The answer is a `CommandResult` whose `success` and
/// raw `error` field decide, together (requirement N1 of the A1 QA, for A5): a later contract may send
/// an error code this build does not know, and the generated accessor of such a field answers the
/// DEFAULT (`Unspecified` = 0 = "no error"), so only the RAW number tells. Success needs `success`
/// AND a raw error of 0; anything else, an unknown non-zero code included, is a failure.
pub(crate) fn agent_answer_failed(success: bool, raw_error: i32) -> bool {
    !success || raw_error != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switch_is_off_unless_it_says_on() {
        for off in [
            None,
            Some(""),
            Some("  "),
            Some("0"),
            Some("false"),
            Some("No"),
            Some("OFF"),
        ] {
            assert_eq!(enabled_from_value(off), Ok(false), "{off:?}");
        }
        for on in [
            Some("1"),
            Some("true"),
            Some("TRUE"),
            Some(" yes "),
            Some("on"),
        ] {
            assert_eq!(enabled_from_value(on), Ok(true), "{on:?}");
        }
        for typo in ["enable", "2", "tru", "y", "enabled"] {
            let err = enabled_from_value(Some(typo)).unwrap_err();
            assert!(err.contains("MCP_ENABLED"), "{err}");
        }
    }

    #[test]
    fn the_settings_read_the_switch_and_the_limits_from_one_lookup() {
        let none = |_: &str| None;
        let settings = McpSettings::from_lookup(&none).unwrap();
        assert!(!settings.enabled);
        assert_eq!(settings.limits, limits::LimitSettings::default());
        let on = |name: &str| (name == "MCP_ENABLED").then(|| "1".to_string());
        assert!(McpSettings::from_lookup(&on).unwrap().enabled);
        let typo = |name: &str| (name == "MCP_ENABLED").then(|| "maybe".to_string());
        assert!(McpSettings::from_lookup(&typo).is_err());
    }

    /// QA-9: the body deadline is 10 seconds unless `MCP_BODY_TIMEOUT_SECS` says otherwise; a typo, zero
    /// and a value over a minute stop the start.
    #[test]
    fn the_body_deadline_defaults_to_ten_seconds_and_a_typo_stops_the_start() {
        let none = |_: &str| None;
        assert_eq!(
            McpSettings::from_lookup(&none).unwrap().body_timeout_secs,
            10
        );
        let set = |value: &'static str| {
            move |name: &str| (name == "MCP_BODY_TIMEOUT_SECS").then(|| value.to_string())
        };
        assert_eq!(
            McpSettings::from_lookup(&set("3"))
                .unwrap()
                .body_timeout_secs,
            3
        );
        assert_eq!(
            McpSettings::from_lookup(&set("60"))
                .unwrap()
                .body_timeout_secs,
            60
        );
        for bad in ["0", "", "-1", "1.5", "ten", "61"] {
            let err = McpSettings::from_lookup(&set(bad)).expect_err(bad);
            assert!(err.contains("MCP_BODY_TIMEOUT_SECS"), "{err}");
        }
    }

    #[test]
    fn an_answer_succeeds_only_with_success_and_a_zero_raw_error() {
        assert!(!agent_answer_failed(true, 0));
        assert!(agent_answer_failed(false, 0));
        assert!(agent_answer_failed(true, 3));
        // a code of a later contract: the accessor of the generated enum would read it as 0
        assert!(agent_answer_failed(true, 99));
        assert!(agent_answer_failed(false, 99));
        assert!(agent_answer_failed(true, -1));
    }
}
