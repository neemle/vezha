//! MCP access to managed servers (VEZHA-25), wave A: read-only file access. Slice A3 is the BACKEND
//! FOUNDATION: the tables (`bootstrap/schema.rs`), the token, the per-call authorisation, the audit, the
//! limits, the bound on `Hello.capabilities`, and the routes as stubs. The administration (A4) and the
//! protocol with its tools (A5) are separate slices that fill the stubs of `admin` and `endpoint` and
//! use what is here; the frontend is A6.
//!
//! The module map (decision Q13: `repo` is the only file with SQL):
//!
//! | file | what |
//! |---|---|
//! | `repo` | every statement on the MCP tables, the audit insert, the capabilities store |
//! | `token` | the `vzm_` token: generation, SHA-256, name and lifetime rules, the header-only reader |
//! | `authz` | the per-call decision (`Denial`, `decide`, `authorize`, `authorize_call`) |
//! | `audit` | the metadata-only, fail-closed audit row; the coalescer of denied calls |
//! | `limits` | the per-token and the global negative limiter |
//! | `capabilities` | the bound on `Hello.capabilities` (N2) |
//! | `admin` | the REST administration of A4 (stubs in A3) |
//! | `endpoint` | the handler of `POST /mcp`: the switch, then `protocol` (A5) |
//! | `protocol` | the MCP protocol: dual-era JSON-RPC (revision 2026-07-28 and the legacy ones), the credential, the answers (A5) |
//! | `tools` | the tool registry, the argument rules, the per-server gate, the lifecycle of a performed call (A5) |
//! | `tools/fs` | `list_servers`, `list_directory`, `stat_path`, `read_file`, the reader of the agent's answers, the untrusted envelope (A5) |
//!
//! Four layers must all say yes at every call, and each is read live (nothing is cached): the platform
//! (`MCP_ENABLED`), the server (`server_mcp_settings.mode`), the token (`mcp_token_grants`) and the
//! host (the agent's own `agent.toml`, enforced on the agent whatever the cloud says).
//!
//! `/mcp` is a separate surface from the REST API: its credential is the `vzm_` token in the
//! `Authorization` header only (never the cookie), it is outside `/api`, so `auth_first` and the BR-026
//! abuse limits do not apply and the endpoint carries its own (`limits`).

// TL-A3-13 asked for this allowance to go once the consumers land. A5's consumers have landed and the A5 code
// itself carries no dead item (measured with the allowance removed: every remaining warning is an item of the
// ADMINISTRATION, A4, which is written in parallel: token generation and its constants, `NewToken`,
// `insert_token`, `insert_grant`, `revoke_token`, `revoke_all_tokens`, `list_tokens`, `set_server_mode`,
// `is_explicit_owner`, `explicit_owner_may_grant`, `Level::as_str`, and the A3 helper `audit::audited`, which
// the two-step row of A5 replaced). The allowance is removed by the merge that brings A4, when those have
// their callers; removing it here would add a dozen findings to the clippy baseline that A4 then clears.
#![allow(dead_code)]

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
}

/// The defaults of the two settings of A5.
pub(crate) const READS_PER_SERVER_DEFAULT: u32 = 4;
pub(crate) const TOOL_TIMEOUT_SECS_DEFAULT: u64 = 25;
const TOOL_TIMEOUT_SECS_MAX: u64 = 28;
pub(crate) const DAILY_CALLS_PER_CLUSTER_DEFAULT: u32 = 20_000;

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
        Ok(Self {
            enabled: enabled_from_value(lookup(ENV_MCP_ENABLED).as_deref())?,
            limits: limits::LimitSettings::from_lookup(lookup)?,
            reads_per_server: u32::try_from(reads)
                .map_err(|_| "MCP_READS_PER_SERVER is too large".to_string())?,
            tool_timeout_secs: timeout,
            daily_calls_per_cluster: u32::try_from(daily)
                .map_err(|_| "MCP_DAILY_CALLS_PER_CLUSTER is too large".to_string())?,
        })
    }
}

/// The state of the module inside `AppState`: the switch and the in-process limiters (one set per
/// process, owned by the state, so a test has its own).
#[derive(Debug)]
pub(crate) struct McpRuntime {
    enabled: bool,
    pub(crate) negative: limits::NegativeLimiter,
    pub(crate) tokens: limits::TokenLimiter,
    pub(crate) denials: audit::DenialCoalescer,
    /// The calls asking one server's agent right now (A5).
    pub(crate) reads: Arc<limits::ServerGate>,
    /// How long a tool call waits for the agent (A5).
    pub(crate) tool_timeout: Duration,
    /// The ceiling of tool calls per cluster per day (A5).
    pub(crate) daily: limits::DailyLimiter,
}

impl McpRuntime {
    pub(crate) fn new(settings: McpSettings) -> Self {
        Self {
            enabled: settings.enabled,
            negative: limits::NegativeLimiter::new(settings.limits, Instant::now()),
            tokens: limits::TokenLimiter::new(settings.limits),
            denials: audit::DenialCoalescer::default(),
            reads: Arc::new(limits::ServerGate::new(settings.reads_per_server)),
            tool_timeout: Duration::from_secs(settings.tool_timeout_secs),
            daily: limits::DailyLimiter::new(settings.daily_calls_per_cluster),
        }
    }

    /// Is MCP switched on for this deployment? Read at every request.
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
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
