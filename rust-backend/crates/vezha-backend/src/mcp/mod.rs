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
//! | `endpoint` | `POST /mcp`, the stub of A3 that A5 fills |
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

// The foundation is consumed by A4 and A5; until they land only the tests and the stubs call most of it.
#![allow(dead_code)]

pub(crate) mod admin;
pub(crate) mod audit;
pub(crate) mod authz;
pub(crate) mod capabilities;
pub(crate) mod endpoint;
pub(crate) mod limits;
pub(crate) mod repo;
pub(crate) mod token;

use std::time::Instant;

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
}

impl McpSettings {
    pub(crate) fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        Ok(Self {
            enabled: enabled_from_value(lookup(ENV_MCP_ENABLED).as_deref())?,
            limits: limits::LimitSettings::from_lookup(lookup)?,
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
}

impl McpRuntime {
    pub(crate) fn new(settings: McpSettings) -> Self {
        Self {
            enabled: settings.enabled,
            negative: limits::NegativeLimiter::new(settings.limits, Instant::now()),
            tokens: limits::TokenLimiter::new(settings.limits),
            denials: audit::DenialCoalescer::default(),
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
