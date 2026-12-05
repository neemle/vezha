//! The operator's side of a declarative collector (VEZHA-208 S2): the `[collectors.<id>]` table of
//! `agent.toml` (or of a file of `conf.d/`), which turns a definition into a collector that runs.
//!
//! ```toml
//! [collectors.web1]                 # <id>: the instance id, [a-z][a-z0-9_]{0,47}
//! definition = "prometheus"         # the id of a definition (default: the instance id)
//! enabled = true                    # DEFAULT FALSE: nothing runs unless the operator says so
//! target = "http://127.0.0.1:9113/metrics"
//! interval_secs = 15                # optional overrides of the definition's numbers
//! timeout_secs = 4
//! series_budget = 500
//! max_response_bytes = 1048576      # 1 KiB..=32 MiB, default 1 MiB
//! insecure_skip_verify = false      # https: accept any certificate (a self-signed exporter)
//! auth = { kind = "bearer", token_file = "/etc/vezha/secrets/web1.token" }
//! max_packets_per_sec = 20000       # statsd: the datagrams parsed a second, the rest dropped and counted (S4a)
//! ```
//!
//! (S4a) `target` is a URL for `openmetrics`, `http_json` and `http_text`, and `host:port` for `tcp_text`; `auth`
//! of a `tcp_text` collector is `{ kind = "password", password_file = ".." }` or `{ kind = "basic", username =
//! "..", password_file = ".." }` (a Redis ACL user), only when its definition has a `login`, and the password
//! goes to this machine only. Every credential file must be private (mode 0600 or tighter, owned by root or the
//! agent's user) or the collector does not run (S2 QA F-9).
//!
//! This is the ONLY place a target comes from: a scrape or JSON URL (`target`), the addresses of a
//! probe (`targets`), the UDP address of a statsd listener (`listen`), a log or `/proc` file (`file`)
//! and credentials (`auth`, always the PATH of a file that holds the secret, never the secret). A
//! definition has no such field, the cloud has no command that sets one, and the stream does not name
//! this module (`scripts/ci/check-agent-ports.sh` keeps both true).
//!
//! Which keys a table may have depends on the definition's source kind; a key that does not apply is
//! an error (`target` on a statsd collector is a mistake, not a hint). A table that is not valid is
//! rejected and logged with the key and the class of the problem, never a value; the rest of the
//! configuration and the agent go on.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use super::definition::{
    Definition, SourceDef, MAX_INTERVAL_SECS, MAX_SERIES_BUDGET, MAX_TIMEOUT_SECS,
};
use super::snmp::SnmpBinding;
use super::sources::log_parse::{HandleBudget, MAX_OPEN_HANDLES};

pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MIN_MAX_RESPONSE_BYTES: usize = 1024;
pub const MAX_MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_PROBE_TARGETS: usize = 32;
pub const DEFAULT_MAX_STATSD_SERIES: usize = 1000;
pub const MAX_MAX_STATSD_SERIES: usize = 10_000;
/// The datagrams a statsd listener parses in a second unless the operator says otherwise (S4a F-10).
pub const DEFAULT_MAX_PACKETS_PER_SEC: u32 = 20_000;
pub const MAX_MAX_PACKETS_PER_SEC: u32 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub definition: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub targets: Vec<ProbeTarget>,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub interval_secs: Option<u64>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub series_budget: Option<usize>,
    #[serde(default)]
    pub auth: Option<AuthSpec>,
    #[serde(default)]
    pub insecure_skip_verify: bool,
    #[serde(default)]
    pub max_response_bytes: Option<usize>,
    /// `log_parse`: read the file from its beginning at the first run (default: from its end).
    #[serde(default)]
    pub from_start: bool,
    /// `statsd`: the most distinct series the listener keeps.
    #[serde(default)]
    pub max_series: Option<usize>,
    /// `statsd`: the most datagrams the listener parses in one second (S4a F-10); the rest are dropped
    /// and counted. Default 20 000.
    #[serde(default)]
    pub max_packets_per_sec: Option<u32>,
    /// `snmp` (S4b): the community file and the minimum interval per target; `target` is the device's IP
    /// address (and port).
    #[serde(default)]
    pub snmp: Option<SnmpBinding>,
}

/// Credentials by reference: the path of a file that holds the secret (read at every run, so a
/// rotated secret is picked up; at most 4 KiB; its content is never logged, never put in an error).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthSpec {
    Bearer {
        token_file: String,
    },
    /// (S4a) a password for a line protocol that logs in with one (`tcp_text` with `login = "redis_auth"`),
    /// read from a file like every credential; with `basic` the user name goes with it (a Redis ACL user).
    Password {
        password_file: String,
    },
    Basic {
        username: String,
        password_file: String,
    },
}

/// One target of a probe collector.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeTarget {
    /// The value of the `target` label of its points (so the address, which may be sensitive or high
    /// cardinality, is not).
    pub name: String,
    /// `tcp`: `host:port`; `http` and `tls`: a URL; `dns`: a host name.
    pub address: String,
    /// `http`: the status codes that count as up, as `"200"` or `"200-299"` (default `["200-299"]`).
    #[serde(default)]
    pub expect_status: Vec<String>,
    /// `http`: a regular expression the body must match to count as up.
    #[serde(default)]
    pub expect_body: Option<String>,
    /// `dns`: an address the answer must contain to count as up.
    #[serde(default)]
    pub expect_address: Option<String>,
}

/// A definition, a binding, and the numbers they settle on: what a collector is built from.
#[derive(Debug, Clone)]
pub struct Plan {
    pub instance: String,
    pub definition: Arc<Definition>,
    pub binding: Binding,
    pub interval: Duration,
    pub timeout: Duration,
    pub series_budget: usize,
    /// The books of the file handles the log collectors of one load hold together (S4c-3): the loader
    /// gives the plans of one load the same budget; a plan made alone has one of its own.
    pub handles: Arc<HandleBudget>,
}

impl Plan {
    /// Check `binding` against `definition` and settle the numbers.
    pub fn new(
        instance: &str,
        definition: Arc<Definition>,
        binding: Binding,
    ) -> Result<Plan, String> {
        let interval_secs = binding
            .interval_secs
            .unwrap_or_else(|| definition.interval_secs());
        if !(1..=MAX_INTERVAL_SECS).contains(&interval_secs) {
            return Err("interval_secs must be 1..=86400".into());
        }
        let timeout_secs = match binding.timeout_secs {
            Some(t) => t,
            // the definition's timeout, never longer than a shortened interval
            None => definition.timeout_secs().min(interval_secs),
        };
        if !(1..=MAX_TIMEOUT_SECS).contains(&timeout_secs) {
            return Err("timeout_secs must be 1..=60".into());
        }
        if timeout_secs > interval_secs {
            return Err("timeout_secs is longer than interval_secs".into());
        }
        let series_budget = binding
            .series_budget
            .unwrap_or_else(|| definition.series_budget());
        if !(1..=MAX_SERIES_BUDGET).contains(&series_budget) {
            return Err("series_budget must be 1..=5000".into());
        }
        if let Some(n) = binding.max_response_bytes {
            if !(MIN_MAX_RESPONSE_BYTES..=MAX_MAX_RESPONSE_BYTES).contains(&n) {
                return Err("max_response_bytes must be 1024..=33554432".into());
            }
        }
        if let Some(n) = binding.max_series {
            if !(1..=MAX_MAX_STATSD_SERIES).contains(&n) {
                return Err("max_series must be 1..=10000".into());
            }
        }
        if let Some(n) = binding.max_packets_per_sec {
            if !(1..=MAX_MAX_PACKETS_PER_SEC).contains(&n) {
                return Err("max_packets_per_sec must be 1..=1000000".into());
            }
        }
        check_applicable_keys(&definition.source, &binding)?;
        Ok(Plan {
            instance: instance.to_string(),
            definition,
            binding,
            interval: Duration::from_secs(interval_secs),
            timeout: Duration::from_secs(timeout_secs),
            series_budget,
            handles: HandleBudget::new(MAX_OPEN_HANDLES),
        })
    }
}

/// A key that does not apply to the source kind is a mistake.
fn check_applicable_keys(source: &SourceDef, b: &Binding) -> Result<(), String> {
    let kind = match source {
        SourceDef::Openmetrics { .. } | SourceDef::HttpJson { .. } | SourceDef::HttpText { .. } => {
            "scrape"
        }
        SourceDef::Statsd {} => "statsd",
        SourceDef::LogParse {} => "log_parse",
        SourceDef::FileParse { .. } => "file_parse",
        SourceDef::Probe { .. } => "probe",
        SourceDef::TcpText { .. } => "tcp_text",
        SourceDef::Snmp { .. } => "snmp",
    };
    let mut misplaced = Vec::new();
    // a bare password is for a line protocol that has a login, and a line protocol that has one takes
    // nothing else (S4a: a bearer token is an HTTP thing)
    match (&b.auth, source) {
        (Some(AuthSpec::Password { .. }), SourceDef::TcpText { login: Some(_), .. }) => {}
        (Some(AuthSpec::Basic { .. }), SourceDef::TcpText { login: Some(_), .. }) => {}
        (Some(_), SourceDef::TcpText { .. }) => {
            return Err(
                "auth of a tcp_text collector is a password (or basic, with a user name), and only when its definition has a login"
                    .into(),
            )
        }
        (Some(AuthSpec::Password { .. }), _) => {
            return Err("a password is for a tcp_text collector with a login".into())
        }
        _ => {}
    }
    if b.target.is_some() && !matches!(kind, "scrape" | "tcp_text" | "snmp") {
        misplaced.push("target");
    }
    if b.snmp.is_some() && kind != "snmp" {
        misplaced.push("snmp");
    }
    if b.max_packets_per_sec.is_some() && kind != "statsd" {
        misplaced.push("max_packets_per_sec");
    }
    if !b.targets.is_empty() && kind != "probe" {
        misplaced.push("targets");
    }
    if b.listen.is_some() && kind != "statsd" {
        misplaced.push("listen");
    }
    if b.file.is_some() && !matches!(kind, "log_parse" | "file_parse") {
        misplaced.push("file");
    }
    if b.auth.is_some() && !matches!(kind, "scrape" | "tcp_text") {
        misplaced.push("auth");
    }
    if b.from_start && kind != "log_parse" {
        misplaced.push("from_start");
    }
    if b.max_series.is_some() && kind != "statsd" {
        misplaced.push("max_series");
    }
    if (b.max_response_bytes.is_some() || b.insecure_skip_verify)
        && !matches!(kind, "scrape" | "probe")
        // (a tcp_text answer is capped like a page; it has no TLS to skip the verification of)
        && !(kind == "tcp_text" && !b.insecure_skip_verify)
    {
        misplaced.push("max_response_bytes / insecure_skip_verify");
    }
    if misplaced.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} does not apply to a {} definition",
            misplaced.join(", "),
            source.kind_name()
        ))
    }
}
