//! The source kinds of engine v1 (VEZHA-208 S2): what a declarative collector reads.
//!
//! A [`Source`] is built once from a [`Plan`] (a definition and the operator's binding of it) and run
//! by the collector at every tick of the scheduler; it writes its points into the run's `Emitter`,
//! which holds the budget and the caps, and returns a class of failure or nothing. A source owns its
//! state (the previous counters of a rate, a socket, the offset in a log file) behind its own lock.
//!
//! * [`scrape`]: `openmetrics`, a Prometheus / OpenMetrics text scrape;
//! * [`http_json`]: `http_json`, a JSON document read with restricted path expressions;
//! * [`statsd`]: `statsd`, a UDP listener on 127.0.0.1;
//! * [`log_parse`]: `log_parse`, regular expressions over the tail of a file ([`file_identity`] says which
//!   file the tail holds, for the rotation; [`file_shape`] sees a file that was truncated and grew again);
//! * [`file_parse`]: `file_parse`, regular expressions over a `/proc` or `/sys` file;
//! * [`probe`]: `probe`, TCP connect, HTTP GET, DNS and TLS expiry checks of configured targets.
//!
//! * [`http_text`] (S4a): `http_text`, a GET of a plain-text page read with the line, column, CSV and
//!   regular-expression extractors of [`text`] (nginx `stub_status`, Apache `?auto`, HAProxy `;csv`, PHP-FPM);
//! * [`tcp_text`] (S4a): `tcp_text`, a fixed read-only command sent to a TCP port, the text answer read with
//!   the same extractors (Redis `INFO`, memcached `stats`).
//!
//! There is NO source that runs a program or a shell, in this engine or in a pack: the definition format has
//! no such kind (a definition that names `exec`, `command`, `shell`, `script` or any other kind is refused
//! by the strict schema), no file of this directory names a process API (`scripts/ci/check-agent-ports.sh`,
//! rule 3i) and `tcp_text` sends only a verb of a closed read-only list over a socket (see `tcp_text.rs`).

pub mod file_identity;
pub mod file_parse;
pub mod file_shape;
pub mod http_json;
pub mod http_text;
pub mod log_parse;
pub mod probe;
pub mod regex_metric;
pub mod scrape;
pub mod statsd;
pub mod tcp_text;
pub mod text;

use std::time::{Duration, Instant};

use reqwest::Url;

use super::binding::{AuthSpec, Plan, DEFAULT_MAX_RESPONSE_BYTES};
use super::definition::SourceDef;
use super::emit::Emitter;
use super::net::{self, Auth, NetError, Request};

/// Why a run failed: a class from a fixed vocabulary, never text of the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceError(pub &'static str);

impl From<NetError> for SourceError {
    fn from(e: NetError) -> Self {
        SourceError(e.0)
    }
}

pub trait Source: Send + Sync {
    /// One run. Points go into `em`; `started` is the instant of the run (the base of the rates).
    fn run(&self, em: &mut Emitter, started: Instant) -> Result<(), SourceError>;

    /// The collector was switched on: start background work (a listener).
    fn start(&self) {}

    /// The collector was switched off: stop it and drop what it holds.
    fn stop(&self) {}
}

/// The source of a plan.
pub fn build(plan: &Plan) -> Result<Box<dyn Source>, String> {
    Ok(match &plan.definition.source {
        SourceDef::Openmetrics { .. } => Box::new(scrape::ScrapeSource::new(plan)?),
        SourceDef::HttpJson { .. } => Box::new(http_json::JsonSource::new(plan)?),
        SourceDef::Statsd {} => Box::new(statsd::StatsdSource::new(plan)?),
        SourceDef::LogParse {} => Box::new(log_parse::LogSource::new(plan)?),
        SourceDef::FileParse { .. } => Box::new(file_parse::FileSource::new(plan)?),
        SourceDef::Probe { check } => Box::new(probe::ProbeSource::new(plan, *check)?),
        SourceDef::HttpText { .. } => Box::new(http_text::HttpTextSource::new(plan)?),
        SourceDef::TcpText { .. } => Box::new(tcp_text::TcpTextSource::new(plan)?),
        SourceDef::Snmp { .. } => Box::new(super::snmp::source::SnmpSource::new(plan)?),
    })
}

/// A URL target with everything a request to it needs.
pub struct HttpTarget {
    url: Url,
    auth: Option<AuthSpec>,
    timeout: Duration,
    max_bytes: usize,
    insecure: bool,
    /// The collector's own name lookups (S4a F-8): bounded, and at most four outstanding across runs.
    lookups: net::Lookups,
}

impl HttpTarget {
    /// The target of a scrape or JSON collector: `target` of the binding, checked (and given the
    /// definition's default path when it has none).
    pub fn from_plan(plan: &Plan) -> Result<HttpTarget, String> {
        let target =
            plan.binding.target.as_deref().ok_or(
                "a scrape collector needs a target (a URL) in its [collectors.<id>] table",
            )?;
        let url = net::validate_target(
            target,
            plan.definition.default_path(),
            plan.binding.auth.is_some(),
        )?;
        if let Some(auth) = &plan.binding.auth {
            check_secret_paths(auth)?;
        }
        Ok(HttpTarget {
            url,
            auth: plan.binding.auth.clone(),
            timeout: plan.timeout,
            max_bytes: plan
                .binding
                .max_response_bytes
                .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES),
            insecure: plan.binding.insecure_skip_verify,
            lookups: net::Lookups::system(),
        })
    }

    /// The lookups of this target, replaced (a test gives it a resolver that hangs).
    #[cfg(test)]
    pub fn with_lookups(mut self, lookups: net::Lookups) -> Self {
        self.lookups = lookups;
        self
    }

    /// GET the target: the body of a 2xx answer; the class `status` for any other status.
    pub fn fetch(&self, accept: &'static str) -> Result<Vec<u8>, SourceError> {
        let auth = self.auth.as_ref().map(load_auth).transpose()?;
        let response = net::get_with(
            &Request {
                url: &self.url,
                auth: auth.as_ref(),
                timeout: self.timeout,
                max_bytes: self.max_bytes,
                insecure: self.insecure,
                want_cert: false,
                read_body: true,
                accept,
            },
            &self.lookups,
        )?;
        if !(200..300).contains(&response.status) {
            return Err(SourceError("status"));
        }
        Ok(response.body)
    }
}

/// The secret files must be named by absolute paths (a relative one depends on where the agent was
/// started).
pub fn check_secret_paths(auth: &AuthSpec) -> Result<(), String> {
    let paths: Vec<&str> = match auth {
        AuthSpec::Bearer { token_file } => vec![token_file],
        AuthSpec::Password { password_file } => vec![password_file],
        AuthSpec::Basic {
            username,
            password_file,
        } => {
            if username.is_empty() || username.len() > 256 || username.chars().any(char::is_control)
            {
                return Err(
                    "auth.username must be 1 to 256 characters without control characters".into(),
                );
            }
            vec![password_file]
        }
    };
    for p in paths {
        if !std::path::Path::new(p).is_absolute() {
            return Err("an auth file must be an absolute path".into());
        }
    }
    Ok(())
}

/// Read the secrets of `spec` from their files (at every run: a rotated secret is picked up).
pub fn load_auth(spec: &AuthSpec) -> Result<Auth, NetError> {
    match spec {
        AuthSpec::Bearer { token_file } => Ok(Auth::Bearer(net::read_secret(token_file)?)),
        // a bare password is for a line protocol (tcp_text); an HTTP source has no use for one, and the
        // binding check refuses it before a run gets here
        AuthSpec::Password { .. } => Err(NetError("auth")),
        AuthSpec::Basic {
            username,
            password_file,
        } => Ok(Auth::Basic(
            username.clone(),
            net::read_secret(password_file)?,
        )),
    }
}
