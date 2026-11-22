//! The host of the incident link in an alert message (VEZHA-116).
//!
//! Every alert, group alert and resolved notice ends with `View incident: <link>`. The link used
//! to be built from the literal `https://app.vezha.io` in three places of the evaluator; it is now
//! built by [`incident_url`] from ONE value, `INCIDENT_LINK_BASE_URL` (`VEZHA_INCIDENT_LINK_BASE_URL`
//! in `stack.env`), whose default is that same literal, so an existing deployment's messages are
//! byte for byte what they were.
//!
//! The value is read ONCE, when the alert evaluator process starts ([`configure`], called by
//! `run_aux_mode`), with the parser of `PUBLIC_BASE_URL` (`parse_public_base_url`: `http(s)://host[:port]`,
//! no user info, no path, query or fragment, one trailing slash tolerated and removed). A value that
//! does not parse stops the start with a line that names the variable, like every other
//! configuration error of the backend; an unset or blank value is the default. `AppConfig` is the
//! configuration of the business API (it needs the OIDC settings and the HTTP API's state), which
//! the evaluator process does not have, so the value is read through the same lookup function and
//! the same parser, not through a second implementation of either.

use std::sync::OnceLock;

use uuid::Uuid;

/// The host the links have always had (byte for byte what the evaluator wrote before VEZHA-116).
pub(crate) const DEFAULT_INCIDENT_LINK_BASE: &str = "https://app.vezha.io";

/// The environment variable (the name in `stack.env` is `VEZHA_INCIDENT_LINK_BASE_URL`).
pub(crate) const INCIDENT_LINK_BASE_KEY: &str = "INCIDENT_LINK_BASE_URL";

static BASE: OnceLock<String> = OnceLock::new();

#[cfg(test)]
tokio::task_local! {
    /// TEST BUILDS ONLY: the base for the task a test runs in (the process-wide value can be set
    /// once and the tests share a process).
    pub(crate) static TEST_BASE: String;
}

/// The base as the configuration says, or the default when it says nothing.
pub(crate) fn base_from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    match crate::first_present(lookup, &[INCIDENT_LINK_BASE_KEY]) {
        Some(raw) => crate::parse_public_base_url(&raw).map_err(|why| {
            // a value with user info (`https://user:password@host`) must not reach a log
            let shown = if raw.contains('@') {
                "<not shown: it contains an '@'>".to_string()
            } else {
                format!("{raw:?}")
            };
            format!("invalid {INCIDENT_LINK_BASE_KEY} {shown}: {why}")
        }),
        None => Ok(DEFAULT_INCIDENT_LINK_BASE.to_string()),
    }
}

/// Reads the configuration and keeps it for the life of the process. Called once at the start of
/// the alert evaluator; a second call keeps the first value.
pub(crate) fn configure(lookup: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    let base = base_from_lookup(lookup)?;
    Ok(BASE.get_or_init(|| base).clone())
}

/// The base in force: the one [`configure`] kept, else the default.
pub(crate) fn current_base() -> String {
    #[cfg(test)]
    if let Ok(base) = TEST_BASE.try_with(Clone::clone) {
        return base;
    }
    BASE.get()
        .cloned()
        .unwrap_or_else(|| DEFAULT_INCIDENT_LINK_BASE.to_string())
}

/// The link to an incident, as it has always been written: `<base>/clusters/<cluster>/incidents/<incident>`.
pub(crate) fn incident_url(cluster_id: Uuid, incident_id: Uuid) -> String {
    incident_url_on(&current_base(), cluster_id, incident_id)
}

/// [`incident_url`] on an explicit base (a trailing slash on `base` does not double).
pub(crate) fn incident_url_on(base: &str, cluster_id: Uuid, incident_id: Uuid) -> String {
    format!(
        "{}/clusters/{}/incidents/{}",
        base.trim_end_matches('/'),
        cluster_id,
        incident_id
    )
}
