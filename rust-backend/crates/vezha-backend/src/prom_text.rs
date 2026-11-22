//! Prometheus text exposition format (0.0.4) escaping, shared by both scrape routes
//! (`/api/prometheus/user/{id}` and `/api/prometheus/server/{id}`), VEZHA-72.
//!
//! What the format says (and what these helpers do):
//!
//! * a label VALUE (inside the double quotes) escapes backslash as `\\`, double quote as `\"` and
//!   line feed as `\n`; every other character (a carriage return, any unicode) is written as is;
//! * `# HELP` text escapes backslash as `\\` and line feed as `\n` (a quote is NOT escaped there);
//! * a label NAME matches `[a-zA-Z_][a-zA-Z0-9_]*` and a metric name `[a-zA-Z_:][a-zA-Z0-9_:]*`;
//!   names cannot be escaped, so a character outside the set becomes `_` and a name that would
//!   start with a digit is prefixed with `_`.
//!
//! The values come from agents (metric keys, label keys and label values are telemetry the host
//! sends), so none of them may be written raw: a newline in a value would end the sample line and
//! let the sender start a new one.

/// `value` for the inside of a quoted label value.
pub(crate) fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// `text` for the rest of a `# HELP name ...` line.
pub(crate) fn escape_help(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// `name` made a valid identifier: characters outside `[a-zA-Z0-9_]` (plus `:` when
/// `allow_colon`) become `_`, and a leading digit (or an empty name) gets a `_` in front.
fn sanitize_identifier(name: &str, allow_colon: bool) -> String {
    let mut out = String::with_capacity(name.len() + 1);
    for c in name.chars() {
        let ok = c.is_ascii_alphanumeric() || c == '_' || (allow_colon && c == ':');
        out.push(if ok { c } else { '_' });
    }
    match out.chars().next() {
        None => out.push('_'),
        Some(first) if first.is_ascii_digit() => out.insert(0, '_'),
        Some(_) => {}
    }
    out
}

/// A label name: `[a-zA-Z_][a-zA-Z0-9_]*`.
pub(crate) fn sanitize_label_name(name: &str) -> String {
    sanitize_identifier(name, false)
}

/// A metric name: `[a-zA-Z_:][a-zA-Z0-9_:]*`.
pub(crate) fn sanitize_metric_name(name: &str) -> String {
    sanitize_identifier(name, true)
}

/// The exposed name of the agent metric `metric_key` (`cpu.total` -> `vezha_cpu_total`).
pub(crate) fn exposed_metric_name(metric_key: &str) -> String {
    sanitize_metric_name(&format!("vezha_{metric_key}"))
}

/// One `name="value"` label pair, the name sanitised and the value escaped.
pub(crate) fn label_pair(name: &str, value: &str) -> String {
    format!(
        "{}=\"{}\"",
        sanitize_label_name(name),
        escape_label_value(value)
    )
}

/// The label names both routes write themselves on every sample; an agent label of one of these
/// names is left out by [`agent_label_pairs`].
pub(crate) const ROUTE_LABELS: [&str; 3] = ["server_id", "server", "cluster"];

/// The label pairs for the labels an agent sent (`labels`, already in the order they are to be
/// written). A sample may not carry one label name twice (a Prometheus scrape fails as a whole on
/// such a line, so one agent label would hide every other metric of the scrape) and names that
/// start with `__` are reserved for Prometheus itself (`__name__` would repeat the metric name).
/// So a label is left out when its sanitised name is one of `reserved` (the labels the route
/// writes itself: `server_id`, `server`, `cluster`), is already written (two keys that sanitise
/// equal: the first in the given order wins) or starts with `__`. Every other label is written
/// as [`label_pair`] writes it.
pub(crate) fn agent_label_pairs<K: AsRef<str>, V: AsRef<str>>(
    reserved: &[&str],
    labels: impl IntoIterator<Item = (K, V)>,
) -> Vec<String> {
    let mut taken: Vec<String> = reserved.iter().map(|name| (*name).to_string()).collect();
    let mut pairs = Vec::new();
    for (key, value) in labels {
        let name = sanitize_label_name(key.as_ref());
        if name.starts_with("__") || taken.contains(&name) {
            continue;
        }
        pairs.push(format!("{name}=\"{}\"", escape_label_value(value.as_ref())));
        taken.push(name);
    }
    pairs
}

/// The `# HELP` and `# TYPE` lines (each ending in a line feed) of the gauge `exposed_name`
/// (already sanitised, see [`exposed_metric_name`]) that exposes the agent metric `metric_key`.
pub(crate) fn gauge_header(exposed_name: &str, metric_key: &str) -> String {
    format!(
        "# HELP {exposed_name} Vezha metric: {}\n# TYPE {exposed_name} gauge\n",
        escape_help(metric_key)
    )
}
