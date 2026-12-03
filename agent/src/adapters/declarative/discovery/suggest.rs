//! Matching what runs on this host with what the catalog can collect (VEZHA-208 S3): the SUGGESTIONS.
//!
//! A suggestion is `{definition id, target hint, confidence}` and nothing more: it is a hint for a human.
//! It is never trusted: discovered targets are NEVER used for a secret (no credential path is ever
//! suggested, let alone read), and a suggestion NEVER enables a collector (`trust_discovered_targets` is
//! false by construction: the loader reads no suggestion, and this module cannot name the registry).
//!
//! THE EVIDENCE of a definition's `[discovery]` table, and the weights (percent):
//!
//! | signal | meaning | weight |
//! |---|---|---|
//! | `exporter_port` | a socket listens on the port the exporter this definition reads conventionally uses | 80 |
//! | `port` | a socket listens on a port the service conventionally uses | 30 |
//! | `process` | a listening socket belongs to a process of the service's name | 50 |
//! | `image` | a running container's image is the service's | 50 |
//!
//! Signals combine as independent evidence: `1 - prod(1 - w)`, at most 95 (so port + process is 65, port +
//! process + image 83, an exporter plus a port and a process 93, all four 96, cut to 95). The suggestions under 30 are dropped, at most
//! 64 are kept, strongest first.
//!
//! THE TARGET HINT is `http://<address>:<port><default path>`: the address is the one the socket is bound
//! to (a wildcard is read as loopback), the port is the exporter's when an exporter listens, the exporter's
//! conventional one (`needs_exporter = true`) when only the service is there, the service's own when the
//! definition has no exporter port, and absent when none can be told (a PHP-FPM pool is reached through a
//! web server whose address only the operator knows).

use std::collections::BTreeMap;
use std::net::IpAddr;

use super::docker::ContainerHint;
use super::procfs::Listener;
use crate::adapters::declarative::definition::Definition;

pub const MAX_SUGGESTIONS: usize = 64;
pub const MIN_CONFIDENCE: u8 = 30;
pub const MAX_CONFIDENCE: u8 = 95;

const W_EXPORTER_PORT: f64 = 0.80;
const W_PORT: f64 = 0.30;
const W_PROCESS: f64 = 0.50;
const W_IMAGE: f64 = 0.50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    pub definition: String,
    pub target: Option<String>,
    pub confidence: u8,
    /// Which signals fired, from `exporter_port`, `port`, `process`, `image`, in that order.
    pub evidence: Vec<&'static str>,
    /// The target hint is the exporter's conventional address, and nothing listens there yet.
    pub needs_exporter: bool,
}

fn host_of(addr: IpAddr) -> String {
    match addr {
        IpAddr::V4(a) if a.is_unspecified() => "127.0.0.1".to_string(),
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) if a.is_unspecified() => "[::1]".to_string(),
        IpAddr::V6(a) => format!("[{a}]"),
    }
}

fn url(addr: IpAddr, port: u16, path: &str) -> String {
    format!("http://{}:{port}{path}", host_of(addr))
}

/// The kernel cuts a process name to 15 characters: compare on that.
fn comm_matches(comm: &str, wanted: &str) -> bool {
    let cut = |s: &str| s.to_ascii_lowercase().chars().take(15).collect::<String>();
    cut(comm) == cut(wanted)
}

/// The suggestions for `definitions` (only those with a `[discovery]` table are looked at).
pub fn suggest(
    definitions: &[Definition],
    listeners: &[Listener],
    containers: &[ContainerHint],
) -> Vec<Suggestion> {
    let loopback = IpAddr::from([127, 0, 0, 1]);
    // one suggestion per (definition, target hint); the strongest wins
    let mut best: BTreeMap<(String, Option<String>), Suggestion> = BTreeMap::new();
    for def in definitions {
        let Some(hints) = &def.discovery else {
            continue;
        };
        let path = def.default_path().unwrap_or("");
        let exporter_listener = listeners
            .iter()
            .find(|l| hints.exporter_ports.contains(&l.port));
        let service_port = listeners.iter().find(|l| hints.ports.contains(&l.port));
        let service_process = listeners.iter().any(|l| {
            l.process
                .as_deref()
                .is_some_and(|c| hints.processes.iter().any(|p| comm_matches(c, p)))
        });
        let service_image = containers.iter().any(|c| hints.images.contains(&c.image));

        let mut evidence: Vec<&'static str> = Vec::new();
        let mut weights: Vec<f64> = Vec::new();
        let mut signal = |name: &'static str, on: bool, w: f64| {
            if on {
                evidence.push(name);
                weights.push(w);
            }
        };
        signal(
            "exporter_port",
            exporter_listener.is_some(),
            W_EXPORTER_PORT,
        );
        signal("port", service_port.is_some(), W_PORT);
        signal("process", service_process, W_PROCESS);
        signal("image", service_image, W_IMAGE);
        if evidence.is_empty() {
            continue;
        }
        let confidence = ((1.0 - weights.iter().map(|w| 1.0 - w).product::<f64>()) * 100.0)
            .round()
            .min(f64::from(MAX_CONFIDENCE)) as u8;
        if confidence < MIN_CONFIDENCE {
            continue;
        }
        let service_there = service_port.is_some() || service_process || service_image;
        let (target, needs_exporter) = if let Some(l) = exporter_listener {
            (Some(url(l.addr, l.port, path)), false)
        } else if let Some(port) = hints.exporter_ports.first() {
            (Some(url(loopback, *port, path)), service_there)
        } else if let Some(l) = service_port {
            (Some(url(l.addr, l.port, path)), false)
        } else {
            (None, false)
        };
        let suggestion = Suggestion {
            definition: def.id.clone(),
            target: target.clone(),
            confidence,
            evidence,
            needs_exporter,
        };
        best.entry((def.id.clone(), target))
            .and_modify(|e| {
                if suggestion.confidence > e.confidence {
                    *e = suggestion.clone();
                }
            })
            .or_insert(suggestion);
    }
    let mut out: Vec<Suggestion> = best.into_values().collect();
    out.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| a.definition.cmp(&b.definition))
            .then_with(|| a.target.cmp(&b.target))
    });
    out.truncate(MAX_SUGGESTIONS);
    out
}

/// A TOML basic string for `s`, with the quote, the backslash and every control character escaped (VEZHA-208
/// S3 QA F-4: a definition's `default_path` may hold `"` or `\`, which made the file invalid TOML).
fn quoted(s: &str) -> String {
    // always ONE line (the library's own writer may choose a multi-line string for a value with a newline)
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `s` for a comment line: no control character can end the line.
fn comment_safe(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// The text of `suggestions.toml` for the operator: valid TOML, deterministic (no time in it, so an
/// unchanged host rewrites nothing), and NOT configuration: the agent never reads it.
pub fn render(suggestions: &[Suggestion]) -> String {
    let mut out = String::from(
        "# Suggestions of the agent's local discovery (VEZHA-208 S3), written by the agent.\n\
         #\n\
         # THE AGENT DOES NOT READ THIS FILE AS CONFIGURATION: nothing here is enabled, and no target here is\n\
         # trusted. Each suggestion is a service this host seems to run that the agent's catalog can collect.\n\
         # To use one, copy its commented table into <config dir>/conf.d/<name>.toml, check the target, remove\n\
         # the comment marks and set `enabled = true`, then restart the agent. A service that needs a password\n\
         # is read through its exporter, which holds the password; give the agent only a PATH of a file for a\n\
         # token (`auth`), never the token itself.\n",
    );
    for s in suggestions {
        out.push_str("\n[[suggestion]]\n");
        out.push_str(&format!("definition = {}\n", quoted(&s.definition)));
        out.push_str(&format!("confidence = {}\n", s.confidence));
        match &s.target {
            Some(t) => out.push_str(&format!("target = {}\n", quoted(t))),
            None => out.push_str(
                "# target: not known: the address of the service's status page is the operator's\n",
            ),
        }
        out.push_str(&format!("needs_exporter = {}\n", s.needs_exporter));
        let ev: Vec<String> = s.evidence.iter().map(|e| format!("\"{e}\"")).collect();
        out.push_str(&format!("evidence = [{}]\n", ev.join(", ")));
        out.push_str(&format!("# [collectors.{}]\n", comment_safe(&s.definition)));
        out.push_str(&format!(
            "# definition = {}\n",
            comment_safe(&quoted(&s.definition))
        ));
        out.push_str("# enabled = false\n");
        if let Some(t) = &s.target {
            out.push_str(&format!("# target = {}\n", comment_safe(&quoted(t))));
        }
    }
    out
}
