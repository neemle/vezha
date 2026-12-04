//! The descriptors of the catalog (VEZHA-208 S3): for every definition, as DATA, what the frontend's
//! metric catalog (S13a: key or pattern, label, unit, kind, group, description) and the backend's default
//! dashboards and alerts need. The source is the definition itself (one place, no second table to drift);
//! this module only reshapes it, in the way `adapters/collectors/descriptors.rs` (`HOST_METRICS`) does it
//! for the host keys. [`export_json`] is the machine-readable form.
//!
//! * a metric: its key `app.<id>.<name>`, unit, kind (`gauge`, `counter`, `rate`), the label names of its
//!   series (always `instance`, plus the allow-list, plus `target` for a probe), a description;
//! * the default chart hints and the default ALERT hints of the definition, as the data they are (op,
//!   threshold, for_secs, severity): they create nothing, a later slice offers them to the operator;
//! * the discovery hints (ports, process names, images): what `discovery` looks for.
//!
//! No runtime code reads the table until the catalog feed of S13a exists (a probe prints it, the tests
//! read it), hence the `allow(dead_code)` on its items, as S1b did for its table.

#![allow(dead_code)] // fed to the metric catalog by S13a; until then the tests and the JSON export read it

use serde::Serialize;

use crate::adapters::declarative::definition::{
    AlertHint, ChartHint, Definition, DiscoveryHints, LabelSpec, Login, MetricDef, MetricKind,
    SourceDef,
};
use crate::adapters::declarative::naming::{metric_key, INSTANCE_LABEL};

/// The version of the exported shape.
pub const DESCRIPTOR_FORMAT: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MetricDescriptor {
    pub key: String,
    pub name: String,
    pub unit: String,
    /// `gauge`, `counter` or `rate`.
    pub kind: &'static str,
    /// The label names of a series of the key, sorted.
    pub labels: Vec<String>,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CatalogEntry {
    pub id: String,
    pub name: String,
    pub category: String,
    pub platforms: Vec<String>,
    /// The source kind: `openmetrics`, `http_json`, `statsd`, `log_parse`, `file_parse`, `probe`, and
    /// (S4a) `http_text`, `tcp_text`.
    pub source: &'static str,
    pub interval_secs: u64,
    pub series_budget: usize,
    /// Where the definition came from: `builtin`, `pack` or `local`.
    pub origin: &'static str,
    pub metrics: Vec<MetricDescriptor>,
    pub charts: Vec<ChartHint>,
    pub alerts: Vec<AlertHint>,
    pub discovery: Option<DiscoveryHints>,
    /// (S4a, `tcp_text` only) the fixed command the definition writes to its socket, shown so that what is
    /// sent is visible to the operator and to the catalog; absent for every other kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// (S4a, `tcp_text` only) the protocol login the operator's `auth` table is used for (`redis_auth`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct Export<'a> {
    descriptor_format: u32,
    definitions: &'a [CatalogEntry],
}

fn kind_name(kind: MetricKind) -> &'static str {
    match kind {
        MetricKind::Gauge => "gauge",
        MetricKind::Counter => "counter",
        MetricKind::Rate => "rate",
    }
}

fn labels_of(def: &Definition, metric: &MetricDef) -> Vec<String> {
    let mut labels: Vec<String> = vec![INSTANCE_LABEL.to_string()];
    match &metric.labels {
        LabelSpec::List(list) => labels.extend(list.iter().cloned()),
        LabelSpec::Map(map) => labels.extend(map.keys().cloned()),
    }
    if matches!(def.source, SourceDef::Probe { .. }) {
        labels.push("target".to_string());
    }
    labels.extend(crate::adapters::declarative::snmp::expr::label_names(
        def, metric,
    ));
    labels.sort();
    labels.dedup();
    labels
}

/// The descriptor of one definition.
pub fn entry_of(def: &Definition, origin: &'static str) -> CatalogEntry {
    CatalogEntry {
        id: def.id.clone(),
        name: def.name.clone(),
        category: def.category.clone(),
        platforms: def
            .platforms
            .clone()
            .unwrap_or_else(|| vec!["linux".into(), "macos".into(), "windows".into()]),
        source: def.source.kind_name(),
        interval_secs: def.interval_secs(),
        series_budget: def.series_budget(),
        origin,
        metrics: def
            .metrics
            .iter()
            .map(|(name, m)| MetricDescriptor {
                key: metric_key(&def.id, name),
                name: name.clone(),
                unit: m.unit.clone(),
                kind: kind_name(m.kind),
                labels: labels_of(def, m),
                description: m.description.clone(),
            })
            .collect(),
        charts: def.hints.charts.clone(),
        alerts: def.hints.alerts.clone(),
        discovery: def.discovery.clone(),
        command: match &def.source {
            SourceDef::TcpText { command, .. } => Some(command.clone()),
            _ => None,
        },
        login: match &def.source {
            SourceDef::TcpText {
                login: Some(Login::RedisAuth),
                ..
            } => Some("redis_auth"),
            _ => None,
        },
    }
}

/// The descriptors of the built-in catalog, by id.
pub fn builtin_entries() -> Vec<CatalogEntry> {
    let (defs, _) = super::definitions();
    let mut entries: Vec<CatalogEntry> = defs.iter().map(|d| entry_of(d, "builtin")).collect();
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
}

/// The machine-readable catalog: `{"descriptor_format": 1, "definitions": [..]}`.
pub fn export_json(entries: &[CatalogEntry]) -> String {
    serde_json::to_string_pretty(&Export {
        descriptor_format: DESCRIPTOR_FORMAT,
        definitions: entries,
    })
    .unwrap_or_default()
}
