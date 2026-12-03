//! The collector definition, version 1 (VEZHA-208 S2): a collector as data.
//!
//! A definition is a TOML document; one file holds one definition. It says WHAT a collector reads and
//! HOW it maps what it reads into Vezha metrics; it never says WHERE: the target of a scrape, the
//! address of a probe, the file of a log and the credentials come only from the operator's local
//! configuration (`binding.rs`), so that a definition, which is a thing that can be shared, shipped in
//! a signed pack (S3) or generated, cannot point the agent at anything. There is no field for a target
//! or a secret here, and every table refuses keys it does not know.
//!
//! ```toml
//! schema = 1                      # the format version; the only one this agent reads
//! id = "prometheus"               # [a-z][a-z0-9_]{0,47}: the key space app.<id>.*
//! name = "Prometheus exporter"
//! category = "application"        # free text, 64 characters, for the catalog
//! platforms = ["linux", "macos", "windows"]   # default: all
//! interval_secs = 10              # 1..=86400, default 10
//! timeout_secs = 5                # 1..=60, default 5 (never above the interval)
//! series_budget = 200             # 1..=5000, default 200: the most points one run emits
//!
//! [source]
//! kind = "openmetrics"            # openmetrics | http_json | statsd | log_parse | file_parse | probe |
//!                                 # http_text | tcp_text (S4a); no other kind exists: `exec`, `command`,
//!                                 # `shell`, `script` and the rest are refused by the strict schema
//! default_path = "/metrics"
//!
//! [metrics.requests_per_s]        # the name: [a-z][a-z0-9_]{0,63}; the key is app.prometheus.requests_per_s
//! unit = "requests/s"
//! kind = "rate"                   # gauge (as read) | counter (cumulative, as read) | rate (per second of a counter)
//! expr = "http_requests_total"    # what to read: the syntax depends on the source kind
//! labels = ["code"]               # an allow-list of labels (a map label -> path for http_json)
//! aggregate = "sum"               # how series that fall together once other labels are dropped combine
//!
//! [[hints.charts]]                # data only: consumed by the dashboards and alerts of later slices
//! [[hints.alerts]]
//! ```
//!
//! Limits: the text is at most 64 KiB, TOML nesting at most 8 levels, 4096 values, a string at most
//! 2048 bytes, 256 metrics, 32 chart hints and 32 alert hints. Reading is strict and total: a document
//! that does not fit is an error with a fixed vocabulary (the line, the class of problem, a key name),
//! never the text of the document, and never a panic.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use super::jsonpath::Path;
use super::naming::{
    is_secret_or_header_name, valid_id, valid_label_name, valid_metric_name, INSTANCE_LABEL,
};
use super::openmetrics::parse_selector;
use super::pattern;
use super::snmp;
use super::sources::{file_parse, probe, statsd, tcp_text, text};
use crate::ports::collector::Platforms;

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_DEFINITION_BYTES: usize = 64 * 1024;
pub const MAX_TOML_DEPTH: usize = 8;
pub const MAX_TOML_VALUES: usize = 4096;
pub const MAX_STRING_BYTES: usize = 2048;
pub const MAX_METRICS: usize = 256;
pub const MAX_HINTS: usize = 32;
pub const MAX_LABELS_PER_METRIC: usize = 16;

pub const DEFAULT_INTERVAL_SECS: u64 = 10;
pub const MAX_INTERVAL_SECS: u64 = 86_400;
pub const DEFAULT_TIMEOUT_SECS: u64 = 5;
pub const MAX_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_SERIES_BUDGET: usize = 200;
/// Under the ingest's cap of 10 000 points a sample: one collector may not take it all.
pub const MAX_SERIES_BUDGET: usize = 5_000;

/// The names the collector's own points take (`up`, `collect_ms`, `dropped_series`): a metric of a
/// definition may not have them.
pub const RESERVED_METRICS: [&str; 3] = ["up", "collect_ms", "dropped_series"];

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub schema: u32,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub platforms: Option<Vec<String>>,
    #[serde(default)]
    pub interval_secs: Option<u64>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub series_budget: Option<usize>,
    pub source: SourceDef,
    #[serde(default)]
    pub metrics: BTreeMap<String, MetricDef>,
    #[serde(default)]
    pub hints: Hints,
    /// (S3) What the local discovery looks for to suggest this definition: data only, no target.
    #[serde(default)]
    pub discovery: Option<DiscoveryHints>,
}

/// How a service that this definition reads is recognised on a host (VEZHA-208 S3): the ports it
/// listens on, the process names and container images it runs as. DATA: a match is only ever a
/// suggestion for the operator (`suggestions.toml`); it never enables a collector and never sets a
/// target or a credential.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryHints {
    /// Ports the service itself listens on by default.
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Ports the exporter this definition reads listens on by default (openmetrics, http_json): a
    /// listener there is a ready target.
    #[serde(default)]
    pub exporter_ports: Vec<u16>,
    /// Process names (`comm`, compared lower-case and cut to the kernel's 15 characters).
    #[serde(default)]
    pub processes: Vec<String>,
    /// Container image repository names (the last path segment, without registry, tag or digest).
    #[serde(default)]
    pub images: Vec<String>,
}

pub const MAX_DISCOVERY_ITEMS: usize = 16;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceDef {
    /// Prometheus / OpenMetrics text scrape of a URL from the local configuration.
    Openmetrics {
        #[serde(default)]
        default_path: Option<String>,
    },
    /// An HTTP GET of a JSON document, read with restricted path expressions.
    HttpJson {
        #[serde(default)]
        default_path: Option<String>,
    },
    /// A UDP listener on 127.0.0.1 for StatsD / DogStatsD lines.
    Statsd {},
    /// Regular expressions over the tail of a log file named in the local configuration.
    LogParse {},
    /// Regular expressions over a `/proc` or `/sys` file (or a file named in the local configuration).
    FileParse {
        #[serde(default)]
        path: Option<String>,
    },
    /// A check of targets named in the local configuration: TCP connect, HTTP GET, DNS, TLS expiry.
    Probe { check: ProbeCheck },
    /// (S4a) An HTTP GET of a plain-text page read with the line, column, CSV and regular-expression
    /// extractors of `sources/text.rs` (nginx `stub_status`, Apache `?auto`, HAProxy `;csv`, PHP-FPM).
    HttpText {
        #[serde(default)]
        default_path: Option<String>,
        /// The separator of `kv` lines: `":"` (default), `"="`, `" "` or a tab.
        #[serde(default)]
        separator: Option<String>,
        /// A prefix that a `kv` line must have and that is cut off (`"STAT "`).
        #[serde(default)]
        line_prefix: Option<String>,
        /// The delimiter of a CSV answer: `","` (default), `";"`, a tab or `"|"`.
        #[serde(default)]
        delimiter: Option<String>,
    },
    /// (S4a) A FIXED read-only command sent to a TCP port of the operator's configuration and the text
    /// answer read with the same extractors (Redis `INFO`, memcached `stats`). NOT a shell and not an
    /// exec: the command is a few verbs of a closed list (`sources/tcp_text.rs`), written to a socket,
    /// and never reaches a program.
    TcpText {
        /// The command line(s): letters, digits, blanks and line ends only, at most 64 bytes, each line one
        /// verb of the closed list (`INFO`, `INFO <section>`, `stats`, `stats <what>`, `version`, `PING`,
        /// `QUIT`); `"INFO\r\nQUIT\r\n"` asks, then ends the session so that the server closes the
        /// connection.
        command: String,
        /// Stop reading at the first line that is exactly this word (`"END"` of memcached); without it
        /// the answer ends when the server closes the connection.
        #[serde(default)]
        until: Option<String>,
        /// The protocol's own login, used when the operator's table has `auth`.
        #[serde(default)]
        login: Option<Login>,
        #[serde(default)]
        separator: Option<String>,
        #[serde(default)]
        line_prefix: Option<String>,
        #[serde(default)]
        delimiter: Option<String>,
    },
    /// (S4b) SNMP v2c, read only (GET, GETNEXT, GETBULK): the shape of what to read (OIDs, tables, units, label
    /// mappings) and the caps; the target and the community are the operator's (`snmp/config.rs`).
    Snmp {
        #[serde(default)]
        max_repetitions: Option<u32>,
        #[serde(default)]
        max_varbinds: Option<u32>,
        #[serde(default)]
        max_rows: Option<u32>,
        #[serde(default)]
        tables: BTreeMap<String, snmp::SnmpTable>,
    },
}

/// How a `tcp_text` protocol logs in (a closed list: the secret itself comes from the operator's table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Login {
    /// `AUTH <password>` or `AUTH <user> <password>` before the commands, answered `+OK`.
    RedisAuth,
}

impl SourceDef {
    pub fn kind_name(&self) -> &'static str {
        match self {
            SourceDef::Openmetrics { .. } => "openmetrics",
            SourceDef::HttpJson { .. } => "http_json",
            SourceDef::Statsd {} => "statsd",
            SourceDef::LogParse {} => "log_parse",
            SourceDef::FileParse { .. } => "file_parse",
            SourceDef::Probe { .. } => "probe",
            SourceDef::HttpText { .. } => "http_text",
            SourceDef::TcpText { .. } => "tcp_text",
            SourceDef::Snmp { .. } => "snmp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeCheck {
    Tcp,
    Http,
    Dns,
    Tls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    /// The value as read.
    #[default]
    Gauge,
    /// A cumulative value as read (it only goes up, until the source restarts).
    Counter,
    /// The per-second rate of a cumulative value, computed by the collector between two runs.
    Rate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Aggregate {
    #[default]
    Sum,
    Max,
    Min,
    Avg,
    Last,
}

/// The labels of a metric: an allow-list of the source's label names, or (`http_json`) a map from the
/// emitted label to a path (`@key` = the wildcard's key).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum LabelSpec {
    List(Vec<String>),
    Map(BTreeMap<String, String>),
}

impl Default for LabelSpec {
    fn default() -> Self {
        LabelSpec::List(Vec::new())
    }
}

impl LabelSpec {
    pub fn is_empty(&self) -> bool {
        match self {
            LabelSpec::List(l) => l.is_empty(),
            LabelSpec::Map(m) => m.is_empty(),
        }
    }

    /// The allow-list of a list spec (empty for a map).
    pub fn names(&self) -> &[String] {
        match self {
            LabelSpec::List(l) => l,
            LabelSpec::Map(_) => &[],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricDef {
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub kind: MetricKind,
    /// What to read: a selector (openmetrics), a path (http_json), a stat name (statsd), a regular
    /// expression (log_parse, file_parse), a result name (probe).
    pub expr: String,
    #[serde(default)]
    pub labels: LabelSpec,
    #[serde(default)]
    pub aggregate: Aggregate,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hints {
    #[serde(default)]
    pub charts: Vec<ChartHint>,
    #[serde(default)]
    pub alerts: Vec<AlertHint>,
}

/// A suggested chart: data only.
#[derive(Debug, Clone, PartialEq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChartHint {
    pub id: String,
    pub title: String,
    pub metrics: Vec<String>,
    #[serde(default)]
    pub unit: String,
    /// `line`, `area` or `stacked`.
    #[serde(default)]
    pub style: String,
}

/// A suggested alert rule: data only. `op` is `gt`, `ge`, `lt` or `le`.
#[derive(Debug, Clone, PartialEq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertHint {
    pub id: String,
    pub metric: String,
    pub op: String,
    pub threshold: f64,
    #[serde(default)]
    pub for_secs: u64,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub summary: String,
}

/// Why a definition was refused: a fixed sentence, a line number, a key name; never the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionError(pub String);

impl std::fmt::Display for DefinitionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(message: impl Into<String>) -> Result<T, DefinitionError> {
    Err(DefinitionError(message.into()))
}

impl Definition {
    /// Read and check one definition.
    pub fn from_toml(text: &str) -> Result<Definition, DefinitionError> {
        if text.len() > MAX_DEFINITION_BYTES {
            return err("the definition is larger than 64 KiB");
        }
        let table: toml::Table = text.parse().map_err(|e: toml::de::Error| {
            DefinitionError(match e.span() {
                Some(span) => format!("a syntax error at line {}", line_of(text, span.start)),
                None => "a syntax error".to_string(),
            })
        })?;
        check_limits(&toml::Value::Table(table.clone()))?;
        let definition: Definition = table
            .try_into()
            .map_err(|e: toml::de::Error| DefinitionError(describe_serde_error(e.message())))?;
        definition.validate()?;
        Ok(definition)
    }

    pub fn interval_secs(&self) -> u64 {
        self.interval_secs.unwrap_or(DEFAULT_INTERVAL_SECS)
    }

    pub fn timeout_secs(&self) -> u64 {
        self.timeout_secs
            .unwrap_or(DEFAULT_TIMEOUT_SECS.min(self.interval_secs()))
    }

    pub fn series_budget(&self) -> usize {
        self.series_budget.unwrap_or(DEFAULT_SERIES_BUDGET)
    }

    /// The platforms the definition names (all when it names none).
    pub fn platform_set(&self) -> Platforms {
        match &self.platforms {
            None => Platforms::ALL,
            Some(list) => list.iter().fold(Platforms::NONE, |set, p| {
                set.union(match p.as_str() {
                    "linux" => Platforms::LINUX,
                    "macos" => Platforms::MACOS,
                    "windows" => Platforms::WINDOWS,
                    _ => Platforms::NONE,
                })
            }),
        }
    }

    /// Everything a definition must satisfy beyond its shape.
    pub fn validate(&self) -> Result<(), DefinitionError> {
        if self.schema != SCHEMA_VERSION {
            return err(format!(
                "schema {} is not supported (this agent reads schema 1)",
                self.schema
            ));
        }
        if !valid_id(&self.id) {
            return err("the id must be [a-z][a-z0-9_]{0,47}");
        }
        if self.name.trim().is_empty() || self.name.chars().count() > 128 {
            return err("the name must be 1 to 128 characters");
        }
        if self.category.chars().count() > 64 {
            return err("the category is longer than 64 characters");
        }
        if let Some(list) = &self.platforms {
            if list.is_empty() {
                return err("platforms is empty (leave it out for every platform)");
            }
            if list
                .iter()
                .any(|p| !matches!(p.as_str(), "linux" | "macos" | "windows"))
            {
                return err("platforms are linux, macos or windows");
            }
        }
        if let Some(i) = self.interval_secs {
            if !(1..=MAX_INTERVAL_SECS).contains(&i) {
                return err("interval_secs must be 1..=86400");
            }
        }
        if let Some(t) = self.timeout_secs {
            if !(1..=MAX_TIMEOUT_SECS).contains(&t) {
                return err("timeout_secs must be 1..=60");
            }
        }
        if self.timeout_secs() > self.interval_secs() {
            return err("timeout_secs is longer than interval_secs");
        }
        if let Some(b) = self.series_budget {
            if !(1..=MAX_SERIES_BUDGET).contains(&b) {
                return err("series_budget must be 1..=5000");
            }
        }
        if self.metrics.is_empty() {
            return err("the definition has no metrics");
        }
        if self.metrics.len() > MAX_METRICS {
            return err("more than 256 metrics");
        }
        let mut patterns = 0;
        for (name, metric) in &self.metrics {
            if !valid_metric_name(name) {
                return err(format!(
                    "the metric name `{}` must be [a-z][a-z0-9_]{{0,63}}",
                    brief(name)
                ));
            }
            if RESERVED_METRICS.contains(&name.as_str()) {
                return err(format!(
                    "the metric name `{name}` is reserved for the collector's own points"
                ));
            }
            self.validate_metric(metric)
                .map_err(|DefinitionError(m)| DefinitionError(format!("metric `{name}`: {m}")))?;
            if matches!(
                self.source,
                SourceDef::LogParse {} | SourceDef::FileParse { .. }
            ) || (matches!(
                self.source,
                SourceDef::HttpText { .. } | SourceDef::TcpText { .. }
            ) && metric.expr.starts_with("re "))
            {
                patterns += 1;
            }
        }
        if let SourceDef::TcpText { command, until, .. } = &self.source {
            tcp_text::check_definition(command, until.as_deref()).map_err(DefinitionError)?;
        }
        if patterns > pattern::MAX_PATTERNS {
            return err("more than 64 patterns");
        }
        if let Some(path) = self.default_path() {
            check_default_path(path)?;
        }
        if let SourceDef::FileParse { path: Some(path) } = &self.source {
            file_parse::check_definition_path(path).map_err(DefinitionError)?;
        }
        snmp::expr::validate_source(self).map_err(DefinitionError)?;
        self.validate_discovery()?;
        self.validate_hints()
    }

    fn validate_discovery(&self) -> Result<(), DefinitionError> {
        let Some(d) = &self.discovery else {
            return Ok(());
        };
        if d.ports.is_empty()
            && d.exporter_ports.is_empty()
            && d.processes.is_empty()
            && d.images.is_empty()
        {
            return err("the discovery table names no port, process or image");
        }
        for ports in [&d.ports, &d.exporter_ports] {
            if ports.len() > MAX_DISCOVERY_ITEMS
                || ports.contains(&0)
                || ports.iter().collect::<BTreeSet<_>>().len() != ports.len()
            {
                return err("discovery ports are 1 to 16 distinct numbers from 1 to 65535");
            }
        }
        if !d.exporter_ports.is_empty()
            && !matches!(
                self.source,
                SourceDef::Openmetrics { .. } | SourceDef::HttpJson { .. }
            )
        {
            return err("exporter_ports belong to an openmetrics or http_json definition");
        }
        let name_ok = |s: &str, max: usize| {
            let b = s.as_bytes();
            !b.is_empty()
                && b.len() <= max
                && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
                && b.iter().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
                })
        };
        if d.processes.len() > MAX_DISCOVERY_ITEMS
            || d.images.len() > MAX_DISCOVERY_ITEMS
            || d.processes.iter().any(|p| !name_ok(p, 32))
            || d.images.iter().any(|i| !name_ok(i, 64))
        {
            return err("discovery processes and images are up to 16 lower-case names");
        }
        Ok(())
    }

    fn validate_metric(&self, m: &MetricDef) -> Result<(), DefinitionError> {
        if m.unit.chars().count() > 32 || m.unit.chars().any(char::is_control) {
            return err("the unit is longer than 32 characters or has a control character");
        }
        if m.description.chars().count() > 512 {
            return err("the description is longer than 512 characters");
        }
        if m.expr.trim().is_empty() || m.expr.len() > 1024 {
            return err("expr must be 1 to 1024 bytes");
        }
        match &self.source {
            SourceDef::Openmetrics { .. } => {
                parse_selector(&m.expr).map_err(DefinitionError)?;
                check_label_list(&m.labels)
            }
            SourceDef::HttpJson { .. } => {
                let value_path = Path::parse(&m.expr).map_err(DefinitionError)?;
                let LabelSpec::List(list) = &m.labels else {
                    return check_label_map(&m.labels, value_path.has_wildcard());
                };
                if !list.is_empty() {
                    return err("labels of an http_json metric are a table label = path");
                }
                Ok(())
            }
            SourceDef::Statsd {} => {
                statsd::parse_expr(&m.expr).map_err(DefinitionError)?;
                check_label_list(&m.labels)
            }
            SourceDef::LogParse {} | SourceDef::FileParse { .. } => {
                let re = pattern::compile(&m.expr).map_err(DefinitionError)?;
                check_label_list(&m.labels)?;
                let groups = pattern::group_names(&re);
                if m.labels.names().iter().any(|label| !groups.contains(label)) {
                    return err("a label is not a named group of the pattern");
                }
                let needs_value = m.kind == MetricKind::Gauge
                    || matches!(self.source, SourceDef::FileParse { .. });
                if needs_value && !groups.iter().any(|g| g == "value") {
                    return err("this pattern needs a (?P<value>...) group (a gauge, or any pattern over a file)");
                }
                Ok(())
            }
            SourceDef::HttpText { .. } | SourceDef::TcpText { .. } => {
                let format = match text::TextFormat::of(&self.source) {
                    Some(Ok(f)) => f,
                    Some(Err(e)) => return err(e),
                    None => return err("not a text source"),
                };
                // the list shape and the names first (the shared label rules), then the verb's own
                if matches!(m.labels, LabelSpec::List(_)) {
                    check_label_list(&m.labels)?;
                }
                text::check_metric(m, &format).map_err(DefinitionError)
            }
            SourceDef::Probe { check } => {
                if !probe::results(*check).contains(&m.expr.as_str()) {
                    return err(format!(
                        "expr is not a result of this probe (one of: {})",
                        probe::results(*check).join(", ")
                    ));
                }
                if !m.labels.is_empty() {
                    return err("a probe metric carries the `target` label and no other");
                }
                if m.kind != MetricKind::Gauge {
                    return err("a probe metric is a gauge");
                }
                Ok(())
            }
            SourceDef::Snmp { tables, .. } => {
                snmp::expr::validate_metric(m, tables).map_err(DefinitionError)
            }
        }
    }

    /// The path a target without one gets (the scrape and JSON sources).
    pub fn default_path(&self) -> Option<&str> {
        match &self.source {
            SourceDef::Openmetrics { default_path }
            | SourceDef::HttpJson { default_path }
            | SourceDef::HttpText { default_path, .. } => default_path.as_deref(),
            _ => None,
        }
    }

    fn validate_hints(&self) -> Result<(), DefinitionError> {
        let hints = &self.hints;
        if hints.charts.len() > MAX_HINTS || hints.alerts.len() > MAX_HINTS {
            return err("more than 32 chart or alert hints");
        }
        let mut ids = BTreeSet::new();
        for chart in &hints.charts {
            if !valid_metric_name(&chart.id) || !ids.insert(&chart.id) {
                return err("a chart hint id must be [a-z][a-z0-9_]* and unique");
            }
            if chart.title.is_empty() || chart.title.chars().count() > 128 {
                return err("a chart hint title must be 1 to 128 characters");
            }
            if chart.metrics.is_empty() || chart.metrics.len() > 16 {
                return err("a chart hint lists 1 to 16 metrics");
            }
            if chart.metrics.iter().any(|m| !self.metrics.contains_key(m)) {
                return err("a chart hint names a metric the definition does not have");
            }
            if !chart.style.is_empty()
                && !matches!(chart.style.as_str(), "line" | "area" | "stacked")
            {
                return err("a chart hint style is line, area or stacked");
            }
        }
        let mut ids = BTreeSet::new();
        for alert in &hints.alerts {
            if !valid_metric_name(&alert.id) || !ids.insert(&alert.id) {
                return err("an alert hint id must be [a-z][a-z0-9_]* and unique");
            }
            if !self.metrics.contains_key(&alert.metric) {
                return err("an alert hint names a metric the definition does not have");
            }
            if !matches!(alert.op.as_str(), "gt" | "ge" | "lt" | "le") {
                return err("an alert hint op is gt, ge, lt or le");
            }
            if !alert.threshold.is_finite() {
                return err("an alert hint threshold must be finite");
            }
            if alert.for_secs > MAX_INTERVAL_SECS {
                return err("an alert hint for_secs is over a day");
            }
            if !alert.severity.is_empty()
                && !matches!(alert.severity.as_str(), "info" | "warning" | "critical")
            {
                return err("an alert hint severity is info, warning or critical");
            }
            if alert.summary.chars().count() > 256 {
                return err("an alert hint summary is longer than 256 characters");
            }
        }
        Ok(())
    }
}

fn check_label_list(spec: &LabelSpec) -> Result<(), DefinitionError> {
    let LabelSpec::List(list) = spec else {
        return err("labels of this source are a list of label names");
    };
    if list.len() > MAX_LABELS_PER_METRIC {
        return err("more than 16 labels");
    }
    let mut seen = BTreeSet::new();
    for label in list {
        if !valid_label_name(label) {
            return err("a label name must be [A-Za-z_][A-Za-z0-9_]*");
        }
        if label == INSTANCE_LABEL {
            return err("the label `instance` is the collector's own");
        }
        if is_secret_or_header_name(label) {
            return err("a label may not carry a credential or a header (a name like authorization, cookie, token, secret or header_*)");
        }
        if !seen.insert(label) {
            return err("a label is listed twice");
        }
    }
    Ok(())
}

fn check_label_map(spec: &LabelSpec, value_has_wildcard: bool) -> Result<(), DefinitionError> {
    let LabelSpec::Map(map) = spec else {
        return Ok(());
    };
    if map.len() > MAX_LABELS_PER_METRIC {
        return err("more than 16 labels");
    }
    for (label, path) in map {
        if !valid_label_name(label) {
            return err("a label name must be [A-Za-z_][A-Za-z0-9_]*");
        }
        if label == INSTANCE_LABEL {
            return err("the label `instance` is the collector's own");
        }
        if is_secret_or_header_name(label) || path_names_secret(path) {
            return err("a label may not carry a credential or a header (a name like authorization, cookie, token, secret or header_*)");
        }
        if path == "@key" {
            if !value_has_wildcard {
                return err("@key needs a wildcard in expr");
            }
            continue;
        }
        let p = Path::parse(path).map_err(DefinitionError)?;
        if p.has_wildcard() && !value_has_wildcard {
            return err("a label path with a wildcard needs a wildcard in expr");
        }
    }
    Ok(())
}

/// A label path (`$.request.headers.Authorization`, `['x-api-key']`) any word of which names a
/// credential or a header.
fn path_names_secret(path: &str) -> bool {
    path.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
        .any(|word| !word.is_empty() && is_secret_or_header_name(word))
}

fn check_default_path(path: &str) -> Result<(), DefinitionError> {
    if !path.starts_with('/')
        || path.len() > 256
        || path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '#')
    {
        return err("default_path must start with / and have no blanks, control characters or #");
    }
    Ok(())
}

/// A name or a short text from the document, shortened and with control characters gone, for a
/// message.
fn brief(s: &str) -> String {
    s.chars()
        .take(40)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn line_of(text: &str, at: usize) -> usize {
    let upto = at.min(text.len());
    text.as_bytes()[..upto]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

/// The class of a serde error, with the key name when the message has one, and nothing of any value
/// (an `invalid type` message quotes the value).
fn describe_serde_error(message: &str) -> String {
    let key = || {
        let start = message.find('`')? + 1;
        let end = start + message[start..].find('`')?;
        Some(brief(&message[start..end]))
    };
    if message.starts_with("unknown field") {
        format!("an unknown key `{}`", key().unwrap_or_default())
    } else if message.starts_with("missing field") {
        format!("a required key is missing: `{}`", key().unwrap_or_default())
    } else if message.starts_with("unknown variant") {
        "an unknown value for kind, check, aggregate or platform".to_string()
    } else if message.contains("duplicate") {
        "a duplicate key".to_string()
    } else {
        "a value of the wrong type or range".to_string()
    }
}

fn check_limits(root: &toml::Value) -> Result<(), DefinitionError> {
    let mut values = 0usize;
    let mut stack = vec![(root, 1usize)];
    while let Some((value, depth)) = stack.pop() {
        values += 1;
        if values > MAX_TOML_VALUES {
            return err("more than 4096 values");
        }
        if depth > MAX_TOML_DEPTH {
            return err("nested deeper than 8 levels");
        }
        match value {
            toml::Value::String(s) if s.len() > MAX_STRING_BYTES => {
                return err("a string longer than 2048 bytes");
            }
            toml::Value::Array(items) => stack.extend(items.iter().map(|v| (v, depth + 1))),
            toml::Value::Table(table) => {
                for (key, v) in table {
                    if key.len() > 256 {
                        return err("a key longer than 256 bytes");
                    }
                    stack.push((v, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}
