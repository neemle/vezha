//! Local service discovery (VEZHA-208 S3): a READ-ONLY collector that notices which services of the built-in
//! catalog seem to run on THIS host and suggests the collectors for them.
//!
//! * what it reads: the listening sockets of `/proc/net/tcp{,6}` and the name of the process that owns each
//!   ([`procfs`]), and, when the engine's unix socket is there, the image and published ports of each
//!   running container ([`docker`]). Nothing else: it does not scan, probe or connect to anything on any
//!   network, and the sockets it reads are by definition this machine's own;
//! * what it makes: SUGGESTIONS ([`suggest`]): `{definition id, target hint, confidence}`. They go to the
//!   backend ONLY as metadata, as points of the existing metric channel (`discovery.suggestion`, value =
//!   confidence, labels `definition`, `target`, `evidence`, `needs_exporter`; plus `discovery.candidates`
//!   and `discovery.run_ms`), which needed no change of the contract, and to the operator as
//!   `suggestions.toml` next to `agent.toml`, a file the agent never reads back;
//! * what it never does: enable a collector, set a target, name a credential or read one. A discovered
//!   target is a hint for a human (`trust_discovered_targets = false`); this module does not even name the
//!   registry (the guard's rule 3h);
//! * how much it costs: OFF by default (a `[discovery]` table with `enabled = true` switches it on); one
//!   run every `interval_secs` (default 300 s, at least 60), a deadline of 2 s for the walk of `/proc`,
//!   fixed caps on every read (see [`procfs`] and [`docker`]); silent when its sources are absent (no
//!   `/proc/net/tcp`, no engine socket: no suggestions, no log line above DEBUG).

pub mod docker;
pub mod procfs;
pub mod suggest;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::adapters::declarative::definition::Definition;
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Platforms, Samples};
use crate::wire::MetricPoint;

pub const DEFAULT_INTERVAL_SECS: u64 = 300;
pub const MIN_INTERVAL_SECS: u64 = 60;
pub const MAX_INTERVAL_SECS: u64 = 86_400;
/// The id of the collector in the registry.
pub const COLLECTOR_ID: &str = "discovery";
const WALK_DEADLINE: Duration = Duration::from_secs(2);
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// The operator's `[discovery]` table. Default deny: absent, or `enabled = false`, is off.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    /// Look at the container engine's socket (default true; a host without one is silent anyway).
    #[serde(default = "yes")]
    pub docker: bool,
    /// Write `suggestions.toml` (default true).
    #[serde(default = "yes")]
    pub write_file: bool,
}

fn default_interval() -> u64 {
    DEFAULT_INTERVAL_SECS
}

fn yes() -> bool {
    true
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: DEFAULT_INTERVAL_SECS,
            docker: true,
            write_file: true,
        }
    }
}

impl DiscoveryConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&self.interval_secs) {
            return Err("interval_secs of [discovery] must be 60..=86400".into());
        }
        Ok(())
    }
}

/// What the host says: the listening sockets with their owners and the running containers.
pub trait Sources: Send + Sync {
    fn gather(&self) -> (Vec<procfs::Listener>, Vec<docker::ContainerHint>);
}

/// The real sources: a `/proc` and, optionally, a container engine's socket.
pub struct LocalSources {
    pub proc_root: PathBuf,
    pub docker_socket: Option<PathBuf>,
}

impl LocalSources {
    pub fn host(docker: bool) -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            docker_socket: docker.then(|| PathBuf::from("/var/run/docker.sock")),
        }
    }
}

impl Sources for LocalSources {
    fn gather(&self) -> (Vec<procfs::Listener>, Vec<docker::ContainerHint>) {
        let mut listeners = procfs::listeners(&self.proc_root);
        procfs::attach_owners(
            &self.proc_root,
            &mut listeners,
            Instant::now() + WALK_DEADLINE,
        );
        let containers = self
            .docker_socket
            .as_deref()
            .map(docker::containers)
            .unwrap_or_default();
        (listeners, containers)
    }
}

pub struct DiscoveryCollector {
    spec: CollectorSpec,
    definitions: Vec<Definition>,
    sources: Box<dyn Sources>,
    /// Where `suggestions.toml` goes; `None` = not written.
    file: Option<PathBuf>,
    /// The text last written or found equal, so that an unchanged host rewrites nothing.
    last_text: Mutex<Option<String>>,
}

impl DiscoveryCollector {
    pub fn new(
        config: &DiscoveryConfig,
        definitions: Vec<Definition>,
        sources: Box<dyn Sources>,
        file: Option<PathBuf>,
    ) -> Self {
        let mut spec = CollectorSpec::native(COLLECTOR_ID, None);
        spec.interval = Duration::from_secs(config.interval_secs);
        spec.timeout = Duration::from_secs(20);
        spec.jitter = Duration::from_secs(10);
        // 64 suggestions and the two points of its own
        spec.series_budget = Some(suggest::MAX_SUGGESTIONS + 2);
        spec.platforms = Platforms::LINUX;
        spec.local_only = true;
        Self {
            spec,
            definitions,
            sources,
            file: config.write_file.then_some(file).flatten(),
            last_text: Mutex::new(None),
        }
    }

    fn write_file(&self, suggestions: &[suggest::Suggestion]) {
        let Some(path) = &self.file else {
            return;
        };
        let text = suggest::render(suggestions);
        let mut last = self.last_text.lock().unwrap_or_else(|e| e.into_inner());
        if last.as_deref() == Some(text.as_str()) {
            return;
        }
        let on_disk = std::fs::symlink_metadata(path)
            .ok()
            .filter(|m| m.is_file())
            .and_then(|m| {
                (m.len() <= MAX_FILE_BYTES)
                    .then(|| std::fs::read_to_string(path).ok())
                    .flatten()
            });
        if on_disk.as_deref() == Some(text.as_str()) {
            *last = Some(text);
            return;
        }
        // silent when there is nothing to say and nothing was said before
        if suggestions.is_empty() && on_disk.is_none() {
            *last = Some(text);
            return;
        }
        match crate::adapters::declarative::atomic::write_atomic(path, text.as_bytes()) {
            Ok(()) => {
                tracing::debug!(count = suggestions.len(), "discovery wrote its suggestions");
                *last = Some(text);
            }
            Err(e) => {
                tracing::debug!(error = ?e.kind(), "discovery could not write its suggestions");
            }
        }
    }
}

fn point(key: &str, labels: &[(&str, String)], value: f64) -> MetricPoint {
    MetricPoint {
        metric_key: key.to_string(),
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect::<HashMap<_, _>>(),
        value,
    }
}

impl Collector for DiscoveryCollector {
    fn describe(&self) -> CollectorSpec {
        self.spec.clone()
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let started = Instant::now();
        let (listeners, containers) = self.sources.gather();
        let suggestions = suggest::suggest(&self.definitions, &listeners, &containers);
        let mut points = Vec::with_capacity(suggestions.len() + 2);
        for s in &suggestions {
            points.push(point(
                "discovery.suggestion",
                &[
                    ("definition", s.definition.clone()),
                    (
                        "target",
                        s.target.clone().unwrap_or_else(|| "-".to_string()),
                    ),
                    ("evidence", s.evidence.join("+")),
                    ("needs_exporter", s.needs_exporter.to_string()),
                ],
                f64::from(s.confidence),
            ));
        }
        points.push(point("discovery.candidates", &[], suggestions.len() as f64));
        self.write_file(&suggestions);
        points.push(point(
            "discovery.run_ms",
            &[],
            started.elapsed().as_secs_f64() * 1000.0,
        ));
        Samples::metrics(points)
    }
}
