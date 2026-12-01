//! The `http_json` source (VEZHA-208 S2): a GET of the JSON document the operator configured, read
//! with restricted path expressions (`jsonpath.rs`: names, indexes and one wildcard; nothing that runs).
//!
//! A metric's `expr` selects numbers (a number, a boolean as 0 or 1, a numeric string); with a wildcard
//! it selects one per element or member. Its `labels` table maps an emitted label to `@key` (the
//! wildcard's index or member name) or to a path read at the same position. Series with the same labels
//! are combined with the metric's `aggregate`. A path that selects nothing emits nothing; a value that
//! is not a number is skipped. The document is bounded by the response cap and the JSON parser's depth
//! limit.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Instant;

use serde_json::Value;

use super::{HttpTarget, Source, SourceError};
use crate::adapters::declarative::binding::Plan;
use crate::adapters::declarative::definition::{Aggregate, LabelSpec, MetricKind};
use crate::adapters::declarative::emit::{aggregate, apply_kind, Emitter, Groups, RateTracker};
use crate::adapters::declarative::jsonpath::{as_number, as_text, Path};

/// The most values one expression selects.
const SELECT_LIMIT: usize = 10_000;

enum LabelPath {
    Key,
    Path(Path),
}

struct Metric {
    name: String,
    value: Path,
    labels: Vec<(String, LabelPath)>,
    kind: MetricKind,
    aggregate: Aggregate,
}

pub struct JsonSource {
    target: HttpTarget,
    metrics: Vec<Metric>,
    rate: Mutex<RateTracker>,
}

impl JsonSource {
    pub fn new(plan: &Plan) -> Result<Self, String> {
        let mut metrics = Vec::new();
        for (name, m) in &plan.definition.metrics {
            let mut labels = Vec::new();
            if let LabelSpec::Map(map) = &m.labels {
                for (label, path) in map {
                    labels.push((
                        label.clone(),
                        if path == "@key" {
                            LabelPath::Key
                        } else {
                            LabelPath::Path(Path::parse(path)?)
                        },
                    ));
                }
            }
            metrics.push(Metric {
                name: name.clone(),
                value: Path::parse(&m.expr)?,
                labels,
                kind: m.kind,
                aggregate: m.aggregate,
            });
        }
        Ok(Self {
            target: HttpTarget::from_plan(plan)?,
            metrics,
            rate: Mutex::new(RateTracker::new(plan.series_budget * 2)),
        })
    }

    /// The mapping of a body into points.
    pub fn map(&self, body: &[u8], em: &mut Emitter, now: Instant) -> Result<(), SourceError> {
        let doc: Value = serde_json::from_slice(body).map_err(|_| SourceError("parse"))?;
        let mut tracker = self.rate.lock().unwrap_or_else(|e| e.into_inner());
        for metric in &self.metrics {
            let mut groups: Groups = BTreeMap::new();
            for selected in metric.value.select(&doc, SELECT_LIMIT) {
                let Some(value) = as_number(selected.value) else {
                    continue;
                };
                let mut labels = Vec::new();
                for (name, source) in &metric.labels {
                    let text = match source {
                        LabelPath::Key => selected.key.as_ref().map(|k| k.text()),
                        LabelPath::Path(p) => {
                            p.select_at(&doc, selected.key.as_ref()).and_then(as_text)
                        }
                    };
                    if let Some(text) = text {
                        labels.push((name.clone(), text));
                    }
                }
                labels.sort();
                groups.entry(labels).or_default().push(value);
            }
            for (labels, values) in groups {
                let value = aggregate(metric.aggregate, &values);
                if let Some(v) =
                    apply_kind(metric.kind, &mut tracker, &metric.name, &labels, value, now)
                {
                    em.emit(&metric.name, &labels, v);
                }
            }
        }
        tracker.finish_run();
        Ok(())
    }
}

impl Source for JsonSource {
    fn run(&self, em: &mut Emitter, started: Instant) -> Result<(), SourceError> {
        let body = self.target.fetch("application/json")?;
        self.map(&body, em, started)
    }

    fn stop(&self) {
        self.rate.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}
