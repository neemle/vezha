//! The `openmetrics` source (VEZHA-208 S2): a Prometheus / OpenMetrics text scrape of the URL the
//! operator configured, with selected families mapped into Vezha metric keys.
//!
//! A metric of the definition names a family (and optionally label matchers and a part of a
//! histogram or summary) in `expr`, keeps the labels of its allow-list (the others are dropped, and
//! series that fall together are combined with the metric's `aggregate`), and is read as a gauge, a
//! counter or a per-second rate (see `definition.rs`). A family the target does not expose emits
//! nothing; a value that is NaN or infinite is dropped.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Instant;

use super::{HttpTarget, Source, SourceError};
use crate::adapters::declarative::binding::Plan;
use crate::adapters::declarative::definition::{Aggregate, MetricKind};
use crate::adapters::declarative::emit::{
    aggregate, apply_kind, pick_labels, Emitter, Groups, RateTracker,
};
use crate::adapters::declarative::openmetrics::{self, Limits, Part, Selector};

const ACCEPT: &str =
    "text/plain;version=0.0.4, application/openmetrics-text;version=1.0.0;q=0.9, */*;q=0.1";

struct Metric {
    name: String,
    selector: Selector,
    kind: MetricKind,
    labels: Vec<String>,
    aggregate: Aggregate,
}

pub struct ScrapeSource {
    target: HttpTarget,
    metrics: Vec<Metric>,
    limits: Limits,
    rate: Mutex<RateTracker>,
}

impl ScrapeSource {
    pub fn new(plan: &Plan) -> Result<Self, String> {
        let mut metrics = Vec::new();
        for (name, m) in &plan.definition.metrics {
            metrics.push(Metric {
                name: name.clone(),
                selector: openmetrics::parse_selector(&m.expr)?,
                kind: m.kind,
                labels: m.labels.names().to_vec(),
                aggregate: m.aggregate,
            });
        }
        Ok(Self {
            target: HttpTarget::from_plan(plan)?,
            metrics,
            limits: Limits::default(),
            rate: Mutex::new(RateTracker::new(plan.series_budget * 2)),
        })
    }

    /// Everything after the fetch: the mapping of a body into points (a function of its own so that
    /// the tests run it without a network).
    pub fn map(&self, body: &[u8], em: &mut Emitter, now: Instant) -> Result<(), SourceError> {
        let parsed = openmetrics::parse(body, &self.limits);
        if parsed.samples.is_empty() && parsed.stats.malformed + parsed.stats.too_long > 0 {
            // text that is not an exposition at all (an HTML page, a JSON document, binary)
            return Err(SourceError("parse"));
        }
        let index = parsed.index();
        let mut tracker = self.rate.lock().unwrap_or_else(|e| e.into_inner());
        for metric in &self.metrics {
            let mut groups: Groups = BTreeMap::new();
            let mut allowed = metric.labels.clone();
            match metric.selector.part {
                Part::Bucket => allowed.push("le".to_string()),
                Part::Quantile => allowed.push("quantile".to_string()),
                _ => {}
            }
            for &i in index
                .get(metric.selector.name.as_str())
                .into_iter()
                .flatten()
            {
                let sample = &parsed.samples[i];
                if !metric
                    .selector
                    .matches(&parsed.families[sample.family], sample)
                {
                    continue;
                }
                if !sample.value.is_finite() {
                    em.invalid += 1;
                    continue;
                }
                groups
                    .entry(pick_labels(&sample.labels, &allowed))
                    .or_default()
                    .push(sample.value);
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

impl Source for ScrapeSource {
    fn run(&self, em: &mut Emitter, started: Instant) -> Result<(), SourceError> {
        let body = self.target.fetch(ACCEPT)?;
        self.map(&body, em, started)
    }

    fn stop(&self) {
        self.rate.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}
