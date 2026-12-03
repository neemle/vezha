//! The declarative collector (VEZHA-208 S2): one definition, bound by the operator to its targets, as a
//! `Collector` of the S1 port.
//!
//! What the scheduler gets from [`Collector::describe`]: the id `app.<instance>`, the interval and
//! timeout the plan settled on, a start offset spread over the interval (at most 10 s) so that many
//! collectors of one period do not fire together, the platforms of the definition, NO backend feature
//! and `local_only` (only the operator's configuration switches it), and a series budget of the plan's
//! plus three (the collector's own points). The scheduler cuts a run to that budget and reports it;
//! the collector's emitter has already stopped at the plan's budget, so the cut is the second line.
//!
//! What a run emits: the points of the source under `app.<definition id>.<metric>` with the label
//! `instance`, and always three of its own: `up` (1 when the source ran, 0 when it failed),
//! `collect_ms` (how long the run took) and `dropped_series` (points dropped for the budget or the
//! caps). A failed run emits `up = 0` and what the source had produced before it failed. A failure is
//! logged by CLASS (`connect`, `timeout`, `status`, ...) when it changes, never with a target, a URL,
//! a header or a body: the log of a collector pointed at a secret-bearing endpoint holds no secret.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::binding::Plan;
use super::emit::Emitter;
use super::sources::{self, Source, SourceError};
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};

/// The points a run adds to the source's own (`up`, `collect_ms`, `dropped_series`).
pub const OWN_POINTS: usize = 3;
const MAX_JITTER: Duration = Duration::from_secs(10);

#[derive(Default)]
struct LogState {
    failing: Option<&'static str>,
    over_budget: bool,
}

pub struct DeclarativeCollector {
    spec: CollectorSpec,
    definition_id: String,
    instance: String,
    budget: usize,
    source: Box<dyn Source>,
    log: Mutex<LogState>,
}

impl DeclarativeCollector {
    pub fn new(plan: &Plan) -> Result<Self, String> {
        let source = sources::build(plan)?;
        let mut spec = CollectorSpec::native(&format!("app.{}", plan.instance), None);
        spec.interval = plan.interval;
        spec.timeout = plan.timeout;
        spec.jitter = plan.interval.min(MAX_JITTER);
        spec.series_budget = Some(plan.series_budget + OWN_POINTS);
        spec.platforms = plan.definition.platform_set();
        spec.local_only = true;
        Ok(Self {
            spec,
            definition_id: plan.definition.id.clone(),
            instance: plan.instance.clone(),
            budget: plan.series_budget,
            source,
            log: Mutex::new(LogState::default()),
        })
    }

    fn note(&self, error: Option<SourceError>, over_budget: bool) {
        let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
        match (error, log.failing) {
            // a credential file the group or others can reach, or that a stranger owns, is refused LOUDLY (S2 QA
            // F-9): the collector does not run until the operator has made the file the agent's own
            (Some(e), previous) if previous != Some(e.0) && e.0.starts_with("auth_") => {
                tracing::error!(
                    collector = %self.spec.id,
                    error = e.0,
                    "the credential file of this collector is refused: it must be owned by root or the agent's user and not readable or writable by the group or others (chmod 600); the collector does not run until it is"
                );
                log.failing = Some(e.0);
            }
            (Some(e), previous) if previous != Some(e.0) => {
                tracing::warn!(collector = %self.spec.id, error = e.0, "declarative collector run failed");
                log.failing = Some(e.0);
            }
            (None, Some(_)) => {
                tracing::info!(collector = %self.spec.id, "declarative collector recovered");
                log.failing = None;
            }
            _ => {}
        }
        if over_budget && !log.over_budget {
            tracing::warn!(collector = %self.spec.id, budget = self.budget, "declarative collector over its series budget: points dropped");
        }
        log.over_budget = over_budget;
    }
}

impl Collector for DeclarativeCollector {
    fn describe(&self) -> CollectorSpec {
        self.spec.clone()
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let started = Instant::now();
        let mut em = Emitter::new(&self.definition_id, &self.instance, self.budget);
        let result = self.source.run(&mut em, started);
        let over_budget = em.dropped > 0;
        self.note(result.err(), over_budget);
        em.emit_own("up", if result.is_ok() { 1.0 } else { 0.0 });
        em.emit_own("collect_ms", started.elapsed().as_secs_f64() * 1000.0);
        em.emit_own("dropped_series", (em.dropped + em.invalid) as f64);
        Samples::metrics(em.into_points())
    }

    fn on_enable(&self) {
        self.source.start();
    }

    fn on_disable(&self) {
        self.source.stop();
        *self.log.lock().unwrap_or_else(|e| e.into_inner()) = LogState::default();
    }
}
