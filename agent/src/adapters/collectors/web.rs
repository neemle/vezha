//! Web stats and Stream Web (VEZHA-208 S1: what `CollectorManager` and `collect_telemetry_sample` did
//! for `CollectionFeature::WebStats`).
//!
//! Two collectors share one state ([`WebState`]):
//!
//! * [`WebStatsCollector`] (feature `WebStats`): switching it on starts the two background workers
//!   (the nginx / apache access-log tailer of `metrics::webstats`, and the Stream Web collector of
//!   `metrics::streamweb` that reads the stdout of containerised web servers); switching it off stops
//!   both and empties their caches. `collect` hands over the web-stats entries and emits them as
//!   metric points too (`web.*`, for alerting and history);
//! * [`StreamWebCollector`] (no feature: always on): hands over the Stream Web snapshots and the
//!   discovery flags that the always-on discovery loop of `main` publishes. They are read whatever
//!   the feature list says, as before (a viewer's page must find its sub-navigation even when no
//!   web collector runs).
//!
//! Every start of the workers makes a fresh run flag, so that a worker that is still asleep when the next
//! run starts sees its own flag false and leaves (VEZHA-155).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::metrics::{streamweb, webstats};
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::wire::{CollectionFeature, MetricPoint, StreamWebEntry, WebStatsEntry};

/// What the two collectors share.
pub struct WebState {
    web_stats: Arc<Mutex<Vec<WebStatsEntry>>>,
    stream_web: Arc<Mutex<Vec<StreamWebEntry>>>,
    /// The number of the latest run of the Stream Web worker (a stale worker must not wipe the
    /// snapshots of a newer run).
    generation: Arc<AtomicU64>,
    /// The run flag of the CURRENT run of the workers.
    run: Mutex<Arc<AtomicBool>>,
}

impl WebState {
    fn new() -> Self {
        Self {
            web_stats: Arc::new(Mutex::new(Vec::new())),
            stream_web: Arc::new(Mutex::new(Vec::new())),
            generation: Arc::new(AtomicU64::new(0)),
            run: Mutex::new(Arc::new(AtomicBool::new(false))),
        }
    }

    /// The run flag of the current run (a poisoned lock still holds a usable flag).
    fn run_guard(&self) -> MutexGuard<'_, Arc<AtomicBool>> {
        self.run.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// The two collectors, built on one state.
pub fn web_collectors() -> (Arc<WebStatsCollector>, Arc<StreamWebCollector>) {
    let state = Arc::new(WebState::new());
    (
        Arc::new(WebStatsCollector {
            state: Arc::clone(&state),
        }),
        Arc::new(StreamWebCollector { state }),
    )
}

pub struct WebStatsCollector {
    state: Arc<WebState>,
}

impl WebStatsCollector {
    /// The run flag of the current run.
    #[cfg(test)]
    pub fn run_flag(&self) -> Arc<AtomicBool> {
        self.state.run_guard().clone()
    }

    #[cfg(test)]
    pub fn web_stats_cache(&self) -> Arc<Mutex<Vec<WebStatsEntry>>> {
        self.state.web_stats.clone()
    }

    #[cfg(test)]
    pub fn stream_web_cache(&self) -> Arc<Mutex<Vec<StreamWebEntry>>> {
        self.state.stream_web.clone()
    }
}

impl Collector for WebStatsCollector {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("web_stats", Some(CollectionFeature::WebStats as i32))
    }

    fn on_enable(&self) {
        let mut run = self.state.run_guard();
        if run.load(Ordering::Relaxed) {
            return;
        }
        tracing::info!("Starting web stats + stream-web collectors");
        // a fresh flag for this run: see the module's comment
        let flag = Arc::new(AtomicBool::new(true));
        *run = flag.clone();
        webstats::spawn_web_stats_collector(flag.clone(), self.state.web_stats.clone());
        streamweb::spawn_stream_web_collector(
            flag,
            self.state.stream_web.clone(),
            self.state.generation.clone(),
        );
    }

    fn on_disable(&self) {
        let run = self.state.run_guard();
        if !run.load(Ordering::Relaxed) {
            return;
        }
        tracing::info!("Stopping web stats + stream-web data collectors");
        run.store(false, Ordering::Relaxed);
        if let Ok(mut c) = self.state.web_stats.lock() {
            c.clear();
        }
        if let Ok(mut c) = self.state.stream_web.lock() {
            c.clear();
        }
        // The discovery flags are left alone: they are owned by the always-on discovery loop.
        // Clearing them here used to make the UI sub-nav links vanish the moment the last viewer
        // disconnected.
    }

    /// The web-stats entries and, per entry, seven metric points (`web.requests_per_min`,
    /// `web.2xx_per_min`, `web.3xx_per_min`, `web.4xx_per_min`, `web.5xx_per_min`,
    /// `web.error_rate_pct`, `web.requests_per_sec`) labelled `vhost` and `server`.
    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let web_stats: Vec<WebStatsEntry> = self
            .state
            .web_stats
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();

        let mut metrics = Vec::new();
        for ws in &web_stats {
            let mut labels = HashMap::new();
            labels.insert("vhost".to_string(), ws.vhost.clone());
            labels.insert("server".to_string(), ws.server_type.clone());
            let point = |key: &str, value: f64| MetricPoint {
                metric_key: key.into(),
                labels: labels.clone(),
                value,
            };
            metrics.push(point("web.requests_per_min", ws.requests_per_min as f64));
            metrics.push(point("web.2xx_per_min", ws.status_2xx as f64));
            metrics.push(point("web.3xx_per_min", ws.status_3xx as f64));
            metrics.push(point("web.4xx_per_min", ws.status_4xx as f64));
            metrics.push(point("web.5xx_per_min", ws.status_5xx as f64));
            let total = ws.requests_per_min.max(1) as f64;
            let error_rate = (ws.status_4xx + ws.status_5xx) as f64 / total * 100.0;
            metrics.push(point("web.error_rate_pct", error_rate));
            metrics.push(point(
                "web.requests_per_sec",
                ws.requests_per_min as f64 / 60.0,
            ));
        }

        Samples {
            metrics,
            web_stats,
            ..Samples::default()
        }
    }
}

pub struct StreamWebCollector {
    state: Arc<WebState>,
}

impl Collector for StreamWebCollector {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("stream_web", None)
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        Samples {
            stream_web: self
                .state
                .stream_web
                .lock()
                .map(|c| c.clone())
                .unwrap_or_default(),
            web_discovery: streamweb::discovery(),
            ..Samples::default()
        }
    }
}
