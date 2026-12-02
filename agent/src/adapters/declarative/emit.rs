//! What a declarative collector emits (VEZHA-208 S2): the [`Emitter`] that turns a (name, labels,
//! value) into a metric point under the caps of the ingest and the series budget, the [`RateTracker`]
//! that derives a per-second rate from a cumulative counter, and the aggregation of series whose labels
//! were dropped by an allow-list.
//!
//! Every point goes through [`Emitter::emit`]: the key is `app.<definition id>.<name>`, every label name
//! and value is sanitised, the collector's `instance` label is added, a value that is not finite is
//! dropped, a point over the budget is dropped and counted (a target cannot make the collector emit
//! more than its budget, whatever it sends), a point with too many labels or a too long key is dropped
//! and counted. Nothing here is process-wide: a collector owns its emitter state per run and its
//! tracker.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use super::definition::{Aggregate, MetricKind};
use super::naming::{
    metric_key, sanitize_label_key, sanitize_label_value, INSTANCE_LABEL, MAX_KEY_BYTES,
    MAX_LABELS, MAX_LABEL_VALUE_BYTES,
};
use crate::wire::MetricPoint;

pub struct Emitter {
    definition_id: String,
    instance: String,
    budget: usize,
    points: Vec<MetricPoint>,
    /// Points dropped because the budget was full.
    pub dropped: usize,
    /// Points dropped because the value was not finite, the key too long or the labels too many.
    pub invalid: usize,
}

impl Emitter {
    pub fn new(definition_id: &str, instance: &str, budget: usize) -> Self {
        Self {
            definition_id: definition_id.to_string(),
            instance: instance.to_string(),
            budget,
            points: Vec::new(),
            dropped: 0,
            invalid: 0,
        }
    }

    /// Points taken so far (the collector's own are counted too).
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.points.len()
    }

    #[cfg(test)]
    pub fn is_full(&self) -> bool {
        self.points.len() >= self.budget
    }

    /// One point of the definition. `false` = dropped (and counted).
    pub fn emit(&mut self, name: &str, labels: &[(String, String)], value: f64) -> bool {
        if self.points.len() >= self.budget {
            self.dropped += 1;
            return false;
        }
        match self.build(name, labels, value) {
            Some(point) => {
                self.points.push(point);
                true
            }
            None => {
                self.invalid += 1;
                false
            }
        }
    }

    /// A point of the collector itself (`up`, `collect_ms`, `dropped_series`): outside the budget.
    pub fn emit_own(&mut self, name: &str, value: f64) {
        if let Some(point) = self.build(name, &[], value) {
            self.points.push(point);
        }
    }

    fn build(&self, name: &str, labels: &[(String, String)], value: f64) -> Option<MetricPoint> {
        if !value.is_finite() {
            return None;
        }
        let key = metric_key(&self.definition_id, name);
        if key.len() > MAX_KEY_BYTES {
            return None;
        }
        let mut map = HashMap::with_capacity(labels.len() + 1);
        map.insert(INSTANCE_LABEL.to_string(), self.instance.clone());
        for (k, v) in labels {
            let k = sanitize_label_key(k);
            if k == INSTANCE_LABEL {
                continue; // the collector's own label is not the target's to set
            }
            map.insert(k, sanitize_label_value(v, MAX_LABEL_VALUE_BYTES));
        }
        if map.len() > MAX_LABELS {
            return None;
        }
        Some(MetricPoint {
            metric_key: key,
            labels: map,
            value,
        })
    }

    pub fn into_points(self) -> Vec<MetricPoint> {
        self.points
    }
}

/// A group of series as the allow-list left them: label set (sorted by name) -> the values that fell
/// into it.
pub type Groups = BTreeMap<Vec<(String, String)>, Vec<f64>>;

/// Labels cut down to the allow-list, sorted by name. A name in `allowed` that the source series does
/// not have is simply absent.
pub fn pick_labels(source: &[(String, String)], allowed: &[String]) -> Vec<(String, String)> {
    let mut picked: Vec<(String, String)> = source
        .iter()
        .filter(|(k, _)| allowed.iter().any(|a| a == k))
        .cloned()
        .collect();
    picked.sort();
    picked.dedup_by(|a, b| a.0 == b.0);
    picked
}

/// One value out of the values that fell into a group.
pub fn aggregate(op: Aggregate, values: &[f64]) -> f64 {
    match op {
        Aggregate::Sum => values.iter().sum(),
        Aggregate::Max => values.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        Aggregate::Min => values.iter().copied().fold(f64::INFINITY, f64::min),
        Aggregate::Avg => values.iter().sum::<f64>() / values.len().max(1) as f64,
        Aggregate::Last => values.last().copied().unwrap_or(0.0),
    }
}

/// The key of a series for the rate tracker.
pub fn series_key(name: &str, labels: &[(String, String)]) -> String {
    let mut key = name.to_string();
    for (k, v) in labels {
        key.push('\u{1}');
        key.push_str(k);
        key.push('=');
        key.push_str(v);
    }
    key
}

/// Per-second rates of cumulative counters. A series seen for the first time has no rate; a value
/// that went down (a restart of the target) has none either, and becomes the new baseline. The tracker
/// holds at most `cap` series: a series over the cap is not tracked.
pub struct RateTracker {
    previous: HashMap<String, (f64, Instant)>,
    touched: HashMap<String, (f64, Instant)>,
    cap: usize,
}

impl RateTracker {
    pub fn new(cap: usize) -> Self {
        Self {
            previous: HashMap::new(),
            touched: HashMap::new(),
            cap,
        }
    }

    pub fn rate(&mut self, series: String, value: f64, at: Instant) -> Option<f64> {
        let rate = match self.previous.get(&series) {
            Some(&(before, then)) => {
                let secs = at.saturating_duration_since(then).as_secs_f64();
                if value >= before && secs > 0.0 {
                    Some((value - before) / secs)
                } else {
                    None
                }
            }
            None => None,
        };
        if self.touched.len() < self.cap || self.touched.contains_key(&series) {
            self.touched.insert(series, (value, at));
        }
        rate
    }

    /// The end of a run: only the series seen in it are remembered (a series that went away is not
    /// kept for ever).
    pub fn finish_run(&mut self) {
        self.previous = std::mem::take(&mut self.touched);
    }

    #[cfg(test)]
    pub fn tracked(&self) -> usize {
        self.previous.len()
    }

    pub fn clear(&mut self) {
        self.previous.clear();
        self.touched.clear();
    }
}

/// The value to emit for a reading of a metric of `kind`: a gauge and a counter are the value as it
/// is; a rate is the per-second change of the cumulative value (none for the first reading).
pub fn apply_kind(
    kind: MetricKind,
    tracker: &mut RateTracker,
    name: &str,
    labels: &[(String, String)],
    value: f64,
    at: Instant,
) -> Option<f64> {
    match kind {
        MetricKind::Gauge | MetricKind::Counter => Some(value),
        MetricKind::Rate => tracker.rate(series_key(name, labels), value, at),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn l(k: &str, v: &str) -> (String, String) {
        (k.to_string(), v.to_string())
    }

    #[test]
    fn a_point_is_keyed_under_app_and_the_definition_and_carries_the_instance() {
        let mut em = Emitter::new("nginx", "web1", 10);
        assert!(em.emit("requests", &[l("code", "200")], 5.0));
        let p = &em.into_points()[0];
        assert_eq!(p.metric_key, "app.nginx.requests");
        assert_eq!(p.value, 5.0);
        assert_eq!(p.labels.get("instance").map(String::as_str), Some("web1"));
        assert_eq!(p.labels.get("code").map(String::as_str), Some("200"));
    }

    #[test]
    fn a_target_cannot_set_the_instance_label() {
        let mut em = Emitter::new("a", "mine", 10);
        em.emit("m", &[l("instance", "spoofed"), l("Instance", "x")], 1.0);
        let p = &em.into_points()[0];
        assert_eq!(p.labels["instance"], "mine");
    }

    #[test]
    fn non_finite_values_are_dropped_and_counted() {
        let mut em = Emitter::new("a", "i", 10);
        for v in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(!em.emit("m", &[], v));
        }
        assert!(em.emit("m", &[], 0.0));
        assert_eq!((em.invalid, em.len()), (3, 1));
    }

    #[test]
    fn the_budget_is_a_hard_cap_and_the_overflow_is_counted() {
        let mut em = Emitter::new("a", "i", 3);
        for i in 0..10 {
            em.emit("m", &[l("n", &i.to_string())], 1.0);
        }
        assert_eq!((em.len(), em.dropped), (3, 7));
        assert!(em.is_full());
        // the collector's own points have no budget
        em.emit_own("up", 1.0);
        assert_eq!(em.len(), 4);
    }

    #[test]
    fn more_labels_than_the_ingest_takes_drops_the_point() {
        let mut em = Emitter::new("a", "i", 10);
        let many: Vec<_> = (0..31).map(|i| l(&format!("k{i}"), "v")).collect();
        assert!(
            em.emit("m", &many, 1.0),
            "31 + the instance label = 32: fits"
        );
        let too_many: Vec<_> = (0..32).map(|i| l(&format!("k{i}"), "v")).collect();
        assert!(!em.emit("m", &too_many, 1.0));
        assert_eq!(em.invalid, 1);
    }

    #[test]
    fn a_key_over_the_ingest_cap_is_dropped() {
        let mut em = Emitter::new(&"a".repeat(48), "i", 10);
        assert!(em.emit(&"m".repeat(64), &[], 1.0));
        assert!(!em.emit(&"m".repeat(300), &[], 1.0));
    }

    #[test]
    fn label_text_from_the_target_is_sanitised() {
        let mut em = Emitter::new("a", "i", 10);
        em.emit(
            "m",
            &[l("Bad Key!", "x\ny\0"), l("long", &"v".repeat(5000))],
            1.0,
        );
        let p = &em.into_points()[0];
        assert_eq!(p.labels["bad_key"], "x_y_");
        assert_eq!(p.labels["long"].len(), 256);
    }

    #[test]
    fn pick_labels_keeps_the_allow_list_sorted() {
        let src = [l("b", "2"), l("a", "1"), l("c", "3")];
        let allowed = ["c".to_string(), "a".to_string(), "zz".to_string()];
        assert_eq!(pick_labels(&src, &allowed), vec![l("a", "1"), l("c", "3")]);
        assert!(pick_labels(&src, &[]).is_empty());
    }

    #[test]
    fn aggregate_table() {
        let v = [1.0, 5.0, 3.0];
        assert_eq!(aggregate(Aggregate::Sum, &v), 9.0);
        assert_eq!(aggregate(Aggregate::Max, &v), 5.0);
        assert_eq!(aggregate(Aggregate::Min, &v), 1.0);
        assert_eq!(aggregate(Aggregate::Avg, &v), 3.0);
        assert_eq!(aggregate(Aggregate::Last, &v), 3.0);
    }

    #[test]
    fn a_rate_needs_two_readings_and_ignores_a_reset() {
        let mut t = RateTracker::new(10);
        let t0 = Instant::now();
        let s = || "s".to_string();
        assert_eq!(t.rate(s(), 100.0, t0), None);
        t.finish_run();
        let r = t.rate(s(), 160.0, t0 + Duration::from_secs(10)).unwrap();
        assert!((r - 6.0).abs() < 1e-9, "{r}");
        t.finish_run();
        // the target restarted: the value went down: no rate, the new value is the baseline
        assert_eq!(t.rate(s(), 5.0, t0 + Duration::from_secs(20)), None);
        t.finish_run();
        let r = t.rate(s(), 25.0, t0 + Duration::from_secs(30)).unwrap();
        assert!((r - 2.0).abs() < 1e-9, "{r}");
    }

    #[test]
    fn a_rate_over_no_elapsed_time_is_none() {
        let mut t = RateTracker::new(10);
        let t0 = Instant::now();
        t.rate("s".into(), 1.0, t0);
        t.finish_run();
        assert_eq!(t.rate("s".into(), 9.0, t0), None);
    }

    #[test]
    fn the_tracker_forgets_series_that_went_away_and_honours_its_cap() {
        let mut t = RateTracker::new(2);
        let t0 = Instant::now();
        for s in ["a", "b", "c"] {
            t.rate(s.into(), 1.0, t0);
        }
        t.finish_run();
        assert_eq!(t.tracked(), 2, "the cap holds");
        t.rate("a".into(), 2.0, t0 + Duration::from_secs(1));
        t.finish_run();
        assert_eq!(t.tracked(), 1, "b was not seen in the second run");
    }

    #[test]
    fn apply_kind_table() {
        let mut t = RateTracker::new(10);
        let now = Instant::now();
        assert_eq!(
            apply_kind(MetricKind::Gauge, &mut t, "m", &[], 4.0, now),
            Some(4.0)
        );
        assert_eq!(
            apply_kind(MetricKind::Counter, &mut t, "m", &[], 4.0, now),
            Some(4.0)
        );
        assert_eq!(
            apply_kind(MetricKind::Rate, &mut t, "m", &[], 4.0, now),
            None
        );
    }
}
