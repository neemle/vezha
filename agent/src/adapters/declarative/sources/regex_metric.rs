//! What `log_parse` and `file_parse` share (VEZHA-208 S2): a metric defined by a regular expression.
//!
//! The expression is compiled under the limits of `pattern.rs` (a finite-automaton engine: linear
//! time, no backreferences, no look-around). The NAMED groups are the interface: a group called
//! `value` carries the number, every other named group is a label of the point, and `labels` of the
//! metric picks which of them are kept. A label value comes out of text a stranger may have written,
//! so it is sanitised and cut by the emitter like every label.

use regex::{Captures, Regex};

use crate::adapters::declarative::definition::{Aggregate, MetricDef, MetricKind};
use crate::adapters::declarative::pattern;

pub struct RegexMetric {
    pub name: String,
    pub re: Regex,
    pub kind: MetricKind,
    pub aggregate: Aggregate,
    /// The label names (named groups) the metric keeps, sorted.
    pub labels: Vec<String>,
    pub has_value: bool,
}

impl RegexMetric {
    pub fn new(name: &str, m: &MetricDef) -> Result<RegexMetric, String> {
        let re = pattern::compile(&m.expr)?;
        let has_value = pattern::group_names(&re).iter().any(|g| g == "value");
        let mut labels = m.labels.names().to_vec();
        labels.sort();
        Ok(RegexMetric {
            name: name.to_string(),
            re,
            kind: m.kind,
            aggregate: m.aggregate,
            labels,
            has_value,
        })
    }

    /// The labels of a match, in the order of `self.labels` (a group that did not take part in the
    /// match is absent).
    pub fn labels_of(&self, caps: &Captures) -> Vec<(String, String)> {
        self.labels
            .iter()
            .filter_map(|l| caps.name(l).map(|m| (l.clone(), m.as_str().to_string())))
            .collect()
    }

    /// The number of the `value` group, when there is one and it is a finite number.
    pub fn value_of(&self, caps: &Captures) -> Option<f64> {
        caps.name("value")
            .and_then(|m| m.as_str().trim().parse::<f64>().ok())
            .filter(|v| v.is_finite())
    }
}
