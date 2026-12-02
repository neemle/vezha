//! What `log_parse` and `file_parse` share (VEZHA-208 S2): a metric defined by a regular expression.
//!
//! The expression is compiled under the limits of `pattern.rs` (a finite-automaton engine: linear
//! time, no backreferences, no look-around). The NAMED groups are the interface: a group called
//! `value` carries the number, every other named group is a label of the point, and `labels` of the
//! metric picks which of them are kept. A label value comes out of text a stranger may have written,
//! so it is sanitised and cut by the emitter like every label.

//!
//! THE BREAKER (QA round, F-11). The engine is linear in the input, but the constant is the size of the
//! compiled program, and the limits of `pattern.rs` admit programs of 512 KiB: the measured worst
//! accepted shape, `[a-z]{1000}{2,}x`, takes 1.2 s for ONE 16 KiB line of letters in a release build
//! (13 KB/s; 51 s for a megabyte), and a regular expression cannot be interrupted. A run of the source
//! may therefore take minutes of CPU, and the log it reads may be text a stranger wrote. So a use of a
//! pattern that takes longer than `slow_after` is a strike, and a pattern with `strikes_limit` strikes
//! is switched off for the life of the collector (one ERROR line, the metric emits nothing from then on):
//! the damage of a hostile pattern or a hostile line is bounded to a few slow matches, not to a core.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use regex::{Captures, Regex};

use crate::adapters::declarative::definition::{Aggregate, MetricDef, MetricKind};
use crate::adapters::declarative::pattern;

/// A line of a log: a normal pattern takes microseconds; 250 ms three times is a pattern that does
/// not belong on this log.
pub const LOG_SLOW_AFTER: Duration = Duration::from_millis(250);
pub const LOG_STRIKES: u32 = 3;
/// A pass over a file of at most 1 MiB with all its matches.
pub const FILE_SLOW_AFTER: Duration = Duration::from_secs(1);
pub const FILE_STRIKES: u32 = 2;

pub struct RegexMetric {
    pub name: String,
    pub re: Regex,
    pub kind: MetricKind,
    pub aggregate: Aggregate,
    /// The label names (named groups) the metric keeps, sorted.
    pub labels: Vec<String>,
    pub has_value: bool,
    slow_after: Duration,
    strikes_limit: u32,
    strikes: AtomicU32,
}

impl RegexMetric {
    /// `slow_after` is the time one use of the pattern may take (a line of a log, a pass over a file)
    /// before it counts as a strike; `strikes_limit` strikes switch the pattern off.
    pub fn new(
        name: &str,
        m: &MetricDef,
        slow_after: Duration,
        strikes_limit: u32,
    ) -> Result<RegexMetric, String> {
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
            slow_after,
            strikes_limit,
            strikes: AtomicU32::new(0),
        })
    }

    /// The pattern took too long too often and is not used any more.
    pub fn switched_off(&self) -> bool {
        self.strikes.load(Ordering::Relaxed) >= self.strikes_limit
    }

    /// Account one use of the pattern that began at `started`. `true` = this use switched it off (the
    /// caller logs it once).
    pub fn account(&self, started: Instant) -> bool {
        if started.elapsed() < self.slow_after {
            return false;
        }
        self.strikes.fetch_add(1, Ordering::Relaxed) + 1 == self.strikes_limit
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
