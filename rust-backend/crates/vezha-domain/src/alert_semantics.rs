//! The alert semantics beyond the integer threshold of today (VEZHA-208 S11a, criterion 12 of the plan), as PURE
//! functions: fractional thresholds, a clear threshold (hysteresis), a window of its own and no-data detection. Nothing
//! here is wired into the evaluator yet (S11b): a rule that carries none of the extras is judged by
//! [`RuleSemantics::judge`] exactly as [`crate::alerting::evaluate_threshold`] judges it (the differential of
//! `alert_semantics_tests.rs`), so the wiring can replace the one call without changing a rule that does not opt in.
//!
//! # The extras
//!
//! [`RuleExtras`] is plain data, all of it optional, meant to be stored as one JSON text in one nullable column of
//! the rule (so the existing integer columns, their entity and their SQL stay as they are):
//!
//! * `warnThreshold`, `critThreshold`: a threshold with a fraction (`0.5`, `99.9`). When present it replaces the
//!   integer column of its level; the old integers are read as the same numbers (`f64::from(i32)` is exact);
//! * `clearThreshold`: hysteresis. A rule that is breaching is clear only when the average has moved past this value
//!   (strictly: `avg < clear` for an Above rule, `avg > clear` for a Below rule). Between the clear value and the
//!   threshold the verdict is [`Judgement::Hold`]: not breaching (nothing new fires) and not clear (an open incident
//!   is not auto-resolved). Absent, the clear value is the threshold itself and nothing is ever held (today's
//!   behaviour);
//! * `windowSamples`: the rule's window in SAMPLES of its key (the same meaning as the default of
//!   [`DEFAULT_WINDOW_SAMPLES`], whatever the cadence of the key is: with the cadence-aware window a sample of a ten
//!   second key is one sample). Absent: the default of 10;
//! * `noDataSeconds`: fire when no sample of the key arrived for this long.
//!
//! # No data
//!
//! The decision is [`judge_no_data`], a pure function of the rule's setting and four facts the caller reads. The rules
//! it decides (every one tested):
//!
//! * off unless the rule sets `noDataSeconds`;
//! * ONLY while the agent is connected (`connected_since_secs` is `Some`). A disconnected agent has its own
//!   incident: the offline-agent incident (VEZHA-208 E-INC, `crate::alerting_incident`: one `Connectivity` incident
//!   per server once its `last_seen_at` is the cluster's offline threshold old; before E-INC this sentence named an
//!   alert that did not exist). A rule per metric must not add one incident per series to every outage;
//! * only for a series that was seen at least once (`last_sample_secs` is `Some`): a key that never arrived is a
//!   collector that is not running, not a vanished metric;
//! * the silence is counted from the LATER of the last sample and the moment the agent connected, so an agent that
//!   reconnects after a long outage gets a full period to deliver before it counts as silent: no burst of no-data
//!   incidents at every reconnect;
//! * the period is at least three cadences of the key (a ten-second key is not silent after ten seconds);
//! * a clock that goes backwards counts as no silence.
//!
//! The decision says "fire" for as long as the silence lasts; the one incident per outage and the repeat period are
//! the cooldown of the rule, as for every other breach. The caller must run it on a timer: with no sample there is
//! no message to run it on.
use crate::alerting::{Comparator, EvaluatorRule, Severity};
use crate::alerting_window::{DEFAULT_WINDOW_SAMPLES, MAX_WINDOW_SAMPLES, RETENTION_SECS};
use serde::{Deserialize, Serialize};

/// The largest magnitude of a threshold the rule form accepts. Far beyond any metric (a counter of bytes), and
/// small enough that two thresholds compare without surprise.
pub const THRESHOLD_LIMIT: f64 = 1.0e15;

/// The shortest no-data period a rule may ask for, in seconds.
pub const NO_DATA_MIN_SECONDS: u32 = 30;

/// The longest no-data period, in seconds: the window forgets a series idle for [`RETENTION_SECS`], and it is the only
/// place the last sample of a series is known today. A caller that reads the last sample from the metrics table
/// may raise this bound.
pub const NO_DATA_MAX_SECONDS: u32 = RETENTION_SECS as u32;

/// How many cadences of silence a no-data rule needs at least.
pub const NO_DATA_MIN_CADENCES: u64 = 3;

/// The largest stored text of the extras, in bytes.
pub const EXTRAS_MAX_BYTES: usize = 512;

/// The optional extras of a rule; the default (all absent) is the rule of today.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RuleExtras {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warn_threshold: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crit_threshold: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clear_threshold: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_samples: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_data_seconds: Option<u32>,
}

/// Why extras are refused (a stored text that does not read, or a combination the evaluator could not run).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticsError {
    /// The text is not a JSON object of the known fields, or is over [`EXTRAS_MAX_BYTES`].
    Malformed,
    /// A threshold is not a finite number within [`THRESHOLD_LIMIT`].
    ThresholdInvalid,
    /// A clear threshold on a rule with no level switched on.
    ClearWithoutLevel,
    /// A clear threshold on the wrong side of the threshold: above it for an Above rule, below it for a Below rule.
    ClearOnWrongSide,
    /// A window outside `1..=MAX_WINDOW_SAMPLES`.
    WindowOutOfRange,
    /// A no-data period outside [`NO_DATA_MIN_SECONDS`]..=[`NO_DATA_MAX_SECONDS`].
    NoDataOutOfRange,
    /// Both levels are on and the warning level is not strictly inside the critical one (the rule of
    /// `alert_rule::AlertThresholds::warning_is_unreachable`, on numbers with a fraction).
    WarningUnreachable,
}

impl RuleExtras {
    /// The extras a stored text holds. `None` and a blank text are the default. Never panics on any text.
    pub fn parse(text: Option<&str>) -> Result<Self, SemanticsError> {
        let Some(text) = text.map(str::trim).filter(|t| !t.is_empty()) else {
            return Ok(Self::default());
        };
        // an object and nothing else: serde would also read a field list from a JSON array or from `null`
        if text.len() > EXTRAS_MAX_BYTES || !text.starts_with('{') {
            return Err(SemanticsError::Malformed);
        }
        serde_json::from_str(text).map_err(|_| SemanticsError::Malformed)
    }

    /// Whether the rule asks for nothing beyond today's rule.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// What is wrong with the fields on their own: a threshold that is not a finite number within
    /// [`THRESHOLD_LIMIT`], a window outside `1..=MAX_WINDOW_SAMPLES`, a no-data period outside its bounds.
    pub fn validate_fields(&self) -> Result<(), SemanticsError> {
        let numbers = [
            self.warn_threshold,
            self.crit_threshold,
            self.clear_threshold,
        ];
        if numbers.iter().flatten().any(|t| !threshold_is_valid(*t)) {
            return Err(SemanticsError::ThresholdInvalid);
        }
        let window_ok =
            |n: u32| usize::try_from(n).is_ok_and(|n| (1..=MAX_WINDOW_SAMPLES).contains(&n));
        if self.window_samples.is_some_and(|n| !window_ok(n)) {
            return Err(SemanticsError::WindowOutOfRange);
        }
        let no_data_ok = |s: u32| (NO_DATA_MIN_SECONDS..=NO_DATA_MAX_SECONDS).contains(&s);
        if self.no_data_seconds.is_some_and(|s| !no_data_ok(s)) {
            return Err(SemanticsError::NoDataOutOfRange);
        }
        Ok(())
    }
}

fn threshold_is_valid(threshold: f64) -> bool {
    threshold.is_finite() && threshold.abs() <= THRESHOLD_LIMIT
}

/// The semantics of a rule with its extras, refused when the extras or their combination with the rule cannot be run:
/// the fields first ([`RuleExtras::validate_fields`]), then the thresholds as the rule has them
/// ([`RuleSemantics::validate`]).
pub fn validate_rule_extras(
    rule: &EvaluatorRule,
    extras: &RuleExtras,
) -> Result<RuleSemantics, SemanticsError> {
    extras.validate_fields()?;
    let semantics = RuleSemantics::of_rule(rule, extras);
    semantics.validate()?;
    Ok(semantics)
}

/// What the evaluator needs to judge an average of a rule.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RuleSemantics {
    /// `None` for a comparator text the evaluator does not know: such a rule never breaches.
    pub comparator: Option<Comparator>,
    /// The threshold of each level that is switched on.
    pub warn: Option<f64>,
    pub crit: Option<f64>,
    pub clear: Option<f64>,
    pub window_samples: usize,
    pub no_data_seconds: Option<u32>,
}

/// The verdict on one average.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Judgement {
    /// At or past the threshold of the level (critical first).
    Breach(Severity),
    /// Not breaching and, when the rule has a clear threshold, past it: an open incident may be resolved.
    Clear,
    /// Not breaching and not yet past the clear threshold: nothing fires, nothing resolves.
    Hold,
}

fn reaches(comparator: Comparator, avg: f64, threshold: f64) -> bool {
    match comparator {
        Comparator::Above => avg >= threshold,
        Comparator::Below => avg <= threshold,
    }
}

/// The window of a rule in samples: its own, bounded, or the default.
pub fn effective_window(window_samples: Option<u32>) -> usize {
    window_samples.map_or(DEFAULT_WINDOW_SAMPLES, |n| {
        usize::try_from(n).map_or(MAX_WINDOW_SAMPLES, |n| n.clamp(1, MAX_WINDOW_SAMPLES))
    })
}

impl RuleSemantics {
    /// The semantics of a stored rule with its extras. A threshold of the extras replaces the integer column of its
    /// level; a level that is switched off has no threshold whatever the extras say.
    pub fn of_rule(rule: &EvaluatorRule, extras: &RuleExtras) -> Self {
        let level = |on: bool, column: i32, extra: Option<f64>| {
            on.then(|| extra.unwrap_or_else(|| f64::from(column)))
        };
        RuleSemantics {
            comparator: Comparator::parse(&rule.comparator),
            warn: level(
                rule.warn_enabled,
                rule.warn_threshold,
                extras.warn_threshold,
            ),
            crit: level(
                rule.crit_enabled,
                rule.crit_threshold,
                extras.crit_threshold,
            ),
            clear: extras.clear_threshold,
            window_samples: effective_window(extras.window_samples),
            no_data_seconds: extras.no_data_seconds,
        }
    }

    /// The level an average breaches: critical before warning, each at or past its threshold.
    fn breach(&self, comparator: Comparator, avg: f64) -> Option<Severity> {
        let hit = |level: Option<f64>| level.is_some_and(|t| reaches(comparator, avg, t));
        if hit(self.crit) {
            Some(Severity::Crit)
        } else if hit(self.warn) {
            Some(Severity::Warn)
        } else {
            None
        }
    }

    /// The verdict on an average (an average that is not a number is not past anything, as before).
    pub fn judge(&self, avg: f64) -> Judgement {
        let Some(comparator) = self.comparator else {
            return Judgement::Clear;
        };
        if let Some(severity) = self.breach(comparator, avg) {
            return Judgement::Breach(severity);
        }
        match self.clear {
            Some(clear) if reaches(comparator, avg, clear) => Judgement::Hold,
            _ => Judgement::Clear,
        }
    }

    /// What is wrong with the thresholds of the semantics as a rule to store, or `Ok`: finite numbers within the limit,
    /// a clear threshold on the right side of a level that exists, a warning level that can be reached.
    pub fn validate(&self) -> Result<(), SemanticsError> {
        let numbers = [self.warn, self.crit, self.clear];
        if numbers.iter().flatten().any(|t| !threshold_is_valid(*t)) {
            return Err(SemanticsError::ThresholdInvalid);
        }
        self.validate_clear()?;
        self.validate_order()
    }

    /// The innermost threshold: where a breach starts, the one the clear threshold must not pass.
    fn innermost(&self, comparator: Comparator) -> Option<f64> {
        match (comparator, self.warn, self.crit) {
            (_, Some(w), None) => Some(w),
            (_, None, Some(c)) => Some(c),
            (Comparator::Above, Some(w), Some(c)) => Some(w.min(c)),
            (Comparator::Below, Some(w), Some(c)) => Some(w.max(c)),
            _ => None,
        }
    }

    fn validate_clear(&self) -> Result<(), SemanticsError> {
        let Some(clear) = self.clear else {
            return Ok(());
        };
        let Some(inner) = self
            .comparator
            .and_then(|c| self.innermost(c).map(|i| (c, i)))
        else {
            return Err(SemanticsError::ClearWithoutLevel);
        };
        match inner {
            (Comparator::Above, level) if clear > level => Err(SemanticsError::ClearOnWrongSide),
            (Comparator::Below, level) if clear < level => Err(SemanticsError::ClearOnWrongSide),
            _ => Ok(()),
        }
    }

    fn validate_order(&self) -> Result<(), SemanticsError> {
        match (self.comparator, self.warn, self.crit) {
            (Some(Comparator::Above), Some(w), Some(c)) if w >= c => {
                Err(SemanticsError::WarningUnreachable)
            }
            (Some(Comparator::Below), Some(w), Some(c)) if w <= c => {
                Err(SemanticsError::WarningUnreachable)
            }
            _ => Ok(()),
        }
    }
}

/// The facts a no-data decision reads, all in whole seconds on one clock except the cadence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoDataInput {
    pub now_secs: i64,
    /// When the last sample of the series arrived; `None` when none was ever seen.
    pub last_sample_secs: Option<i64>,
    /// When the agent of the server connected; `None` when it is not connected now.
    pub connected_since_secs: Option<i64>,
    /// The learned cadence of the key in ticks (seconds); 1 for a key that is sent every second.
    pub cadence_ticks: u64,
}

/// The decision of [`judge_no_data`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoDataVerdict {
    /// The rule does not ask for no-data detection.
    Disabled,
    /// The agent is not connected: its offline-agent incident (E-INC) speaks, this rule does not.
    AgentDisconnected,
    /// No sample of the series was ever seen.
    NeverSeen,
    /// Silent for less than the period.
    Waiting,
    /// Silent for the period or longer, for `silent_secs`.
    Fire { silent_secs: u64 },
}

/// The silence a rule waits for before it fires: its period, and at least [`NO_DATA_MIN_CADENCES`] cadences.
pub fn no_data_period_secs(configured: u32, cadence_ticks: u64) -> u64 {
    u64::from(configured).max(cadence_ticks.max(1).saturating_mul(NO_DATA_MIN_CADENCES))
}

/// Whether a series is silent long enough for the rule to fire (the rules are in the module text).
pub fn judge_no_data(configured_seconds: Option<u32>, input: &NoDataInput) -> NoDataVerdict {
    let Some(configured) = configured_seconds else {
        return NoDataVerdict::Disabled;
    };
    let Some(connected_since) = input.connected_since_secs else {
        return NoDataVerdict::AgentDisconnected;
    };
    let Some(last_sample) = input.last_sample_secs else {
        return NoDataVerdict::NeverSeen;
    };
    let counted_from = last_sample.max(connected_since);
    let silent = u64::try_from(input.now_secs.saturating_sub(counted_from)).unwrap_or(0);
    if silent >= no_data_period_secs(configured, input.cadence_ticks) {
        NoDataVerdict::Fire {
            silent_secs: silent,
        }
    } else {
        NoDataVerdict::Waiting
    }
}
