//! What the breadth collectors of S1b share (VEZHA-208): the previous reading of a cumulative
//! counter with the time it was taken, the delta of a counter (a reset is not a wrap), the metric
//! point builder that never emits what the backend would drop, and the cap on the entities of a
//! series family.
//!
//! The natives of S1 report the difference of two readings as the rate, because they run once a
//! second. A breadth collector may run every ten seconds and a loop that was late runs its collector
//! one second after the last run, so these divide by the time MEASURED between the two readings on the
//! collector's own clock (finding F-10 of the S1 QA).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use crate::wire::MetricPoint;

/// Two readings closer than this are one reading: a rate over a few milliseconds is noise (and a
/// clock that did not move, as in a test, is a division by zero).
pub(super) const MIN_SPAN: Duration = Duration::from_millis(100);

/// Two readings further apart than this are not a rate of "now": the collector was switched off in
/// between, or the loop was not sampling. The reading becomes the new baseline and no point is made.
pub(super) const MAX_SPAN: Duration = Duration::from_secs(300);

/// The longest label value the backend keeps whole (`MAX_LABEL_VALUE_CHARS` of its storage). A
/// longer value is cut at a character boundary, so that a device or interface with an absurd name
/// is one series and not a rejected point.
pub(super) const MAX_LABEL_CHARS: usize = 128;

/// The previous reading of a collector's counters and when it was taken.
pub(super) struct Previous<T> {
    slot: Mutex<Option<(Duration, T)>>,
}

impl<T> Previous<T> {
    pub(super) fn new() -> Self {
        Self {
            slot: Mutex::new(None),
        }
    }

    /// Put the reading `current`, taken at `at`, in place of the previous one, and return that one
    /// with the seconds between the two, when there is a usable one (not the first, not closer than
    /// [`MIN_SPAN`], not further than [`MAX_SPAN`]). A reading that is too close is NOT stored: the
    /// older one stays the baseline, so that the next reading has a span worth dividing by.
    pub(super) fn exchange(&self, at: Duration, current: T) -> Option<(f64, T)> {
        let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        match slot.take() {
            None => {
                *slot = Some((at, current));
                None
            }
            Some((then, previous)) => {
                let span = at.saturating_sub(then);
                if span < MIN_SPAN {
                    *slot = Some((then, previous));
                    return None;
                }
                *slot = Some((at, current));
                (span <= MAX_SPAN).then_some((span.as_secs_f64(), previous))
            }
        }
    }
}

/// How much a cumulative counter grew. `None` when it went backwards: a counter is reset by a driver
/// reload, a hot-plugged device or a container's namespace being replaced, and the difference
/// `now - before` of a reset is not a number of events. (The 64-bit counters of a 64-bit kernel do
/// not wrap in the lifetime of a machine.)
pub(super) fn growth(before: u64, now: u64) -> Option<u64> {
    now.checked_sub(before)
}

/// Events per second from the growth of a counter over `seconds`.
pub(super) fn per_second(growth: u64, seconds: f64) -> f64 {
    growth as f64 / seconds
}

/// A percentage, clamped to 0 to 100. (The product first, then one division: `part * 100 / whole` is
/// exact for the whole numbers the kernel counts, where `part / whole * 100` is off by a rounding.)
pub(super) fn percent(part: f64, whole: f64) -> f64 {
    if whole > 0.0 {
        (part * 100.0 / whole).clamp(0.0, 100.0)
    } else {
        0.0
    }
}

/// The metric points of one run. A value that is not a finite number is not emitted (the backend
/// counts it as malformed and drops it); a label value is bounded; a series (key and label values) is
/// emitted ONCE per run: two entities whose bounded names are the same (two mounts that share their
/// first 128 characters, two chips of one name) would otherwise be one series sent twice in one sample,
/// two rows the rollup averages (S1b QA, F-2). The first one wins.
#[derive(Default)]
pub(super) struct Points {
    points: Vec<MetricPoint>,
    seen: HashSet<String>,
}

impl Points {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn gauge(&mut self, key: &str, value: f64) {
        self.labelled(key, &[], value);
    }

    pub(super) fn labelled(&mut self, key: &str, labels: &[(&str, &str)], value: f64) {
        if !value.is_finite() {
            return;
        }
        let labels: HashMap<String, String> = labels
            .iter()
            .map(|(k, v)| ((*k).to_string(), bounded(v)))
            .collect();
        if !labels.is_empty() {
            let mut id = String::from(key);
            let mut names: Vec<&String> = labels.keys().collect();
            names.sort();
            for name in names {
                id.push('\u{0}');
                id.push_str(name);
                id.push('=');
                id.push_str(&labels[name]);
            }
            if !self.seen.insert(id) {
                return;
            }
        }
        self.points.push(MetricPoint {
            metric_key: key.to_string(),
            labels,
            value,
        });
    }

    pub(super) fn into_vec(self) -> Vec<MetricPoint> {
        self.points
    }
}

/// `value` cut to [`MAX_LABEL_CHARS`] characters.
pub(super) fn bounded(value: &str) -> String {
    match value.char_indices().nth(MAX_LABEL_CHARS) {
        Some((end, _)) => value[..end].to_string(),
        None => value.to_string(),
    }
}

/// The first `max` of `items` in name order: the entities of a series family (interfaces, devices,
/// mounts, sensors) are capped so that a host with hundreds of virtual interfaces or disks cannot
/// make a collector emit hundreds of series. The same entities win every time (the order is the
/// name's), so a series does not blink in and out. Returns how many were left out.
pub(super) fn capped<T>(
    mut items: Vec<T>,
    max: usize,
    name: impl Fn(&T) -> &str,
) -> (Vec<T>, usize) {
    items.sort_by(|a, b| name(a).cmp(name(b)));
    let left_out = items.len().saturating_sub(max);
    items.truncate(max);
    (items, left_out)
}
