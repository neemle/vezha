//! Flapping: an alert that opens and clears again and again is held back, not notified over and over.
//!
//! The history of one alert key is the times of its transitions (an open, a clear). The alert flaps at `now` when at
//! least `max_transitions` of them are less than `window_secs` old. A window of zero or less, or a maximum of zero,
//! means flap detection is off. While an alert flaps its new notices are held (a clear to targets that were notified is
//! not: they must hear that it ended); when it stops flapping, what was held goes out.
use super::types::Secs;
use serde::{Deserialize, Serialize};

/// The most transitions one history keeps; older ones are dropped first.
pub const MAX_HISTORY: usize = 256;

/// The flap detector's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlapConfig {
    pub window_secs: i64,
    pub max_transitions: u32,
}

impl FlapConfig {
    fn is_on(&self) -> bool {
        self.window_secs > 0 && self.max_transitions > 0
    }

    fn is_recent(&self, transition: Secs, now: Secs) -> bool {
        now.saturating_sub(transition) < self.window_secs
    }
}

/// Is the alert whose transitions are `history` flapping at `now`?
pub fn is_flapping(history: &[Secs], config: &FlapConfig, now: Secs) -> bool {
    if !config.is_on() {
        return false;
    }
    let recent = history
        .iter()
        .filter(|transition| config.is_recent(**transition, now))
        .count();
    recent >= config.max_transitions as usize
}

/// When the alert stops flapping if no further transition happens: the time the oldest transition that keeps the count
/// at the maximum leaves the window. `None` when it is not flapping.
pub fn flapping_ends_at(history: &[Secs], config: &FlapConfig, now: Secs) -> Option<Secs> {
    if !is_flapping(history, config, now) {
        return None;
    }
    let mut recent: Vec<Secs> = history
        .iter()
        .copied()
        .filter(|t| config.is_recent(*t, now))
        .collect();
    recent.sort_unstable();
    let excess = recent.len() - config.max_transitions as usize;
    recent
        .get(excess)
        .map(|oldest| oldest.saturating_add(config.window_secs))
}

/// Adds a transition at `now` and forgets the ones that left the window (and the oldest past `MAX_HISTORY`).
pub fn record_transition(history: &mut Vec<Secs>, config: &FlapConfig, now: Secs) {
    history.retain(|transition| config.is_recent(*transition, now));
    history.push(now);
    if history.len() > MAX_HISTORY {
        let surplus = history.len() - MAX_HISTORY;
        history.drain(..surplus);
    }
}

/// Is the history worth keeping at `now`?
pub fn has_recent(history: &[Secs], config: &FlapConfig, now: Secs) -> bool {
    history
        .iter()
        .any(|transition| config.is_recent(*transition, now))
}
