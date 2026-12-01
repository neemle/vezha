//! Silencing: scoped silences with a start and an end, and recurring weekly maintenance windows.
//!
//! A silence covers an alert at `now` when `start <= now < end` (an `end <= start` silence covers nothing), its scope
//! matches the alert and, if it recurs, `now` falls in one of its weekly windows. The windows of one silence are
//! united. Several silences that cover one alert are united too: the one REPORTED is the oldest (`created_at`, then id),
//! and coverage lasts until the earliest end among the covering ones (the caller looks again then).
//!
//! The week is Monday-first and exactly 7 x 86 400 seconds long: a window is a start (weekday and minute of the local
//! day) and a duration, it may run past midnight and past the end of the week, and the timezone is a fixed offset from
//! UTC (no zone database, so no daylight saving: a leap day is a day like any other). A window with a weekday above 6, a
//! start minute of 1 440 or more or a zero duration covers nothing, so a malformed window never silences.
use super::routing::Scope;
use super::types::{AlertKey, Secs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Seconds in a day.
pub const DAY_SECS: i64 = 86_400;
/// Seconds in a week.
pub const WEEK_SECS: i64 = 7 * DAY_SECS;
/// The largest UTC offset accepted either way (18 hours); a bigger one is clamped.
pub const MAX_UTC_OFFSET_SECS: i32 = 18 * 3_600;
const EPOCH_MONDAY_SHIFT: i64 = 3 * DAY_SECS;

/// One weekly window: `weekday` 0 (Monday) to 6 (Sunday), `start_minute` 0 to 1 439 of the local day, a duration in
/// minutes (at most a week counts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeeklyWindow {
    pub weekday: u8,
    pub start_minute: u16,
    pub duration_minutes: u32,
}

impl WeeklyWindow {
    fn is_valid(&self) -> bool {
        self.weekday <= 6 && self.start_minute < 1_440 && self.duration_minutes > 0
    }

    fn start_secs(&self) -> i64 {
        i64::from(self.weekday) * DAY_SECS + i64::from(self.start_minute) * 60
    }

    fn length_secs(&self) -> i64 {
        (i64::from(self.duration_minutes) * 60).min(WEEK_SECS)
    }

    /// The seconds left of this window at the week position `pos`; `None` when it does not cover `pos`.
    fn remaining(&self, pos: i64) -> Option<i64> {
        if !self.is_valid() {
            return None;
        }
        let elapsed = (pos - self.start_secs()).rem_euclid(WEEK_SECS);
        let length = self.length_secs();
        (elapsed < length).then_some(length - elapsed)
    }
}

/// A weekly recurrence in a fixed-offset timezone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recurrence {
    pub utc_offset_secs: i32,
    pub windows: Vec<WeeklyWindow>,
}

impl Recurrence {
    /// The position of `now` in the local week, in seconds from Monday 00:00.
    pub fn week_position(&self, now: Secs) -> i64 {
        let offset = i64::from(
            self.utc_offset_secs
                .clamp(-MAX_UTC_OFFSET_SECS, MAX_UTC_OFFSET_SECS),
        );
        now.saturating_add(offset)
            .saturating_add(EPOCH_MONDAY_SHIFT)
            .rem_euclid(WEEK_SECS)
    }

    /// The seconds until the window that covers `now` the longest ends; `None` when no window covers `now`.
    pub fn remaining_at(&self, now: Secs) -> Option<i64> {
        let pos = self.week_position(now);
        self.windows
            .iter()
            .filter_map(|window| window.remaining(pos))
            .max()
    }
}

/// One silence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Silence {
    pub id: Uuid,
    pub creator: Uuid,
    pub created_at: Secs,
    pub comment: String,
    pub scope: Scope,
    pub start: Secs,
    pub end: Secs,
    pub recurrence: Option<Recurrence>,
}

impl Silence {
    /// Has the silence ended for good?
    pub fn is_expired(&self, now: Secs) -> bool {
        now >= self.end
    }

    /// Is the silence in force at `now`, whatever it is scoped to?
    pub fn is_in_force(&self, now: Secs) -> bool {
        self.start <= now
            && now < self.end
            && self
                .recurrence
                .as_ref()
                .is_none_or(|rec| rec.remaining_at(now).is_some())
    }

    pub fn covers(&self, key: &AlertKey, labels: &BTreeMap<String, String>, now: Secs) -> bool {
        self.is_in_force(now) && self.scope.matches(key, labels)
    }

    /// When the coverage that holds at `now` ends: the end of the silence or of the window, the earlier.
    pub fn coverage_ends_at(&self, now: Secs) -> Secs {
        let window_end = self
            .recurrence
            .as_ref()
            .and_then(|rec| rec.remaining_at(now))
            .map(|left| now.saturating_add(left));
        window_end.map_or(self.end, |end| end.min(self.end))
    }
}

/// How an alert is silenced at one moment: the silence reported, and the time to look again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coverage {
    pub silence: Uuid,
    pub until: Secs,
}

/// The coverage of an alert at `now`, or `None` when no silence covers it.
pub fn coverage(
    silences: &[Silence],
    key: &AlertKey,
    labels: &BTreeMap<String, String>,
    now: Secs,
) -> Option<Coverage> {
    let covering: Vec<&Silence> = silences
        .iter()
        .filter(|silence| silence.covers(key, labels, now))
        .collect();
    let reported = covering
        .iter()
        .min_by_key(|silence| (silence.created_at, silence.id))?;
    let until = covering
        .iter()
        .map(|silence| silence.coverage_ends_at(now))
        .min()?;
    Some(Coverage {
        silence: reported.id,
        until,
    })
}
