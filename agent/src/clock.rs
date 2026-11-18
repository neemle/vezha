//! The one place that knows which date-time crate the agent uses
//! (VEZHA-52 phase 3).
//!
//! Every other module talks to this one: `Timestamp` (a UTC instant) and the few
//! operations the agent needs (the clock, RFC 3339 text, the access-log time
//! format, the integrity snapshot names, the on-disk watch configuration). The
//! formats are the ones the agent has always produced and read, because they are
//! part of what is sent to the server and what older agents left on disk, and
//! `clock/tests.rs` pins them.
//!
//! Behaviours that look odd but are pinned on purpose:
//!
//! * `to_rfc3339` ends in `+00:00` (never `Z`) and prints the fraction as 0, 3,
//!   6 or 9 digits; the JSON written for `Timestamp` (watch configuration files)
//!   is the same text with `Z`, as it always was, and is read back by the
//!   permissive reader.
//! * `parse_rfc3339` is the strict reader, `parse_clf` the `%d/%b/%Y:%H:%M:%S %z`
//!   access-log reader and `parse_snapshot` the `%Y%m%dT%H%M%SZ` reader.
//! * the arithmetic panics on overflow like the operators it replaces, and a
//!   duration is bounded (`i64::MAX / 1000` seconds).

use std::time::SystemTime;

use chrono::{DateTime, Duration, NaiveDateTime, Utc};

/// A UTC instant. `Default` is the Unix epoch.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(transparent)]
pub struct Timestamp(DateTime<Utc>);

/// The current instant.
pub fn now() -> Timestamp {
    Timestamp(Utc::now())
}

/// Seconds since the Unix epoch, now.
pub fn unix_now() -> i64 {
    Utc::now().timestamp()
}

/// The instant of a `SystemTime` (a file's modification time).
pub fn from_system_time(t: SystemTime) -> Timestamp {
    Timestamp(DateTime::<Utc>::from(t))
}

/// The instant `secs` seconds and `nanos` nanoseconds after the epoch, `None`
/// when out of range.
pub fn from_unix(secs: i64, nanos: u32) -> Option<Timestamp> {
    DateTime::from_timestamp(secs, nanos).map(Timestamp)
}

/// Seconds since the Unix epoch (floor).
pub fn unix_secs(t: Timestamp) -> i64 {
    t.0.timestamp()
}

/// `t` plus `days` (negative moves back). Panics on overflow.
pub fn plus_days(t: Timestamp, days: i64) -> Timestamp {
    Timestamp(t.0 + Duration::days(days))
}

/// `t` minus `days`. Panics on overflow.
pub fn minus_days(t: Timestamp, days: i64) -> Timestamp {
    Timestamp(t.0 - Duration::days(days))
}

/// An instant as RFC 3339 in UTC: `2020-02-29T12:34:56+00:00`, with `.fff`,
/// `.ffffff` or `.fffffffff` when there is a fraction.
pub fn to_rfc3339(t: Timestamp) -> String {
    t.0.to_rfc3339()
}

/// Strict RFC 3339, converted to UTC.
pub fn parse_rfc3339(s: &str) -> Option<Timestamp> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| Timestamp(d.with_timezone(&Utc)))
}

/// An access-log time, `20/Apr/2026:10:12:34 +0000`, converted to UTC.
pub fn parse_clf(s: &str) -> Option<Timestamp> {
    DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z")
        .ok()
        .map(|d| Timestamp(d.with_timezone(&Utc)))
}

/// The name of an integrity snapshot, `20260422T040000Z`.
pub fn parse_snapshot(s: &str) -> Option<Timestamp> {
    NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%SZ")
        .ok()
        .map(|d| Timestamp(d.and_utc()))
}

/// The name of an integrity snapshot for an instant.
pub fn format_snapshot(t: Timestamp) -> String {
    t.0.format("%Y%m%dT%H%M%SZ").to_string()
}

/// The UTC date of an epoch second as `YYYY-MM-DD`, `None` when out of range.
pub fn epoch_date(epoch: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp(epoch, 0).map(|dt| dt.format("%Y-%m-%d").to_string())
}

#[cfg(test)]
mod tests;
