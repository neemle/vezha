//! The one place that knows which date-time crate the backend uses
//! (VEZHA-52 phase 3).
//!
//! Every other module talks to this one: it names `Timestamp` (a UTC instant,
//! what a `timestamptz` column maps to) and `Day` (a calendar date, what a
//! `date` column maps to) and the handful of operations the handlers need. The
//! point of the seam is that the crate behind it can change without any API
//! output changing: the formats below are the formats the API has always
//! produced (chrono's), and `datetime_tests` pins them, so a replacement of the
//! crate is proved against the same assertions.
//!
//! Behaviours that look odd but are pinned on purpose (changing them is a
//! behaviour change, not a refactor):
//!
//! * `to_rfc3339` ends in `+00:00` (never `Z`) and prints the fraction as 0, 3,
//!   6 or 9 digits (never trimmed: `.100`, not `.1`).
//! * `parse_rfc3339` is the strict reader (`DateTime::parse_from_rfc3339`),
//!   `parse_rfc3339_lax` is the permissive one (`str::parse::<DateTime<Utc>>`),
//!   which also accepts `+0200`, a space before the offset, surrounding blanks
//!   at the front and a leap second. Different handlers use different ones.
//! * `add_months` clamps the day to the end of the target month and PANICS when
//!   the result is out of range (VEZHA-79: the licence endpoint casts a negative
//!   `durationMonths` to `u32`, so it panics instead of answering 400).
//! * The arithmetic helpers panic on overflow, as the operators they replace.

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, NaiveTime, Utc};

/// A UTC instant.
pub(crate) type Timestamp = DateTime<Utc>;

/// A calendar date without a time zone.
pub(crate) type Day = NaiveDate;

// -- clock ------------------------------------------------------------------

/// The current instant.
pub(crate) fn now() -> Timestamp {
    Utc::now()
}

/// Seconds since the Unix epoch, now.
pub(crate) fn unix_now() -> i64 {
    Utc::now().timestamp()
}

/// The current date in UTC (NOT the database's `CURRENT_DATE`: VEZHA-180).
pub(crate) fn today() -> Day {
    Utc::now().date_naive()
}

/// The UTC date one day from now (the default licence start).
pub(crate) fn tomorrow() -> Day {
    (Utc::now() + Duration::days(1)).date_naive()
}

// -- instants ---------------------------------------------------------------

/// `t` plus `seconds` (negative moves back). Panics on overflow.
pub(crate) fn plus_seconds(t: Timestamp, seconds: i64) -> Timestamp {
    t + Duration::seconds(seconds)
}

/// `t` minus `seconds`. Panics on overflow.
pub(crate) fn minus_seconds(t: Timestamp, seconds: i64) -> Timestamp {
    t - Duration::seconds(seconds)
}

/// `t` plus `minutes`. Panics on overflow.
pub(crate) fn plus_minutes(t: Timestamp, minutes: i64) -> Timestamp {
    t + Duration::minutes(minutes)
}

/// `t` minus `minutes`. Panics on overflow.
pub(crate) fn minus_minutes(t: Timestamp, minutes: i64) -> Timestamp {
    t - Duration::minutes(minutes)
}

/// `t` plus `hours`. Panics on overflow.
pub(crate) fn plus_hours(t: Timestamp, hours: i64) -> Timestamp {
    t + Duration::hours(hours)
}

/// Whole seconds from `earlier` to `later`, truncated toward zero.
pub(crate) fn seconds_between(later: Timestamp, earlier: Timestamp) -> i64 {
    (later - earlier).num_seconds()
}

/// Whole milliseconds from `earlier` to `later`, truncated toward zero.
pub(crate) fn millis_between(later: Timestamp, earlier: Timestamp) -> i64 {
    (later - earlier).num_milliseconds()
}

/// Seconds since the Unix epoch (floor).
pub(crate) fn unix_secs(t: Timestamp) -> i64 {
    t.timestamp()
}

/// The sub-second part, in nanoseconds.
pub(crate) fn subsec_nanos(t: Timestamp) -> u32 {
    t.timestamp_subsec_nanos()
}

/// The instant `secs` seconds and `nanos` nanoseconds after the epoch, `None`
/// when out of range (what a protobuf `Timestamp` is read with).
pub(crate) fn from_unix(secs: i64, nanos: u32) -> Option<Timestamp> {
    DateTime::from_timestamp(secs, nanos)
}

/// 23:59:59 UTC of a date (the instant a licence is reported to end).
pub(crate) fn end_of_day(day: Day) -> Timestamp {
    day.and_time(NaiveTime::from_hms_opt(23, 59, 59).unwrap())
        .and_utc()
}

// -- dates ------------------------------------------------------------------

/// `day` plus `days` (negative moves back). Panics on overflow.
pub(crate) fn plus_days(day: Day, days: i64) -> Day {
    day + Duration::days(days)
}

/// Whole days from `earlier` to `later`.
pub(crate) fn days_between(later: Day, earlier: Day) -> i64 {
    (later - earlier).num_days()
}

/// `day` plus `months` calendar months; the day of the month is clamped to the
/// last day of the target month (31 Jan + 1 month = 28/29 Feb). PANICS when the
/// result leaves the supported range (VEZHA-79).
pub(crate) fn add_months(day: Day, months: u32) -> Day {
    day + chrono::Months::new(months)
}

/// The year and the month (1..=12) of a date.
pub(crate) fn year_month(day: Day) -> (i32, u32) {
    (day.year(), day.month())
}

/// A date as `YYYY-MM-DD` (a year outside 0..=9999 gets a sign: `+10353-05-01`,
/// `-0001-01-01`).
pub(crate) fn day_to_string(day: Day) -> String {
    day.to_string()
}

// -- text -------------------------------------------------------------------

/// An instant as RFC 3339 in UTC, the format of every date-time field of the
/// API: `2020-02-29T12:34:56+00:00`, with `.fff`, `.ffffff` or `.fffffffff`
/// when there is a fraction.
pub(crate) fn to_rfc3339(t: Timestamp) -> String {
    t.to_rfc3339()
}

/// Strict RFC 3339 (`DateTime::parse_from_rfc3339`), converted to UTC.
pub(crate) fn parse_rfc3339(s: &str) -> Option<Timestamp> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

/// The permissive reader (`str::parse::<DateTime<Utc>>`), used by the customer
/// list filters.
pub(crate) fn parse_rfc3339_lax(s: &str) -> Option<Timestamp> {
    s.parse::<DateTime<Utc>>().ok()
}

/// `YYYY-MM-DDTHH:MM:SS` without an offset, read as UTC.
pub(crate) fn parse_naive_utc(s: &str) -> Option<Timestamp> {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S")
        .ok()
        .map(|d| d.and_utc())
}

/// `YYYY-MM-DD` (`%Y-%m-%d`).
pub(crate) fn parse_day(s: &str) -> Option<Day> {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// The hour (0..=23) of an instant in UTC.
    pub(crate) fn hour_utc(t: Timestamp) -> u32 {
        use chrono::Timelike;
        t.hour()
    }

    /// An instant from `YYYY-MM-DD hh:mm:ss` read in UTC (a test fixture
    /// helper: panics on a bad literal).
    pub(crate) fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Timestamp {
        NaiveDate::from_ymd_opt(y, mo, d)
            .and_then(|date| date.and_hms_opt(h, mi, s))
            .expect("a valid test instant")
            .and_utc()
    }

    /// A date from year, month, day (panics on a bad literal).
    pub(crate) fn ymd(y: i32, m: u32, d: u32) -> Day {
        NaiveDate::from_ymd_opt(y, m, d).expect("a valid test date")
    }

    /// An instant `micros` microseconds after the epoch.
    pub(crate) fn from_micros(micros: i64) -> Timestamp {
        DateTime::from_timestamp_micros(micros).expect("a valid test instant")
    }

    /// The UTC date of an instant.
    pub(crate) fn day_of(t: Timestamp) -> Day {
        t.date_naive()
    }

    /// `t` minus `millis` milliseconds.
    pub(crate) fn minus_millis(t: Timestamp, millis: i64) -> Timestamp {
        t - Duration::milliseconds(millis)
    }

    /// `t` minus a standard-library duration (the bootstrap-token ageing seam).
    pub(crate) fn minus_duration(t: Timestamp, by: std::time::Duration) -> Timestamp {
        t - Duration::from_std(by).expect("a small duration")
    }

    /// `hh:mm:ss` of an instant in UTC.
    pub(crate) fn hms(t: Timestamp) -> String {
        t.format("%H:%M:%S").to_string()
    }

    /// Seconds since the epoch of a certificate time (`%y%m%d%H%M%SZ` for UTCTime,
    /// `%Y%m%d%H%M%SZ` for GeneralizedTime).
    pub(crate) fn unix_of_utc_digits(text: &str, format: &str) -> Option<i64> {
        NaiveDateTime::parse_from_str(text, format)
            .ok()
            .map(|d| d.and_utc().timestamp())
    }
}
