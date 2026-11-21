//! The one place that knows which date-time crate the backend uses
//! (VEZHA-52 phase 3).
//!
//! Every other module talks to this one: it names `Timestamp` (a UTC instant,
//! what a `timestamptz` column maps to) and `Day` (a calendar date, what a
//! `date` column maps to) and the handful of operations the handlers need. The
//! types are `time` 0.3 values behind two small wrappers; chrono (unmaintained,
//! RUSTSEC-2026-0543) is gone. The wrappers and the functions below keep what
//! chrono did, because the API output must not change and `datetime_tests`
//! pins it:
//!
//! * the range is chrono's (the years -262143 ..= 262142), not `time`'s, both in
//!   the arithmetic below and when a value is read from Postgres (`infinity`
//!   is an error, as it always was);
//! * `to_rfc3339` ends in `+00:00` (never `Z`) and prints the fraction as 0, 3,
//!   6 or 9 digits (never trimmed: `.100`, not `.1`); a year outside 0..=9999
//!   carries a sign (`+10353-05-01`, `-0001-01-01`);
//! * `parse_rfc3339` is the strict reader (chrono's `parse_from_rfc3339`) and
//!   `parse_rfc3339_lax` the permissive one (chrono's `str::parse`, which also
//!   takes `+0200`, blanks around the fields, a `UTC` suffix and a signed
//!   year); different handlers use different ones, and the parsers below are
//!   transcriptions of chrono's scanners, checked against it on a few hundred
//!   thousand generated inputs when the crate was replaced;
//! * `add_months` clamps the day to the end of the target month and answers
//!   `None` when the result is out of range (it panicked until VEZHA-130: the
//!   licence endpoint cast a negative `durationMonths` to `u32`; it now
//!   validates the duration and answers 400);
//! * the arithmetic helpers panic on overflow, as the operators they replace,
//!   and a duration is bounded like chrono's (`i64::MAX / 1000` seconds);
//! * a leap second (`:60`) has no `time` representation: it is read as the
//!   first instant of the next minute (chrono kept a distinct `:60` value and
//!   printed it back as `:60`). It is the one known difference.

use std::error::Error;
use std::fmt::Write as _;

use bytes::BytesMut;
use time::{Date, Duration, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};
use tokio_postgres::types::{FromSql, IsNull, ToSql, Type, to_sql_checked};

type BoxError = Box<dyn Error + Sync + Send>;

/// The first and the last year a value may have (chrono's `NaiveDate` range).
const MIN_YEAR: i32 = -262_143;
const MAX_YEAR: i32 = 262_142;

/// The largest number of whole seconds a duration holds (chrono: `i64::MAX`
/// milliseconds).
const MAX_DELTA_SECS: i64 = i64::MAX / 1000;

fn year_in_range(year: i32) -> bool {
    (MIN_YEAR..=MAX_YEAR).contains(&year)
}

// -- the types --------------------------------------------------------------

/// A UTC instant with nanosecond precision, inside the supported year range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Timestamp(OffsetDateTime);

impl Timestamp {
    /// `None` when the instant is outside the supported range.
    fn checked(t: OffsetDateTime) -> Option<Timestamp> {
        let t = t.to_offset(UtcOffset::UTC);
        year_in_range(t.year()).then_some(Timestamp(t))
    }
}

impl ToSql for Timestamp {
    fn to_sql(&self, ty: &Type, out: &mut BytesMut) -> Result<IsNull, BoxError> {
        self.0.to_sql(ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        <OffsetDateTime as ToSql>::accepts(ty)
    }

    to_sql_checked!();
}

impl<'a> FromSql<'a> for Timestamp {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Timestamp, BoxError> {
        let t = <OffsetDateTime as FromSql>::from_sql(ty, raw)?;
        Timestamp::checked(t).ok_or_else(|| "value too large to decode".into())
    }

    fn accepts(ty: &Type) -> bool {
        <OffsetDateTime as FromSql>::accepts(ty)
    }
}

/// A calendar date without a time zone, inside the supported year range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Day(Date);

impl Day {
    /// `None` when the date is outside the supported range.
    fn checked(d: Date) -> Option<Day> {
        year_in_range(d.year()).then_some(Day(d))
    }
}

impl ToSql for Day {
    fn to_sql(&self, ty: &Type, out: &mut BytesMut) -> Result<IsNull, BoxError> {
        self.0.to_sql(ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        <Date as ToSql>::accepts(ty)
    }

    to_sql_checked!();
}

impl<'a> FromSql<'a> for Day {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Day, BoxError> {
        let d = <Date as FromSql>::from_sql(ty, raw)?;
        Day::checked(d).ok_or_else(|| "value too large to decode".into())
    }

    fn accepts(ty: &Type) -> bool {
        <Date as FromSql>::accepts(ty)
    }
}

// -- clock ------------------------------------------------------------------

/// The current instant.
pub(crate) fn now() -> Timestamp {
    Timestamp(OffsetDateTime::now_utc())
}

/// Seconds since the Unix epoch, now.
pub(crate) fn unix_now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// The current date in UTC (NOT the database's `CURRENT_DATE`). Test-only since VEZHA-180: no
/// production code takes a licence date, a day count or a label from the application's date,
/// because every licence check compares with `CURRENT_DATE`, which follows the database's time
/// zone, so anything made from this date is off by a day for hours every day when that zone is
/// not UTC. The database makes those dates in SQL (`CURRENT_DATE`); the tests use this to
/// know whether a zone shows another day than UTC right now.
#[cfg(test)]
pub(crate) fn today() -> Day {
    Day(OffsetDateTime::now_utc().date())
}

/// The UTC date one day from now (test-only, see `today`).
#[cfg(test)]
pub(crate) fn tomorrow() -> Day {
    plus_days(today(), 1)
}

// -- instants ---------------------------------------------------------------

/// A duration of `seconds`, bounded like chrono's (panics outside the bound).
fn delta(seconds: i64) -> Duration {
    assert!(
        (-MAX_DELTA_SECS - 1..=MAX_DELTA_SECS).contains(&seconds),
        "Duration out of bounds"
    );
    Duration::seconds(seconds)
}

/// `seconds` scaled by `unit` (60, 3600), panicking on overflow like chrono.
fn delta_of(count: i64, unit: i64) -> Duration {
    delta(count.checked_mul(unit).expect("Duration out of bounds"))
}

fn shifted_forward(t: Timestamp, by: Duration) -> Timestamp {
    t.0.checked_add(by)
        .and_then(Timestamp::checked)
        .expect("`DateTime + TimeDelta` overflowed")
}

fn shifted_back(t: Timestamp, by: Duration) -> Timestamp {
    t.0.checked_sub(by)
        .and_then(Timestamp::checked)
        .expect("`DateTime - TimeDelta` overflowed")
}

/// `t` plus `seconds` (negative moves back). Panics on overflow.
pub(crate) fn plus_seconds(t: Timestamp, seconds: i64) -> Timestamp {
    shifted_forward(t, delta(seconds))
}

/// `t` minus `seconds`. Panics on overflow.
pub(crate) fn minus_seconds(t: Timestamp, seconds: i64) -> Timestamp {
    shifted_back(t, delta(seconds))
}

/// `t` plus `minutes`. Panics on overflow.
pub(crate) fn plus_minutes(t: Timestamp, minutes: i64) -> Timestamp {
    shifted_forward(t, delta_of(minutes, 60))
}

/// `t` minus `minutes`. Panics on overflow.
pub(crate) fn minus_minutes(t: Timestamp, minutes: i64) -> Timestamp {
    shifted_back(t, delta_of(minutes, 60))
}

/// `t` plus `hours`. Panics on overflow.
pub(crate) fn plus_hours(t: Timestamp, hours: i64) -> Timestamp {
    shifted_forward(t, delta_of(hours, 3600))
}

/// Whole seconds from `earlier` to `later`, truncated toward zero.
pub(crate) fn seconds_between(later: Timestamp, earlier: Timestamp) -> i64 {
    (later.0 - earlier.0).whole_seconds()
}

/// Whole milliseconds from `earlier` to `later`, truncated toward zero.
pub(crate) fn millis_between(later: Timestamp, earlier: Timestamp) -> i64 {
    i64::try_from((later.0 - earlier.0).whole_milliseconds()).expect("a bounded difference")
}

/// Seconds since the Unix epoch (floor).
pub(crate) fn unix_secs(t: Timestamp) -> i64 {
    t.0.unix_timestamp()
}

/// The sub-second part, in nanoseconds.
pub(crate) fn subsec_nanos(t: Timestamp) -> u32 {
    t.0.nanosecond()
}

/// The instant `secs` seconds and `nanos` nanoseconds after the epoch, `None`
/// when out of range (what a protobuf `Timestamp` is read with). A nanosecond
/// field of 1e9 or more is a leap second, accepted only in the last second of
/// a minute and read as the next instant (see the module notes).
pub(crate) fn from_unix(secs: i64, nanos: u32) -> Option<Timestamp> {
    if nanos >= 2_000_000_000 {
        return None;
    }
    let (nanos, leap) = if nanos >= 1_000_000_000 {
        if secs.rem_euclid(60) != 59 {
            return None;
        }
        (nanos - 1_000_000_000, true)
    } else {
        (nanos, false)
    };
    let t = OffsetDateTime::from_unix_timestamp(secs)
        .ok()?
        .replace_nanosecond(nanos)
        .ok()?;
    // the range is checked on the second the leap second belongs to, as chrono did
    let at = Timestamp::checked(t)?;
    if leap {
        // the next instant must stay inside the range too: a leap second at the very
        // last second of the range would otherwise become the first of year 262143
        // (the text readers reject it the same way)
        Timestamp::checked(at.0.checked_add(Duration::SECOND)?)
    } else {
        Some(at)
    }
}

/// 23:59:59 UTC of a date (the instant a licence is reported to end).
pub(crate) fn end_of_day(day: Day) -> Timestamp {
    let end = Time::from_hms(23, 59, 59).expect("a valid time of day");
    Timestamp(PrimitiveDateTime::new(day.0, end).assume_utc())
}

// -- dates ------------------------------------------------------------------

/// `day` plus `days` (negative moves back). Panics on overflow. Test-only since VEZHA-180 (its
/// last production callers made licence dates from the application's clock).
#[cfg(test)]
pub(crate) fn plus_days(day: Day, days: i64) -> Day {
    let by = delta_of(days, 86_400);
    day.0
        .checked_add(by)
        .and_then(Day::checked)
        .expect("`NaiveDate + TimeDelta` overflowed")
}

/// Whole days from `earlier` to `later`. The licence-days metrics count the days between the
/// database's `CURRENT_DATE` (read in the statement that loads the assignments, VEZHA-180) and
/// the winning assignment's end date (VEZHA-162); the tests use it to build their expectations.
pub(crate) fn days_between(later: Day, earlier: Day) -> i64 {
    (later.0 - earlier.0).whole_days()
}

/// `day` plus `months` calendar months; the day of the month is clamped to the
/// last day of the target month (31 Jan + 1 month = 28/29 Feb). `None` when the
/// result leaves the supported range, for any input (it used to panic, VEZHA-79;
/// the licence route refuses such a duration with a 400 since VEZHA-130).
pub(crate) fn add_months(day: Day, months: u32) -> Option<Day> {
    if months == 0 {
        return Some(day);
    }
    // chrono: more than i32::MAX months is refused outright
    let months = i32::try_from(months).ok()?;
    let total = (day.0.year() * 12 + day.0.month() as i32 - 1).checked_add(months)?;
    let year = total.div_euclid(12);
    let month = Month::try_from(total.rem_euclid(12) as u8 + 1).ok()?;
    // clamp the day in case the new month is shorter
    let last = month.length(year);
    let date = Date::from_calendar_date(year, month, day.0.day().min(last)).ok()?;
    Day::checked(date)
}

/// The year and the month (1..=12) of a date.
pub(crate) fn year_month(day: Day) -> (i32, u32) {
    (day.0.year(), day.0.month() as u32)
}

// -- text -------------------------------------------------------------------

/// A year as chrono prints it: four digits from 0 to 9999, otherwise signed.
fn push_year(out: &mut String, year: i32) {
    if (0..=9999).contains(&year) {
        let _ = write!(out, "{year:04}");
    } else {
        let _ = write!(out, "{year:+05}");
    }
}

/// A date as `YYYY-MM-DD` (a year outside 0..=9999 gets a sign: `+10353-05-01`,
/// `-0001-01-01`).
pub(crate) fn day_to_string(day: Day) -> String {
    let mut out = String::with_capacity(11);
    push_year(&mut out, day.0.year());
    let _ = write!(out, "-{:02}-{:02}", day.0.month() as u8, day.0.day());
    out
}

/// An instant as RFC 3339 in UTC, the format of every date-time field of the
/// API: `2020-02-29T12:34:56+00:00`, with `.fff`, `.ffffff` or `.fffffffff`
/// when there is a fraction.
pub(crate) fn to_rfc3339(t: Timestamp) -> String {
    let t = t.0;
    let mut out = String::with_capacity(36);
    push_year(&mut out, t.year());
    let _ = write!(
        out,
        "-{:02}-{:02}T{:02}:{:02}:{:02}",
        t.month() as u8,
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    let nanos = t.nanosecond();
    if nanos == 0 {
    } else if nanos.is_multiple_of(1_000_000) {
        let _ = write!(out, ".{:03}", nanos / 1_000_000);
    } else if nanos.is_multiple_of(1_000) {
        let _ = write!(out, ".{:06}", nanos / 1_000);
    } else {
        let _ = write!(out, ".{nanos:09}");
    }
    out.push_str("+00:00");
    out
}

// The scanners below follow chrono's `format::scan` / `format::parse` rule for
// rule (leading blanks before every number, number widths, the nanosecond
// scale, the offset forms), so that the same strings are accepted.

type Scanned<'a, T> = Option<(&'a str, T)>;

/// `scan::number`: `min..=max` ASCII digits.
fn number(s: &str, min: usize, max: usize) -> Scanned<'_, i64> {
    let bytes = s.as_bytes();
    if bytes.len() < min {
        return None;
    }
    let mut n = 0i64;
    for (i, c) in bytes.iter().copied().take(max).enumerate() {
        if !c.is_ascii_digit() {
            if i < min {
                return None;
            }
            return Some((&s[i..], n));
        }
        n = n.checked_mul(10)?.checked_add(i64::from(c - b'0'))?;
    }
    Some((&s[max.min(bytes.len())..], n))
}

/// A numeric field of at most `width` digits, after any blanks.
fn field(s: &str, width: usize) -> Scanned<'_, i64> {
    number(s.trim_start(), 1, width)
}

/// The year field: after any blanks, `-`/`+` and any number of digits, or up to
/// four digits without a sign.
fn year_field(s: &str) -> Scanned<'_, i64> {
    let s = s.trim_start();
    if let Some(rest) = s.strip_prefix('-') {
        let (rest, v) = number(rest, 1, usize::MAX)?;
        Some((rest, 0i64.checked_sub(v)?))
    } else if let Some(rest) = s.strip_prefix('+') {
        number(rest, 1, usize::MAX)
    } else {
        number(s, 1, 4)
    }
}

/// `scan::nanosecond`: 1 to 9 digits scaled to nanoseconds, further digits skipped.
fn nanosecond(s: &str) -> Scanned<'_, u32> {
    const SCALE: [u32; 10] = [
        0,
        100_000_000,
        10_000_000,
        1_000_000,
        100_000,
        10_000,
        1_000,
        100,
        10,
        1,
    ];
    let original = s.len();
    let (rest, v) = number(s, 1, 9)?;
    let consumed = original - rest.len();
    let v = u32::try_from(v).ok()?.checked_mul(SCALE[consumed])?;
    Some((rest.trim_start_matches(|c: char| c.is_ascii_digit()), v))
}

/// `scan::timezone_offset` with `Z`/`z`, the `−` (U+2212) sign and mandatory
/// minutes allowed, as both RFC 3339 readers use it.
fn timezone_offset(s: &str, consume_colon: fn(&str) -> Option<&str>) -> Scanned<'_, i32> {
    if let Some(&(b'Z' | b'z')) = s.as_bytes().first() {
        return Some((&s[1..], 0));
    }
    let (negative, rest) = match s.chars().next()? {
        '+' => (false, &s[1..]),
        '-' => (true, &s[1..]),
        '\u{2212}' => (true, &s['\u{2212}'.len_utf8()..]),
        _ => return None,
    };
    let bytes = rest.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_digit() || !bytes[1].is_ascii_digit() {
        return None;
    }
    let hours = i32::from((bytes[0] - b'0') * 10 + (bytes[1] - b'0'));
    let rest = consume_colon(&rest[2..])?;
    let bytes = rest.as_bytes();
    if bytes.len() < 2 || !(b'0'..=b'5').contains(&bytes[0]) || !bytes[1].is_ascii_digit() {
        return None;
    }
    let minutes = i32::from((bytes[0] - b'0') * 10 + (bytes[1] - b'0'));
    let seconds = hours * 3600 + minutes * 60;
    Some((&rest[2..], if negative { -seconds } else { seconds }))
}

/// The strict reader needs a colon between the hours and the minutes of an offset.
fn colon_required(s: &str) -> Option<&str> {
    s.strip_prefix(':')
}

/// The permissive reader takes any run of colons and blanks (also none).
fn colon_or_space(s: &str) -> Option<&str> {
    Some(s.trim_start_matches(|c: char| c == ':' || c.is_whitespace()))
}

/// The calendar and clock fields of a parsed value, put together the way
/// chrono's `Parsed::to_datetime` does: validate the fields, take the offset
/// off, stay inside the supported range. A leap second (`second == 60`) is the
/// following second.
struct Fields {
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    nanos: u32,
    offset_seconds: i32,
}

impl Fields {
    fn date(&self) -> Option<Date> {
        let year = i32::try_from(self.year).ok()?;
        if !year_in_range(year) {
            return None;
        }
        let month = Month::try_from(u8::try_from(self.month).ok()?).ok()?;
        Date::from_calendar_date(year, month, u8::try_from(self.day).ok()?).ok()
    }

    fn timestamp(&self) -> Option<Timestamp> {
        let date = self.date()?;
        let (second, leap) = if self.second == 60 {
            (59, true)
        } else {
            (self.second, false)
        };
        let time = Time::from_hms_nano(
            u8::try_from(self.hour).ok()?,
            u8::try_from(self.minute).ok()?,
            u8::try_from(second).ok()?,
            self.nanos,
        )
        .ok()?;
        // FixedOffset::east_opt: strictly inside one day
        if self.offset_seconds.unsigned_abs() >= 86_400 {
            return None;
        }
        let mut t = PrimitiveDateTime::new(date, time)
            .assume_utc()
            .checked_sub(Duration::seconds(i64::from(self.offset_seconds)))?;
        if leap {
            t = t.checked_add(Duration::SECOND)?;
        }
        Timestamp::checked(t)
    }
}

fn in_range(value: i64, low: i64, high: i64) -> Option<i64> {
    (low..=high).contains(&value).then_some(value)
}

/// Strict RFC 3339 (chrono's `DateTime::parse_from_rfc3339`), converted to UTC.
pub(crate) fn parse_rfc3339(s: &str) -> Option<Timestamp> {
    let bytes = s.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let digit = |i: usize| -> Option<i64> {
        bytes[i]
            .is_ascii_digit()
            .then(|| i64::from(bytes[i] - b'0'))
    };
    let year = digit(0)? * 1000 + digit(1)? * 100 + digit(2)? * 10 + digit(3)?;
    if bytes[4] != b'-' {
        return None;
    }
    let month = digit(5)? * 10 + digit(6)?;
    if bytes[7] != b'-' {
        return None;
    }
    let day = digit(8)? * 10 + digit(9)?;
    if !matches!(bytes[10], b't' | b'T' | b' ') {
        return None;
    }
    let hour = digit(11)? * 10 + digit(12)?;
    if bytes[13] != b':' {
        return None;
    }
    let minute = digit(14)? * 10 + digit(15)?;
    if bytes[16] != b':' {
        return None;
    }
    let second = digit(17)? * 10 + digit(18)?;
    // the first 19 bytes are ASCII, so both slices below are on a boundary
    let (rest, nanos) = if bytes.get(19) == Some(&b'.') {
        nanosecond(&s[20..])?
    } else {
        (&s[19..], 0)
    };
    let (rest, offset_seconds) = timezone_offset(rest, colon_required)?;
    if !rest.is_empty() {
        return None;
    }
    Fields {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanos,
        offset_seconds,
    }
    .timestamp()
}

/// The permissive reader (chrono's `str::parse::<DateTime<Utc>>`), used by the
/// customer list filters.
pub(crate) fn parse_rfc3339_lax(s: &str) -> Option<Timestamp> {
    let (s, year) = year_field(s)?;
    let s = s.trim_start().strip_prefix('-')?;
    let (s, month) = field(s, 2)?;
    let s = s.trim_start().strip_prefix('-')?;
    let (s, day) = field(s, 2)?;
    let month = in_range(month, 1, 12)?;
    let day = in_range(day, 1, 31)?;
    let s = match s.as_bytes().first() {
        Some(b't' | b'T' | b' ') => &s[1..],
        _ => return None,
    };
    let (s, hour) = field(s, 2)?;
    let s = s.trim_start().strip_prefix(':')?;
    let (s, minute) = field(s, 2)?;
    let s = s.trim_start().strip_prefix(':')?;
    let (s, second) = field(s, 2)?;
    let (hour, minute, second) = (
        in_range(hour, 0, 23)?,
        in_range(minute, 0, 59)?,
        in_range(second, 0, 60)?,
    );
    let (s, nanos) = match s.strip_prefix('.') {
        Some(rest) => nanosecond(rest)?,
        None => (s, 0),
    };
    let s = s.trim_start();
    let (s, offset_seconds) = if s.len() >= 3 && s.as_bytes()[..3].eq_ignore_ascii_case(b"UTC") {
        (&s[3..], 0)
    } else {
        timezone_offset(s, colon_or_space)?
    };
    if !s.trim_start().is_empty() {
        return None;
    }
    Fields {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanos,
        offset_seconds,
    }
    .timestamp()
}

/// `YYYY-MM-DDTHH:MM:SS` without an offset, read as UTC (chrono's
/// `NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S")`).
pub(crate) fn parse_naive_utc(s: &str) -> Option<Timestamp> {
    let (s, year) = year_field(s)?;
    let s = s.strip_prefix('-')?;
    let (s, month) = field(s, 2)?;
    let s = s.strip_prefix('-')?;
    let (s, day) = field(s, 2)?;
    let s = s.strip_prefix('T')?;
    let (s, hour) = field(s, 2)?;
    let s = s.strip_prefix(':')?;
    let (s, minute) = field(s, 2)?;
    let s = s.strip_prefix(':')?;
    let (s, second) = field(s, 2)?;
    if !s.is_empty() {
        return None;
    }
    Fields {
        year,
        month: in_range(month, 1, 12)?,
        day: in_range(day, 1, 31)?,
        hour: in_range(hour, 0, 23)?,
        minute: in_range(minute, 0, 59)?,
        second: in_range(second, 0, 60)?,
        nanos: 0,
        offset_seconds: 0,
    }
    .timestamp()
}

/// `YYYY-MM-DD` (chrono's `NaiveDate::parse_from_str(s, "%Y-%m-%d")`).
pub(crate) fn parse_day(s: &str) -> Option<Day> {
    let (s, year) = year_field(s)?;
    let s = s.strip_prefix('-')?;
    let (s, month) = field(s, 2)?;
    let s = s.strip_prefix('-')?;
    let (s, day) = field(s, 2)?;
    if !s.is_empty() {
        return None;
    }
    Day::checked(
        Fields {
            year,
            month: in_range(month, 1, 12)?,
            day: in_range(day, 1, 31)?,
            hour: 0,
            minute: 0,
            second: 0,
            nanos: 0,
            offset_seconds: 0,
        }
        .date()?,
    )
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// The hour (0..=23) of an instant in UTC.
    pub(crate) fn hour_utc(t: Timestamp) -> u32 {
        u32::from(t.0.hour())
    }

    /// The UTC date of an instant.
    pub(crate) fn day_of(t: Timestamp) -> Day {
        Day(t.0.date())
    }

    /// An instant from year, month, day and a time of day read in UTC (a test
    /// fixture helper: panics on a bad literal).
    pub(crate) fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Timestamp {
        let date = Date::from_calendar_date(y, Month::try_from(mo as u8).unwrap(), d as u8)
            .expect("a valid test date");
        let time = Time::from_hms(h as u8, mi as u8, s as u8).expect("a valid test time");
        Timestamp::checked(PrimitiveDateTime::new(date, time).assume_utc())
            .expect("a valid test instant")
    }

    /// A date from year, month, day (panics on a bad literal).
    pub(crate) fn ymd(y: i32, m: u32, d: u32) -> Day {
        let date = Date::from_calendar_date(y, Month::try_from(m as u8).unwrap(), d as u8)
            .expect("a valid test date");
        Day::checked(date).expect("a valid test date")
    }

    /// An instant `micros` microseconds after the epoch.
    pub(crate) fn from_micros(micros: i64) -> Timestamp {
        let t = OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1000)
            .expect("a valid test instant");
        Timestamp::checked(t).expect("a valid test instant")
    }

    /// `t` minus `millis` milliseconds.
    pub(crate) fn minus_millis(t: Timestamp, millis: i64) -> Timestamp {
        shifted_back(t, Duration::milliseconds(millis))
    }

    /// `t` minus a standard-library duration (the bootstrap-token ageing seam).
    pub(crate) fn minus_duration(t: Timestamp, by: std::time::Duration) -> Timestamp {
        shifted_back(t, Duration::try_from(by).expect("a small duration"))
    }

    /// `hh:mm:ss` of an instant in UTC.
    pub(crate) fn hms(t: Timestamp) -> String {
        format!("{:02}:{:02}:{:02}", t.0.hour(), t.0.minute(), t.0.second())
    }

    /// Seconds since the epoch of a certificate time: `yymmddhhmmssZ` for
    /// UTCTime (two-digit year, 70 and up is 19xx) or `yyyymmddhhmmssZ` for
    /// GeneralizedTime; the formats are told apart by `format`.
    pub(crate) fn unix_of_utc_digits(text: &str, format: &str) -> Option<i64> {
        let year_digits = if format.starts_with("%Y") { 4 } else { 2 };
        let digits = text.strip_suffix('Z')?;
        if digits.len() != year_digits + 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let part = |from: usize, len: usize| digits[from..from + len].parse::<i64>().ok();
        let year = part(0, year_digits)?;
        let year = if year_digits == 2 {
            year + if year < 70 { 2000 } else { 1900 }
        } else {
            year
        };
        let at = year_digits;
        let (month, day) = (part(at, 2)?, part(at + 2, 2)?);
        let (hour, minute, second) = (part(at + 4, 2)?, part(at + 6, 2)?, part(at + 8, 2)?);
        let fields = Fields {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanos: 0,
            offset_seconds: 0,
        };
        fields.timestamp().map(unix_secs)
    }
}
