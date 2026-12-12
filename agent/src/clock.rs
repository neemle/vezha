//! The one place that knows which date-time crate the agent uses
//! (VEZHA-52 phase 3).
//!
//! Every other module talks to this one: `Timestamp` (a UTC instant) and the few
//! operations the agent needs (the clock, RFC 3339 text, the access-log time
//! format, the integrity snapshot names, the on-disk watch configuration). The
//! types are `time` 0.3 values behind a small wrapper; chrono (unmaintained,
//! RUSTSEC-2026-0543) is gone. The formats are the ones the agent has always
//! produced and read, because they are part of what is sent to the server and
//! what older agents left on disk, and `clock/tests.rs` pins them:
//!
//! * `to_rfc3339` ends in `+00:00` (never `Z`) and prints the fraction as 0, 3,
//!   6 or 9 digits; the JSON written for `Timestamp` (watch configuration files)
//!   is the same text with `Z`, as it always was, and is read back by the
//!   permissive reader (so a file an older agent wrote, or a hand edit, loads);
//! * `parse_rfc3339` is the strict reader, `parse_clf` the
//!   `%d/%b/%Y:%H:%M:%S %z` access-log reader and `parse_snapshot` the
//!   `%Y%m%dT%H%M%SZ` reader; the parsers are transcriptions of chrono's
//!   scanners, checked against chrono on generated inputs when it was replaced;
//! * the range is chrono's (the years -262143 ..= 262142), the arithmetic panics
//!   on overflow like the operators it replaces, and a duration is bounded
//!   (`i64::MAX / 1000` seconds);
//! * a leap second (`:60`) has no `time` representation: it is read as the first
//!   instant of the next minute (chrono kept a distinct `:60` value).

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use time::{Date, Duration, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

/// The first and the last year a value may have (chrono's `NaiveDate` range).
const MIN_YEAR: i32 = -262_143;
const MAX_YEAR: i32 = 262_142;

/// The largest number of whole seconds a duration holds (chrono: `i64::MAX`
/// milliseconds).
const MAX_DELTA_SECS: i64 = i64::MAX / 1000;

fn year_in_range(year: i32) -> bool {
    (MIN_YEAR..=MAX_YEAR).contains(&year)
}

/// A UTC instant with nanosecond precision, inside the supported year range.
/// `Default` is the Unix epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(OffsetDateTime);

impl Default for Timestamp {
    fn default() -> Self {
        Timestamp(OffsetDateTime::UNIX_EPOCH)
    }
}

impl Timestamp {
    /// `None` when the instant is outside the supported range.
    fn checked(t: OffsetDateTime) -> Option<Timestamp> {
        let t = t.to_offset(UtcOffset::UTC);
        year_in_range(t.year()).then_some(Timestamp(t))
    }
}

/// The JSON text of an instant: RFC 3339 with `Z`, what chrono wrote.
impl serde::Serialize for Timestamp {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&rfc3339(*self, "Z"))
    }
}

/// Read from JSON by the permissive reader, as chrono did.
impl<'de> serde::Deserialize<'de> for Timestamp {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = Timestamp;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a formatted date and time string")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Timestamp, E> {
                parse_rfc3339_lax(value).ok_or_else(|| E::custom("invalid date and time"))
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

// -- clock ------------------------------------------------------------------

/// The current instant.
pub fn now() -> Timestamp {
    Timestamp(OffsetDateTime::now_utc())
}

/// Seconds since the Unix epoch, now.
pub fn unix_now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// The instant of a `SystemTime` (a file's modification time).
pub fn from_system_time(t: SystemTime) -> Timestamp {
    let (secs, nanos) = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            // before the epoch: a negative number of seconds and a positive fraction
            let d = e.duration();
            let (secs, nanos) = (d.as_secs() as i64, d.subsec_nanos());
            if nanos == 0 {
                (-secs, 0)
            } else {
                (-secs - 1, 1_000_000_000 - nanos)
            }
        }
    };
    from_unix(secs, nanos).expect("a system time inside the supported range")
}

/// The instant `secs` seconds and `nanos` nanoseconds after the epoch, `None`
/// when out of range. A nanosecond field of 1e9 or more is a leap second,
/// accepted only in the last second of a minute and read as the next instant.
pub fn from_unix(secs: i64, nanos: u32) -> Option<Timestamp> {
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

/// Seconds since the Unix epoch (floor).
pub fn unix_secs(t: Timestamp) -> i64 {
    t.0.unix_timestamp()
}

/// The nanoseconds after the whole second of `t` (0..1e9).
pub fn subsec_nanos(t: Timestamp) -> u32 {
    t.0.nanosecond()
}

/// A duration of `days`, bounded like chrono's (panics outside the bound).
fn delta_days(days: i64) -> Duration {
    let seconds = days.checked_mul(86_400).expect("Duration out of bounds");
    assert!(
        (-MAX_DELTA_SECS - 1..=MAX_DELTA_SECS).contains(&seconds),
        "Duration out of bounds"
    );
    Duration::seconds(seconds)
}

/// `t` plus `days` (negative moves back). Panics on overflow.
pub fn plus_days(t: Timestamp, days: i64) -> Timestamp {
    t.0.checked_add(delta_days(days))
        .and_then(Timestamp::checked)
        .expect("`DateTime + TimeDelta` overflowed")
}

/// `t` minus `days`. Panics on overflow.
pub fn minus_days(t: Timestamp, days: i64) -> Timestamp {
    t.0.checked_sub(delta_days(days))
        .and_then(Timestamp::checked)
        .expect("`DateTime - TimeDelta` overflowed")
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

/// An instant as RFC 3339 in UTC with `suffix` (`+00:00` or `Z`) as its offset.
fn rfc3339(t: Timestamp, suffix: &str) -> String {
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
    out.push_str(suffix);
    out
}

/// An instant as RFC 3339 in UTC: `2020-02-29T12:34:56+00:00`, with `.fff`,
/// `.ffffff` or `.fffffffff` when there is a fraction.
pub fn to_rfc3339(t: Timestamp) -> String {
    rfc3339(t, "+00:00")
}

/// The name of an integrity snapshot for an instant, `20260422T040000Z`.
pub fn format_snapshot(t: Timestamp) -> String {
    let mut out = String::with_capacity(17);
    push_year(&mut out, t.0.year());
    let _ = write!(
        out,
        "{:02}{:02}T{:02}{:02}{:02}Z",
        t.0.month() as u8,
        t.0.day(),
        t.0.hour(),
        t.0.minute(),
        t.0.second()
    );
    out
}

/// The UTC date of an epoch second as `YYYY-MM-DD`, `None` when out of range.
pub fn epoch_date(epoch: i64) -> Option<String> {
    let t = from_unix(epoch, 0)?.0;
    let mut out = String::with_capacity(11);
    push_year(&mut out, t.year());
    let _ = write!(out, "-{:02}-{:02}", t.month() as u8, t.day());
    Some(out)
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

/// `scan::short_month0`: the first three letters of a month name, any case.
fn short_month(s: &str) -> Scanned<'_, i64> {
    let b = s.as_bytes();
    if b.len() < 3 {
        return None;
    }
    let month = match (b[0] | 32, b[1] | 32, b[2] | 32) {
        (b'j', b'a', b'n') => 1,
        (b'f', b'e', b'b') => 2,
        (b'm', b'a', b'r') => 3,
        (b'a', b'p', b'r') => 4,
        (b'm', b'a', b'y') => 5,
        (b'j', b'u', b'n') => 6,
        (b'j', b'u', b'l') => 7,
        (b'a', b'u', b'g') => 8,
        (b's', b'e', b'p') => 9,
        (b'o', b'c', b't') => 10,
        (b'n', b'o', b'v') => 11,
        (b'd', b'e', b'c') => 12,
        _ => return None,
    };
    Some((&s[3..], month))
}

/// `scan::timezone_offset` with the `−` (U+2212) sign allowed and mandatory
/// minutes; `allow_zulu` says whether `Z` / `z` is an offset.
fn timezone_offset(
    s: &str,
    consume_colon: fn(&str) -> Option<&str>,
    allow_zulu: bool,
) -> Scanned<'_, i32> {
    if allow_zulu && matches!(s.as_bytes().first(), Some(b'Z' | b'z')) {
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

/// The permissive readers take any run of colons and blanks (also none).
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
    fn timestamp(&self) -> Option<Timestamp> {
        let year = i32::try_from(self.year).ok()?;
        if !year_in_range(year) {
            return None;
        }
        let month = Month::try_from(u8::try_from(self.month).ok()?).ok()?;
        let date = Date::from_calendar_date(year, month, u8::try_from(self.day).ok()?).ok()?;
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
pub fn parse_rfc3339(s: &str) -> Option<Timestamp> {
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
    let (rest, offset_seconds) = timezone_offset(rest, colon_required, true)?;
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

/// The permissive reader (chrono's `str::parse::<DateTime<Utc>>`, which is what
/// `Deserialize` used): blanks around the fields, `+0200`, a `UTC` suffix, a
/// signed year.
fn parse_rfc3339_lax(s: &str) -> Option<Timestamp> {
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
        timezone_offset(s, colon_or_space, true)?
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

/// An access-log time, `20/Apr/2026:10:12:34 +0000` (chrono's
/// `DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z")`), converted to UTC.
pub fn parse_clf(s: &str) -> Option<Timestamp> {
    let (s, day) = field(s, 2)?;
    let s = s.strip_prefix('/')?;
    let (s, month) = short_month(s)?;
    let s = s.strip_prefix('/')?;
    let (s, year) = year_field(s)?;
    let s = s.strip_prefix(':')?;
    let (s, hour) = field(s, 2)?;
    let s = s.strip_prefix(':')?;
    let (s, minute) = field(s, 2)?;
    let s = s.strip_prefix(':')?;
    let (s, second) = field(s, 2)?;
    let (s, offset_seconds) = timezone_offset(s.trim_start(), colon_or_space, false)?;
    if !s.is_empty() {
        return None;
    }
    Fields {
        year,
        month,
        day: in_range(day, 1, 31)?,
        hour: in_range(hour, 0, 23)?,
        minute: in_range(minute, 0, 59)?,
        second: in_range(second, 0, 60)?,
        nanos: 0,
        offset_seconds,
    }
    .timestamp()
}

/// The name of an integrity snapshot, `20260422T040000Z` (chrono's
/// `NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%SZ")`).
pub fn parse_snapshot(s: &str) -> Option<Timestamp> {
    let (s, year) = year_field(s)?;
    let (s, month) = field(s, 2)?;
    let (s, day) = field(s, 2)?;
    let s = s.strip_prefix('T')?;
    let (s, hour) = field(s, 2)?;
    let (s, minute) = field(s, 2)?;
    let (s, second) = field(s, 2)?;
    let s = s.strip_prefix('Z')?;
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

#[cfg(test)]
mod tests;
