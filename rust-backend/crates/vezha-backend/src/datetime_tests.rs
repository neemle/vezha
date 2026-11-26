//! Characterization of the date-time facade (`datetime`, VEZHA-52 phase 3).
//!
//! These tests pin what the backend produces and accepts for dates and
//! instants TODAY, so that the crate behind the facade can be replaced (chrono
//! is unmaintained, RUSTSEC-2026-0543) with every API output unchanged. They
//! were written and run green on chrono first, and are the same assertions that
//! run on the replacement. The snapshots cannot do this job: the snapshot
//! normaliser turns every timestamp (`Z` or `+00:00`, any fraction) into `<ts>`
//! and every bare date into `<date>`, so a changed format would pass them.
//!
//! Plain tier (no database): the golden tables below were produced by running
//! the chrono implementation over the inputs, they are not hand-written
//! expectations. Database tier (`#[ignore]`d, `VEZHA_TEST_DATABASE_URL`):
//! `timestamptz` / `date` round trips through Postgres, the HTTP responses with
//! fixed instants, the customer list filters (strict RFC 3339, a 400 for the
//! rest, VEZHA-193), and the licence end date boundaries.

use std::panic::AssertUnwindSafe;

use axum::http::StatusCode;

use super::characterization::{
    Env, TestDirs, Who, assert_clean_environment, build_database_app, build_database_app_in_zone,
    call, scalar,
};
use super::connect_postgres;
use super::datetime::test_support::{from_micros, hour_utc, utc, ymd};
use super::datetime::{self, Day, Timestamp};
use super::grpc_ingress_tests::LICENCE_ZONES;
use super::http_characterization_admin_tests::SUITE;
use super::pg_test_harness::TestDb;

// ---------------------------------------------------------------------------
// Golden tables (produced by the chrono implementation)
// ---------------------------------------------------------------------------

/// `from_unix(secs, nanos)` and then `to_rfc3339`.
const FROM_UNIX: &[(i64, u32, Option<&str>)] = &[
    (0_i64, 0_u32, Some("1970-01-01T00:00:00+00:00")),
    (1_i64, 123000000_u32, Some("1970-01-01T00:00:01.123+00:00")),
    (
        1_i64,
        123456000_u32,
        Some("1970-01-01T00:00:01.123456+00:00"),
    ),
    (
        1_i64,
        123456789_u32,
        Some("1970-01-01T00:00:01.123456789+00:00"),
    ),
    (1_i64, 100000000_u32, Some("1970-01-01T00:00:01.100+00:00")),
    (1_i64, 1000_u32, Some("1970-01-01T00:00:01.000001+00:00")),
    (1_i64, 1_u32, Some("1970-01-01T00:00:01.000000001+00:00")),
    (
        1582979696_i64,
        789123000_u32,
        Some("2020-02-29T12:34:56.789123+00:00"),
    ),
    (951782400_i64, 0_u32, Some("2000-02-29T00:00:00+00:00")),
    (-1_i64, 0_u32, Some("1969-12-31T23:59:59+00:00")),
    (-1_i64, 500000000_u32, Some("1969-12-31T23:59:59.500+00:00")),
    (-62167219200_i64, 0_u32, Some("0000-01-01T00:00:00+00:00")),
    (-62198755200_i64, 0_u32, Some("-0001-01-01T00:00:00+00:00")),
    (
        253402300799_i64,
        999999000_u32,
        Some("9999-12-31T23:59:59.999999+00:00"),
    ),
    (253402300800_i64, 0_u32, Some("+10000-01-01T00:00:00+00:00")),
    (
        -1000000000000_i64,
        0_u32,
        Some("-29719-04-05T22:13:20+00:00"),
    ),
    (
        8000000000000_i64,
        5_u32,
        Some("+255479-11-28T14:13:20.000000005+00:00"),
    ),
    (60_i64, 1500000000_u32, None),
    (0_i64, 1000000000_u32, None),
    (0_i64, 2000000000_u32, None),
    (9223372036854775807_i64, 0_u32, None),
    (-9223372036854775808_i64, 0_u32, None),
    (8210298412799_i64, 0_u32, None),
    (8210298412800_i64, 0_u32, None),
    (
        -8334601228800_i64,
        0_u32,
        Some("-262143-01-01T00:00:00+00:00"),
    ),
    (-8334601228801_i64, 0_u32, None),
];

/// `add_months(date, n)`; `None` = out of range (the call panicked until VEZHA-130).
const ADD_MONTHS: &[(i32, u32, u32, u32, Option<&str>)] = &[
    (2020, 1, 31, 1_u32, Some("2020-02-29")),
    (2021, 1, 31, 1_u32, Some("2021-02-28")),
    (2020, 3, 31, 12_u32, Some("2021-03-31")),
    (2020, 1, 1, 0_u32, Some("2020-01-01")),
    (2020, 1, 31, 13_u32, Some("2021-02-28")),
    (2020, 1, 30, 1_u32, Some("2020-02-29")),
    (2021, 1, 30, 1_u32, Some("2021-02-28")),
    (2019, 12, 31, 2_u32, Some("2020-02-29")),
    (2020, 2, 29, 12_u32, Some("2021-02-28")),
    (2020, 2, 29, 48_u32, Some("2024-02-29")),
    (2023, 8, 31, 6_u32, Some("2024-02-29")),
    (2024, 5, 31, 1_u32, Some("2024-06-30")),
    (2020, 12, 31, 1_u32, Some("2021-01-31")),
    (2020, 1, 1, 1200_u32, Some("2120-01-01")),
    (2020, 1, 1, 100000_u32, Some("+10353-05-01")),
    (2020, 1, 1, 3000000_u32, Some("+252020-01-01")),
    (2020, 1, 1, 3145700_u32, None),
    (2020, 1, 1, 3145727_u32, None),
    (2020, 1, 1, 3145728_u32, None),
    (2020, 12, 31, 3145728_u32, None),
    (2020, 1, 1, 2147483647_u32, None),
    (2020, 1, 1, 2147483648_u32, None),
    (2020, 1, 1, 4294967295_u32, None),
    (-262143, 1, 1, 1_u32, Some("-262143-02-01")),
    (262142, 11, 30, 1_u32, Some("+262142-12-30")),
    (262142, 12, 31, 1_u32, None),
    (262142, 12, 31, 0_u32, Some("+262142-12-31")),
    (262142, 1, 31, 11_u32, Some("+262142-12-31")),
    (262142, 1, 31, 12_u32, None),
    (1, 1, 31, 1_u32, Some("0001-02-28")),
    (0, 1, 31, 1_u32, Some("0000-02-29")),
    (-1, 1, 31, 1_u32, Some("-0001-02-28")),
];

/// `parse_day(input)` and then `day_to_string`.
const PARSE_DAY: &[(&str, Option<&str>)] = &[
    ("2020-01-05", Some("2020-01-05")),
    ("2020-1-5", Some("2020-01-05")),
    ("2020-01-5", Some("2020-01-05")),
    ("2020-1-05", Some("2020-01-05")),
    ("2020-01-05 ", None),
    (" 2020-01-05", Some("2020-01-05")),
    ("+2020-01-05", Some("2020-01-05")),
    ("+02020-01-05", Some("2020-01-05")),
    ("+12345-01-05", Some("+12345-01-05")),
    ("+262142-12-31", Some("+262142-12-31")),
    ("+262143-01-01", None),
    ("-0001-01-01", Some("-0001-01-01")),
    ("-262143-01-01", Some("-262143-01-01")),
    ("-262144-01-01", None),
    ("02020-01-01", None),
    ("12345-01-01", None),
    ("2020-02-30", None),
    ("2020-02-29", Some("2020-02-29")),
    ("2021-02-29", None),
    ("2020-13-01", None),
    ("2020-00-01", None),
    ("2020-01-00", None),
    ("2020-01-32", None),
    ("2020-01-05T00:00:00", None),
    ("", None),
    ("20-01-05", Some("0020-01-05")),
    ("0-1-5", Some("0000-01-05")),
    ("0000-01-01", Some("0000-01-01")),
    ("9999-12-31", Some("9999-12-31")),
    ("2020/01/05", None),
    ("2020-01", None),
    ("2020-01-", None),
    ("2020--01-05", None),
    ("٢٠٢٠-01-05", None),
    ("2020-01-05\n", None),
    ("2020 -01-05", None),
    ("2020- 01-05", Some("2020-01-05")),
    ("2020-01- 05", Some("2020-01-05")),
    ("999999999-01-01", None),
    ("+999999999-01-01", None),
    ("+99999999999999999999-01-01", None),
    ("2020-001-05", None),
    ("2020-01-005", None),
];

/// `parse_rfc3339(input)` (strict) and then `to_rfc3339`.
const PARSE_RFC3339: &[(&str, Option<&str>)] = &[
    ("2020-01-05T10:20:30Z", Some("2020-01-05T10:20:30+00:00")),
    ("2020-01-05t10:20:30z", Some("2020-01-05T10:20:30+00:00")),
    ("2020-01-05 10:20:30Z", Some("2020-01-05T10:20:30+00:00")),
    (
        "2020-01-05T10:20:30+02:00",
        Some("2020-01-05T08:20:30+00:00"),
    ),
    (
        "2020-01-05T10:20:30-03:30",
        Some("2020-01-05T13:50:30+00:00"),
    ),
    (
        "2020-01-05T10:20:30.5Z",
        Some("2020-01-05T10:20:30.500+00:00"),
    ),
    (
        "2020-01-05T10:20:30.123456Z",
        Some("2020-01-05T10:20:30.123456+00:00"),
    ),
    (
        "2020-01-05T10:20:30.123456789012Z",
        Some("2020-01-05T10:20:30.123456789+00:00"),
    ),
    (
        "2020-01-05T10:20:30.000Z",
        Some("2020-01-05T10:20:30+00:00"),
    ),
    ("2020-01-05T10:20:30.0Z", Some("2020-01-05T10:20:30+00:00")),
    ("2020-01-05T10:20:30", None),
    ("2020-01-05T10:20:30+0200", None),
    ("2020-01-05T10:20:30+02", None),
    (
        "2020-01-05T10:20:30-00:00",
        Some("2020-01-05T10:20:30+00:00"),
    ),
    (
        "2020-01-05T10:20:30+00:00",
        Some("2020-01-05T10:20:30+00:00"),
    ),
    (
        "2020-01-05T10:20:30+23:59",
        Some("2020-01-04T10:21:30+00:00"),
    ),
    ("2020-01-05T10:20:30+24:00", None),
    ("2020-01-05T10:20:30+02:60", None),
    ("2020-01-05T24:00:00Z", None),
    ("2020-01-05T10:20:61Z", None),
    ("2020-01-05T10:20:30.Z", None),
    (" 2020-01-05T10:20:30Z", None),
    ("2020-01-05T10:20:30Z ", None),
    ("2020-01-05T10:20:30 Z", None),
    ("2020-01-05T10:20:30 +02:00", None),
    ("12020-01-05T10:20:30Z", None),
    ("+12020-01-05T10:20:30Z", None),
    ("0000-01-01T00:00:00Z", Some("0000-01-01T00:00:00+00:00")),
    (
        "9999-12-31T23:59:59.999999999Z",
        Some("9999-12-31T23:59:59.999999999+00:00"),
    ),
    ("2020-02-30T10:20:30Z", None),
    ("2020-01-05T1:2:3Z", None),
    ("2020-01-05T10:20Z", None),
    ("2020-01-05", None),
    ("", None),
    ("2020-01-05T10:20:30z", Some("2020-01-05T10:20:30+00:00")),
    ("2020-01-05T10:20:30+02:00:00", None),
    ("2020-01-05T10:20:30,5Z", None),
    ("2020-01-05T10:20:30+2:00", None),
    (
        "2020-01-05T10:20:30−02:00",
        Some("2020-01-05T12:20:30+00:00"),
    ),
    ("2020-01-05 T10:20:30Z", None),
    ("2020-01-05T 10:20:30Z", None),
    ("2020-1-5T10:20:30Z", None),
    ("1969-12-31T23:59:59Z", Some("1969-12-31T23:59:59+00:00")),
    (
        "1969-12-31T23:59:59.5Z",
        Some("1969-12-31T23:59:59.500+00:00"),
    ),
    (
        "2020-01-05T10:20:30.5+02:00",
        Some("2020-01-05T08:20:30.500+00:00"),
    ),
    // VEZHA-193: the forms the permissive reader (removed) took in the customer list filters are
    // refused here, and that refusal is now the 400 of the list
    ("2020-01-05T10:20:30UTC", None),
    ("2020-01-05T10:20:30 UTC", None),
    ("2020-01-05T10:20:30-0330", None),
    ("2020-01- 05T10:20:30Z", None),
    ("yesterday", None),
    (" ", None),
];

/// `parse_naive_utc(input)` and then `to_rfc3339`.
const PARSE_NAIVE_UTC: &[(&str, Option<&str>)] = &[
    ("2020-01-05T10:20:30", Some("2020-01-05T10:20:30+00:00")),
    ("2020-01-05T10:20:30.5", None),
    ("2020-01-05T10:20:30Z", None),
    ("2020-01-05 10:20:30", None),
    ("2020-1-5T1:2:3", Some("2020-01-05T01:02:03+00:00")),
    ("2020-01-05T10:20", None),
    ("2020-01-05T10:20:61", None),
    ("2020-01-05T24:00:00", None),
    (" 2020-01-05T10:20:30", Some("2020-01-05T10:20:30+00:00")),
    ("2020-01-05T10:20:30 ", None),
    ("+2020-01-05T10:20:30", Some("2020-01-05T10:20:30+00:00")),
    ("-0001-01-01T00:00:00", Some("-0001-01-01T00:00:00+00:00")),
    ("", None),
    ("2020-01-05t10:20:30", None),
    ("2020-01-05T10:20:30+02:00", None),
];

/// Leap seconds (`:60`). The chrono implementation kept them as a distinct
/// instant and printed them back as `:60` (`2020-01-05T23:59:60+00:00`); `time`
/// cannot represent one, so a leap second is read as the first instant of the
/// next minute. This is the one recorded difference of the crate replacement
/// (VEZHA-52 phase 3): the instant is the same, only its text differs, and only
/// where a leap second is both accepted and echoed back.
/// (`table`, input, expected).
const LEAP_SECONDS: &[(&str, (&str, Option<&str>))] = &[
    (
        "PARSE_RFC3339",
        ("2020-01-05T23:59:60Z", Some("2020-01-06T00:00:00+00:00")),
    ),
    (
        "PARSE_RFC3339",
        ("2020-01-05T10:20:60Z", Some("2020-01-05T10:21:00+00:00")),
    ),
    (
        "PARSE_NAIVE_UTC",
        ("2020-01-05T10:20:60", Some("2020-01-05T10:21:00+00:00")),
    ),
];

// ---------------------------------------------------------------------------
// Plain tier
// ---------------------------------------------------------------------------

#[test]
fn from_unix_and_rfc3339_output_match_the_golden_table() {
    for (secs, nanos, expected) in FROM_UNIX {
        let got = datetime::from_unix(*secs, *nanos).map(datetime::to_rfc3339);
        assert_eq!(got.as_deref(), *expected, "from_unix({secs}, {nanos})");
    }
}

#[test]
fn rfc3339_output_ends_in_plus_zero_never_z_and_keeps_fraction_digits_in_groups_of_three() {
    let cases = [
        (0, "2020-02-29T12:34:56+00:00"),
        (500_000, "2020-02-29T12:34:56.500+00:00"),
        (789_000, "2020-02-29T12:34:56.789+00:00"),
        (789_123, "2020-02-29T12:34:56.789123+00:00"),
        (100_000, "2020-02-29T12:34:56.100+00:00"),
        (1, "2020-02-29T12:34:56.000001+00:00"),
        (1_000, "2020-02-29T12:34:56.001+00:00"),
        (120_000, "2020-02-29T12:34:56.120+00:00"),
        (120_100, "2020-02-29T12:34:56.120100+00:00"),
    ];
    let base = utc(2020, 2, 29, 12, 34, 56);
    for (micros, expected) in cases {
        let t = from_micros(datetime::unix_secs(base) * 1_000_000 + micros);
        assert_eq!(datetime::to_rfc3339(t), expected, "{micros} us");
    }
}

#[test]
fn rfc3339_output_of_extreme_years_carries_a_sign() {
    assert_eq!(
        datetime::to_rfc3339(utc(0, 1, 1, 0, 0, 0)),
        "0000-01-01T00:00:00+00:00"
    );
    assert_eq!(
        datetime::to_rfc3339(utc(9999, 12, 31, 23, 59, 59)),
        "9999-12-31T23:59:59+00:00"
    );
    assert_eq!(
        datetime::to_rfc3339(utc(10_000, 1, 1, 0, 0, 0)),
        "+10000-01-01T00:00:00+00:00"
    );
    assert_eq!(
        datetime::to_rfc3339(utc(-1, 1, 1, 0, 0, 0)),
        "-0001-01-01T00:00:00+00:00"
    );
}

#[test]
fn add_months_matches_the_golden_table_and_is_none_exactly_where_chrono_panics() {
    // VEZHA-130: the out-of-range rows used to panic; they answer `None` now, never a panic.
    for (y, m, d, months, expected) in ADD_MONTHS {
        let start = ymd(*y, *m, *d);
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
            datetime::add_months(start, *months).map(datetime::day_to_string)
        }));
        assert_eq!(
            outcome.as_ref().ok().map(|o| o.as_deref()),
            Some(*expected),
            "{y}-{m}-{d} + {months} months (None = out of range, never a panic)"
        );
    }
}

/// Month-end rollover and leap years, spelled out (the table has them too).
#[test]
fn add_months_clamps_to_the_end_of_the_month_and_knows_leap_years() {
    let cases = [
        ((2024, 1, 31), 1, "2024-02-29"),
        ((2023, 1, 31), 1, "2023-02-28"),
        ((2024, 2, 29), 12, "2025-02-28"),
        ((2024, 2, 29), 48, "2028-02-29"),
        // 1900 and 2100 are not leap years, 2000 is
        ((1899, 1, 31), 13, "1900-02-28"),
        ((2099, 1, 31), 13, "2100-02-28"),
        ((1999, 1, 31), 13, "2000-02-29"),
        ((2024, 3, 31), 1, "2024-04-30"),
        ((2024, 5, 31), 1, "2024-06-30"),
        ((2024, 8, 31), 1, "2024-09-30"),
        ((2024, 10, 31), 1, "2024-11-30"),
        ((2024, 12, 31), 2, "2025-02-28"),
        ((2024, 1, 1), 0, "2024-01-01"),
        ((2024, 1, 1), 12, "2025-01-01"),
        ((2024, 11, 30), 3, "2025-02-28"),
    ];
    for ((y, m, d), months, expected) in cases {
        assert_eq!(
            datetime::day_to_string(datetime::add_months(ymd(y, m, d), months).unwrap()),
            expected,
            "{y}-{m}-{d} + {months}"
        );
    }
}

#[test]
fn days_are_printed_with_a_sign_outside_the_years_0_to_9999() {
    assert_eq!(datetime::day_to_string(ymd(5, 3, 7)), "0005-03-07");
    assert_eq!(datetime::day_to_string(ymd(0, 1, 1)), "0000-01-01");
    assert_eq!(datetime::day_to_string(ymd(9999, 12, 31)), "9999-12-31");
    assert_eq!(datetime::day_to_string(ymd(10_000, 1, 1)), "+10000-01-01");
    assert_eq!(datetime::day_to_string(ymd(-1, 12, 31)), "-0001-12-31");
}

#[test]
fn parse_day_matches_the_golden_table() {
    for (input, expected) in PARSE_DAY {
        let got = datetime::parse_day(input).map(datetime::day_to_string);
        assert_eq!(got.as_deref(), *expected, "parse_day({input:?})");
    }
}

#[test]
fn strict_rfc3339_matches_the_golden_table() {
    for (input, expected) in PARSE_RFC3339 {
        let got = datetime::parse_rfc3339(input).map(datetime::to_rfc3339);
        assert_eq!(got.as_deref(), *expected, "parse_rfc3339({input:?})");
    }
}

#[test]
fn naive_utc_matches_the_golden_table() {
    for (input, expected) in PARSE_NAIVE_UTC {
        let got = datetime::parse_naive_utc(input).map(datetime::to_rfc3339);
        assert_eq!(got.as_deref(), *expected, "parse_naive_utc({input:?})");
    }
}

/// `from_unix(secs, nanos)` with a nanosecond field of 1e9 or more is a leap
/// second, valid only in the last second of a minute. chrono printed them as
/// `:60` (`1970-01-01T00:00:60.500+00:00`); they are now the next instant.
const LEAP_FROM_UNIX: &[(i64, u32, Option<&str>)] = &[
    (59, 1_500_000_000, Some("1970-01-01T00:01:00.500+00:00")),
    (
        59,
        1_999_999_999,
        Some("1970-01-01T00:01:00.999999999+00:00"),
    ),
    (119, 1_000_000_000, Some("1970-01-01T00:02:00+00:00")),
    (86_399, 1_500_000_000, Some("1970-01-02T00:00:00.500+00:00")),
    (-1, 1_500_000_000, Some("1970-01-01T00:00:00.500+00:00")),
    (-1, 1_000_000_000, Some("1970-01-01T00:00:00+00:00")),
];

#[test]
fn leap_seconds_have_a_recorded_behaviour() {
    for (secs, nanos, expected) in LEAP_FROM_UNIX {
        let got = datetime::from_unix(*secs, *nanos).map(datetime::to_rfc3339);
        assert_eq!(got.as_deref(), *expected, "from_unix({secs}, {nanos})");
    }
    for (table, (input, expected)) in LEAP_SECONDS {
        let got = match *table {
            "PARSE_RFC3339" => datetime::parse_rfc3339(input),
            "PARSE_NAIVE_UTC" => datetime::parse_naive_utc(input),
            other => panic!("unknown table {other}"),
        }
        .map(datetime::to_rfc3339);
        assert_eq!(got.as_deref(), *expected, "{table}({input:?})");
    }
}

/// QA of VEZHA-52 phase 3: a leap second in the very last second of the range has no next
/// instant inside the range. chrono kept it (`+262142-12-31T23:59:60+00:00`); the facade
/// rejects it everywhere (the text readers and `from_unix` alike) instead of returning a
/// value in the year 262143, which no reader or writer of the facade may produce.
#[test]
fn a_leap_second_at_the_end_of_the_range_is_rejected_by_every_reader() {
    const LAST_SECOND: i64 = 8_210_266_876_799;
    assert_eq!(datetime::from_unix(LAST_SECOND, 1_000_000_000), None);
    assert_eq!(datetime::from_unix(LAST_SECOND, 1_999_999_999), None);
    assert_eq!(
        datetime::parse_rfc3339("+262142-12-31T23:59:60Z"),
        None,
        "the strict reader needs four digits for the year"
    );
    assert_eq!(datetime::parse_naive_utc("+262142-12-31T23:59:60"), None);
    // the second before it is still an ordinary leap second
    assert_eq!(
        datetime::from_unix(LAST_SECOND - 60, 1_000_000_000).map(datetime::to_rfc3339),
        Some("+262142-12-31T23:59:00+00:00".to_string())
    );
}

#[test]
fn an_offset_is_converted_to_utc_and_printed_as_plus_zero() {
    let t = datetime::parse_rfc3339("2030-06-15T10:20:30.5+05:30").unwrap();
    assert_eq!(datetime::to_rfc3339(t), "2030-06-15T04:50:30.500+00:00");
    let t = datetime::parse_rfc3339("2030-06-15T23:30:00-03:00").unwrap();
    assert_eq!(datetime::to_rfc3339(t), "2030-06-16T02:30:00+00:00");
}

#[test]
fn differences_truncate_toward_zero() {
    let a = from_micros(100_500_000);
    let b = from_micros(103_000_000);
    assert_eq!(datetime::seconds_between(b, a), 2);
    assert_eq!(datetime::seconds_between(a, b), -2);
    assert_eq!(datetime::millis_between(b, a), 2500);
    assert_eq!(datetime::millis_between(a, b), -2500);
    assert_eq!(datetime::seconds_between(a, a), 0);
    assert_eq!(datetime::days_between(ymd(2020, 3, 1), ymd(2020, 2, 1)), 29);
    assert_eq!(
        datetime::days_between(ymd(2020, 2, 1), ymd(2020, 3, 1)),
        -29
    );
    assert_eq!(
        datetime::days_between(ymd(2021, 3, 1), ymd(2020, 3, 1)),
        365
    );
    assert_eq!(
        datetime::days_between(ymd(2024, 3, 1), ymd(2023, 3, 1)),
        366
    );
}

#[test]
fn arithmetic_moves_the_instant_and_the_date() {
    let t = utc(2020, 2, 29, 23, 59, 59);
    assert_eq!(
        datetime::to_rfc3339(datetime::plus_seconds(t, 1)),
        "2020-03-01T00:00:00+00:00"
    );
    assert_eq!(
        datetime::to_rfc3339(datetime::minus_seconds(t, 86_399)),
        "2020-02-29T00:00:00+00:00"
    );
    assert_eq!(
        datetime::to_rfc3339(datetime::plus_minutes(t, 10)),
        "2020-03-01T00:09:59+00:00"
    );
    assert_eq!(
        datetime::to_rfc3339(datetime::minus_minutes(t, 8)),
        "2020-02-29T23:51:59+00:00"
    );
    assert_eq!(
        datetime::to_rfc3339(datetime::plus_hours(t, 1)),
        "2020-03-01T00:59:59+00:00"
    );
    assert_eq!(
        datetime::day_to_string(datetime::plus_days(ymd(2020, 2, 28), 2)),
        "2020-03-01"
    );
    assert_eq!(
        datetime::day_to_string(datetime::plus_days(ymd(2020, 3, 1), -30)),
        "2020-01-31"
    );
    assert_eq!(
        datetime::day_to_string(datetime::plus_days(ymd(2025, 12, 2), 30)),
        "2026-01-01"
    );
}

#[test]
fn unix_parts_floor_and_split_correctly() {
    let t = from_micros(-1_500_000);
    assert_eq!(datetime::unix_secs(t), -2);
    assert_eq!(datetime::subsec_nanos(t), 500_000_000);
    let t = from_micros(1_582_979_696_789_123);
    assert_eq!(datetime::unix_secs(t), 1_582_979_696);
    assert_eq!(datetime::subsec_nanos(t), 789_123_000);
    assert_eq!(datetime::to_rfc3339(t), "2020-02-29T12:34:56.789123+00:00");
}

#[test]
fn a_date_is_the_utc_date_of_an_instant_and_end_of_day_is_235959() {
    assert_eq!(
        datetime::day_to_string(datetime::test_support::day_of(utc(2020, 2, 29, 23, 59, 59))),
        "2020-02-29"
    );
    assert_eq!(
        datetime::day_to_string(datetime::test_support::day_of(from_micros(-1))),
        "1969-12-31"
    );
    assert_eq!(
        datetime::to_rfc3339(datetime::end_of_day(ymd(2020, 2, 29))),
        "2020-02-29T23:59:59+00:00"
    );
    assert_eq!(datetime::year_month(ymd(2020, 3, 1)), (2020, 3));
    assert_eq!(datetime::year_month(ymd(-5, 12, 31)), (-5, 12));
}

#[test]
fn the_clock_helpers_agree_with_each_other() {
    // Retried so that a midnight between the calls cannot fail the run.
    for _ in 0..5 {
        let (before, today, tomorrow, after) = (
            datetime::test_support::day_of(datetime::now()),
            datetime::today(),
            datetime::tomorrow(),
            datetime::test_support::day_of(datetime::now()),
        );
        if before == after {
            assert_eq!(today, before);
            assert_eq!(datetime::days_between(tomorrow, today), 1);
            let unix = datetime::unix_now();
            assert!((unix - datetime::unix_secs(datetime::now())).abs() <= 1);
            return;
        }
    }
    panic!("the UTC date changed on every attempt");
}

#[test]
#[should_panic]
fn plus_seconds_panics_on_overflow() {
    let _ = datetime::plus_seconds(datetime::now(), i64::MAX);
}

#[test]
#[should_panic]
fn plus_seconds_panics_when_the_result_leaves_the_supported_range() {
    // 9e15 s is a valid duration (about 285 million years) but not a valid date.
    let _ = datetime::plus_seconds(datetime::now(), 9_000_000_000_000_000);
}

#[test]
#[should_panic]
fn minus_minutes_panics_on_overflow() {
    let _ = datetime::minus_minutes(datetime::now(), i64::MAX);
}

/// The last representable instant is the last nanosecond of the year 262142 and
/// the first is the first second of the year -262143 (chrono's range).
const MAX_SECS: i64 = 8_210_266_876_799;
const MIN_SECS: i64 = -8_334_601_228_800;

#[test]
fn the_range_of_instants_ends_where_chrono_ends() {
    let last = datetime::from_unix(MAX_SECS, 999_999_999).expect("the last instant");
    assert_eq!(
        datetime::to_rfc3339(last),
        "+262142-12-31T23:59:59.999999999+00:00"
    );
    assert_eq!(datetime::from_unix(MAX_SECS + 1, 0), None);
    let first = datetime::from_unix(MIN_SECS, 0).expect("the first instant");
    assert_eq!(datetime::to_rfc3339(first), "-262143-01-01T00:00:00+00:00");
    assert_eq!(datetime::from_unix(MIN_SECS - 1, 999_999_999), None);
    // a nanosecond field that is not a nanosecond field
    assert_eq!(datetime::from_unix(0, u32::MAX), None);
    assert_eq!(datetime::from_unix(0, 1_999_999_999), None);
    assert_eq!(datetime::from_unix(0, 1_000_000_000), None);
    // arithmetic stops at the same ends: the last instant plus nothing is fine
    assert_eq!(datetime::plus_seconds(last, 0), last);
    assert_eq!(datetime::plus_seconds(first, 0), first);
    let after_the_end = std::panic::catch_unwind(|| datetime::plus_seconds(last, 1));
    assert!(after_the_end.is_err(), "the last instant plus a second");
    let before_the_start = std::panic::catch_unwind(|| datetime::minus_seconds(first, 1));
    assert!(
        before_the_start.is_err(),
        "the first instant minus a second"
    );
}

#[test]
fn the_range_of_dates_ends_where_chrono_ends() {
    let last = ymd(262_142, 12, 31);
    let first = ymd(-262_143, 1, 1);
    assert_eq!(datetime::day_to_string(last), "+262142-12-31");
    assert_eq!(datetime::day_to_string(first), "-262143-01-01");
    assert_eq!(datetime::plus_days(last, 0), last);
    assert_eq!(datetime::plus_days(last, -1), ymd(262_142, 12, 30));
    assert_eq!(datetime::plus_days(first, 1), ymd(-262_143, 1, 2));
    assert!(std::panic::catch_unwind(|| datetime::plus_days(last, 1)).is_err());
    assert!(std::panic::catch_unwind(|| datetime::plus_days(first, -1)).is_err());
    // 106,751,991,167 days is the largest span a duration can hold; one more is
    // refused before the date is looked at
    assert!(
        std::panic::catch_unwind(|| datetime::plus_days(ymd(2020, 1, 1), 106_751_991_167)).is_err()
    );
    assert!(
        std::panic::catch_unwind(|| datetime::plus_days(ymd(2020, 1, 1), 106_751_991_168)).is_err()
    );
    assert!(std::panic::catch_unwind(|| datetime::plus_days(ymd(2020, 1, 1), i64::MAX)).is_err());
}

#[test]
fn durations_have_chronos_bounds() {
    let now = datetime::now();
    // seconds: i64::MAX / 1000 is the limit
    assert!(
        std::panic::catch_unwind(|| datetime::plus_seconds(now, 9_223_372_036_854_776)).is_err()
    );
    // minutes, hours: the product with 60 or 3600 must stay inside it
    assert!(std::panic::catch_unwind(|| datetime::plus_minutes(now, 153_722_867_280_913)).is_err());
    assert!(
        std::panic::catch_unwind(|| datetime::minus_minutes(now, 153_722_867_280_913)).is_err()
    );
    assert!(std::panic::catch_unwind(|| datetime::plus_hours(now, 2_562_047_788_016)).is_err());
    assert!(std::panic::catch_unwind(|| datetime::plus_hours(now, i64::MAX)).is_err());
    // and anything inside the bound that stays inside the year range works
    assert_eq!(
        datetime::to_rfc3339(datetime::plus_hours(utc(2020, 1, 1, 0, 0, 0), 24 * 366)),
        "2021-01-01T00:00:00+00:00"
    );
    assert_eq!(
        datetime::to_rfc3339(datetime::plus_minutes(utc(2020, 1, 1, 0, 0, 0), -1)),
        "2019-12-31T23:59:00+00:00"
    );
}

#[test]
fn differences_below_a_unit_truncate_toward_zero_in_both_directions() {
    let a = from_micros(1_000);
    let b = from_micros(2_500);
    assert_eq!(datetime::millis_between(b, a), 1);
    assert_eq!(datetime::millis_between(a, b), -1);
    assert_eq!(datetime::seconds_between(a, b), 0);
    let epoch = from_micros(0);
    let c = from_micros(-1_999_900);
    assert_eq!(datetime::seconds_between(c, epoch), -1);
    assert_eq!(datetime::millis_between(c, epoch), -1999);
    assert_eq!(datetime::seconds_between(epoch, c), 1);
    assert_eq!(datetime::unix_secs(c), -2);
    assert_eq!(datetime::subsec_nanos(c), 100_000);
}

#[test]
fn utc_hour_helper_reads_the_hour() {
    assert_eq!(hour_utc(utc(2020, 1, 1, 13, 5, 0)), 13);
}

/// The OIDC token response becomes the `expiresAt` of the sign-in response:
/// RFC 3339 in UTC, `expires_in` seconds from now, a negative value counts as 0.
#[test]
fn the_oidc_expiry_is_now_plus_expires_in_in_rfc3339() {
    let response = |expires_in: i64| {
        super::oidc_token_to_auth_response(super::OidcTokenResponse {
            access_token: "access".to_string(),
            refresh_token: "refresh".to_string(),
            expires_in,
        })
    };
    for (expires_in, expected_delta) in [(3600_i64, 3600_i64), (0, 0), (-5, 0), (1, 1)] {
        let before = datetime::unix_now();
        let out = response(expires_in);
        let after = datetime::unix_now();
        assert!(out.expires_at.ends_with("+00:00"), "{}", out.expires_at);
        let parsed = datetime::parse_rfc3339(&out.expires_at).expect("RFC 3339");
        let secs = datetime::unix_secs(parsed);
        assert!(
            secs >= before + expected_delta - 1 && secs <= after + expected_delta + 1,
            "{expires_in}: {} not within [{before}, {after}] + {expected_delta}",
            out.expires_at
        );
    }
}

#[test]
#[should_panic]
fn an_absurd_oidc_expires_in_panics() {
    let _ = super::oidc_token_to_auth_response(super::OidcTokenResponse {
        access_token: "access".to_string(),
        refresh_token: String::new(),
        expires_in: i64::MAX,
    });
}

// ---------------------------------------------------------------------------
// Database tier
// ---------------------------------------------------------------------------

/// Instants that stress the `timestamptz` mapping: both sides of the epoch and
/// of the Postgres epoch (2000-01-01), fractions of 0, 3 and 6 digits, the
/// first and the last representable year of the formats.
fn timestamptz_samples() -> Vec<(&'static str, i64)> {
    vec![
        ("1970-01-01 00:00:00+00", 0),
        ("1969-12-31 23:59:59.999999+00", -1),
        ("2000-01-01 00:00:00+00", 946_684_800_000_000),
        ("1999-12-31 23:59:59.999999+00", 946_684_799_999_999),
        ("2020-02-29 12:34:56.789123+00", 1_582_979_696_789_123),
        ("2020-02-29 12:34:56.5+00", 1_582_979_696_500_000),
        ("2020-02-29 12:34:56.120+00", 1_582_979_696_120_000),
        ("0001-01-01 00:00:00+00", -62_135_596_800_000_000),
        ("9999-12-31 23:59:59.999999+00", 253_402_300_799_999_999),
        ("2038-01-19 03:14:08+00", 2_147_483_648_000_000),
        ("1900-02-28 23:59:59+00", -2_203_891_201_000_000),
    ]
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn timestamptz_values_round_trip_through_postgres_and_print_as_rfc3339() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "datetime-roundtrip")
        .await
        .expect("connect");
    for session_zone in ["UTC", "Europe/Paris", "Pacific/Kiritimati", "Etc/GMT+12"] {
        client
            .batch_execute(&format!("SET TIME ZONE '{session_zone}'"))
            .await
            .unwrap();
        for (literal, micros) in timestamptz_samples() {
            // A value written by Postgres is read as the same instant.
            let row = client
                .query_one(&format!("SELECT TIMESTAMPTZ '{literal}'"), &[])
                .await
                .unwrap();
            let read: Timestamp = row.get(0);
            assert_eq!(
                read,
                from_micros(micros),
                "{literal} read in zone {session_zone}"
            );
            // A value written by the driver reads back as the same instant, and
            // Postgres agrees about what it is.
            let sent = from_micros(micros);
            let row = client
                .query_one(
                    "SELECT $1::timestamptz, \
                            (EXTRACT(EPOCH FROM $1::timestamptz) * 1000000)::bigint::text, \
                            to_char($1::timestamptz AT TIME ZONE 'UTC', \
                                    'YYYY-MM-DD\"T\"HH24:MI:SS.US')",
                    &[&sent],
                )
                .await
                .unwrap();
            let echoed: Timestamp = row.get(0);
            assert_eq!(echoed, sent, "{literal} echoed in zone {session_zone}");
            assert_eq!(
                row.get::<_, String>(1),
                micros.to_string(),
                "{literal} epoch microseconds in zone {session_zone}"
            );
            // The API text form of the instant never depends on the session zone.
            assert!(
                datetime::to_rfc3339(echoed).ends_with("+00:00"),
                "{literal}"
            );
        }
    }
}

/// Nanoseconds are cut to microseconds when an instant is sent; the cut is made
/// on the distance to the Postgres epoch (2000-01-01), so it is toward the
/// epoch: before 2000 a value rounds UP to the microsecond, after it DOWN.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn nanoseconds_are_cut_to_microseconds_toward_the_postgres_epoch() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "datetime-nanos")
        .await
        .expect("connect");
    let cases = [
        (
            "2020-02-29T12:34:56.7891239Z",
            "2020-02-29T12:34:56.789123+00:00",
        ),
        (
            "2020-02-29T12:34:56.789123456Z",
            "2020-02-29T12:34:56.789123+00:00",
        ),
        ("2000-01-01T00:00:00.0000009Z", "2000-01-01T00:00:00+00:00"),
        ("1999-12-31T23:59:59.9999991Z", "2000-01-01T00:00:00+00:00"),
        (
            "1999-12-31T23:59:59.9999989Z",
            "1999-12-31T23:59:59.999999+00:00",
        ),
        ("1969-12-31T23:59:59.9999995Z", "1970-01-01T00:00:00+00:00"),
        (
            "1969-12-31T23:59:59.0000015Z",
            "1969-12-31T23:59:59.000002+00:00",
        ),
        ("2000-01-01T00:00:00.5Z", "2000-01-01T00:00:00.500+00:00"),
    ];
    for (sent, stored) in cases {
        let instant = datetime::parse_rfc3339(sent).expect(sent);
        let row = client
            .query_one("SELECT $1::timestamptz", &[&instant])
            .await
            .unwrap();
        let echoed: Timestamp = row.get(0);
        assert_eq!(datetime::to_rfc3339(echoed), stored, "{sent}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn nullable_and_infinite_timestamps_read_as_the_driver_always_did() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "datetime-null")
        .await
        .expect("connect");
    let row = client
        .query_one("SELECT NULL::timestamptz, NULL::date", &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, Option<Timestamp>>(0), None);
    assert_eq!(row.get::<_, Option<Day>>(1), None);
    // `infinity` has no instant: the typed read is an error, not a panic-free value.
    let row = client
        .query_one(
            "SELECT 'infinity'::timestamptz, '-infinity'::timestamptz, 'infinity'::date",
            &[],
        )
        .await
        .unwrap();
    assert!(row.try_get::<_, Timestamp>(0).is_err());
    assert!(row.try_get::<_, Timestamp>(1).is_err());
    assert!(row.try_get::<_, Day>(2).is_err());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn date_values_round_trip_through_postgres_and_print_as_plain_dates() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "datetime-date")
        .await
        .expect("connect");
    let cases = [
        ("2020-02-29", ymd(2020, 2, 29)),
        ("2000-01-01", ymd(2000, 1, 1)),
        ("1999-12-31", ymd(1999, 12, 31)),
        ("1970-01-01", ymd(1970, 1, 1)),
        ("1900-03-01", ymd(1900, 3, 1)),
        ("0001-01-01", ymd(1, 1, 1)),
        ("9999-12-31", ymd(9999, 12, 31)),
        ("2099-12-31", ymd(2099, 12, 31)),
        ("10000-01-01", ymd(10_000, 1, 1)),
        ("10353-05-01", ymd(10_353, 5, 1)),
        ("262142-12-31", ymd(262_142, 12, 31)),
    ];
    for session_zone in ["UTC", "Pacific/Kiritimati", "Etc/GMT+12"] {
        client
            .batch_execute(&format!("SET TIME ZONE '{session_zone}'"))
            .await
            .unwrap();
        for (literal, day) in cases {
            let row = client
                .query_one(&format!("SELECT DATE '{literal}'"), &[])
                .await
                .unwrap();
            let read: Day = row.get(0);
            assert_eq!(read, day, "{literal} read");
            let row = client
                .query_one("SELECT $1::date, $1::date::text", &[&day])
                .await
                .unwrap();
            assert_eq!(row.get::<_, Day>(0), day, "{literal} echoed");
            assert_eq!(
                row.get::<_, String>(1).trim_end_matches(" (BC)"),
                literal.to_string(),
                "{literal} as Postgres prints it"
            );
        }
    }
    // The text the API prints for a date column.
    assert_eq!(datetime::day_to_string(ymd(2020, 2, 29)), "2020-02-29");
}

/// `datetime::today()` is the UTC date, whatever the database session zone is, while
/// `CURRENT_DATE` follows the session zone. Since VEZHA-180 no licence write or check uses
/// the application's date: the trial licence, the day counts and the `is_active` /
/// `is_pending` labels of the web API are made by the database (`grpc_ingress_tests`,
/// `alert_eval::tests`, the licence-label tests below); `today()` is test-only.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_backend_day_is_the_utc_day_and_current_date_follows_the_session_zone() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "datetime-today")
        .await
        .expect("connect");
    for _ in 0..5 {
        client
            .batch_execute("SET TIME ZONE 'Etc/GMT+12'")
            .await
            .unwrap();
        let before = datetime::today();
        let row = client
            .query_one(
                "SELECT (now() AT TIME ZONE 'UTC')::date, CURRENT_DATE, \
                        (now() AT TIME ZONE 'Etc/GMT+12')::date",
                &[],
            )
            .await
            .unwrap();
        let after = datetime::today();
        if before != after {
            continue;
        }
        assert_eq!(row.get::<_, Day>(0), before, "UTC date");
        assert_eq!(
            row.get::<_, Day>(1),
            row.get::<_, Day>(2),
            "CURRENT_DATE follows the session zone"
        );
        return;
    }
    panic!("the UTC date changed on every attempt");
}

/// Fixed instants of a licence, a customer and the sign-in echo, read through
/// the HTTP API: the exact text of every date and instant field.
const FIXED_LICENCE_SQL: &str = "
UPDATE licenses SET start_date = DATE '2020-01-31', end_date = DATE '9999-12-31',
       created_at = TIMESTAMPTZ '2020-02-29 12:34:56.789123+00',
       paused_at = TIMESTAMPTZ '2020-03-01 00:00:00+00',
       cancelled_at = TIMESTAMPTZ '2021-12-31 23:59:59.5+00',
       duration_months = 1
  WHERE id = '{license_id}';
UPDATE licenses SET start_date = DATE '0001-01-01', end_date = DATE '2099-12-31',
       created_at = TIMESTAMPTZ '2019-01-02 03:04:05+00'
  WHERE id = '{spare_license_id}';
";

async fn run_sql(built: &super::characterization::Built, sql: &str) {
    let fixture = built.fixture.as_ref().expect("a database app");
    let client = connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "datetime-sql",
    )
    .await
    .expect("connect the probe");
    client
        .batch_execute(&fixture.resolve(sql))
        .await
        .expect("fixture SQL");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_list_prints_instants_and_dates_in_the_pinned_formats() {
    assert_clean_environment();
    {
        let session_zone = "the test database zone";
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        run_sql(&built, FIXED_LICENCE_SQL).await;
        let list = call(
            &built,
            Some(Who::Admin),
            "GET",
            "/api/platform-admin/customers/{owner_user_id}/licenses",
            None,
        )
        .await;
        assert_eq!(list.status, StatusCode::OK, "{}", list.text());
        let body = list.json();
        let by_id = |id: &str| {
            body.as_array()
                .unwrap()
                .iter()
                .find(|l| l["id"] == id)
                .unwrap_or_else(|| panic!("licence {id} in {body}"))
                .clone()
        };
        let fixture = built.fixture.as_ref().unwrap();
        let licence = by_id(&fixture.id("license_id").to_string());
        assert_eq!(licence["startDate"], "2020-01-31", "{session_zone}");
        assert_eq!(licence["endDate"], "9999-12-31", "{session_zone}");
        assert_eq!(
            licence["createdAt"], "2020-02-29T12:34:56.789123+00:00",
            "{session_zone}"
        );
        assert_eq!(
            licence["pausedAt"], "2020-03-01T00:00:00+00:00",
            "{session_zone}"
        );
        assert_eq!(
            licence["cancelledAt"], "2021-12-31T23:59:59.500+00:00",
            "{session_zone}"
        );
        assert_eq!(licence["deletedAt"], serde_json::Value::Null);
        assert_eq!(licence["isActive"], false, "paused and cancelled");
        let spare = by_id(&fixture.id("spare_license_id").to_string());
        assert_eq!(spare["startDate"], "0001-01-01", "{session_zone}");
        assert_eq!(spare["endDate"], "2099-12-31", "{session_zone}");
        assert_eq!(
            spare["createdAt"], "2019-01-02T03:04:05+00:00",
            "{session_zone}"
        );
        assert_eq!(spare["pausedAt"], serde_json::Value::Null);
        assert_eq!(spare["isActive"], true, "open since year 1, ends 2099");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_created_by_the_api_reports_its_dates_in_the_pinned_formats() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let create = |months: i64, start: &str| {
        format!(
            r#"{{"customerId":"{{owner_user_id}}","level":"Total","durationMonths":{months},"startDate":"{start}"}}"#
        )
    };
    let mut seen = Vec::new();
    for (months, start) in [
        (1, "2020-1-31"),
        (12, "2020-02-29"),
        (1200, "2020-01-01"),
        // a licence that ends after the year 9999 prints a signed year (the duration is
        // limited to 1200 months since VEZHA-130, so a far end date comes from the start date)
        (1200, "9950-05-01"),
        // the last month chrono can represent: December of the year 262142
        (11, "+262142-01-31"),
    ] {
        let created = call(
            &built,
            Some(Who::Admin),
            "POST",
            "/api/platform-admin/licenses",
            Some(&create(months, start)),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
        let body = created.json();
        seen.push((
            months,
            body["startDate"].as_str().unwrap().to_string(),
            body["endDate"].as_str().unwrap().to_string(),
            body["createdAt"].as_str().unwrap().to_string(),
        ));
    }
    let shape = |text: &str| {
        // YYYY-MM-DDTHH:MM:SS[.ffffff]+00:00
        let (head, offset) = text.split_at(text.len() - 6);
        assert_eq!(offset, "+00:00", "{text}");
        assert!(
            head.len() == 19 || (head.len() == 23 || head.len() == 26 || head.len() == 29),
            "{text}"
        );
        assert_eq!(&head[10..11], "T", "{text}");
    };
    let expected = [
        (1, "2020-01-31", "2020-02-29"),
        (12, "2020-02-29", "2021-02-28"),
        (1200, "2020-01-01", "2120-01-01"),
        (1200, "9950-05-01", "+10050-05-01"),
        (11, "+262142-01-31", "+262142-12-31"),
    ];
    for ((months, start, end, created_at), (m, s, e)) in seen.iter().zip(expected) {
        assert_eq!((*months, start.as_str(), end.as_str()), (m, s, e));
        shape(created_at);
    }
    // One month more is past the last representable date: a 400, never a panic (VEZHA-130).
    let refused = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/licenses",
        Some(&create(12, "+262142-01-31")),
    )
    .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    // A year 10050 end date is a valid `date` for Postgres and reads back.
    let ends: String = scalar(
        &built,
        "SELECT end_date::text FROM licenses WHERE duration_months = 1200 AND start_date = DATE '9950-05-01'",
    )
    .await;
    assert_eq!(ends, "10050-05-01");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_default_licence_start_is_the_databases_tomorrow_in_every_zone() {
    // VEZHA-180: the default start of `POST licenses` is the day after the DATABASE's today
    // (the date every licence check uses), not the day after the UTC date.
    assert_clean_environment();
    let mut other_day = 0;
    for zone in LICENCE_ZONES {
        let built =
            build_database_app_in_zone(&SUITE, Env::Plain, &TestDirs::create(), Some(zone)).await;
        let mut done = false;
        for _ in 0..5 {
            let before = scalar(&built, "SELECT (CURRENT_DATE + 1)::text").await;
            let created = call(
                &built,
                Some(Who::Admin),
                "POST",
                "/api/platform-admin/licenses",
                Some(r#"{"customerId":"{owner_user_id}","level":"Total","durationMonths":12}"#),
            )
            .await;
            let after = scalar(&built, "SELECT (CURRENT_DATE + 1)::text").await;
            assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
            if before != after {
                continue;
            }
            let body = created.json();
            assert_eq!(body["startDate"], before, "zone {zone}");
            let end = scalar(
                &built,
                &format!("SELECT (DATE '{before}' + interval '12 months')::date::text"),
            )
            .await;
            assert_eq!(body["endDate"], end, "zone {zone}");
            assert_eq!(body["isActive"], false, "zone {zone}: starts tomorrow");
            if before != datetime::day_to_string(datetime::tomorrow()) {
                other_day += 1;
            }
            done = true;
            break;
        }
        assert!(done, "the database date changed on every attempt ({zone})");
    }
    assert!(
        other_day >= 1,
        "the zones must include one whose calendar day differs from UTC's right now"
    );
}

/// The licence and assignment labels (`isActive`, `isPending`) of the web API are decided by
/// the database's `CURRENT_DATE`, the date the ingress checks the same rows with (VEZHA-180):
/// a licence the agent is admitted under must not be shown as inactive or pending, and one
/// that is over must not be shown as active. One zone: `Ok(false)` when the database's day
/// changed while it ran (the caller runs it again).
async fn check_licence_labels_in(zone: &str) -> bool {
    let built =
        build_database_app_in_zone(&SUITE, Env::Plain, &TestDirs::create(), Some(zone)).await;
    let day = |offset: i32| {
        let built = &built;
        async move { scalar(built, &format!("SELECT (CURRENT_DATE + {offset})::text")).await }
    };
    let (yesterday, today, tomorrow) = (day(-1).await, day(0).await, day(1).await);
    let ctx = format!(
        "zone {zone}: database date {today}, UTC date {}",
        datetime::day_to_string(datetime::today())
    );
    let admin = Some(Who::Admin);
    let create = |start: &str, months: i32| {
        format!(
            r#"{{"customerId":"{{owner_user_id}}","level":"Total","durationMonths":{months},"startDate":"{start}"}}"#
        )
    };

    // (start, months, the label): a licence of one day (start = end) today, yesterday, tomorrow
    let mut made = Vec::new();
    for (start, months, label, what) in [
        (&today, 0, true, "valid today only"),
        (&yesterday, 0, false, "ended yesterday"),
        (&tomorrow, 0, false, "starts tomorrow"),
        (&yesterday, 1, true, "started yesterday, ends next month"),
    ] {
        let created = call(
            &built,
            admin,
            "POST",
            "/api/platform-admin/licenses",
            Some(&create(start, months)),
        )
        .await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{ctx}: {}",
            created.text()
        );
        let body = created.json();
        assert_eq!(body["isActive"], label, "{ctx}: created, {what}: {body}");
        made.push((body["id"].as_str().unwrap().to_string(), label, what));
    }
    // the customer's list says the same of each of them
    let list = call(
        &built,
        admin,
        "GET",
        "/api/platform-admin/customers/{owner_user_id}/licenses",
        None,
    )
    .await;
    assert_eq!(list.status, StatusCode::OK, "{ctx}: {}", list.text());
    let list = list.json();
    for (id, label, what) in &made {
        let shown = list
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["id"] == id.as_str())
            .unwrap_or_else(|| panic!("{ctx}: licence {id} in {list}"));
        assert_eq!(shown["isActive"], *label, "{ctx}: listed, {what}");
    }
    // pause and unpause answer with the label, cancel too
    let (today_id, ..) = &made[0];
    let paused = call(
        &built,
        admin,
        "PUT",
        &format!("/api/platform-admin/licenses/{today_id}/pause"),
        Some(r#"{"reason":"test"}"#),
    )
    .await;
    assert_eq!(paused.status, StatusCode::OK, "{ctx}: {}", paused.text());
    assert_eq!(paused.json()["isActive"], false, "{ctx}: paused");
    let unpaused = call(
        &built,
        admin,
        "PUT",
        &format!("/api/platform-admin/licenses/{today_id}/unpause"),
        None,
    )
    .await;
    assert_eq!(
        unpaused.status,
        StatusCode::OK,
        "{ctx}: {}",
        unpaused.text()
    );
    assert_eq!(
        unpaused.json()["isActive"],
        true,
        "{ctx}: unpaused, valid today only"
    );
    let cancelled = call(
        &built,
        admin,
        "PUT",
        &format!("/api/platform-admin/licenses/{today_id}/cancel"),
        Some(r#"{"reason":"test"}"#),
    )
    .await;
    assert_eq!(
        cancelled.status,
        StatusCode::OK,
        "{ctx}: {}",
        cancelled.text()
    );
    assert_eq!(cancelled.json()["isActive"], false, "{ctx}: cancelled");

    // a licence issued to a server: the licence label and the assignment's pending label
    let issue = |start: &str, end: &str| {
        format!(r#"{{"level":"Total","startDate":"{start}","endDate":"{end}"}}"#)
    };
    let issued_today = call(
        &built,
        admin,
        "POST",
        "/api/platform-admin/servers/{server_id}/issue-license",
        Some(&issue(&today, &today)),
    )
    .await;
    assert_eq!(
        issued_today.status,
        StatusCode::CREATED,
        "{ctx}: {}",
        issued_today.text()
    );
    let issued_today = issued_today.json();
    assert_eq!(issued_today["isActive"], true, "{ctx}: issued, valid today");
    let issued_tomorrow = call(
        &built,
        admin,
        "POST",
        "/api/platform-admin/servers/{server_id}/issue-license",
        Some(&issue(&tomorrow, &tomorrow)),
    )
    .await;
    assert_eq!(
        issued_tomorrow.status,
        StatusCode::CREATED,
        "{}",
        issued_tomorrow.text()
    );
    let issued_tomorrow = issued_tomorrow.json();
    assert_eq!(
        issued_tomorrow["isActive"], false,
        "{ctx}: issued, starts tomorrow"
    );
    for (path, who) in [
        (
            "/api/platform-admin/servers/{server_id}/license-assignments",
            admin,
        ),
        (
            "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
            admin,
        ),
    ] {
        let rows = call(&built, who, "GET", path, None).await;
        assert_eq!(rows.status, StatusCode::OK, "{ctx}: {}", rows.text());
        let rows = rows.json();
        for (licence, pending, what) in [
            (&issued_today, false, "activates today"),
            (&issued_tomorrow, true, "activates tomorrow"),
        ] {
            let row = rows
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["licenseId"] == licence["id"])
                .unwrap_or_else(|| panic!("{ctx}: an assignment of {licence} in {rows}"));
            assert_eq!(row["isPending"], pending, "{ctx}: {path}: {what}: {row}");
        }
    }
    // assigning a licence from the web: it activates on the database's TODAY, in force and not pending (VEZHA-76; it was tomorrow and pending)
    let assigned = call(
        &built,
        admin,
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
        Some(r#"{"licenseId":"{spare_license_id}"}"#),
    )
    .await;
    assert_eq!(
        assigned.status,
        StatusCode::CREATED,
        "{ctx}: {}",
        assigned.text()
    );
    let assigned = assigned.json();
    assert_eq!(assigned["activatesAt"], today, "{ctx}: {assigned}");
    assert_eq!(assigned["isPending"], false, "{ctx}: {assigned}");

    scalar(&built, "SELECT CURRENT_DATE::text").await == today
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_labels_of_the_web_api_follow_the_database_date_in_every_zone() {
    assert_clean_environment();
    let mut other_day = 0;
    for zone in LICENCE_ZONES {
        let mut done = false;
        for _ in 0..3 {
            if check_licence_labels_in(zone).await {
                done = true;
                break;
            }
        }
        assert!(done, "the database date changed on every attempt ({zone})");
        let built =
            build_database_app_in_zone(&SUITE, Env::Plain, &TestDirs::create(), Some(zone)).await;
        let today = scalar(&built, "SELECT CURRENT_DATE::text").await;
        if today != datetime::day_to_string(datetime::today()) {
            other_day += 1;
        }
    }
    assert!(
        other_day >= 1,
        "the zones must include one whose calendar day differs from UTC's right now"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_user_licence_expiry_is_echoed_in_utc_whatever_the_input_offset() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (input, expected) in [
        ("2030-06-15T10:20:30Z", "2030-06-15T10:20:30+00:00"),
        ("2030-06-15T10:20:30+00:00", "2030-06-15T10:20:30+00:00"),
        (
            "2030-06-15T10:20:30.5+05:30",
            "2030-06-15T04:50:30.500+00:00",
        ),
        (
            "2030-06-15T10:20:30.123456-03:00",
            "2030-06-15T13:20:30.123456+00:00",
        ),
        (
            "2030-06-15T10:20:30.1234567Z",
            "2030-06-15T10:20:30.123456+00:00",
        ),
        ("2030-06-15t10:20:30z", "2030-06-15T10:20:30+00:00"),
        ("2030-06-15 10:20:30Z", "2030-06-15T10:20:30+00:00"),
    ] {
        let body = format!(r#"{{"licenseLevel":"Total","licenseExpiresAt":"{input}"}}"#);
        let put = call(
            &built,
            Some(Who::Admin),
            "PUT",
            "/api/platform-admin/users/{owner_user_id}/license",
            Some(&body),
        )
        .await;
        assert_eq!(put.status, StatusCode::OK, "{input}: {}", put.text());
        // the PUT answers without the expiry; the platform user list shows it
        let users = call(
            &built,
            Some(Who::Admin),
            "GET",
            "/api/platform-admin/users",
            None,
        )
        .await;
        assert_eq!(users.status, StatusCode::OK, "{}", users.text());
        let owner = built
            .fixture
            .as_ref()
            .unwrap()
            .id("owner_user_id")
            .to_string();
        let users = users.json();
        let user = users
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["id"] == owner.as_str())
            .unwrap_or_else(|| panic!("owner {owner} in {users}"));
        assert_eq!(user["licenseExpiresAt"], expected, "{input}");
        // the creation instant of the fixture user: whole hours after 2025-01-01
        let created = user["createdAt"].as_str().unwrap();
        assert!(
            created.starts_with("2025-01-01T") && created.ends_with(":00:00+00:00"),
            "{created}"
        );
    }
    // Not RFC 3339 for the strict reader: 400 with the same error code as before.
    for input in [
        "2030-06-15T10:20:30",
        "2030-06-15T10:20:30+0200",
        " 2030-06-15T10:20:30Z",
        "2030-06-15",
        "tomorrow",
        "",
    ] {
        let body = format!(r#"{{"licenseLevel":"Total","licenseExpiresAt":"{input}"}}"#);
        let put = call(
            &built,
            Some(Who::Admin),
            "PUT",
            "/api/platform-admin/users/{owner_user_id}/license",
            Some(&body),
        )
        .await;
        assert_eq!(
            put.status,
            StatusCode::BAD_REQUEST,
            "{input}: {}",
            put.text()
        );
        assert_eq!(put.json()["code"], "0x00FF0007", "{input}");
    }
}

/// The customer list for a query string, as the platform admin: (status, body, text).
async fn customers_answer(
    built: &super::characterization::Built,
    query: &str,
) -> (StatusCode, serde_json::Value, String) {
    let path = format!("/api/platform-admin/customers?pageSize=200&{query}");
    let r = call(built, Some(Who::Admin), "GET", &path, None).await;
    (r.status, r.json(), r.text())
}

/// The `total` of the customer list for a query string.
async fn customers_total(built: &super::characterization::Built, query: String) -> u64 {
    let (status, body, text) = customers_answer(built, &query).await;
    assert_eq!(status, StatusCode::OK, "{query}: {text}");
    body["total"].as_u64().unwrap()
}

/// The fixed texts of the 400 of the customer list filters (VEZHA-193).
const FROM_REFUSED: &str = "invalid from: expected an RFC 3339 date-time";
const TO_REFUSED: &str = "invalid to: expected an RFC 3339 date-time";

/// The customer list filters `from` and `to` read strict RFC 3339 only (VEZHA-193): an instant
/// that parses is applied like the canonical one, an empty or absent one is no filter, and any
/// other value is a 400 with one code and a fixed text that names the parameter, not the value
/// and not the reader. Before VEZHA-193 a permissive reader took `+0000`, blanks, `UTC` and
/// the rest of chrono's `str::parse` forms, and a value even that refused was silently dropped.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_customer_list_filters_read_strict_rfc3339_and_refuse_the_rest_with_a_400() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        "UPDATE app_users u SET created_at = TIMESTAMPTZ '2025-01-01 00:00:00+00' \
                + (r.n || ' hours')::interval \
           FROM (SELECT id, row_number() OVER (ORDER BY email) AS n FROM app_users) r \
          WHERE u.id = r.id",
    )
    .await;
    let total = |query: String| customers_total(&built, query);
    let everyone = total(String::new()).await;
    assert!(everyone >= 5, "the fixture has customers: {everyone}");
    let canonical_from = total("from=2025-01-01T03:00:00Z".to_string()).await;
    let canonical_to = total("to=2025-01-01T03:00:00Z".to_string()).await;
    assert!(canonical_from > 0 && canonical_from < everyone);
    assert!(canonical_to > 0 && canonical_to < everyone);
    // Empty is no filter, as it always was (also next to the other bound).
    for query in ["from=", "to=", "from=&to="] {
        assert_eq!(total(query.to_string()).await, everyone, "{query}");
    }
    assert_eq!(
        total("from=&to=2025-01-01T03:00:00Z".to_string()).await,
        canonical_to
    );
    assert_eq!(
        total("from=2025-01-01T03:00:00Z&to=".to_string()).await,
        canonical_from
    );
    // Strict RFC 3339 (an offset or `Z`, a fraction, the `t` / `z` / space spellings the strict
    // reader has always taken): applied exactly like the canonical value, for both bounds.
    for variant in [
        "2025-01-01T03:00:00%2B00:00",
        "2025-01-01T03:00:00.000Z",
        "2025-01-01T03:00:00.0%2B00:00",
        "2025-01-01t03:00:00z",
        "2025-01-01%2003:00:00Z",
        "2025-01-01T04:00:00%2B01:00",
        "2025-01-01T02:00:00-01:00",
        "2025-01-01T08:30:00%2B05:30",
    ] {
        assert_eq!(
            total(format!("from={variant}")).await,
            canonical_from,
            "from={variant}"
        );
        assert_eq!(
            total(format!("to={variant}")).await,
            canonical_to,
            "to={variant}"
        );
    }
    // Everything else is a 400. The first group was read by the permissive reader (blanks, an
    // offset without the colon, a `UTC` suffix, a signed year), the second was dropped silently.
    let refused = [
        "2025-01-01T03:00:00%2B0000",
        "2025-01-01T03:00:00-0000",
        "2025-01-01T03:00:00%20Z",
        "%202025-01-01T03:00:00Z",
        "2025-01-01T03:00:00Z%20",
        "2025-01-01T03:00:00UTC",
        "2025-01-01T03:00:00%20UTC",
        "%2B2025-01-01T03:00:00Z",
        "2025-01-01T03:00:00",
        "2025-01-01",
        "yesterday",
        "2025-01-01T03:00:00%2B02",
        "2025-01-01T25:00:00Z",
        "2025-13-01T03:00:00Z",
        "%20",
        "0",
    ];
    for (param, other, text) in [("from", "to", FROM_REFUSED), ("to", "from", TO_REFUSED)] {
        for value in refused {
            let query = format!("{param}={value}");
            let (status, body, raw) = customers_answer(&built, &query).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {raw}");
            assert_eq!(body["code"], "0x00080096", "{query}: {raw}");
            assert_eq!(body["error"], text, "{query}: {raw}");
            // the answer names the parameter and the accepted format, nothing of the value or the reader
            assert!(
                !raw.contains("chrono") && !raw.contains("parse") && !raw.contains("2025"),
                "{query}: {raw}"
            );
        }
        // a good value of the other bound does not make a bad one acceptable
        let (status, _, raw) = customers_answer(
            &built,
            &format!("{param}=yesterday&{other}=2025-01-01T03:00:00Z"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{param}: {raw}");
    }
    // both bounds bad: `from`, the first one read, is the one named
    let (status, body, raw) = customers_answer(&built, "from=a&to=b").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{raw}");
    assert_eq!(body["error"], FROM_REFUSED);
}

/// The same contract without a database (the handler checks the bounds before it asks for the
/// pool, VEZHA-33 D3 removed the in-memory list): a strict instant or an empty bound passes the
/// check and gets the pool's 503, anything else is the 400.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_customer_list_filters_answer_a_400_for_a_non_rfc3339_value_before_the_pool_is_asked() {
    use super::http_harness::{TestApp, TestRequest, next_client_ip};
    use super::oidc_stub::TokenSpec;
    let app = TestApp::on_database().await;
    let admin = app.stub.mint(&TokenSpec::user("admin@vezha.test").admin());
    let get = |query: &str| {
        TestRequest::new("GET", &format!("/api/platform-admin/customers?{query}"))
            .bearer(&admin)
            .client_ip(&next_client_ip())
    };
    for query in [
        "",
        "from=",
        "to=",
        "from=2025-01-01T03:00:00Z",
        "to=2025-01-01T03:00:00.5%2B01:00",
        "from=2025-01-01t03:00:00z&to=2999-01-01%2003:00:00Z",
    ] {
        let answer = app.fetch(get(query)).await;
        // (VEZHA-33 F1: the app has a business database now, so a valid bound is served: 200)
        assert_eq!(answer.status, StatusCode::OK, "{query}: {}", answer.text());
    }
    for (query, message) in [
        ("from=yesterday", FROM_REFUSED),
        ("to=yesterday", TO_REFUSED),
        ("from=2025-01-01", FROM_REFUSED),
        ("to=2025-01-01T03:00:00%2B0000", TO_REFUSED),
        ("from=%202025-01-01T03:00:00Z", FROM_REFUSED),
        ("from=2025-01-01T03:00:00&to=yesterday", FROM_REFUSED),
    ] {
        let answer = app.fetch(get(query)).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{query}: {}",
            answer.text()
        );
        assert_eq!(answer.json()["code"], "0x00080096", "{query}");
        assert_eq!(answer.json()["error"], message, "{query}");
    }
}
