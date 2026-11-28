//! Characterization of the date-time module (`datetime`, VEZHA-52 phase 3), the plain tier: the half of the original
//! `datetime_tests` that needs no database, no HTTP harness and no clock (VEZHA-34 D1 QA: moved into the domain crate
//! with the module under test; the same module name, so no test path changed). The golden tables below were produced
//! by running the chrono implementation over the inputs, they are not hand-written expectations. What stays in
//! vezha-backend's `datetime_tests`: the tests that read the clock facade (`now`, `unix_now`, `today`) and the OIDC
//! response, and the database tier (`timestamptz` / `date` round trips, the HTTP responses, the customer list filters).

use std::panic::AssertUnwindSafe;

use crate::datetime;
use crate::datetime::test_support::{from_micros, hour_utc, utc, ymd};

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
