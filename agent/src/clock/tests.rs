//! Characterization of the agent's date-time facade (`clock`, VEZHA-52 phase 3).
//!
//! Written and run green on chrono (unmaintained, RUSTSEC-2026-0543) before the
//! crate behind the facade was replaced; the golden tables were produced by
//! running chrono over the inputs, they are not hand-written expectations.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::*;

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
];

/// The permissive reader, reached through the JSON of a watch configuration:
/// the JSON string of `input` and then `to_rfc3339`.
const PARSE_LAX: &[(&str, Option<&str>)] = &[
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
    (
        "2020-01-05T10:20:30+0200",
        Some("2020-01-05T08:20:30+00:00"),
    ),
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
    (" 2020-01-05T10:20:30Z", Some("2020-01-05T10:20:30+00:00")),
    ("2020-01-05T10:20:30Z ", Some("2020-01-05T10:20:30+00:00")),
    ("2020-01-05T10:20:30 Z", Some("2020-01-05T10:20:30+00:00")),
    (
        "2020-01-05T10:20:30 +02:00",
        Some("2020-01-05T08:20:30+00:00"),
    ),
    ("12020-01-05T10:20:30Z", None),
    (
        "+12020-01-05T10:20:30Z",
        Some("+12020-01-05T10:20:30+00:00"),
    ),
    ("0000-01-01T00:00:00Z", Some("0000-01-01T00:00:00+00:00")),
    (
        "9999-12-31T23:59:59.999999999Z",
        Some("9999-12-31T23:59:59.999999999+00:00"),
    ),
    ("2020-02-30T10:20:30Z", None),
    ("2020-01-05T1:2:3Z", Some("2020-01-05T01:02:03+00:00")),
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
    ("2020-01-05T 10:20:30Z", Some("2020-01-05T10:20:30+00:00")),
    ("2020-1-5T10:20:30Z", Some("2020-01-05T10:20:30+00:00")),
    ("1969-12-31T23:59:59Z", Some("1969-12-31T23:59:59+00:00")),
    (
        "1969-12-31T23:59:59.5Z",
        Some("1969-12-31T23:59:59.500+00:00"),
    ),
    (
        "2020-01-05T10:20:30.5+02:00",
        Some("2020-01-05T08:20:30.500+00:00"),
    ),
];

/// `parse_clf(input)` and then `to_rfc3339`.
const CLF: &[(&str, Option<&str>)] = &[
    (
        "05/Jan/2024:10:20:30 +0200",
        Some("2024-01-05T08:20:30+00:00"),
    ),
    (
        "05/Jan/2024:10:20:30 +02:00",
        Some("2024-01-05T08:20:30+00:00"),
    ),
    ("5/jan/2024:1:2:3 -0330", Some("2024-01-05T04:32:03+00:00")),
    ("05/Jan/2024:10:20:30 Z", None),
    ("05/January/2024:10:20:30 +0000", None),
    ("05/Jan/2024:10:20:30", None),
    (
        "20/Apr/2026:10:12:34 +0000",
        Some("2026-04-20T10:12:34+00:00"),
    ),
    (
        "29/Feb/2024:23:59:59 -0000",
        Some("2024-02-29T23:59:59+00:00"),
    ),
    ("29/Feb/2023:00:00:00 +0000", None),
    ("31/Apr/2024:00:00:00 +0000", None),
    ("32/Jan/2024:00:00:00 +0000", None),
    ("05/Foo/2024:10:20:30 +0000", None),
    ("05/jan/2024:10:20:30 +0000 ", None),
    (
        " 05/Jan/2024:10:20:30 +0000",
        Some("2024-01-05T10:20:30+00:00"),
    ),
    (
        "05/Jan/2024:10:20:30  +0000",
        Some("2024-01-05T10:20:30+00:00"),
    ),
    ("05/Jan/2024:10:20:30 +00", None),
    ("05/Jan/2024:10:20:30 +0060", None),
    (
        "05/Jan/2024:10:20:30 +2359",
        Some("2024-01-04T10:21:30+00:00"),
    ),
    ("05/Jan/2024:10:20:30 +2400", None),
    (
        "05/Jan/2024:10:20:30 −0200",
        Some("2024-01-05T12:20:30+00:00"),
    ),
    ("05/Jan/2024:10:20:30 + 0200", None),
    (
        "05/Jan/-2024:10:20:30 +0000",
        Some("-2024-01-05T10:20:30+00:00"),
    ),
    (
        "05/Jan/+12345:10:20:30 +0000",
        Some("+12345-01-05T10:20:30+00:00"),
    ),
    ("05/Jan/12345:10:20:30 +0000", None),
    ("05/ Jan/2024:10:20:30 +0000", None),
    ("05 /Jan/2024:10:20:30 +0000", None),
    ("05/Jan/2024 :10:20:30 +0000", None),
    (
        "05/Jan/2024: 10:20: 30 +0000",
        Some("2024-01-05T10:20:30+00:00"),
    ),
    (
        "05/Jan/2024:10:20:30+0000",
        Some("2024-01-05T10:20:30+00:00"),
    ),
    ("05/Jan/2024:10:20:30 +0000Z", None),
    ("05/Jan/2024:24:00:00 +0000", None),
    ("05/Jan/2024:10:60:00 +0000", None),
    ("00/Jan/2024:10:20:30 +0000", None),
    (
        "01/Jan/0000:00:00:00 +0000",
        Some("0000-01-01T00:00:00+00:00"),
    ),
    (
        "31/Dec/9999:23:59:59 -2359",
        Some("+10000-01-01T23:58:59+00:00"),
    ),
    (
        "01/Jan/0001:00:00:00 +0200",
        Some("0000-12-31T22:00:00+00:00"),
    ),
    ("1/Feb/2024:1:2:3 +0100", Some("2024-02-01T00:02:03+00:00")),
    (
        "05/JAN/2024:10:20:30 +0000",
        Some("2024-01-05T10:20:30+00:00"),
    ),
    ("05/Jan/2024:10:20:30 +02:", None),
    (
        "05/Jan/2024:10:20:30 +02::30",
        Some("2024-01-05T07:50:30+00:00"),
    ),
    ("", None),
];

/// `parse_snapshot(input)` and then `to_rfc3339`.
const SNAPSHOT: &[(&str, Option<&str>)] = &[
    ("20240105T102030Z", Some("2024-01-05T10:20:30+00:00")),
    ("20240105T102030", None),
    ("20240105T10203Z", Some("2024-01-05T10:20:03+00:00")),
    ("2024105T102030Z", Some("2024-10-05T10:20:30+00:00")),
    ("20241305T102030Z", None),
    ("20240230T102030Z", None),
    ("00010101T000000Z", Some("0001-01-01T00:00:00+00:00")),
    ("99991231T235959Z", Some("9999-12-31T23:59:59+00:00")),
    ("+20240105T102030Z", None),
    ("2024 0105T102030Z", Some("2024-01-05T10:20:30+00:00")),
    ("20240105t102030z", None),
    ("20240105T102030Zx", None),
    ("20240105T 102030Z", Some("2024-01-05T10:20:30+00:00")),
    ("20240105T102030 Z", None),
    (" 20240105T102030Z", Some("2024-01-05T10:20:30+00:00")),
    ("20240105T252030Z", None),
    ("20240105T106030Z", None),
    ("20240105T102061Z", None),
    ("2024-01-05T10:20:30Z", None),
    ("", None),
    ("baseline", None),
    ("202401051T02030Z", None),
    ("-20240105T102030Z", None),
    ("12345678T000000Z", None),
];

/// `(secs, nanos, the JSON of the instant, the snapshot name of the instant)`.
const SERDE: &[(i64, u32, &str, &str)] = &[
    (0_i64, 0_u32, "\"1970-01-01T00:00:00Z\"", "19700101T000000Z"),
    (
        1582979696_i64,
        789123000_u32,
        "\"2020-02-29T12:34:56.789123Z\"",
        "20200229T123456Z",
    ),
    (
        1582979696_i64,
        500000000_u32,
        "\"2020-02-29T12:34:56.500Z\"",
        "20200229T123456Z",
    ),
    (
        1582979696_i64,
        789123456_u32,
        "\"2020-02-29T12:34:56.789123456Z\"",
        "20200229T123456Z",
    ),
    (
        1582979696_i64,
        1_u32,
        "\"2020-02-29T12:34:56.000000001Z\"",
        "20200229T123456Z",
    ),
    (
        1582979696_i64,
        0_u32,
        "\"2020-02-29T12:34:56Z\"",
        "20200229T123456Z",
    ),
    (
        -1_i64,
        0_u32,
        "\"1969-12-31T23:59:59Z\"",
        "19691231T235959Z",
    ),
    (
        -1_i64,
        500000000_u32,
        "\"1969-12-31T23:59:59.500Z\"",
        "19691231T235959Z",
    ),
    (
        253402300799_i64,
        999999999_u32,
        "\"9999-12-31T23:59:59.999999999Z\"",
        "99991231T235959Z",
    ),
    (
        253402300800_i64,
        0_u32,
        "\"+10000-01-01T00:00:00Z\"",
        "+100000101T000000Z",
    ),
    (
        -62198755200_i64,
        0_u32,
        "\"-0001-01-01T00:00:00Z\"",
        "-00010101T000000Z",
    ),
    (
        8210266876799_i64,
        999999999_u32,
        "\"+262142-12-31T23:59:59.999999999Z\"",
        "+2621421231T235959Z",
    ),
];

/// A JSON document read as a `Timestamp` and then `to_rfc3339`.
const SERDE_DE: &[(&str, Option<&str>)] = &[
    (
        "\"2020-01-05T10:20:30Z\"",
        Some("2020-01-05T10:20:30+00:00"),
    ),
    (
        "\"2020-01-05T10:20:30.123456789Z\"",
        Some("2020-01-05T10:20:30.123456789+00:00"),
    ),
    (
        "\"2020-01-05T10:20:30+02:00\"",
        Some("2020-01-05T08:20:30+00:00"),
    ),
    (
        "\"2020-01-05 10:20:30+0200\"",
        Some("2020-01-05T08:20:30+00:00"),
    ),
    (
        "\"2020-01-05T10:20:30 UTC\"",
        Some("2020-01-05T10:20:30+00:00"),
    ),
    ("\"  2020 - 01 - 05 T 10 : 20 : 30 Z  \"", None),
    ("\"2020-01-05T10:20:30\"", None),
    (
        "\"+12020-01-05T10:20:30Z\"",
        Some("+12020-01-05T10:20:30+00:00"),
    ),
    ("\"not a date\"", None),
    ("\"\"", None),
    ("null", None),
    ("12345", None),
    ("1.5", None),
    ("true", None),
    ("[]", None),
];

/// `epoch_date(epoch)`.
const EPOCH_DATE: &[(i64, Option<&str>)] = &[
    (0_i64, Some("1970-01-01")),
    (1_i64, Some("1970-01-01")),
    (-1_i64, Some("1969-12-31")),
    (86399_i64, Some("1970-01-01")),
    (86400_i64, Some("1970-01-02")),
    (951782400_i64, Some("2000-02-29")),
    (1582979696_i64, Some("2020-02-29")),
    (253402300799_i64, Some("9999-12-31")),
    (253402300800_i64, Some("+10000-01-01")),
    (-62135596800_i64, Some("0001-01-01")),
    (-62167219201_i64, Some("-0001-12-31")),
    (-62198755201_i64, Some("-0002-12-31")),
    (8210266876799_i64, Some("+262142-12-31")),
    (8210266876800_i64, None),
    (9223372036854775807_i64, None),
    (-9223372036854775808_i64, None),
    (4102444800_i64, Some("2100-01-01")),
];

/// Leap seconds (`:60`) as (reader, input, expected). The chrono implementation
/// kept a leap second as a distinct instant and printed it back as `:60`
/// (`2024-01-05T10:20:60+00:00`); `time` cannot represent one, so it is read as
/// the first instant of the next minute. The one recorded difference of the
/// crate replacement (VEZHA-52 phase 3): the instant is the same, only its text
/// differs, and only where a leap second is both accepted and echoed back.
const LEAP: &[(&str, &str, &str)] = &[
    (
        "clf",
        "05/Jan/2024:10:20:60 +0000",
        "2024-01-05T10:21:00+00:00",
    ),
    (
        "clf",
        "31/Dec/2023:23:59:60 +0000",
        "2024-01-01T00:00:00+00:00",
    ),
    (
        "clf",
        "31/Dec/2023:23:59:60 -0100",
        "2024-01-01T01:00:00+00:00",
    ),
    ("snapshot", "20240105T102060Z", "2024-01-05T10:21:00+00:00"),
    (
        "strict",
        "2020-01-05T10:20:60Z",
        "2020-01-05T10:21:00+00:00",
    ),
    (
        "strict",
        "2020-01-05T23:59:60Z",
        "2020-01-06T00:00:00+00:00",
    ),
    ("lax", "2020-01-05T10:20:60Z", "2020-01-05T10:21:00+00:00"),
    ("lax", "2020-01-05T23:59:60Z", "2020-01-06T00:00:00+00:00"),
];

#[test]
fn from_unix_and_rfc3339_output_match_the_golden_table() {
    for (secs, nanos, expected) in FROM_UNIX {
        let got = from_unix(*secs, *nanos).map(to_rfc3339);
        assert_eq!(got.as_deref(), *expected, "from_unix({secs}, {nanos})");
    }
}

#[test]
fn rfc3339_output_ends_in_plus_zero_never_z_and_keeps_fraction_digits_in_groups_of_three() {
    let base = 1_582_979_696_i64;
    for (nanos, expected) in [
        (0, "2020-02-29T12:34:56+00:00"),
        (500_000_000, "2020-02-29T12:34:56.500+00:00"),
        (789_000_000, "2020-02-29T12:34:56.789+00:00"),
        (789_123_000, "2020-02-29T12:34:56.789123+00:00"),
        (100_000_000, "2020-02-29T12:34:56.100+00:00"),
        (1_000, "2020-02-29T12:34:56.000001+00:00"),
        (1, "2020-02-29T12:34:56.000000001+00:00"),
        (120_100_000, "2020-02-29T12:34:56.120100+00:00"),
    ] {
        let t = from_unix(base, nanos).unwrap();
        assert_eq!(to_rfc3339(t), expected, "{nanos} ns");
    }
}

#[test]
fn strict_rfc3339_matches_the_golden_table() {
    for (input, expected) in PARSE_RFC3339 {
        let got = parse_rfc3339(input).map(to_rfc3339);
        assert_eq!(got.as_deref(), *expected, "parse_rfc3339({input:?})");
    }
}

fn from_json(json: &str) -> Option<Timestamp> {
    serde_json::from_str::<Timestamp>(json).ok()
}

#[test]
fn the_permissive_reader_matches_the_golden_table() {
    for (input, expected) in PARSE_LAX {
        let json = serde_json::to_string(input).unwrap();
        let got = from_json(&json).map(to_rfc3339);
        assert_eq!(got.as_deref(), *expected, "permissive({input:?})");
    }
    for (json, expected) in SERDE_DE {
        let got = from_json(json).map(to_rfc3339);
        assert_eq!(got.as_deref(), *expected, "json {json}");
    }
}

#[test]
fn access_log_times_match_the_golden_table() {
    for (input, expected) in CLF {
        let got = parse_clf(input).map(to_rfc3339);
        assert_eq!(got.as_deref(), *expected, "parse_clf({input:?})");
    }
}

#[test]
fn snapshot_names_match_the_golden_table() {
    for (input, expected) in SNAPSHOT {
        let got = parse_snapshot(input).map(to_rfc3339);
        assert_eq!(got.as_deref(), *expected, "parse_snapshot({input:?})");
    }
}

/// The JSON of an instant is RFC 3339 with `Z` (what `watch.json` files hold),
/// and its snapshot name is `%Y%m%dT%H%M%SZ`.
#[test]
fn json_and_snapshot_text_of_an_instant_match_the_golden_table() {
    for (secs, nanos, json, snapshot) in SERDE {
        let t = from_unix(*secs, *nanos).unwrap();
        assert_eq!(
            &serde_json::to_string(&t).unwrap(),
            json,
            "json of {secs}.{nanos}"
        );
        assert_eq!(&format_snapshot(t), snapshot, "snapshot of {secs}.{nanos}");
        // and what was written reads back as the same instant
        assert_eq!(from_json(json), Some(t), "{json}");
    }
}

#[test]
fn epoch_dates_match_the_golden_table() {
    for (epoch, expected) in EPOCH_DATE {
        assert_eq!(
            epoch_date(*epoch).as_deref(),
            *expected,
            "epoch_date({epoch})"
        );
    }
}

#[test]
fn leap_seconds_have_a_recorded_behaviour() {
    for (reader, input, expected) in LEAP {
        let got = match *reader {
            "clf" => parse_clf(input),
            "snapshot" => parse_snapshot(input),
            "strict" => parse_rfc3339(input),
            "lax" => from_json(&serde_json::to_string(input).unwrap()),
            other => panic!("unknown reader {other}"),
        }
        .map(to_rfc3339);
        assert_eq!(got.as_deref(), Some(*expected), "{reader}({input:?})");
    }
}

/// QA of VEZHA-52 phase 3: a leap second in the very last second of the range has no next
/// instant inside the range; chrono kept it, the clock rejects it in every reader instead of
/// returning a value in the year 262143.
#[test]
fn a_leap_second_at_the_end_of_the_range_is_rejected_by_every_reader() {
    const LAST_SECOND: i64 = 8_210_266_876_799;
    assert!(from_unix(LAST_SECOND, 1_000_000_000).is_none());
    assert!(from_unix(LAST_SECOND, 1_999_999_999).is_none());
    assert!(from_json("\"+262142-12-31T23:59:60Z\"").is_none());
    assert_eq!(
        from_unix(LAST_SECOND - 60, 1_000_000_000).map(to_rfc3339),
        Some("+262142-12-31T23:59:00+00:00".to_string())
    );
}

#[test]
fn the_default_instant_is_the_epoch() {
    assert_eq!(
        to_rfc3339(Timestamp::default()),
        "1970-01-01T00:00:00+00:00"
    );
    assert_eq!(unix_secs(Timestamp::default()), 0);
}

#[test]
fn instants_order_by_time() {
    let a = from_unix(100, 0).unwrap();
    let b = from_unix(100, 1).unwrap();
    let c = from_unix(-5, 0).unwrap();
    assert!(a < b && c < a && b > c && a == a);
    assert_eq!([b, c, a].iter().max(), Some(&b));
}

#[test]
fn days_move_the_instant_and_stop_at_the_ends_of_the_range() {
    let t = from_unix(1_582_979_696, 789_123_000).unwrap();
    assert_eq!(
        to_rfc3339(plus_days(t, 7)),
        "2020-03-07T12:34:56.789123+00:00"
    );
    assert_eq!(
        to_rfc3339(minus_days(t, 60)),
        "2019-12-31T12:34:56.789123+00:00"
    );
    assert_eq!(
        to_rfc3339(plus_days(t, -1)),
        "2020-02-28T12:34:56.789123+00:00"
    );
    assert_eq!(plus_days(t, 0), t);
    // the first and the last representable instants
    let last = from_unix(8_210_266_876_799, 999_999_999).unwrap();
    let first = from_unix(-8_334_601_228_800, 0).unwrap();
    assert_eq!(plus_days(last, 0), last);
    assert!(std::panic::catch_unwind(|| plus_days(last, 1)).is_err());
    assert!(std::panic::catch_unwind(|| minus_days(first, 1)).is_err());
    assert_eq!(from_unix(8_210_266_876_800, 0), None);
    assert_eq!(from_unix(-8_334_601_228_801, 999_999_999), None);
    // a duration holds at most i64::MAX / 1000 seconds (106,751,991,167 days)
    assert!(std::panic::catch_unwind(|| plus_days(t, 106_751_991_167)).is_err());
    assert!(std::panic::catch_unwind(|| plus_days(t, 106_751_991_168)).is_err());
    assert!(std::panic::catch_unwind(|| minus_days(t, i64::MAX)).is_err());
    assert!(std::panic::catch_unwind(|| minus_days(t, i64::MIN)).is_err());
}

#[test]
fn the_clock_agrees_with_itself() {
    let before = unix_now();
    let t = now();
    let after = unix_now();
    assert!(
        before <= unix_secs(t) && unix_secs(t) <= after,
        "{before} {t:?} {after}"
    );
}

#[test]
fn system_times_become_instants_before_and_after_the_epoch() {
    let at = |secs: u64, nanos: u32| UNIX_EPOCH + Duration::new(secs, nanos);
    assert_eq!(
        to_rfc3339(from_system_time(UNIX_EPOCH)),
        "1970-01-01T00:00:00+00:00"
    );
    // A Windows SystemTime counts 100 ns ticks, so a finer value is cut there (VEZHA-26 native
    // Windows run: ..456 read back as ..400). Windows therefore gets a value on the tick; every
    // other platform keeps the full nanosecond value, so a conversion that drops digits still fails
    // the test off Windows (VEZHA-26 QA: the first fix lowered it for all platforms).
    let (nanos, shown) = if cfg!(windows) {
        (789_123_400, "2020-02-29T12:34:56.789123400+00:00")
    } else {
        (789_123_456, "2020-02-29T12:34:56.789123456+00:00")
    };
    assert_eq!(
        to_rfc3339(from_system_time(at(1_582_979_696, nanos))),
        shown
    );
    let before = UNIX_EPOCH - Duration::new(1, 500_000_000);
    assert_eq!(
        to_rfc3339(from_system_time(before)),
        "1969-12-31T23:59:58.500+00:00"
    );
    let before = UNIX_EPOCH - Duration::new(2, 0);
    assert_eq!(
        to_rfc3339(from_system_time(before)),
        "1969-12-31T23:59:58+00:00"
    );
    let now_system = SystemTime::now();
    let from_clock = unix_secs(from_system_time(now_system));
    let direct = now_system.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    assert_eq!(from_clock, direct);
}

#[test]
fn a_snapshot_name_round_trips() {
    let t = from_unix(1_700_000_000, 0).unwrap();
    assert_eq!(format_snapshot(t), "20231114T221320Z");
    assert_eq!(parse_snapshot("20231114T221320Z"), Some(t));
}
