//! The HTTP date forms the engine client reads (VEZHA-208 E-CONT-8, F-QA7-5; tracker item T01), pure. The calls themselves
//! (the date of an earlier answer, the skew table), against a fake engine, are in `metrics/streamweb_econt8_socket_tests.rs`.

use super::docker::{engine_date_secs, parse_http_date, parse_http_date_at};

/// Sat, 12 Dec 2026 03:05:43 GMT
const T: i64 = 1_797_044_743;

/// The same instant in the three forms of RFC 9110 (IMF-fixdate, RFC 850, asctime) reads as the same second. (Plants: one
/// form only; the century of the RFC 850 year; the day of the asctime form.)
#[test]
fn the_three_http_date_forms_read_the_same_second() {
    for text in [
        "Sat, 12 Dec 2026 03:05:43 GMT",
        "Saturday, 12-Dec-26 03:05:43 GMT",
        "Sat Dec 12 03:05:43 2026",
    ] {
        assert_eq!(parse_http_date(text), Some(T), "{text:?}");
    }
}

/// The day of the month in each form: without its zero (IMF), with a zero (RFC 850), padded by a space (asctime) or not.
#[test]
fn the_day_of_the_month_may_be_padded_in_every_form() {
    let day2 = T - 10 * 86_400; // 2 Dec 2026
    for text in [
        "Wed, 2 Dec 2026 03:05:43 GMT",
        "Wed, 02 Dec 2026 03:05:43 GMT",
        "Wednesday, 02-Dec-26 03:05:43 GMT",
        "Wednesday, 2-Dec-26 03:05:43 GMT",
        "Wed Dec  2 03:05:43 2026",
        "Wed Dec 2 03:05:43 2026",
    ] {
        assert_eq!(parse_http_date(text), Some(day2), "{text:?}");
    }
}

/// The weekday is not checked, the surrounding blanks are not part of the date, and a leap second reads as the next minute,
/// in every form.
#[test]
fn the_weekday_blanks_and_the_leap_second_are_the_same_in_every_form() {
    for text in [
        "Mon, 12 Dec 2026 03:05:43 GMT",
        "Monday, 12-Dec-26 03:05:43 GMT",
        "Mon Dec 12 03:05:43 2026",
        "  Sat Dec 12 03:05:43 2026  ",
        "\tSaturday, 12-Dec-26 03:05:43 GMT\r\n",
    ] {
        assert_eq!(parse_http_date(text), Some(T), "{text:?}");
    }
    assert_eq!(
        parse_http_date("Sat, 12 Dec 2026 03:05:60 GMT"),
        Some(T + 17)
    );
    assert_eq!(
        parse_http_date("Saturday, 12-Dec-26 03:05:60 GMT"),
        Some(T + 17)
    );
    assert_eq!(parse_http_date("Sat Dec 12 03:05:60 2026"), Some(T + 17));
}

/// The two-digit year of RFC 850 is 20yy while that is not more than 50 years ahead (the range of the reader is 2000 to 2999;
/// the rule of RFC 9110 is in `docker_econt9_tests.rs`); the asctime year has four digits. (VEZHA-208 E-CONT-9, F-QA8-5: the
/// year `99` was 2099 whatever the clock; with the clock of the agent given it is 2099 only from 2049 on, so it is read at 2090.)
#[test]
fn a_two_digit_year_is_20yy_and_a_year_out_of_range_is_no_clock() {
    let in_2090 = 3_800_000_000; // 2090-05-09
    assert_eq!(
        parse_http_date_at("Monday, 02-Jan-00 00:00:00 GMT", T),
        Some(946_684_800 + 86_400)
    );
    assert_eq!(
        parse_http_date_at("Friday, 31-Dec-99 23:59:59 GMT", in_2090),
        Some(4_102_444_799), // 2099-12-31T23:59:59Z
    );
    assert_eq!(
        parse_http_date_at("Friday, 31-Dec-99 23:59:59 GMT", T),
        None,
        "73 years ahead is 1999"
    );
    assert_eq!(parse_http_date("Sat Dec 12 03:05:43 1999"), None);
    assert_eq!(parse_http_date("Sat Dec 12 03:05:43 3000"), None);
    assert_eq!(parse_http_date("Saturday, 12-Dec-2026 03:05:43 GMT"), None); // four digits are not RFC 850
}

/// What is still no clock, in all three forms: a zone other than GMT (or a numeric one), fractional seconds, lower case,
/// a part missing or extra, a date out of range, a garbled header. The agent's clock (or the date of an earlier answer)
/// stands in for each of them.
#[test]
fn what_is_not_an_http_date_in_any_form_is_still_no_clock() {
    for text in [
        "",
        "   ",
        "garbage",
        "not a date",
        "Sat, 12 Dec 2026 03:05:43 UTC",
        "Sat, 12 Dec 2026 03:05:43 +0000",
        "Sat, 12 Dec 2026 03:05:43.250 GMT",
        "sat, 12 dec 2026 03:05:43 gmt",
        "Sat, 12 Dec 2026 03:05 GMT",
        "Sat, 12 Dec 2026 03:05:43 GMT extra",
        "Sat, 12 Dec 2026 24:00:00 GMT",
        "Sat, 32 Dec 2026 03:05:43 GMT",
        "Sat, 12 Foo 2026 03:05:43 GMT",
        "Saturday, 12-Dec-26 03:05:43 UTC",
        "Saturday, 12-Dec-26 03:05:43",
        "Saturday, 12-Dec 03:05:43 GMT",
        "Saturday, 12-Dec-26-1 03:05:43 GMT",
        "Sat Dec 12 03:05:43",
        "Sat Dec 12 03:05:43 2026 GMT",
        "Sat Dec 12 03:05:43 2026 2026",
        "Sat Dec 12 3:5 2026",
        "sat dec 12 03:05:43 2026",
        "Sat Dec 32 03:05:43 2026",
        "Sat Dec 12 03:05:43.5 2026",
    ] {
        assert_eq!(parse_http_date(text), None, "{text:?}");
    }
}

/// The header of an answer: any of the forms, a garbled value and a missing header.
#[test]
fn the_clock_of_an_answer_is_read_from_a_date_header_in_any_form() {
    let mut headers = hyper::HeaderMap::new();
    assert_eq!(engine_date_secs(&headers), None, "no header");
    for text in [
        "Sat, 12 Dec 2026 03:05:43 GMT",
        "Saturday, 12-Dec-26 03:05:43 GMT",
        "Sat Dec 12 03:05:43 2026",
    ] {
        headers.insert(hyper::header::DATE, text.parse().unwrap());
        assert_eq!(engine_date_secs(&headers), Some(T), "{text:?}");
    }
    headers.insert(
        hyper::header::DATE,
        "Sat, 12 Dec 2026 garbled".parse().unwrap(),
    );
    assert_eq!(engine_date_secs(&headers), None, "a garbled header");
}
