//! The engine client of the poll (VEZHA-208 E-CONT-7; tracker item T01), pure: the `since` text with nanoseconds (F-QA6-0),
//! the engine's clock from its `Date` header (F-QA6-1, F-QA6-2) and the note of a refused log read (F-QA6-8). The calls
//! themselves, against a fake engine, are in `metrics/streamweb_econt7_socket_tests.rs`.

use std::sync::atomic::{AtomicU64, Ordering};

use super::docker::{engine_date_secs, format_since, note_refused_log, parse_http_date};

/// A whole second is sent as it was; a fraction is nine digits, zero padded (the engine reads `secs.fraction` exactly:
/// `.000000007` is seven nanoseconds, `.7` would be 700 ms). (Plant: the fraction is not padded.)
#[test]
fn since_is_the_seconds_and_nine_digits_of_nanoseconds() {
    assert_eq!(format_since((1_700_000_000, 0)), "1700000000");
    assert_eq!(format_since((1_700_000_000, 7)), "1700000000.000000007");
    assert_eq!(
        format_since((1_700_000_000, 123_456_789)),
        "1700000000.123456789"
    );
    assert_eq!(
        format_since((1_700_000_000, 999_999_999)),
        "1700000000.999999999"
    );
    assert_eq!(format_since((0, 1)), "0.000000001");
}

#[test]
fn the_engines_clock_is_read_from_the_date_header() {
    let mut headers = hyper::HeaderMap::new();
    assert_eq!(engine_date_secs(&headers), None, "no header");
    headers.insert(
        hyper::header::DATE,
        "Mon, 02 Jan 2006 15:04:05 GMT".parse().unwrap(),
    );
    assert_eq!(engine_date_secs(&headers), Some(1_136_214_245));
    headers.insert(hyper::header::DATE, "garbage".parse().unwrap());
    assert_eq!(engine_date_secs(&headers), None, "not an HTTP date");
}

#[test]
fn an_http_date_is_read_in_the_form_go_writes_it() {
    // Go: `Mon, 02 Jan 2006 15:04:05 GMT`, day of the month with two digits
    assert_eq!(
        parse_http_date("Mon, 02 Jan 2006 15:04:05 GMT"),
        Some(1_136_214_245)
    );
    assert_eq!(
        parse_http_date("  Mon, 02 Jan 2006 15:04:05 GMT "),
        Some(1_136_214_245)
    );
    // a leap second is read as the next second (the engine's clock does not tell)
    assert_eq!(
        parse_http_date("Sat, 31 Dec 2016 23:59:60 GMT"),
        Some(1_483_228_800)
    );
    // the form of RFC 850 and asctime are not what a Go server writes, and are read since E-CONT-8 (F-QA7-5; the three
    // forms and what is still refused are pinned in `docker_econt8_tests.rs`)
    assert_eq!(
        parse_http_date("Monday, 02-Jan-06 15:04:05 GMT"),
        Some(1_136_214_245)
    );
    assert_eq!(
        parse_http_date("Mon Jan  2 15:04:05 2006"),
        Some(1_136_214_245)
    );
}

/// A refused read is counted every time and logged once per container (the counter and the set are the test's own).
#[test]
fn a_refused_log_read_is_counted_each_time_and_noted_once_per_container() {
    let counter = AtomicU64::new(0);
    let noted = std::sync::Mutex::new(std::collections::HashSet::<String>::new());
    let mut logged = Vec::new();
    for _ in 0..3 {
        logged.push(note_refused_log("aaa", 501, "no driver", &counter, &noted));
        logged.push(note_refused_log("bbb", 501, "no driver", &counter, &noted));
    }
    assert_eq!(logged, [true, true, false, false, false, false]);
    assert_eq!(counter.load(Ordering::Relaxed), 6);
}
