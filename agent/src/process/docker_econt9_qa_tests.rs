//! QA of VEZHA-208 E-CONT-9 (run8-agent-econt9-qa): the HTTP date reader against an INDEPENDENT reference, pure.
//!
//! The reference is a day-by-day calendar (it adds one day at a time, with the month lengths written out), so it shares no
//! arithmetic with the reader's `days_from_civil`. Every day from 2000-01-01 to 2999-12-31 is read in IMF-fixdate and asctime
//! (and in RFC 850 where the two-digit year can say it), the RFC 9110 pivot of the two-digit year is swept over a hundred clocks and
//! all hundred years to the second, and what the reader is lenient about is pinned (`econt9qa_pin_*`).

use super::docker::{parse_http_date, parse_http_date_at};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

fn leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn month_len(y: i64, m: usize) -> i64 {
    [
        31,
        if leap(y) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][m - 1]
}

/// Seconds since the epoch of midnight of a civil date, by counting days one at a time from 1970-01-01 (forwards or backwards): the
/// reference, slow and obvious. `y` is 1900 or later.
fn ref_midnight(y: i64, m: usize, d: i64) -> i64 {
    let mut days = 0i64;
    let mut year = 1970;
    while year < y {
        days += if leap(year) { 366 } else { 365 };
        year += 1;
    }
    while year > y {
        year -= 1;
        days -= if leap(year) { 366 } else { 365 };
    }
    for month in 1..m {
        days += month_len(y, month);
    }
    (days + d - 1) * 86_400
}

/// Every day of 2000 to 2999 in order: (year, month, day, weekday index 0 = Monday, seconds at midnight), by adding a day at a time.
fn every_day() -> Vec<(i64, usize, i64, usize, i64)> {
    let mut out = Vec::with_capacity(365_300);
    let (mut y, mut m, mut d) = (2000i64, 1usize, 1i64);
    let mut secs = ref_midnight(2000, 1, 1);
    // 2000-01-01 was a Saturday
    let mut wd = 5usize;
    while y < 3000 {
        out.push((y, m, d, wd, secs));
        secs += 86_400;
        wd = (wd + 1) % 7;
        d += 1;
        if d > month_len(y, m) {
            d = 1;
            m += 1;
            if m > 12 {
                m = 1;
                y += 1;
            }
        }
    }
    out
}

/// A date and time in the three forms (IMF-fixdate with its true weekday; asctime; RFC 850 when `yy` is given).
fn forms(y: i64, m: usize, d: i64, wd: usize, hms: &str) -> (String, String) {
    (
        format!("{}, {d:02} {} {y} {hms} GMT", WEEKDAYS[wd], MONTHS[m - 1]),
        format!("{} {} {d:2} {hms} {y}", WEEKDAYS[wd], MONTHS[m - 1]),
    )
}

/// Every day of the thousand years, three times of day, IMF-fixdate and asctime, against the day-by-day reference: 0 differences.
/// (Plants: any leap rule; a month length; the year of the epoch arithmetic.)
#[test]
fn econt9qa_every_day_of_the_range_reads_as_the_reference_says() {
    let days = every_day();
    assert_eq!(days.len(), 365_243, "a thousand years of days");
    let mut checked = 0u64;
    for (y, m, d, wd, midnight) in &days {
        for (hms, offset) in [
            ("00:00:00", 0i64),
            ("12:34:56", 12 * 3600 + 34 * 60 + 56),
            ("23:59:59", 86_399),
        ] {
            let (imf, asc) = forms(*y, *m, *d, *wd, hms);
            assert_eq!(parse_http_date(&imf), Some(midnight + offset), "{imf}");
            assert_eq!(parse_http_date(&asc), Some(midnight + offset), "{asc}");
            checked += 2;
        }
    }
    println!(
        "ECONT9QA date: {checked} readings of {} days, 0 differences",
        days.len()
    );
}

/// The days that do not exist, one after the last of each month and the zeroth, in all 1000 years: none is read.
#[test]
fn econt9qa_the_day_after_the_end_of_every_month_is_not_a_date() {
    for y in 2000..3000i64 {
        for m in 1..=12usize {
            for d in [0i64, month_len(y, m) + 1, 32] {
                let (imf, asc) = forms(y, m, d, 0, "01:02:03");
                assert_eq!(parse_http_date(&imf), None, "{imf}");
                assert_eq!(parse_http_date(&asc), None, "{asc}");
            }
        }
    }
}

/// The RFC 9110 rule for a two-digit year, swept: for every year `yy` of 2000 to 2099 and a dozen days and times of the year
/// (not 29 February: 50 years back from it need not exist), the reading flips from "no clock" (the century before, which is out of
/// the reader's range) to the year `20yy` at EXACTLY the second at which `20yy` is no longer more than 50 years ahead: the clock at
/// the same month, day and time of `20yy - 50`. One second before, no reading; at it and a century after it, the reading.
#[test]
fn econt9qa_the_two_digit_year_flips_at_the_second_fifty_years_before() {
    let samples = [
        (1usize, 1i64, "00:00:00"),
        (1, 1, "00:00:01"),
        (2, 28, "23:59:59"),
        (3, 1, "00:00:00"),
        (6, 15, "12:00:00"),
        (7, 4, "00:00:59"),
        (10, 31, "05:06:07"),
        (11, 30, "23:00:00"),
        (12, 12, "03:05:43"),
        (12, 31, "23:59:59"),
        (4, 30, "00:00:00"),
        (9, 1, "10:10:10"),
    ];
    for yy in 0..100i64 {
        let c = 2000 + yy;
        for (m, d, hms) in samples {
            let text = format!("Sunday, {d:02}-{}-{yy:02} {hms} GMT", MONTHS[m - 1]);
            let parts: Vec<i64> = hms.split(':').map(|p| p.parse().unwrap()).collect();
            let time = parts[0] * 3600 + parts[1] * 60 + parts[2];
            let threshold = ref_midnight(c - 50, m, d) + time;
            let want = ref_midnight(c, m, d) + time;
            assert_eq!(
                parse_http_date_at(&text, threshold),
                Some(want),
                "{text} at its threshold"
            );
            assert_eq!(
                parse_http_date_at(&text, threshold + 1),
                Some(want),
                "{text} a second after"
            );
            assert_eq!(
                parse_http_date_at(&text, threshold + 100 * 365 * 86_400),
                Some(want),
                "{text} a century after"
            );
            assert_eq!(
                parse_http_date_at(&text, threshold - 1),
                None,
                "{text} a second before: the century before is out of range"
            );
            assert_eq!(
                parse_http_date_at(&text, threshold - 86_400 * 365 * 40),
                None,
                "{text} forty years before"
            );
        }
    }
}

/// The edges of the pivot named in the task: the years 69, 70, 99 and 00 at the clocks 2026, 2050, 2069, 2070, 2090 and 2099
/// (1 January noon). Printed as a table (this is the evidence), asserted against the rule: a year is the century before when it
/// would be more than 50 years ahead.
#[test]
fn econt9qa_the_pivot_table_at_the_named_years() {
    let mut rows = Vec::new();
    for now_year in [2026i64, 2049, 2050, 2051, 2069, 2070, 2090, 2099] {
        let now = ref_midnight(now_year, 1, 1) + 12 * 3600;
        let mut row = vec![format!("clock {now_year}")];
        for yy in [0i64, 1, 49, 50, 69, 70, 76, 77, 99] {
            let text = format!("Monday, 01-Jan-{yy:02} 12:00:00 GMT");
            let got = parse_http_date_at(&text, now);
            // the rule, written independently: 20yy is read unless it is more than 50 years ahead of the clock's year
            // (the same instant of the year: the day is the first of January noon, the clock's own instant)
            let c = 2000 + yy;
            let expect = if c - 50 > now_year {
                None
            } else {
                Some(ref_midnight(c, 1, 1) + 12 * 3600)
            };
            assert_eq!(got, expect, "{text} at {now_year}");
            row.push(format!(
                "{yy:02}={}",
                got.map_or("none".to_string(), |s| format!("{}", 1970 + s / 31_556_952))
            ));
        }
        rows.push(row.join(" "));
    }
    for r in rows {
        println!("ECONT9QA pivot: {r}");
    }
}

/// Leap years: 29 February is read in 2000, 2004, 2400 and 2996, not in 1900-like years 2100, 2200, 2300, 2500, 2900, nor in the
/// plain years 2001, 2003, 2999; the day after 28 February of a non-leap year is 1 March.
#[test]
fn econt9qa_leap_years() {
    for (y, ok) in [
        (2000i64, true),
        (2004, true),
        (2096, true),
        (2400, true),
        (2800, true),
        (2996, true),
        (2100, false),
        (2200, false),
        (2300, false),
        (2500, false),
        (2900, false),
        (2001, false),
        (2003, false),
        (2999, false),
    ] {
        let imf = format!("Mon, 29 Feb {y} 00:00:00 GMT");
        let asc = format!("Mon Feb 29 00:00:00 {y}");
        let want = ok.then(|| ref_midnight(y, 2, 29));
        assert_eq!(parse_http_date(&imf), want, "{imf}");
        assert_eq!(parse_http_date(&asc), want, "{asc}");
    }
    // 28 Feb to 1 Mar of a plain year: a day apart
    let a = parse_http_date("Mon, 28 Feb 2027 00:00:00 GMT").unwrap();
    let b = parse_http_date("Mon, 01 Mar 2027 00:00:00 GMT").unwrap();
    assert_eq!(b - a, 86_400);
}

/// PIN: the weekday is not checked. A date whose day of the week is wrong, a long weekday name in the IMF form, a nonsense weekday and
/// no weekday before the comma are all read as the date they carry (RFC 9110 lets a recipient ignore it). An engine's clock is
/// never off by the weekday alone, so this costs nothing; it is a pin so that a change to a strict reader is a decision.
#[test]
fn econt9qa_pin_the_weekday_is_not_checked() {
    let t = 1_797_044_743; // Sat, 12 Dec 2026 03:05:43 GMT
    for text in [
        "Sat, 12 Dec 2026 03:05:43 GMT",
        "Mon, 12 Dec 2026 03:05:43 GMT",
        "Saturday, 12 Dec 2026 03:05:43 GMT",
        "Xyz, 12 Dec 2026 03:05:43 GMT",
        ", 12 Dec 2026 03:05:43 GMT",
        "Sun Dec 12 03:05:43 2026",
        "Mon, 12-Dec-26 03:05:43 GMT",
        "Wednesday, 12-Dec-26 03:05:43 GMT",
    ] {
        assert_eq!(parse_http_date_at(text, t), Some(t), "{text:?}");
    }
}

/// What is NOT a date, and what is read although it is a little off, in one table (the text and what it reads as: `0` is "no clock").
/// Pinned as measured; a row that changes is a decision.
#[test]
fn econt9qa_pin_the_forms_the_reader_takes_and_refuses() {
    let t = 1_797_044_743i64;
    let refused = [
        // zones
        "Sat, 12 Dec 2026 03:05:43 UTC",
        "Sat, 12 Dec 2026 03:05:43 Z",
        "Sat, 12 Dec 2026 03:05:43 GMT+0",
        "Sat, 12 Dec 2026 03:05:43 +0000",
        "Sat, 12 Dec 2026 03:05:43 gmt",
        "Sat, 12 Dec 2026 03:05:43",
        // fractional seconds, extra and missing parts
        "Sat, 12 Dec 2026 03:05:43.5 GMT",
        "Sat, 12 Dec 2026 03:05:43,5 GMT",
        "Sat, 12 Dec 2026 03:05:43 GMT junk",
        "Sat, 12 Dec 2026 03:05:43 GMT GMT",
        // the same in the other two forms (a survivor of the QA's own plant Qi: RFC 850 took anything after the zone)
        "Saturday, 12-Dec-26 03:05:43 GMT junk",
        "Saturday, 12-Dec-26 03:05:43 GMT GMT",
        "Saturday, 12-Dec-26 03:05:43 GMT,",
        "Sat Dec 12 03:05:43 2026 junk",
        "Sat Dec 12 03:05:43 2026 GMT",
        "Sat, 12 Dec 2026 03:05 GMT",
        "Sat, 12 Dec 03:05:43 GMT",
        // case and garbled months
        "sat, 12 dec 2026 03:05:43 GMT",
        "Sat, 12 DEC 2026 03:05:43 GMT",
        "Sat, 12 Decem 2026 03:05:43 GMT",
        "Sat, 12 De 2026 03:05:43 GMT",
        "Sat, 12 Dez 2026 03:05:43 GMT",
        "Sat, 12 Sept 2026 03:05:43 GMT",
        "Sat, 12 12 2026 03:05:43 GMT",
        // digit shapes
        "Sat, 12 Dec 26 03:05:43 GMT",
        "Sat, 12 Dec 02026 03:05:43 GMT",
        "Sat, 12 Dec 2026 3:05:43 GMT",
        "Sat, 12 Dec 2026 03:5:43 GMT",
        "Sat, 12 Dec 2026 03:05:4 GMT",
        "Sat, 123 Dec 2026 03:05:43 GMT",
        "Sat, 1e1 Dec 2026 03:05:43 GMT",
        "Sat, +2 Dec 2026 03:05:43 GMT",
        "Sat, 12 Dec 2026 +3:05:43 GMT",
        "Sat, 12 Dec 2026 03:05:43\u{a0}GMT",
        "Sat, 12 Dec \u{ff12}\u{ff10}\u{ff12}\u{ff16} 03:05:43 GMT",
        // separators
        "Sat,12 Dec 2026 03:05:43 GMT",
        "Sat,  12 Dec 2026 03:05:43 GMT",
        "Sat, 12  Dec 2026 03:05:43 GMT",
        "Sat, 12 Dec 2026  03:05:43 GMT",
        "Sat, 12 Dec 2026 03:05:43  GMT",
        "Sat, 12-Dec-2026 03:05:43 GMT",
        "Sat, 12/Dec/2026 03:05:43 GMT",
        "Sat, 12 Dec 2026T03:05:43 GMT",
        "2026-12-12T03:05:43Z",
        "1797044743",
        // time of day
        "Sat, 12 Dec 2026 24:00:00 GMT",
        "Sat, 12 Dec 2026 23:60:00 GMT",
        "Sat, 12 Dec 2026 23:59:61 GMT",
        "Sat, 12 Dec 2026 -1:00:00 GMT",
        // range
        "Sat, 31 Dec 1999 23:59:59 GMT",
        "Sat, 01 Jan 3000 00:00:00 GMT",
    ];
    for text in refused {
        assert_eq!(parse_http_date_at(text, t), None, "{text:?}");
    }
    // taken although a little off: whitespace around the whole value, a one-digit day (and, in asctime, a zero-padded one), the
    // leap second 23:59:60 (it is the next minute), the second 60 on any minute
    for (text, want) in [
        ("  Sat, 12 Dec 2026 03:05:43 GMT  ", Some(t)),
        ("\tSat, 12 Dec 2026 03:05:43 GMT\r\n", Some(t)),
        ("Sat, 2 Dec 2026 03:05:43 GMT", Some(t - 10 * 86_400)),
        ("Sat Dec 02 03:05:43 2026", Some(t - 10 * 86_400)),
        ("Sat   Dec    2   03:05:43   2026", Some(t - 10 * 86_400)),
        ("Sat, 12 Dec 2026 03:05:60 GMT", Some(t + 17)),
        (
            "Sat, 31 Dec 2026 23:59:60 GMT",
            Some(ref_midnight(2027, 1, 1)),
        ),
        (
            "Sat, 31 Dec 2999 23:59:60 GMT",
            Some(ref_midnight(3000, 1, 1)),
        ),
    ] {
        assert_eq!(parse_http_date_at(text, t), want, "{text:?}");
    }
}

/// Header values of 64 KiB: spaces only, a valid date followed by 64 KiB of spaces (trimmed: read), a valid date followed by 64 KiB of
/// junk, 64 KiB of digits, of commas, of `-`: each returns, and none is read (but the padded valid date).
#[test]
fn econt9qa_a_64_kib_value_costs_nothing_and_reads_nothing() {
    let valid = "Sat, 12 Dec 2026 03:05:43 GMT";
    let big = 64 * 1024;
    let t = 1_797_044_743i64;
    assert_eq!(parse_http_date_at(&" ".repeat(big), t), None);
    assert_eq!(
        parse_http_date_at(&format!("{valid}{}", " ".repeat(big)), t),
        Some(t)
    );
    assert_eq!(
        parse_http_date_at(&format!("{valid}{}", "x".repeat(big)), t),
        None
    );
    assert_eq!(
        parse_http_date_at(&format!("{valid} {}", "x".repeat(big)), t),
        None
    );
    assert_eq!(parse_http_date_at(&"9".repeat(big), t), None);
    assert_eq!(parse_http_date_at(&", ".repeat(big / 2), t), None);
    assert_eq!(
        parse_http_date_at(&format!("Sat, {}", "-".repeat(big)), t),
        None
    );
    assert_eq!(
        parse_http_date_at(&format!("Sat, 12-{}-26 03:05:43 GMT", "A".repeat(big)), t),
        None
    );
    assert_eq!(
        parse_http_date_at(
            &format!("Sat {} 12 03:05:43 2026", "Dec ".repeat(big / 4)),
            t
        ),
        None
    );
    assert_eq!(
        parse_http_date_at(&format!("Sat, 12 Dec {} 03:05:43 GMT", "2".repeat(big)), t),
        None
    );
}

// ---- the flake of `docker_econt4_body_tests::a_poisoned_set_still_warns`: the mechanism, deterministic --------------------------------

use std::collections::HashSet;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use super::docker::note_refused_inspect;

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Buf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One refusal of container `id` noted on this thread; whether the capture of this thread saw the WARN.
fn warned_and_seen(id: &str, buf: &Buf) -> bool {
    let (counter, warned) = (AtomicU64::new(0), Mutex::new(HashSet::<String>::new()));
    assert!(note_refused_inspect(id, 1 << 20, &counter, &warned));
    String::from_utf8_lossy(&buf.0.lock().unwrap()).contains(&format!("container={id}"))
}

/// The child process of [`econt9qa_a_call_site_first_reached_by_a_thread_without_a_subscriber_is_lost_to_a_capture`]: the call site
/// is process-wide state, so each order of events needs a process of its own.
#[test]
fn econt9qa_child_capture_order() {
    let Ok(order) = std::env::var("ECONT9QA_ORDER") else {
        return; // not a child: nothing to do
    };
    if order.ends_with("-global") {
        // the fix: a process-wide subscriber that records nothing, installed once before any capture
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
    }
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    if order.starts_with("other-thread-first") {
        // a thread that has no subscriber is the first to reach the `warn!` call site
        std::thread::spawn(|| {
            let (counter, warned) = (AtomicU64::new(0), Mutex::new(HashSet::<String>::new()));
            note_refused_inspect("other0000001", 1 << 20, &counter, &warned);
        })
        .join()
        .unwrap();
    }
    let seen = warned_and_seen("capture00001", &buf);
    println!("ECONT9QA ORDER {order} CAPTURE_SAW_THE_WARNING={seen}");
}

/// THE ROOT CAUSE of the flake of `a_poisoned_set_still_warns` (E-CONT-4), made deterministic: `tracing` decides once, per call
/// site, whether anybody listens (the "interest"), and a call site that is first reached by a thread that has no subscriber of its own
/// while the capture of another test is the only scoped subscriber alive is cached as "nobody listens"; the capture of the test then
/// misses the WARN it is looking for. The call site of `note_refused_inspect_for` is reached by tests that do not capture
/// (the Stream Web tests with an inspect over the cap), so in a run with those tests the order of the threads decides whether the
/// poisoned-set test finds its line. Three child processes: the capture's own thread reaches the call site first (seen), another
/// thread without a subscriber does (lost), and the same order after a process-wide subscriber was installed (seen: the fix). NOT a defect of the code under test: the fix is a process-wide subscriber that records
/// nothing, installed once before any capture (the pattern of the RDP capture and `load_logged`, see TESTING.md).
#[test]
fn econt9qa_a_call_site_first_reached_by_a_thread_without_a_subscriber_is_lost_to_a_capture() {
    let exe = std::env::current_exe().expect("this test binary");
    let run = |order: &str| {
        let out = std::process::Command::new(&exe)
            .args([
                "--exact",
                "process::docker_econt9_qa_tests::econt9qa_child_capture_order",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("ECONT9QA_ORDER", order)
            .output()
            .expect("the child runs");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{text}");
        text
    };
    let own = run("own-thread-first");
    assert!(own.contains("CAPTURE_SAW_THE_WARNING=true"), "{own}");
    let other = run("other-thread-first");
    println!(
        "ECONT9QA flake mechanism: {}",
        other.lines().find(|l| l.contains("ORDER")).unwrap_or("")
    );
    assert!(
        other.contains("CAPTURE_SAW_THE_WARNING=false"),
        "the capture lost the line: {other}"
    );
    // the fix: with a process-wide recording subscriber in place first, the same order loses nothing
    let fixed = run("other-thread-first-global");
    assert!(fixed.contains("CAPTURE_SAW_THE_WARNING=true"), "{fixed}");
}
