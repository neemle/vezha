//! The HTTP date reader after the QA of E-CONT-8 (VEZHA-208 E-CONT-9, F-QA8-5), pure: the RFC 9110 rule for the two-digit year
//! of RFC 850, and the dates that do not exist. And the class of error the Stream Web poll marks a container with.

use super::docker::{is_call_timeout, parse_http_date, parse_http_date_at, AnswerError};

/// Sat, 12 Dec 2026 03:05:43 GMT
const T: i64 = 1_797_044_743;

fn imf(day: u32, month: &str, year: u32, time: &str) -> String {
    format!("Mon, {day:02} {month} {year} {time} GMT")
}

/// RFC 9110: a two-digit year that appears more than 50 years in the future is the most recent year in the past with the same
/// last two digits. With `now` = 12 Dec 2026 03:05:43: `76` is 2076 up to this very second of 2076 and 1976 (no clock: before
/// the range of the reader) one second later; `77` and `99` are 1977 and 1999. (Plant: the pivot at another year, or every
/// year 20yy.)
#[test]
fn a_two_digit_year_more_than_fifty_years_ahead_is_the_century_before() {
    let at = |text: &str| parse_http_date_at(text, T);
    // exactly 50 years ahead is not MORE than 50
    assert_eq!(
        at("Sunday, 12-Dec-76 03:05:43 GMT"),
        at(&imf(12, "Dec", 2076, "03:05:43"))
    );
    assert!(at("Sunday, 12-Dec-76 03:05:43 GMT").is_some());
    // a second more, a day more, a month more: more than 50 years ahead
    assert_eq!(at("Sunday, 12-Dec-76 03:05:44 GMT"), None, "1976");
    assert_eq!(at("Sunday, 13-Dec-76 00:00:00 GMT"), None);
    // a second, a day, a month less: inside
    assert_eq!(
        at("Sunday, 12-Dec-76 03:05:42 GMT"),
        at(&imf(12, "Dec", 2076, "03:05:42"))
    );
    assert_eq!(
        at("Sunday, 11-Dec-76 23:59:59 GMT"),
        at(&imf(11, "Dec", 2076, "23:59:59"))
    );
    assert_eq!(
        at("Sunday, 31-Jan-77 00:00:00 GMT"),
        None,
        "Jan 2077 is 50 years and 1 month ahead"
    );
    assert_eq!(
        at("Sunday, 30-Nov-76 00:00:00 GMT"),
        at(&imf(30, "Nov", 2076, "00:00:00"))
    );
    // the far ones, and the near ones
    for text in [
        "Monday, 01-Jan-77 00:00:00 GMT",
        "Friday, 31-Dec-99 23:59:59 GMT",
        "Monday, 01-Jun-88 00:00:00 GMT",
    ] {
        assert_eq!(at(text), None, "{text}");
    }
    assert_eq!(at("Saturday, 12-Dec-26 03:05:43 GMT"), Some(T));
    assert_eq!(
        at("Monday, 02-Jan-00 00:00:00 GMT"),
        Some(946_684_800 + 86_400)
    );
    assert_eq!(
        at("Friday, 31-Dec-50 23:59:59 GMT"),
        at(&imf(31, "Dec", 2050, "23:59:59"))
    );
}

/// The rule follows the clock it is given: in 2090 the year `99` is 2099 (nine years ahead) and `40` is 2040 (past).
#[test]
fn the_pivot_moves_with_the_clock() {
    let in_2090 = parse_http_date_at(&imf(15, "Jun", 2090, "00:00:00"), T).expect("a date");
    assert_eq!(
        parse_http_date_at("Friday, 31-Dec-99 23:59:59 GMT", in_2090),
        parse_http_date_at(&imf(31, "Dec", 2099, "23:59:59"), T)
    );
    assert!(parse_http_date_at("Friday, 31-Dec-99 23:59:59 GMT", in_2090).is_some());
    assert!(parse_http_date_at("Monday, 01-Jan-40 00:00:00 GMT", in_2090).is_some());
    // 2090-06-15 plus 50 years is 2140: every year of the century is inside, and none is the one before
    assert!(parse_http_date_at("Monday, 01-Jan-00 00:00:00 GMT", in_2090).is_some());
    // the Feb 29 of a leap year of the pivot: 2076 is a leap year, 1976 too, and the date is read in the year it lands in
    assert_eq!(
        parse_http_date_at("Sunday, 29-Feb-76 00:00:00 GMT", T),
        parse_http_date_at(&imf(29, "Feb", 2076, "00:00:00"), T)
    );
    // 29 Feb of a year that landed in the century before (1977 is no leap year but is no clock either): none
    assert_eq!(
        parse_http_date_at("Sunday, 29-Feb-77 00:00:00 GMT", T),
        None
    );
    // a year that is no leap year in 20yy has no 29 Feb, whatever the pivot says
    assert_eq!(
        parse_http_date_at("Sunday, 29-Feb-27 00:00:00 GMT", T),
        None
    );
}

/// The reader uses the agent's clock for the pivot: a year that is a century wrong is no clock, this year's is read. (The
/// clock of the machine is 2026 or later, so `27` is never the pivot's doing; `99` is 1999 as long as it is before 2049.)
#[test]
fn the_wall_clock_reader_reads_this_century() {
    assert_eq!(parse_http_date("Saturday, 12-Dec-26 03:05:43 GMT"), Some(T));
    assert_eq!(parse_http_date("Sat, 12 Dec 2026 03:05:43 GMT"), Some(T));
    assert_eq!(parse_http_date("Sat Dec 12 03:05:43 2026"), Some(T));
}

/// Dates that do not exist are no clock, in every form: the 30th and 31st of a month that lacks them, the 29th of February of a
/// year that is not a leap year (2027, 2100), day 0 and day 32; the ones that exist are read (29 Feb of 2028, 2400, 2000).
/// (Plant: a date that rolls over into the next month.)
#[test]
fn a_date_that_does_not_exist_is_no_clock_in_every_form() {
    for (day, month, year) in [
        (31, "Feb", 2026),
        (30, "Feb", 2028),
        (29, "Feb", 2027),
        (29, "Feb", 2100),
        (31, "Apr", 2026),
        (31, "Jun", 2026),
        (31, "Sep", 2026),
        (31, "Nov", 2026),
        (0, "Dec", 2026),
        (32, "Dec", 2026),
    ] {
        let imf = format!("Sat, {day:02} {month} {year} 03:05:43 GMT");
        let asctime = format!("Sat {month} {day:2} 03:05:43 {year}");
        assert_eq!(parse_http_date_at(&imf, T), None, "{imf}");
        assert_eq!(parse_http_date_at(&asctime, T), None, "{asctime}");
        if (2000..2100).contains(&year) {
            let rfc850 = format!("Saturday, {day:02}-{month}-{:02} 03:05:43 GMT", year - 2000);
            assert_eq!(parse_http_date_at(&rfc850, T), None, "{rfc850}");
        }
    }
    for (day, month, year) in [
        (29, "Feb", 2028),
        (29, "Feb", 2400),
        (29, "Feb", 2000),
        (28, "Feb", 2100),
        (30, "Apr", 2026),
        (31, "Dec", 2026),
    ] {
        let imf = format!("Sat, {day:02} {month} {year} 03:05:43 GMT");
        let asctime = format!("Sat {month} {day:2} 03:05:43 {year}");
        assert!(parse_http_date_at(&imf, T).is_some(), "{imf}");
        assert_eq!(
            parse_http_date_at(&imf, T),
            parse_http_date_at(&asctime, T),
            "{asctime}"
        );
    }
    // the last day of February is the day before the 1st of March
    assert_eq!(
        parse_http_date_at(&imf(29, "Feb", 2028, "12:00:00"), T).map(|t| t + 86_400),
        parse_http_date_at(&imf(1, "Mar", 2028, "12:00:00"), T)
    );
}

/// A number is plain digits: a sign (`+5`, `-5`), a plus in front of a year, a number with spaces or letters, the wrong number of
/// digits (a three-digit day, a one-digit hour, a five-digit year) are no clock, in every form. A month that is not a name
/// (`13`, `00`) is none either.
#[test]
fn a_number_with_a_sign_or_the_wrong_length_is_no_clock_in_every_form() {
    for text in [
        // a sign
        "Sat, +5 Dec 2026 03:05:43 GMT",
        "Sat, 12 Dec +2026 03:05:43 GMT",
        "Sat, 12 Dec 2026 +3:05:43 GMT",
        "Sat, 12 Dec 2026 03:+5:43 GMT",
        "Sat, 12 Dec 2026 03:05:+3 GMT",
        "Sat, -5 Dec 2026 03:05:43 GMT",
        "Saturday, +5-Dec-26 03:05:43 GMT",
        "Saturday, 12-Dec-+5 03:05:43 GMT",
        "Saturday, 12-Dec-+26 03:05:43 GMT",
        "Saturday, 06-Nov-+5 08:49:37 GMT",
        "Sat Dec +5 03:05:43 2026",
        "Sat Dec 12 03:05:43 +2026",
        "Sat Dec 12 +3:05:43 2026",
        // the length
        "Sat, 012 Dec 2026 03:05:43 GMT",
        "Sat, 12 Dec 26 03:05:43 GMT",
        "Sat, 12 Dec 02026 03:05:43 GMT",
        "Sat, 12 Dec 20260 03:05:43 GMT",
        "Sat, 12 Dec 2026 3:05:43 GMT",
        "Sat, 12 Dec 2026 03:5:43 GMT",
        "Sat, 12 Dec 2026 03:05:4 GMT",
        "Sat, 12 Dec 2026 003:05:43 GMT",
        "Saturday, 12-Dec-026 03:05:43 GMT",
        "Saturday, 12-Dec-6 03:05:43 GMT",
        "Saturday, 12-Dec-2026 03:05:43 GMT",
        "Sat Dec 012 03:05:43 2026",
        "Sat Dec 12 03:05:43 26",
        // not digits
        "Sat, 1x Dec 2026 03:05:43 GMT",
        "Sat, 12 Dec 2O26 03:05:43 GMT",
        "Sat, 12 Dec 2026 03:05:4e GMT",
        "Saturday, 12-Dec-2x 03:05:43 GMT",
        "Sat Dec 12 03:05:43 20 6",
        // the month
        "Sat, 12 13 2026 03:05:43 GMT",
        "Sat, 12 00 2026 03:05:43 GMT",
        "Sat, 12 12 2026 03:05:43 GMT",
        "Saturday, 12-13-26 03:05:43 GMT",
        "Sat 13 12 03:05:43 2026",
        "Sat Dec1 12 03:05:43 2026",
    ] {
        assert_eq!(parse_http_date_at(text, T), None, "{text:?}");
    }
    // the same text with plain numbers is a clock
    for text in [
        "Sat, 05 Dec 2026 03:05:43 GMT",
        "Sat, 5 Dec 2026 03:05:43 GMT",
        "Saturday, 05-Dec-26 03:05:43 GMT",
        "Sat Dec  5 03:05:43 2026",
    ] {
        assert!(parse_http_date_at(text, T).is_some(), "{text:?}");
    }
}

/// The hour is `00` to `23` (`24:00:00` is refused: RFC 9110 has no such time), the minute `00` to `59`, the second `00` to
/// `60` (a leap second is read as the next minute, as before), in every form.
#[test]
fn the_time_of_day_has_no_hour_24_and_no_minute_60() {
    for (time, ok) in [
        ("00:00:00", true),
        ("23:59:59", true),
        ("23:59:60", true),
        ("24:00:00", false),
        ("24:59:59", false),
        ("25:00:00", false),
        ("99:00:00", false),
        ("12:60:00", false),
        ("12:00:61", false),
        ("12:99:00", false),
        ("12:00:99", false),
    ] {
        for text in [
            format!("Sat, 12 Dec 2026 {time} GMT"),
            format!("Saturday, 12-Dec-26 {time} GMT"),
            format!("Sat Dec 12 {time} 2026"),
        ] {
            assert_eq!(parse_http_date_at(&text, T).is_some(), ok, "{text}");
        }
    }
}

/// The class of error the poll marks a container for: only the call timeout. A refused status, a broken connection and an
/// answer that is too large are errors of a read that came back.
#[test]
fn only_the_call_timeout_is_a_timeout() {
    let timed_out: Box<dyn std::error::Error + Send + Sync> = AnswerError::TimedOut {
        what: "log read",
        secs: 30,
    }
    .into();
    assert!(is_call_timeout(&*timed_out));
    for other in [
        Box::<dyn std::error::Error + Send + Sync>::from(AnswerError::Refused {
            status: 501,
            message: "no".into(),
        }),
        AnswerError::BrokeOff("eof".into()).into(),
        AnswerError::TooLarge { max: 1 }.into(),
        std::io::Error::from(std::io::ErrorKind::TimedOut).into(),
        "plain text".into(),
    ] {
        assert!(!is_call_timeout(&*other), "{other}");
    }
}
