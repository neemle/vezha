//! Tests of the licence duration arithmetic (`license_duration`, VEZHA-130): the bounds of
//! `durationMonths`, the end date, and the proof that no input panics. The route tests (400, the
//! codes, nothing written, both ends of the range accepted) are in
//! `http_characterization_admin_tests`.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::datetime;
use super::datetime::test_support::ymd;
use super::license_duration::{
    DurationRefusal, MAX_DURATION_MONTHS, MIN_DURATION_MONTHS, end_date, months,
};

fn end_text(y: i32, m: u32, d: u32, duration: i32) -> Result<String, DurationRefusal> {
    end_date(ymd(y, m, d), duration).map(datetime::day_to_string)
}

#[test]
fn the_range_is_zero_to_twelve_hundred_months() {
    assert_eq!(MIN_DURATION_MONTHS, 0);
    assert_eq!(MAX_DURATION_MONTHS, 1200);
}

#[test]
fn both_ends_of_the_range_and_the_values_the_frontend_offers_are_accepted() {
    assert_eq!(months(0), Ok(0));
    assert_eq!(months(1200), Ok(1200));
    for offered in [1, 3, 6, 12, 24] {
        assert_eq!(months(offered), Ok(offered as u32));
    }
}

#[test]
fn a_value_outside_the_range_is_refused_not_wrapped() {
    // -1 and i32::MIN used to wrap to huge u32 values (`as u32`) and panic the month addition
    for outside in [
        -1,
        -2,
        -1200,
        i32::MIN,
        i32::MIN + 1,
        1201,
        1202,
        100_000,
        3_121_476,
        4_000_000,
        i32::MAX - 1,
        i32::MAX,
    ] {
        assert_eq!(
            months(outside),
            Err(DurationRefusal::MonthsOutOfRange),
            "{outside}"
        );
        assert_eq!(
            end_date(ymd(2020, 1, 1), outside),
            Err(DurationRefusal::MonthsOutOfRange),
            "{outside}"
        );
    }
}

#[test]
fn the_end_date_is_the_calendar_months_after_the_start() {
    assert_eq!(end_text(2020, 1, 31, 1).as_deref(), Ok("2020-02-29"));
    assert_eq!(end_text(2021, 1, 31, 1).as_deref(), Ok("2021-02-28"));
    assert_eq!(end_text(2020, 3, 31, 12).as_deref(), Ok("2021-03-31"));
    assert_eq!(end_text(2020, 1, 1, 0).as_deref(), Ok("2020-01-01"));
    assert_eq!(end_text(2020, 1, 1, 1200).as_deref(), Ok("2120-01-01"));
}

#[test]
fn a_start_date_near_the_last_supported_date_is_refused_when_the_end_would_pass_it() {
    // the last supported day is 262142-12-31
    assert_eq!(end_text(262_142, 1, 31, 11).as_deref(), Ok("+262142-12-31"));
    assert_eq!(
        end_text(262_142, 1, 31, 12),
        Err(DurationRefusal::EndDateOutOfRange)
    );
    assert_eq!(
        end_text(262_142, 12, 31, 1),
        Err(DurationRefusal::EndDateOutOfRange)
    );
    assert_eq!(
        end_text(262_100, 1, 1, 1200),
        Err(DurationRefusal::EndDateOutOfRange)
    );
    // the first supported day plus nothing is fine
    assert_eq!(end_text(-262_143, 1, 1, 0).as_deref(), Ok("-262143-01-01"));
}

/// No duration and no start date makes `end_date` panic: every value near the edges of `i32`
/// and of the licence range, against start dates at both ends of the supported dates. The same
/// loop is the release-profile check (`cargo test --release`): an arithmetic overflow that is
/// only a panic in a debug build would not show here, but one that wraps would give a wrong
/// answer instead of a refusal, which the assertion on the outcome catches.
#[test]
fn no_duration_panics_the_end_date() {
    let durations = [
        i32::MIN,
        i32::MIN + 1,
        -1_000_000,
        -1201,
        -1200,
        -2,
        -1,
        0,
        1,
        11,
        12,
        13,
        1199,
        1200,
        1201,
        1_000_000,
        3_121_475,
        3_121_476,
        i32::MAX - 1,
        i32::MAX,
    ];
    let starts = [
        ymd(-262_143, 1, 1),
        ymd(-1, 12, 31),
        ymd(0, 2, 29),
        ymd(2020, 1, 31),
        ymd(2020, 12, 31),
        ymd(9999, 12, 31),
        ymd(262_141, 12, 31),
        ymd(262_142, 1, 1),
        ymd(262_142, 12, 31),
    ];
    for start in starts {
        for duration in durations {
            let outcome = catch_unwind(AssertUnwindSafe(|| end_date(start, duration)));
            let result = outcome.unwrap_or_else(|_| {
                panic!(
                    "end_date({}, {duration}) panicked",
                    datetime::day_to_string(start)
                )
            });
            let in_range = (MIN_DURATION_MONTHS..=MAX_DURATION_MONTHS).contains(&duration);
            if !in_range {
                assert_eq!(result, Err(DurationRefusal::MonthsOutOfRange));
            } else if let Ok(end) = result {
                assert!(
                    end >= start,
                    "the end of a licence is not before its start: {} + {duration}",
                    datetime::day_to_string(start)
                );
            }
        }
    }
}

/// `datetime::add_months` itself, for every month count a `u32` can hold: `None` out of range,
/// never a panic and never a wrapped date.
#[test]
fn add_months_never_panics_for_any_u32() {
    for start in [ymd(-262_143, 1, 1), ymd(2020, 1, 1), ymd(262_142, 12, 31)] {
        for count in [
            0_u32,
            1,
            1200,
            3_121_475,
            3_121_476,
            3_145_727,
            3_145_728,
            i32::MAX as u32,
            i32::MAX as u32 + 1,
            u32::MAX - 1,
            u32::MAX,
        ] {
            let outcome = catch_unwind(AssertUnwindSafe(|| datetime::add_months(start, count)));
            let result = outcome.unwrap_or_else(|_| {
                panic!(
                    "add_months({}, {count}) panicked",
                    datetime::day_to_string(start)
                )
            });
            if let Some(end) = result {
                assert!(end >= start, "{count} months moved the date backwards");
            }
            if count > 3_145_728 {
                assert_eq!(
                    result, None,
                    "{count} months is out of range from any start"
                );
            }
        }
    }
}
