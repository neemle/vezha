//! The date-time facade of the backend (VEZHA-52 phase 3, VEZHA-34 D1): `Timestamp`, `Day` and every operation on
//! them live in the domain crate (`vezha_domain::datetime`, re-exported here so `crate::datetime::x` keeps resolving);
//! what stays in the backend is the CLOCK, because the domain reads none (time enters it as a `Timestamp`).

pub(crate) use vezha_domain::datetime::*;

use time::OffsetDateTime;

/// The current instant.
pub(crate) fn now() -> Timestamp {
    let t = OffsetDateTime::now_utc();
    from_unix(t.unix_timestamp(), t.nanosecond()).expect("the clock is inside the supported years")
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
    test_support::day_of(now())
}

/// The UTC date one day from now (test-only, see `today`).
#[cfg(test)]
pub(crate) fn tomorrow() -> Day {
    plus_days(today(), 1)
}
