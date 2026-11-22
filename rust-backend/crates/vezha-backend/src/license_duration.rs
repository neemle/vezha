//! The duration of a licence made through `POST /api/platform-admin/licenses` (VEZHA-130).
//!
//! `durationMonths` is a client-controlled `i32`. The handler used to cast it with `as u32` and
//! add it to the start date with a month addition that panicked when the result left the date
//! range, so `-1`, `-2147483648` and `2147483647` tore the connection down without a response.
//! The duration now has a documented range and the month addition cannot panic: a value outside
//! the range, or a start date so late that the end date would leave the supported dates, is
//! refused (400) before anything is written.
//!
//! The range is 0 to 1200 months (100 years). 0 stays valid because it always was (a licence
//! that ends the day it starts, which the licence-label tests rely on); the frontend offers 1 to
//! 24 months, and the fixtures and tests use up to 1200. Nothing about the answer for a value
//! inside the range changed.

use crate::datetime::{self, Day};

/// The shortest licence the route accepts, in months.
pub(crate) const MIN_DURATION_MONTHS: i32 = 0;
/// The longest licence the route accepts, in months (100 years).
pub(crate) const MAX_DURATION_MONTHS: i32 = 1200;

/// Why a licence duration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DurationRefusal {
    /// `durationMonths` is outside `MIN_DURATION_MONTHS..=MAX_DURATION_MONTHS`.
    MonthsOutOfRange,
    /// The duration is in range, but start date + duration is past the last supported date.
    EndDateOutOfRange,
}

/// `durationMonths` as a month count, or a refusal when it is outside the documented range.
pub(crate) fn months(duration_months: i32) -> Result<u32, DurationRefusal> {
    if !(MIN_DURATION_MONTHS..=MAX_DURATION_MONTHS).contains(&duration_months) {
        return Err(DurationRefusal::MonthsOutOfRange);
    }
    u32::try_from(duration_months).map_err(|_| DurationRefusal::MonthsOutOfRange)
}

/// The last day of a licence that starts on `start` and runs `duration_months` months, or a
/// refusal when the month count is out of range or the end date is not a supported date. Never
/// panics.
pub(crate) fn end_date(start: Day, duration_months: i32) -> Result<Day, DurationRefusal> {
    let months = months(duration_months)?;
    datetime::add_months(start, months).ok_or(DurationRefusal::EndDateOutOfRange)
}
