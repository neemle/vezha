//! The page window of the paged list routes (VEZHA-130).
//!
//! GET incidents, GET audit and the platform-admin customer list all take `page` (1-based) and
//! `pageSize` and turn them into a SQL `LIMIT` / `OFFSET` (or a `skip` / `take` without a
//! database). They used to compute `(page - 1) * page_size` by hand, three different ways, and
//! the incident one overflowed: `page=9223372036854775807&pageSize=2` panicked a debug build and
//! wrapped to a negative `OFFSET` (a Postgres error, a 500) in a release build. The customer
//! list without a database multiplied two `u32`s and wrapped the same way in release. This is the
//! one place that arithmetic lives now.
//!
//! The convention of the routes is to CLAMP, never to refuse, and the helper keeps it: a page
//! below 1 is page 1, a page size below 1 is 1 (not the default), a page size above the route's
//! maximum is the maximum, and an offset that does not fit in an `i64` is `i64::MAX`, which is
//! far past the end of any table, so the page is simply empty (like `page=9`, one past the end).
//! There is therefore no error case and no new response code.

/// What a list route needs from `page` / `pageSize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PageWindow {
    /// The page actually served (at least 1); the routes echo it in the response.
    pub(crate) page: i64,
    /// The page size actually served, in `1..=max_size`; it is also the SQL `LIMIT`.
    pub(crate) page_size: i64,
    /// The SQL `OFFSET` (`(page - 1) * page_size`), never negative, saturated at `i64::MAX`.
    pub(crate) offset: i64,
}

impl PageWindow {
    /// The offset as a `skip` count for the in-memory fallbacks.
    pub(crate) fn skip(&self) -> usize {
        usize::try_from(self.offset).unwrap_or(usize::MAX)
    }

    /// The page size as a `take` count for the in-memory fallbacks.
    pub(crate) fn take(&self) -> usize {
        usize::try_from(self.page_size).unwrap_or(usize::MAX)
    }

    /// The page for a response whose `page` is a `u32` (audit, customers). Those routes read
    /// the query as `u32`, so this never saturates for what they pass in.
    pub(crate) fn page_u32(&self) -> u32 {
        u32::try_from(self.page).unwrap_or(u32::MAX)
    }

    /// The page size for a response whose `pageSize` is a `u32` (at most the route's maximum).
    pub(crate) fn page_size_u32(&self) -> u32 {
        u32::try_from(self.page_size).unwrap_or(u32::MAX)
    }
}

/// [`page_window`] for the routes whose query reads `page` / `pageSize` as `u32` (audit,
/// customers): a negative value never gets here (the query extractor refuses it with a 400,
/// VEZHA-94), and a `u32` page times a page size of at most 200 fits an `i64` anyway.
pub(crate) fn page_window_u32(
    page: Option<u32>,
    page_size: Option<u32>,
    default_size: i64,
    max_size: i64,
) -> PageWindow {
    page_window(
        page.map(i64::from),
        page_size.map(i64::from),
        default_size,
        max_size,
    )
}

/// Clamp `page` / `pageSize` and compute the offset with checked arithmetic.
///
/// `page`: absent or below 1 is 1. `page_size`: absent is `default_size`; the result is clamped
/// to `1..=max_size` (a `max_size` below 1 is treated as 1). `default_size` is used as given
/// (the routes pass one inside the range).
pub(crate) fn page_window(
    page: Option<i64>,
    page_size: Option<i64>,
    default_size: i64,
    max_size: i64,
) -> PageWindow {
    let page = page.unwrap_or(1).max(1);
    let page_size = page_size.unwrap_or(default_size).clamp(1, max_size.max(1));
    // page >= 1, so (page - 1) cannot underflow; the product can overflow for a huge page
    let offset = (page - 1).checked_mul(page_size).unwrap_or(i64::MAX);
    PageWindow {
        page,
        page_size,
        offset,
    }
}

/// The largest page size of the audit list and of the platform-admin customer list (the
/// customer list had this cap already; the audit list had none, VEZHA-130).
pub(crate) const LIST_MAX_PAGE_SIZE: i64 = 200;
/// The largest page size of the incident list (unchanged).
pub(crate) const INCIDENT_MAX_PAGE_SIZE: i64 = 100;
