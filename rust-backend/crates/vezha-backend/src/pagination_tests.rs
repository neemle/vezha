//! Tests of the shared page window (`pagination`, VEZHA-130).
//!
//! The helper's table (in range, page 1, `i64::MAX`, size 0, negative, huge, overflow), the proof
//! that every value that fits gets exactly the window the three routes computed by hand before,
//! and the same arithmetic in the release profile (`cargo test --release`, where an unchecked
//! multiplication wraps instead of panicking). The route tests live with the suites of the
//! routes: incidents (`http_characterization_alerts_tests`), audit
//! (`http_characterization_clusters_tests`), customers (`http_characterization_admin_tests`).

use super::pagination::{
    INCIDENT_MAX_PAGE_SIZE, LIST_MAX_PAGE_SIZE, PageWindow, page_window, page_window_u32,
};

fn window(page: Option<i64>, size: Option<i64>, default: i64, max: i64) -> (i64, i64, i64) {
    let w = page_window(page, size, default, max);
    (w.page, w.page_size, w.offset)
}

#[test]
fn the_defaults_are_page_one_of_the_default_size() {
    assert_eq!(window(None, None, 20, 100), (1, 20, 0));
    assert_eq!(window(None, None, 50, 200), (1, 50, 0));
}

#[test]
fn in_range_values_are_served_as_asked() {
    // (page, size) -> (page, size, offset = (page - 1) * size)
    for (page, size, expected) in [
        (1, 1, (1, 1, 0)),
        (1, 20, (1, 20, 0)),
        (2, 20, (2, 20, 20)),
        (2, 3, (2, 3, 3)),
        (3, 100, (3, 100, 200)),
        (7, 100, (7, 100, 600)),
        (1_000_000, 100, (1_000_000, 100, 99_999_900)),
    ] {
        assert_eq!(window(Some(page), Some(size), 20, 100), expected);
    }
}

#[test]
fn a_page_below_one_is_page_one() {
    for page in [0, -1, -3, i64::MIN] {
        assert_eq!(
            window(Some(page), Some(2), 20, 100),
            (1, 2, 0),
            "page {page}"
        );
    }
}

#[test]
fn a_page_size_is_clamped_to_one_and_the_maximum() {
    // 0 and the negatives are 1 (not the default), over the maximum is the maximum
    for size in [0, -1, i64::MIN] {
        assert_eq!(
            window(Some(2), Some(size), 20, 100),
            (2, 1, 1),
            "size {size}"
        );
    }
    for size in [101, 1000, i64::MAX] {
        assert_eq!(
            window(Some(2), Some(size), 20, 100),
            (2, 100, 100),
            "size {size}"
        );
    }
    assert_eq!(window(Some(1), Some(200), 50, 200), (1, 200, 0));
    assert_eq!(window(Some(1), Some(201), 50, 200), (1, 200, 0));
    // a maximum below 1 cannot make the clamp panic
    assert_eq!(window(Some(1), Some(5), 20, 0), (1, 1, 0));
}

#[test]
fn the_largest_page_that_fits_is_served_and_the_next_size_saturates() {
    // (i64::MAX - 1) * 1 fits; (i64::MAX - 1) * 2 does not: the offset saturates, and the
    // page is empty like any page past the end (the debug panic / release wraparound, VEZHA-130)
    assert_eq!(
        window(Some(i64::MAX), Some(1), 20, 100),
        (i64::MAX, 1, i64::MAX - 1)
    );
    assert_eq!(
        window(Some(i64::MAX), Some(2), 20, 100),
        (i64::MAX, 2, i64::MAX)
    );
    assert_eq!(
        window(Some(i64::MAX), Some(i64::MAX), 20, 100),
        (i64::MAX, 100, i64::MAX)
    );
    assert_eq!(
        window(Some(i64::MAX), None, 20, 100),
        (i64::MAX, 20, i64::MAX)
    );
    // the first overflowing page for size 2: (page - 1) * 2 > i64::MAX
    let first_overflow = i64::MAX / 2 + 2;
    assert_eq!(
        window(Some(first_overflow - 1), Some(2), 20, 100).2,
        i64::MAX - 1
    );
    assert_eq!(window(Some(first_overflow), Some(2), 20, 100).2, i64::MAX);
}

#[test]
fn the_offset_is_never_negative_and_never_wraps() {
    // exhaustive over a grid of boundary values: the offset is the exact product, or
    // i64::MAX when the exact product does not fit, and never below zero
    let pages = [
        i64::MIN,
        -1,
        0,
        1,
        2,
        3,
        1 << 20,
        i64::from(u32::MAX),
        i64::MAX / 200,
        i64::MAX / 200 + 1,
        i64::MAX / 100 + 1,
        i64::MAX / 2,
        i64::MAX / 2 + 1,
        i64::MAX / 2 + 2,
        i64::MAX - 1,
        i64::MAX,
    ];
    let sizes = [i64::MIN, -1, 0, 1, 2, 20, 50, 100, 101, 200, 201, i64::MAX];
    for page in pages {
        for size in sizes {
            for max in [100, 200] {
                let w = page_window(Some(page), Some(size), 20, max);
                let exact = i128::from(page.max(1) - 1) * i128::from(size.clamp(1, max));
                let expected = i64::try_from(exact).unwrap_or(i64::MAX);
                assert!(w.offset >= 0, "page {page} size {size}: {}", w.offset);
                assert_eq!(w.offset, expected, "page {page} size {size} max {max}");
                assert_eq!((w.page, w.page_size), (page.max(1), size.clamp(1, max)));
            }
        }
    }
}

/// What the three routes computed before the helper (incidents, audit, customers), copied from
/// the handlers as they were at the integration tip 0e64e03.
fn before_incidents(page: Option<i64>, size: Option<i64>) -> (i64, i64, i64) {
    let page = page.unwrap_or(1).max(1);
    let size = size.unwrap_or(20).clamp(1, 100);
    (page, size, (page - 1) * size)
}

fn before_audit(page: Option<u32>, size: Option<u32>) -> (u32, u32, i64) {
    let page = page.unwrap_or(1).max(1);
    let size = size.unwrap_or(50).max(1);
    (
        page,
        size,
        i64::from(page.saturating_sub(1)) * i64::from(size),
    )
}

fn before_customers(page: Option<u32>, size: Option<u32>) -> (u32, u32, i64) {
    let page = page.unwrap_or(1).max(1);
    let size = size.unwrap_or(50).clamp(1, 200); // was `.max(1).min(200)`, the same for a u32
    (
        page,
        size,
        i64::from(page.saturating_sub(1)) * i64::from(size),
    )
}

#[test]
fn everything_the_routes_served_before_is_served_the_same() {
    let pages_i64 = [
        None,
        Some(i64::MIN),
        Some(-3),
        Some(0),
        Some(1),
        Some(2),
        Some(9),
        Some(1000),
        Some(1 << 40),
        Some(i64::from(u32::MAX)),
        // the largest page that still fits with size 1: the old code served it too
        Some(i64::MAX),
    ];
    let sizes_i64 = [
        None,
        Some(i64::MIN),
        Some(-1),
        Some(0),
        Some(1),
        Some(2),
        Some(19),
        Some(20),
        Some(21),
        Some(99),
        Some(100),
        Some(101),
        Some(1000),
        Some(i64::MAX),
    ];
    for page in pages_i64 {
        for size in sizes_i64 {
            let fits = i128::from(page.unwrap_or(1).max(1) - 1)
                * i128::from(size.unwrap_or(20).clamp(1, 100))
                <= i128::from(i64::MAX);
            if !fits {
                continue; // the overflow, the ticket: before_incidents would panic here
            }
            assert_eq!(
                window(page, size, 20, INCIDENT_MAX_PAGE_SIZE),
                before_incidents(page, size),
                "incidents page {page:?} size {size:?}"
            );
        }
    }

    let pages_u32 = [
        None,
        Some(0),
        Some(1),
        Some(2),
        Some(9),
        Some(1000),
        Some(u32::MAX),
    ];
    let sizes_u32 = [
        None,
        Some(0),
        Some(1),
        Some(2),
        Some(49),
        Some(50),
        Some(51),
        Some(100),
        Some(199),
        Some(200),
    ];
    for page in pages_u32 {
        for size in sizes_u32 {
            let w: PageWindow = page_window_u32(page, size, 50, LIST_MAX_PAGE_SIZE);
            let (p, s, o) = before_audit(page, size);
            assert_eq!(
                (w.page_u32(), w.page_size_u32(), w.offset),
                (p, s, o),
                "audit page {page:?} size {size:?}"
            );
            let (p, s, o) = before_customers(page, size);
            assert_eq!(
                (w.page_u32(), w.page_size_u32(), w.offset),
                (p, s, o),
                "customers page {page:?} size {size:?}"
            );
        }
    }
}

#[test]
fn the_audit_page_size_is_capped_at_200_now() {
    // before: any u32 went to LIMIT (VEZHA-217 QA); the customer list already had this cap
    for size in [201, 1000, 100_000, u32::MAX] {
        let w = page_window_u32(Some(1), Some(size), 50, LIST_MAX_PAGE_SIZE);
        assert_eq!((w.page_size, w.page_size_u32()), (200, 200), "size {size}");
        assert_eq!(before_audit(Some(1), Some(size)).1, size, "what it was");
    }
}

#[test]
fn the_u32_routes_cannot_overflow_even_at_the_largest_page() {
    // page u32::MAX with the largest page size: ~8.6e11, nowhere near i64::MAX, so the skip of
    // the in-memory customer list is the exact product (it was a wrapping u32 product)
    let w = page_window_u32(Some(u32::MAX), Some(u32::MAX), 50, LIST_MAX_PAGE_SIZE);
    assert_eq!(w.offset, (i64::from(u32::MAX) - 1) * 200);
    assert_eq!(w.skip(), usize::try_from(w.offset).unwrap());
    assert_eq!(w.take(), 200);
    assert_eq!(w.page_u32(), u32::MAX);
}

#[test]
fn skip_and_take_follow_the_window() {
    let w = page_window(Some(3), Some(10), 20, 100);
    assert_eq!((w.skip(), w.take()), (20, 10));
    // a saturated offset is a skip past the end of any collection
    let w = page_window(Some(i64::MAX), Some(2), 20, 100);
    assert_eq!(w.skip(), usize::try_from(i64::MAX).unwrap_or(usize::MAX));
    assert_eq!((0..5).skip(w.skip()).take(w.take()).count(), 0);
}
