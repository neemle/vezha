//! The cursor of the Stream Web poll, pure functions (VEZHA-208 E-CONT-7; tracker item T01): `since` to the nanosecond
//! (F-QA6-0), the cap and the starting second from the ENGINE's clock (F-QA6-1, F-QA6-2), and the count of what the cap
//! costs (F-QA6-7). No engine and no clock: the instants are numbers and every case is the same on every run.

use super::*;

fn at(secs: i64, nanos: u32) -> Timestamp {
    clock::from_unix(secs, nanos).expect("an instant")
}

fn stamp(secs: i64, nanos: u32) -> String {
    let whole = clock::to_rfc3339(at(secs, 0));
    format!("{}.{nanos:09}Z", whole.trim_end_matches("+00:00"))
}

const BASE: i64 = 1_700_000_000;

// ---- F-QA6-0: `since` is the stamp of the cursor ---------------------------------------------------------------------------

/// With a cursor the request carries its seconds AND nanoseconds; without one, the starting second as it was. (Plant: the
/// whole second, the nanoseconds dropped: a second with more than the read cap of log stalls the poll for good.)
#[test]
fn the_request_is_the_stamp_of_the_cursor_to_the_nanosecond() {
    let c = Cursor {
        at: Some(at(BASE + 7, 123_456_789)),
        since_unix: 5,
    };
    assert_eq!(c.request_since_exact(), (BASE + 7, 123_456_789));
    // a stamp that ends in zeros keeps its seconds and has no fraction to send
    let c = Cursor {
        at: Some(at(BASE, 0)),
        since_unix: 5,
    };
    assert_eq!(c.request_since_exact(), (BASE, 0));
    // no cursor: the starting second, whole
    assert_eq!(
        Cursor::starting_at(BASE - 60).request_since_exact(),
        (BASE - 60, 0)
    );
}

/// A model of the engine that reads `since` exactly and inclusively, as the real one does (measured on Docker 29.10.1):
/// a second holding more lines than a read can take (`cap` lines here) is read to its end by polls that each start at the
/// cursor, and one that starts at the whole second never gets past the first `cap` lines of it.
#[test]
fn a_second_with_more_lines_than_a_read_takes_is_read_to_the_end_when_since_is_exact() {
    const CAP: usize = 50;
    const LINES: usize = 400; // all in ONE second
    let log: Vec<(i64, u32)> = (0..LINES).map(|n| (BASE, n as u32 * 1000)).collect();
    let far = at(BASE + 1_000_000, 0);
    let run = |exact: bool| -> usize {
        let mut cursor = Cursor::starting_at(BASE - 60);
        let mut delivered = 0;
        for _ in 0..(LINES + 10) {
            let since = if exact {
                cursor.request_since_exact()
            } else {
                (cursor.request_since(), 0)
            };
            // the engine's answer: the lines from `since` on, at most `CAP` of them (the cut)
            let text: String = log
                .iter()
                .filter(|l| **l >= since)
                .take(CAP)
                .map(|(s, n)| format!("{} x\n", stamp(*s, *n)))
                .collect();
            let window = read_window(&text, cursor.at);
            delivered += window.lines.len();
            let (next, _) = cursor.after(&window, BASE, far);
            if next == cursor {
                break;
            }
            cursor = next;
        }
        delivered
    };
    assert_eq!(run(true), LINES, "exact: every line of the second");
    assert_eq!(
        run(false),
        CAP,
        "the whole second: stalled after the first read"
    );
}

// ---- F-QA6-1: the cap is the engine's clock -------------------------------------------------------------------------------

#[test]
fn the_cap_is_the_engines_clock_plus_the_lead_and_the_agents_clock_without_a_date() {
    let agent = at(BASE + 3, 500);
    // the engine's clock, whatever the agent's says
    for skew in [-3600, -30, 0, 30, 300] {
        assert_eq!(
            cap_for(Some(BASE + skew), agent),
            at(BASE + skew + CURSOR_LEAD_SECS, 0),
            "an engine {skew} s off"
        );
    }
    // no `Date`: the agent's clock, the whole second plus the lead, as before
    assert_eq!(cap_for(None, agent), cursor_cap(agent));
    assert_eq!(cap_for(None, agent), at(BASE + 3 + CURSOR_LEAD_SECS, 0));
}

/// Without a `Date` header the cap is the agent's clock, so an engine more than the lead ahead repeats lines, as it did
/// (the documented price of the fallback; with the header it is exact: `an_engine_clock_off_by_no_more_than_...`).
#[test]
fn without_a_date_header_an_engine_far_ahead_still_repeats_lines() {
    let (_, dups, missing) = qa_tests::skew_run_with(30, 600, 61, false);
    assert!(
        dups > 0,
        "the fallback is the agent's clock: {dups} duplicates"
    );
    assert_eq!(missing, 0, "and nothing is lost");
    let (_, dups, missing) = qa_tests::skew_run_with(30, 600, 61, true);
    assert_eq!((dups, missing), (0, 0), "with the header: exact");
}

// ---- F-QA6-2: the starting second is the engine's -------------------------------------------------------------------------

/// An empty first answer moves the starting second to the second the ENGINE says it is (its `Date`), not the agent's: an
/// engine that runs behind never returned the lines of its first seconds. Without a `Date` it is the agent's second, as
/// before. (Plant: the agent's second always: the lines written in the engine's first 30 s are lost.)
#[test]
fn an_empty_first_answer_moves_the_start_to_the_second_of_the_engine() {
    let c = Cursor::starting_at(BASE - 60);
    // an engine 30 s behind the agent (started at BASE): its clock says BASE - 30
    let (next, _) = c.after_answer(
        &Window::default(),
        BASE,
        cursor_cap(at(BASE, 0)),
        Some(BASE - 30),
    );
    assert_eq!((next.at, next.since_unix), (None, BASE - 30));
    // an engine ahead
    let (next, _) = c.after_answer(
        &Window::default(),
        BASE,
        cursor_cap(at(BASE, 0)),
        Some(BASE + 30),
    );
    assert_eq!(next.since_unix, BASE + 30);
    // no Date: the agent's second
    let (next, _) = c.after_answer(&Window::default(), BASE, cursor_cap(at(BASE, 0)), None);
    assert_eq!(next.since_unix, BASE);
    // a held-back half line still keeps the start, whatever the clock
    let held = Window {
        held_back: true,
        ..Window::default()
    };
    let (next, _) = c.after_answer(&held, BASE, cursor_cap(at(BASE, 0)), Some(BASE - 30));
    assert_eq!(next.since_unix, BASE - 60);
}

/// The fallback of an answer with no stamp at all (the time of the read) is the engine's second too.
#[test]
fn the_unstamped_fallback_takes_the_engines_second() {
    let c = Cursor::starting_at(BASE - 60);
    let w = read_window("no stamp one\nno stamp two\n", None);
    let (next, fell_back) = c.after_answer(
        &w,
        BASE,
        cap_for(Some(BASE - 30), at(BASE, 0)),
        Some(BASE - 30),
    );
    assert!(fell_back);
    assert_eq!(next.at, Some(at(BASE - 30, 0)));
}

// ---- F-QA6-7: a stamp past the cap does not take other lines with it -------------------------------------------------------

/// The new lines stamped past the cap are counted, and the newest stamp that is not past it is kept apart: the cursor of
/// an answer that carries the engine's clock goes there. (Plant: nothing is counted.)
#[test]
fn the_lines_past_the_cap_are_counted_and_the_newest_stamp_under_it_is_kept_apart() {
    let cap = at(BASE + 105, 0);
    let text = [
        (BASE + 90, 5),     // seen
        (BASE + 101, 0),    // new, under the cap
        (BASE + 104, 7),    // new, under the cap: the newest of those
        (BASE + 105, 0),    // exactly the cap is not past it
        (BASE + 106, 0),    // past the cap
        (BASE + 99_999, 1), // past the cap
    ]
    .iter()
    .map(|(s, n)| format!("{} x\n", stamp(*s, *n)))
    .collect::<String>();
    let seen = at(BASE + 95, 0);
    let w = read_window_capped(&text, Some(seen), Some(cap));
    assert_eq!(w.past_cap, 2);
    assert_eq!(w.lines.len(), 5);
    assert_eq!(w.newest, Some(at(BASE + 99_999, 1)));
    assert_eq!(w.newest_under_cap, Some(at(BASE + 105, 0)));
    // no cap given: nothing is past it, and the two newest stamps agree
    let w = read_window(&text, Some(seen));
    assert_eq!(w.past_cap, 0);
    assert_eq!(w.newest_under_cap, w.newest);
}

/// With the engine's clock the cursor goes to the newest stamp under the cap: a far-future line does not hold it at the
/// cap, ABOVE the real time. The agent's clock alone (no `Date`) keeps the old rule, the hold at the cap.
#[test]
fn with_the_engines_clock_a_far_future_line_does_not_move_the_cursor() {
    let cap = at(BASE + 105, 0);
    let text = format!(
        "{} near\n{} far\n",
        stamp(BASE + 100, 3),
        stamp(BASE + 5_000_000, 0)
    );
    let c = Cursor::starting_at(BASE - 60);
    let w = read_window_capped(&text, None, Some(cap));
    let (with_clock, _) = c.after_answer(&w, BASE, cap, Some(BASE + 100));
    assert_eq!(
        with_clock.at,
        Some(at(BASE + 100, 3)),
        "the newest stamp under the cap"
    );
    let (without, _) = c.after_answer(&w, BASE, cap, None);
    assert_eq!(without.at, Some(cap), "no Date: held at the cap, as before");
    // a far-future line alone: the cursor does not move, and the start moves to the engine's second
    let only = read_window_capped(
        &format!("{} far\n", stamp(BASE + 5_000_000, 0)),
        None,
        Some(cap),
    );
    let (next, _) = c.after_answer(&only, BASE, cap, Some(BASE + 100));
    assert_eq!((next.at, next.since_unix), (None, BASE + 100));
}

/// The model of F-QA6-7, with the engine's clock: a far-future stamp in the log, polls on both sides of lines written in
/// the lead after a poll. Every line is delivered; the far-future line comes again with each poll (counted by
/// `past_cap`) and nothing else repeats. The agent's-clock model of the QA stays an ignored, accepted repro.
#[test]
fn an_engine_far_future_stamp_loses_no_other_line_and_repeats_only_itself() {
    let mut cursor = Cursor::starting_at(BASE - 100_000);
    let log: Vec<(i64, i64, &str)> = vec![
        (BASE + 95, BASE + 95, "before"),
        (BASE + 99, BASE + 10_000_000, "bad stamp"),
        (BASE + 102, BASE + 102, "after 1"),
        (BASE + 103, BASE + 103, "after 2"),
        (BASE + 130, BASE + 130, "later"),
    ];
    let mut seen: Vec<String> = Vec::new();
    let mut past = 0;
    for poll_at in [100i64, 160] {
        let mut text = String::new();
        for (written, stamped, name) in &log {
            if *written <= BASE + poll_at && (*stamped, 1) >= cursor.request_since_exact() {
                text.push_str(&format!("{} {name}\n", stamp(*stamped, 1)));
            }
        }
        let engine = Some(BASE + poll_at);
        let cap = cap_for(engine, at(BASE + poll_at, 0));
        let window = read_window_capped(&text, cursor.at, Some(cap));
        past += window.past_cap;
        let (next, _) = cursor.after_answer(&window, BASE + poll_at, cap, engine);
        seen.extend(window.lines);
        cursor = next;
    }
    for want in ["before", "after 1", "after 2", "later"] {
        assert_eq!(
            seen.iter().filter(|l| *l == want).count(),
            1,
            "{want:?}: {seen:?}"
        );
    }
    assert_eq!(
        seen.iter().filter(|l| *l == "bad stamp").count(),
        2,
        "once a poll"
    );
    assert_eq!(past, 2);
}

// ---- the real answer of the engine, in time --------------------------------------------------------------------------------

/// `since` as the model of the real engine reads it, in a table: the cursor line comes back (inclusive) and the `>`
/// rule drops it; one nanosecond more would leave it out.
#[test]
fn the_cursor_line_comes_back_and_is_dropped_so_the_next_request_can_be_inclusive() {
    let first = format!("{} a\n{} b\n", stamp(BASE, 100), stamp(BASE, 200));
    let w = read_window(&first, None);
    let (c, _) = Cursor::starting_at(BASE - 60).after(&w, BASE, at(BASE + 1000, 0));
    assert_eq!(c.request_since_exact(), (BASE, 200));
    // the engine returns b (inclusive) and the new line c: only c is new
    let again = format!("{} b\n{} c\n", stamp(BASE, 200), stamp(BASE, 300));
    let w = read_window(&again, c.at);
    assert_eq!(w.lines, ["c"]);
}
