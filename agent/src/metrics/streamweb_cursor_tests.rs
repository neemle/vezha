//! The cursor of the Stream Web poll, as pure functions (VEZHA-208 E-CONT-6; tracker item T01). No engine, no clock: the
//! instants are numbers, so every case is the same on every run. The same rules through the real poll and a fake engine
//! are in `streamweb_econt6_socket_tests.rs`.

use super::*;

/// The instant `secs` s and `nanos` ns after the epoch.
fn at(secs: i64, nanos: u32) -> Timestamp {
    clock::from_unix(secs, nanos).expect("an instant")
}

/// The stamp the engine puts in front of a line: `2006-01-02T15:04:05.000000000Z`, nine digits, UTC.
fn stamp(secs: i64, nanos: u32) -> String {
    let whole = clock::to_rfc3339(at(secs, 0));
    format!("{}.{nanos:09}Z", whole.trim_end_matches("+00:00"))
}

fn line(secs: i64, nanos: u32, text: &str) -> String {
    format!("{} {text}\n", stamp(secs, nanos))
}

const BASE: i64 = 1_700_000_000;

// ---- the stamp -------------------------------------------------------------------------------------------------------

#[test]
fn a_stamp_is_read_to_the_nanosecond_and_cut_off() {
    for nanos in [0, 1, 999_999_999, 123_456_789] {
        let l = format!("{} GET /index", stamp(BASE, nanos));
        let (t, rest) = split_stamp(&l).expect("a stamp");
        assert_eq!(t, at(BASE, nanos), "{l}");
        assert_eq!(rest, "GET /index");
    }
    // a blank log line is `stamp ` (and, defensively, the bare stamp): an empty rest
    let blank = format!("{} ", stamp(BASE, 5));
    assert_eq!(split_stamp(&blank), Some((at(BASE, 5), "")));
    assert_eq!(split_stamp(&stamp(BASE, 5)), Some((at(BASE, 5), "")));
    // only the first space ends the stamp; the rest is the line as it is, spaces and all
    let spaced = format!("{}   two  spaces ", stamp(BASE, 1));
    let (_, rest) = split_stamp(&spaced).unwrap();
    assert_eq!(rest, "  two  spaces ");
}

#[test]
fn a_line_that_is_not_stamped_is_not_read_as_stamped() {
    for l in [
        "",
        "10.0.0.1 - - [10/Oct/2000:13:55:36 +0000] \"GET / HTTP/1.1\" 200 2326",
        "{\"ClientHost\":\"10.0.0.1\"}",
        "2026-12-11 10:00:00 a log line", // a date, not RFC 3339
        "2026-12-11T10:00:00 no zone",    // no zone
        "2026-13-45T99:00:00Z impossible",
        "1700000000 seconds, not a stamp",
        "x2026-12-11T10:00:00Z shifted",
        "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9} non-ascii at the byte checked",
    ] {
        assert_eq!(split_stamp(l), None, "{l:?}");
    }
}

// ---- one answer against a cursor ---------------------------------------------------------------------------------------

#[test]
fn no_cursor_delivers_every_line_with_the_stamp_cut_off() {
    let text = [
        line(BASE, 1, "one"),
        line(BASE, 2, "two"),
        line(BASE + 1, 0, "three"),
    ]
    .concat();
    let w = read_window(&text, None);
    assert_eq!(w.lines, ["one", "two", "three"]);
    assert_eq!(w.newest, Some(at(BASE + 1, 0)));
    assert_eq!((w.stamped, w.unstamped, w.held_back), (3, 0, false));
}

#[test]
fn a_line_at_or_before_the_cursor_is_dropped_and_after_it_is_kept() {
    let text = [
        line(BASE, 10, "before"),
        line(BASE, 20, "at"),
        line(BASE, 21, "after by one nanosecond"),
        line(BASE + 5, 0, "later"),
    ]
    .concat();
    let w = read_window(&text, Some(at(BASE, 20)));
    assert_eq!(w.lines, ["after by one nanosecond", "later"]);
    assert_eq!(w.newest, Some(at(BASE + 5, 0)));
    assert_eq!(w.stamped, 4, "all four carried a stamp");
}

#[test]
fn nanoseconds_order_lines_inside_one_second() {
    let text = [
        line(BASE, 999_999_999, "last of the second"),
        line(BASE + 1, 0, "first of the next"),
    ]
    .concat();
    // a cursor at ...999_999_998 keeps both, at ...999_999_999 only the next second's line
    assert_eq!(
        read_window(&text, Some(at(BASE, 999_999_998))).lines.len(),
        2
    );
    assert_eq!(
        read_window(&text, Some(at(BASE, 999_999_999))).lines,
        ["first of the next"]
    );
}

#[test]
fn several_lines_with_one_stamp_are_all_delivered_when_they_are_new() {
    let text = [line(BASE, 7, "a"), line(BASE, 7, "b"), line(BASE, 7, "c")].concat();
    assert_eq!(read_window(&text, Some(at(BASE, 6))).lines, ["a", "b", "c"]);
    // and none of them once the cursor stands on that stamp
    assert!(read_window(&text, Some(at(BASE, 7))).lines.is_empty());
}

#[test]
fn an_answer_of_seen_lines_only_delivers_nothing_and_has_no_newest() {
    let text = [line(BASE, 1, "a"), line(BASE, 2, "b")].concat();
    let w = read_window(&text, Some(at(BASE, 2)));
    assert!(w.lines.is_empty());
    assert_eq!(w.newest, None);
    assert_eq!(w.stamped, 2);
}

#[test]
fn a_blank_log_line_counts_for_the_cursor_but_is_not_a_line() {
    let text = [line(BASE, 1, ""), line(BASE, 2, "x")].concat();
    let w = read_window(&text, None);
    assert_eq!(
        w.lines,
        ["x"],
        "an empty line was never given to the collector"
    );
    assert_eq!(w.newest, Some(at(BASE, 2)));
    // a blank line that is the newest one still moves the cursor
    let w = read_window(&line(BASE, 9, ""), None);
    assert!(w.lines.is_empty());
    assert_eq!(w.newest, Some(at(BASE, 9)));
}

#[test]
fn the_cr_of_a_tty_line_stays_in_the_line() {
    let text = format!("{} GET /tty\r\n", stamp(BASE, 3));
    assert_eq!(read_window(&text, None).lines, ["GET /tty\r"]);
}

#[test]
fn a_last_line_without_its_break_is_held_back_and_not_counted() {
    let text = format!("{}{} half a li", line(BASE, 1, "whole"), stamp(BASE, 2));
    let w = read_window(&text, None);
    assert_eq!(w.lines, ["whole"]);
    assert_eq!(
        w.newest,
        Some(at(BASE, 1)),
        "the cursor stays before the half line"
    );
    assert!(w.held_back);
    // an answer that is only a half line delivers nothing and says so
    let w = read_window(&format!("{} half", stamp(BASE, 2)), None);
    assert!(w.lines.is_empty() && w.held_back && w.newest.is_none());
    // an empty answer holds nothing back
    assert!(!read_window("", None).held_back);
}

#[test]
fn a_line_without_a_stamp_takes_the_stamp_of_the_line_before_it() {
    let text = format!(
        "{}no stamp, after a seen line\n{}no stamp, after a new line\n",
        line(BASE, 1, "seen"),
        line(BASE, 3, "new"),
    );
    let w = read_window(&text, Some(at(BASE, 2)));
    // the first stamped line is seen, so the stamp-less line behind it is seen; the second pair is new
    assert_eq!(w.lines, ["new", "no stamp, after a new line"]);
    assert_eq!((w.stamped, w.unstamped), (2, 2));
}

#[test]
fn a_line_without_a_stamp_at_the_front_is_delivered() {
    let text = format!("orphan\n{}", line(BASE, 1, "x"));
    let w = read_window(&text, Some(at(BASE, 5)));
    assert_eq!(
        w.lines,
        ["orphan"],
        "nothing to place it by, so it is not dropped"
    );
    assert_eq!((w.stamped, w.unstamped), (1, 1));
}

#[test]
fn the_marker_of_a_cut_answer_is_passed_on_and_is_not_an_unstamped_line() {
    let marker =
        format!("{LOG_CUT_MARKER_PREFIX}8388608 bytes; the rest of this read was not kept]");
    let text = format!("{}{marker}\n", line(BASE, 1, "a"));
    let w = read_window(&text, Some(at(BASE, 1)));
    assert_eq!(
        w.lines,
        std::slice::from_ref(&marker),
        "the marker reaches the collector even when every line was seen"
    );
    assert_eq!(w.unstamped, 0);
    // and it does not take the stamp of the line before it, nor give one to the lines after it
    let text = format!("{marker}\n{}", line(BASE, 9, "b"));
    assert_eq!(read_window(&text, None).lines.len(), 2);
}

// ---- the cursor after an answer ---------------------------------------------------------------------------------------

/// A cap far above everything the cases use.
fn far() -> Timestamp {
    at(BASE * 2, 0)
}

#[test]
fn the_cursor_moves_to_the_newest_stamp_and_never_back() {
    let c = Cursor::starting_at(BASE - 60);
    assert_eq!(
        c.request_since(),
        BASE - 60,
        "no cursor: the starting second"
    );
    let w = read_window(&line(BASE + 4, 5, "x"), c.at);
    let (c, fell_back) = c.after(&w, BASE, far());
    assert_eq!(c.at, Some(at(BASE + 4, 5)));
    assert!(!fell_back);
    assert_eq!(
        c.request_since(),
        BASE + 4,
        "the whole second of the cursor"
    );
    // an answer of older lines only (an engine that returns the second again) moves nothing
    let w = read_window(&line(BASE + 4, 1, "old"), c.at);
    let (again, _) = c.after(&w, BASE + 60, far());
    assert_eq!(again.at, c.at);
    // a cursor that is a newer value than every new line is never lowered by `after`
    let w = Window {
        newest: Some(at(BASE, 0)),
        stamped: 1,
        ..Window::default()
    };
    assert_eq!(c.after(&w, BASE, far()).0.at, c.at);
}

#[test]
fn an_answer_with_no_line_keeps_the_cursor_and_the_starting_second() {
    let c = Cursor {
        at: Some(at(BASE, 3)),
        since_unix: 17,
    };
    let (next, fell_back) = c.after(&Window::default(), BASE + 600, far());
    assert_eq!(next, c);
    assert!(!fell_back);
}

#[test]
fn with_no_cursor_an_empty_answer_moves_the_start_to_the_read_but_a_held_back_line_does_not() {
    let c = Cursor::starting_at(BASE - 60);
    let (next, _) = c.after(&Window::default(), BASE, far());
    assert_eq!((next.at, next.since_unix), (None, BASE));
    // a half line was seen: the next poll must start where this one did, or the line is lost
    let held = Window {
        held_back: true,
        ..Window::default()
    };
    let (next, _) = c.after(&held, BASE, far());
    assert_eq!((next.at, next.since_unix), (None, BASE - 60));
}

#[test]
fn an_answer_of_unstamped_lines_only_falls_back_to_the_time_of_the_read() {
    let c = Cursor::starting_at(BASE - 60);
    let w = read_window("no stamp one\nno stamp two\n", None);
    assert_eq!((w.stamped, w.unstamped), (0, 2));
    let (next, fell_back) = c.after(&w, BASE, far());
    assert!(fell_back);
    assert_eq!(
        next.at,
        Some(at(BASE, 0)),
        "the second the read began in: the old rule"
    );
    // it does not move a cursor that is already past the read
    let c = Cursor {
        at: Some(at(BASE + 30, 0)),
        since_unix: 0,
    };
    assert_eq!(c.after(&w, BASE, far()).0.at, Some(at(BASE + 30, 0)));
}

// ---- the clock step ---------------------------------------------------------------------------------------------------

#[test]
fn the_cursor_is_held_at_the_clock_plus_the_lead_and_not_at_a_stamp_far_ahead_of_it() {
    let now = at(BASE, 400_000_000);
    let cap = cursor_cap(now);
    assert_eq!(cap, at(BASE + CURSOR_LEAD_SECS, 0));
    let c = Cursor::starting_at(0);
    // a line stamped a year ahead: delivered (it is new), but the cursor stops at the cap
    let w = read_window(&line(BASE + 365 * 86_400, 0, "from the future"), None);
    assert_eq!(w.lines, ["from the future"]);
    let (c, _) = c.after(&w, BASE, cap);
    assert_eq!(c.at, Some(cap));
    // so a line stamped in the real present, after the cap, is not shut out
    let w = read_window(&line(BASE + CURSOR_LEAD_SECS + 1, 0, "the present"), c.at);
    assert_eq!(w.lines, ["the present"]);
}

#[test]
fn a_cursor_that_is_already_past_the_cap_is_brought_back_by_an_empty_answer_too() {
    let c = Cursor {
        at: Some(at(BASE + 10_000, 0)),
        since_unix: 0,
    };
    let (next, _) = c.after(&Window::default(), BASE, cursor_cap(at(BASE, 0)));
    assert_eq!(next.at, Some(at(BASE + CURSOR_LEAD_SECS, 0)));
}

#[test]
fn a_cursor_behind_the_clock_is_not_touched_by_the_cap() {
    // a container (or a VM) whose clock is behind the agent's: its stamps are the only time the cursor knows
    let c = Cursor {
        at: Some(at(BASE - 3_600, 0)),
        since_unix: 0,
    };
    let w = read_window(&line(BASE - 3_599, 0, "x"), c.at);
    let (next, _) = c.after(&w, BASE, cursor_cap(at(BASE, 0)));
    assert_eq!(next.at, Some(at(BASE - 3_599, 0)));
}

// ---- a line over 16 KiB ------------------------------------------------------------------------------------------------

/// The layout MEASURED on a real engine (Docker 29.10.1, `timestamps=true`, a line of 40 000 `a`): the stamp, 16 384
/// bytes, the same stamp again, 16 384 bytes, the same stamp again, the rest, a line break: 40 093 bytes, stamps at
/// offsets 0, 16 415 and 32 830.
fn pieces_of(text: &str, secs: i64, nanos: u32) -> String {
    let stamp = stamp(secs, nanos);
    let pieces: Vec<&str> = text
        .as_bytes()
        .chunks(16 * 1024)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let line: String = pieces.iter().map(|p| format!("{stamp} {p}")).collect();
    format!("{line}\n")
}

#[test]
fn the_stamps_the_engine_repeats_inside_a_long_line_are_cut_out() {
    let long = "a".repeat(40_000);
    let text = pieces_of(&long, BASE, 7);
    // the layout of the real answer: (stamp, space, 16 384 bytes) three times, the last one short: 40 093 bytes and the break
    assert_eq!(text.len(), 40_000 + 3 * 31 + 1);
    let w = read_window(&text, None);
    assert_eq!(w.lines.len(), 1);
    assert_eq!(w.lines[0].len(), 40_000, "no stamp left inside");
    assert_eq!(w.lines[0], long);
}

#[test]
fn a_time_inside_a_short_line_or_a_different_stamp_at_a_boundary_is_left_alone() {
    // a short line that holds the very stamp of the line: not a piece boundary, kept
    let l = format!("{} x {} y\n", stamp(BASE, 1), stamp(BASE, 1));
    assert_eq!(
        read_window(&l, None).lines,
        [format!("x {} y", stamp(BASE, 1))]
    );
    // a long line with a DIFFERENT time exactly at the boundary: kept
    let long = format!(
        "{}{}{}",
        "a".repeat(16 * 1024),
        stamp(BASE, 2),
        "b".repeat(100)
    );
    let l = format!("{} {long}\n", stamp(BASE, 1));
    assert_eq!(read_window(&l, None).lines, [long]);
}
