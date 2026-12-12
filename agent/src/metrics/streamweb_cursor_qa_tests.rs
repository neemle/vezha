//! QA of the Stream Web cursor, pure functions (VEZHA-208 E-CONT-6, run8-agent-econt6-qa; tracker item T01). No engine and
//! no clock: the instants are numbers and every case is the same on every run. The same rules through the real poll
//! and a fake engine are in `streamweb_econt6_qa_socket_tests.rs`.
//!
//! * the long-line layout of the REAL engine (Docker 29.10.1, measured by this QA: the engine cuts the line WITH its
//!   break into pieces of 16 384 bytes, so a line of exactly 16 384 bytes ends in a stamp and an empty piece);
//! * a stamp with a zone offset (a daemon that is not on UTC, the `local` log driver) is the same instant;
//! * a model of the engine (log in file order, `since` by the second, answers cut at random, lines that grow between
//!   polls): every line exactly once, in order, whatever the schedule, for 300 seeds;
//! * the clock rules of the cap, as a simulation of polls 60 s apart against an engine whose clock is off by N seconds:
//!   exact until the lead of the cap, and the measured price beyond it (ignored measurements and repros);
//! * a fuzz of `split_stamp` / `read_window` / `Cursor::after` (never a panic, never a stamp left at the front of a line).

use super::*;

fn at(secs: i64, nanos: u32) -> Timestamp {
    clock::from_unix(secs, nanos).expect("an instant")
}

fn stamp(secs: i64, nanos: u32) -> String {
    let whole = clock::to_rfc3339(at(secs, 0));
    format!("{}.{nanos:09}Z", whole.trim_end_matches("+00:00"))
}

const BASE: i64 = 1_700_000_000;

// ---- the layout of the real engine -------------------------------------------------------------------------------------------

/// The line as the REAL engine writes it with `timestamps=true` (measured on Docker 29.10.1, framed and TTY, line sizes
/// 16 383 to 16 385, 32 767 to 32 769 and 40 000): the message is the text AND its break (`\n`, or `\r\n` on a TTY),
/// cut into pieces of 16 384 bytes, and every piece starts with the stamp of the line and one space. So a text of
/// exactly 16 384 bytes comes as `stamp text stamp ` (the second piece is the break alone) and ends in a stamp.
fn engine_line(text: &str, tail: &str, secs: i64, nanos: u32) -> String {
    let stamp = stamp(secs, nanos);
    let message = format!("{text}{tail}");
    let mut out = String::new();
    for piece in message.as_bytes().chunks(16 * 1024) {
        out.push_str(&stamp);
        out.push(' ');
        out.push_str(std::str::from_utf8(piece).expect("pieces on character boundaries"));
    }
    out
}

#[test]
fn a_line_of_every_size_around_the_piece_boundaries_is_read_whole_with_no_stamp_left() {
    for tail in ["\n", "\r\n"] {
        for size in [
            1, 100, 16_381, 16_382, 16_383, 16_384, 16_385, 16_386, 32_766, 32_767, 32_768, 32_769,
            32_770, 40_000, 49_150, 49_151, 49_152, 49_153, 100_000,
        ] {
            let text = format!("{}{}", "ab".repeat(size / 2), "c".repeat(size % 2));
            assert_eq!(text.len(), size);
            // the way the engine ends the answer: what the text is followed by is part of the message
            let wire = engine_line(&text, tail, BASE, 123);
            assert!(wire.ends_with('\n'));
            let window = read_window(&wire, None);
            // a TTY: the `\r` is part of the line the collector gets (the demux splits on `\n` only)
            let want = if tail == "\r\n" {
                format!("{text}\r")
            } else {
                text.clone()
            };
            // the break of the message is the one the split on `\n` ate; `\r` stays on a TTY line
            assert_eq!(window.lines.len(), 1, "tail {tail:?} size {size}");
            assert_eq!(
                window.lines[0].len(),
                want.len(),
                "tail {tail:?} size {size}: a stamp was left inside, or something was cut"
            );
            assert_eq!(window.lines[0], want, "tail {tail:?} size {size}");
            assert_eq!(window.newest, Some(at(BASE, 123)));
            assert!(!window.held_back);
        }
    }
}

/// A multi-byte character that a piece boundary splits keeps the engine's stamp inside it: the documented limit. The
/// line is still delivered once, whole as far as it goes, and the cursor moves (it does not panic, it does not stall).
#[test]
fn a_character_split_by_a_piece_boundary_leaves_the_stamp_in_the_line_but_the_line_counts_once() {
    // 8191 two-byte characters, `x`, then one more two-byte character: its first byte is byte 16 384 of the text
    let text = format!("{}x{}", "\u{e9}".repeat(8191), "\u{e9}".repeat(100));
    let pieces: Vec<&[u8]> = text.as_bytes().chunks(16 * 1024).collect();
    assert_eq!(pieces.len(), 2);
    // what the engine writes is bytes; the poll turns the answer into text with U+FFFD for the bytes that are not UTF-8
    let mut wire: Vec<u8> = Vec::new();
    for piece in &pieces {
        wire.extend_from_slice(stamp(BASE, 5).as_bytes());
        wire.push(b' ');
        wire.extend_from_slice(piece);
    }
    wire.push(b'\n');
    let text_of_answer = String::from_utf8_lossy(&wire).into_owned();
    let window = read_window(&text_of_answer, None);
    assert_eq!(window.lines.len(), 1, "one line");
    assert_eq!(window.newest, Some(at(BASE, 5)));
    assert!(!window.held_back);
    // the limit: the stamp stays (a character cannot be put back together across it)
    assert!(
        window.lines[0].contains(&stamp(BASE, 5)),
        "the documented limit: a split character keeps the stamp"
    );
}

/// A legitimate time-looking text in a line that is over 16 KiB, at the very offset of a piece boundary, is kept unless it
/// is the line's OWN stamp (which a text cannot know in advance: it has nanoseconds).
#[test]
fn a_time_in_the_text_at_the_piece_offset_is_kept_when_it_is_not_the_stamp_of_the_line() {
    let other = stamp(BASE - 1, 999_999_999);
    for offset in [16_384usize, 16_383, 16_385] {
        let text = format!("{}{other} tail", "w".repeat(offset));
        let line = format!("{} {text}\n", stamp(BASE, 1));
        let window = read_window(&line, None);
        assert_eq!(window.lines, [text], "offset {offset}");
    }
}

// ---- a stamp with an offset --------------------------------------------------------------------------------------------------

/// The `local` and journald drivers hand the engine a time in the zone of the daemon and `docker logs --timestamps` prints it
/// with its offset (`2026-12-12T02:00:00.500000000+02:00`); it is the same instant as the UTC stamp, so a cursor that
/// is UTC drops it and keeps the one that is a nanosecond later. (The engine on this QA's host is on UTC: the offset
/// form could not be produced there, the parser is what is proven.)
#[test]
fn a_stamp_with_a_zone_offset_is_the_instant_it_names() {
    let cursor = at(BASE, 500_000_000);
    let utc = stamp(BASE, 500_000_000);
    // the same instant two hours east: 02:00 +02:00 is 00:00 UTC
    let east = {
        let whole = clock::to_rfc3339(at(BASE + 2 * 3600, 0));
        format!("{}.500000000+02:00", whole.trim_end_matches("+00:00"))
    };
    let (a, _) = split_stamp(&format!("{utc} x")).expect("utc");
    let (b, _) = split_stamp(&format!("{east} x")).expect("an offset stamp");
    assert_eq!(a, b, "the same instant");
    let text = format!("{east} seen\n{} newer\n", {
        let whole = clock::to_rfc3339(at(BASE + 2 * 3600, 0));
        format!("{}.500000001+02:00", whole.trim_end_matches("+00:00"))
    });
    let window = read_window(&text, Some(cursor));
    assert_eq!(window.lines, ["newer"]);
    assert_eq!(window.newest, Some(at(BASE, 500_000_001)));
}

// ---- a model of the engine ---------------------------------------------------------------------------------------------------

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// A log in file order, strictly increasing stamps, several lines to the second, a few in one millisecond.
fn model_log(rng: &mut Lcg, count: usize) -> Vec<(i64, u32, String)> {
    let (mut secs, mut nanos) = (BASE, 17u32);
    (0..count)
        .map(|n| {
            nanos += 1 + rng.below(400_000_000) as u32;
            while nanos >= 1_000_000_000 {
                nanos -= 1_000_000_000;
                secs += 1;
            }
            (secs, nanos, format!("m{n} /p{}", rng.below(1000)))
        })
        .collect()
}

/// The answer of the engine to `since` (whole seconds, inclusive) over the first `visible` lines of the log; with `cut`
/// the last line is chopped (and has no break) like an answer that was read while the line was being written.
fn model_answer(
    log: &[(i64, u32, String)],
    visible: usize,
    since: i64,
    cut: Option<usize>,
) -> String {
    let mut lines: Vec<String> = log[..visible]
        .iter()
        .filter(|l| l.0 >= since)
        .map(|(secs, nanos, text)| format!("{} {text}", stamp(*secs, *nanos)))
        .collect();
    let partial = match (cut, lines.pop()) {
        (Some(chop), Some(last)) => Some(last[..chop % last.len()].to_string()),
        (None, Some(last)) => {
            lines.push(last);
            None
        }
        (_, None) => None,
    };
    let mut out = String::new();
    for l in lines {
        out.push_str(&l);
        out.push('\n');
    }
    if let Some(p) = partial {
        out.push_str(&p);
    }
    out
}

#[test]
fn the_model_engine_every_line_exactly_once_whatever_the_schedule_of_the_polls() {
    let far = at(BASE + 10_000_000, 0);
    for seed in 0..300u64 {
        let mut rng = Lcg(seed + 1);
        let count = 20 + rng.below(200) as usize;
        let log = model_log(&mut rng, count);
        let mut cursor = Cursor::starting_at(BASE - 1);
        let mut visible = 0;
        let mut delivered: Vec<String> = Vec::new();
        for _ in 0..10_000 {
            visible = (visible + rng.below(9) as usize).min(count);
            // one poll in four reads the answer in the middle of the last line it holds
            let cut = (rng.below(4) == 0 && visible < count).then(|| rng.below(60) as usize);
            let text = model_answer(&log, visible, cursor.request_since(), cut);
            let window = read_window(&text, cursor.at);
            let (next, fell_back) = cursor.after(&window, BASE, far);
            assert!(!fell_back, "seed {seed}: stamps are there");
            delivered.extend(window.lines);
            cursor = next;
            if visible == count {
                break; // the whole log was read whole
            }
        }
        // one more whole read after the last line: it must add nothing
        let text = model_answer(&log, visible, cursor.request_since(), None);
        let window = read_window(&text, cursor.at);
        assert!(window.lines.is_empty(), "seed {seed}: a repeat");
        let want: Vec<String> = log.iter().map(|l| l.2.clone()).collect();
        assert_eq!(delivered, want, "seed {seed}: every line once, in order");
    }
}

// ---- the clock: polls 60 s apart against an engine whose clock is off by N seconds ----------------------------------------

/// One line a second for `lines` seconds is written by the container; the engine stamps it with ITS clock, `skew`
/// seconds after the agent's (negative: behind); the agent polls every 60 s of its own clock, the first one at
/// `first_poll`. Returns (delivered, duplicated, missing) over the lines.
fn skew_run(skew: i64, lines: i64, first_poll: i64) -> (usize, usize, usize) {
    skew_run_with(skew, lines, first_poll, true)
}

/// [`skew_run`]; `date` says whether the engine's answers carry a `Date` header (E-CONT-7: with it the cap and the
/// starting second are the ENGINE's clock, and `since` is exact to the nanosecond; without it they are the agent's,
/// as before).
pub(super) fn skew_run_with(
    skew: i64,
    lines: i64,
    first_poll: i64,
    date: bool,
) -> (usize, usize, usize) {
    // the first window is as large as it needs to be: the lines before the first poll are not the question here
    let mut cursor = Cursor::starting_at(BASE - 100_000);
    let mut seen = vec![0usize; lines as usize];
    let mut poll_at = first_poll;
    while poll_at < lines + 120 {
        // the lines written before this poll, by the agent's clock, with the stamp of the engine
        let mut text = String::new();
        for t in 0..lines.min(poll_at + 1) {
            let secs = BASE + t + skew;
            if (secs, 1000) >= cursor.request_since_exact() {
                text.push_str(&format!("{} l{t}\n", stamp(secs, 1000)));
            }
        }
        let window = read_window(&text, cursor.at);
        // the engine's clock when it answers: the agent's plus its skew
        let engine = date.then_some(BASE + poll_at + skew);
        let cap = cap_for(engine, at(BASE + poll_at, 0));
        let (next, _) = cursor.after_answer(&window, BASE + poll_at, cap, engine);
        for l in &window.lines {
            let n: usize = l[1..].parse().unwrap();
            seen[n] += 1;
        }
        cursor = next;
        poll_at += 60;
    }
    let delivered: usize = seen.iter().sum();
    let dups = seen.iter().filter(|n| **n > 1).map(|n| *n - 1).sum();
    let missing = seen.iter().filter(|n| **n == 0).count();
    (delivered, dups, missing)
}

/// Within the lead of the cap and for any clock BEHIND the agent's, every line is delivered exactly once. (The cap is
/// the whole second of the agent's clock plus 5, so 4 s of skew is clear of it for any line and 5 s is not: a line written
/// in the last fraction of the poll's second stands past the cap and is repeated. The table below measures it.)
#[test]
fn an_engine_clock_off_by_no_more_than_the_lead_loses_nothing_and_repeats_nothing() {
    // E-CONT-7: the cap is the engine's own clock plus the lead, so the skew no longer has a limit: the table of the
    // QA (+5 s 1%, +30 s 43%, +60 s 93%, +300 s 397% duplicated) is zero in every row
    for skew in [
        -3600, -300, -30, -6, -1, 0, 1, 2, 3, 4, 5, 6, 10, 30, 60, 65, 120, 300,
    ] {
        let (delivered, dups, missing) = skew_run(skew, 600, 61);
        assert_eq!(
            (dups, missing, delivered),
            (0, 0, 600),
            "an engine clock {skew} s off the agent's"
        );
    }
}

/// MEASUREMENT: the price of a clock further ahead than the lead, as a table (run with `--ignored --nocapture`).
#[test]
#[ignore = "a QA measurement: run by hand with --ignored --nocapture"]
fn qa6_measure_an_engine_clock_ahead_of_the_agent() {
    println!("QA6 skew table, 600 lines (1 a second), polls 60 s apart:");
    for skew in [5, 6, 10, 20, 30, 45, 60, 65, 120, 300] {
        let (delivered, dups, missing) = skew_run(skew, 600, 61);
        println!(
            "QA6 skew +{skew:>3} s: delivered {delivered:>4} (600 written), duplicated {dups:>4} ({:>3}%), missing {missing}",
            dups * 100 / 600
        );
    }
}

/// REPRO of F-QA6-1 (was ignored and failing; FIXED in E-CONT-7, un-ignored: 701.1): an engine whose clock is steadily
/// ahead of the agent's by more than the 5 s lead had the stamps of its newest lines beyond the cap, so the cap held the
/// cursor below them and each poll delivered the lines of its last (skew - 5) seconds AGAIN. The model now answers with
/// the engine's own clock (`Date`), which is where the cap is taken from.
#[test]
fn qa6_repro_an_engine_clock_30_s_ahead_repeats_lines() {
    let (_, dups, _) = skew_run(30, 600, 61);
    assert_eq!(dups, 0, "lines delivered more than once");
}

/// REPRO of F-QA6-2 (was ignored and failing; FIXED in E-CONT-7, un-ignored: 701.1): the engine's clock BEHIND the
/// agent's, and a first poll that finds nothing yet: the next request started at the agent's second of that poll, the
/// engine compares it with ITS stamps (30 s earlier), and the lines written in the first 30 s were never returned: lost
/// for good. The model now asks from the `Date` of the empty answer (the engine's second) and with the exact `since`.
#[test]
fn qa6_repro_an_empty_first_poll_and_a_slow_engine_clock_loses_lines() {
    let skew = -30;
    let first_poll = 10; // the container has written nothing yet
    let lines = 100;
    let mut cursor = Cursor::starting_at(BASE + first_poll - 60);
    let mut seen = vec![0usize; lines as usize];
    for poll_at in (first_poll..first_poll + 600).step_by(60) {
        let visible_until = if poll_at == first_poll { -1 } else { poll_at }; // line t is written at agent time 11 + t
        let mut text = String::new();
        for t in 0..lines {
            let written = 11 + t;
            if written <= visible_until {
                let secs = BASE + written + skew;
                if (secs, 1000) >= cursor.request_since_exact() {
                    text.push_str(&format!("{} l{t}\n", stamp(secs, 1000)));
                }
            }
        }
        let window = read_window(&text, cursor.at);
        let engine = Some(BASE + poll_at + skew); // the Date of the answer: the engine's clock
        let cap = cap_for(engine, at(BASE + poll_at, 0));
        let (next, _) = cursor.after_answer(&window, BASE + poll_at, cap, engine);
        for l in &window.lines {
            seen[l[1..].parse::<usize>().unwrap()] += 1;
        }
        cursor = next;
    }
    let missing = seen.iter().filter(|n| **n == 0).count();
    assert_eq!(missing, 0, "lines never delivered");
}

/// REPRO (ignored, failing; finding F-QA6-3): the engine's stamps are taken when the copier READS a line of a stream, and
/// the log file takes lines in the order they are APPENDED: stdout and stderr are two copiers, so a line with an earlier
/// stamp can come after a line with a later one (measured on 29.10.1: 1 inversion of 3.7 ms in 12 000 lines of two
/// streams at 1 000 lines/s each, 1 of 5.9 ms in 2 400). A poll that falls between the two takes the later stamp as
/// its cursor and the earlier line, appended afterwards, is dropped as seen.
#[test]
#[ignore = "repro of F-QA6-3, ACCEPTED in E-CONT-7 (documented in TESTING.md, VEZHA-208 E-CONT-7): a line stamped before the cursor that arrives after it is dropped"]
fn qa6_repro_a_line_that_is_appended_late_with_an_earlier_stamp_is_lost() {
    let far = at(BASE + 1_000_000, 0);
    let late = format!("{} stdout line\n", stamp(BASE, 5_000_000));
    let early = format!("{} stderr line\n", stamp(BASE, 1_000_000));
    let mut cursor = Cursor::starting_at(BASE - 60);
    let mut delivered: Vec<String> = Vec::new();
    // poll 1 sees the file with the later stamp only; poll 2 sees the file with the earlier one appended after it
    for answer in [late.clone(), format!("{late}{early}")] {
        let window = read_window(&answer, cursor.at);
        let (next, _) = cursor.after(&window, BASE, far);
        delivered.extend(window.lines);
        cursor = next;
    }
    delivered.sort();
    assert_eq!(delivered, ["stderr line", "stdout line"]);
}

/// REPRO (ignored, failing; finding F-QA6-7): a line with a stamp far ahead of the clock (a host clock that stepped back, a
/// bad stamp) holds the cursor at the cap, the clock plus 5 s. The documented price is "the line comes back and is
/// delivered again"; the undocumented one is that every line written in those 5 s AFTER the poll has a stamp below the
/// cursor, and the next poll asks the engine from the cursor's second, so they are never read: lost, a poll after a poll,
/// for as long as the bad line stays in the log (the engine returns it every time, so the cursor is capped every time).
#[test]
#[ignore = "repro of F-QA6-7: FIXED in E-CONT-7 for an engine that sends `Date` (see `an_engine_far_future_stamp_loses_no_other_line_and_repeats_only_itself`); this model is the agent-clock fallback (no `Date`), where the hold at the cap and its loss stay (documented in TESTING.md, VEZHA-208 E-CONT-7)"]
fn qa6_repro_a_future_stamped_line_makes_the_cap_drop_the_lines_written_after_the_poll() {
    let mut cursor = Cursor::starting_at(BASE - 100_000);
    let mut seen: Vec<String> = Vec::new();
    // the log in file order, with the agent time (BASE + t) each line was written at
    let log: Vec<(i64, i64, String)> = vec![
        (BASE + 95, BASE + 95, "before".into()),
        (BASE + 99, BASE + 10_000_000, "bad stamp".into()),
        (BASE + 102, BASE + 102, "after 1".into()),
        (BASE + 103, BASE + 103, "after 2".into()),
        (BASE + 130, BASE + 130, "later".into()),
    ];
    for poll_at in [100i64, 160] {
        let mut text = String::new();
        for (written, stamped, name) in &log {
            if *written <= BASE + poll_at && *stamped >= cursor.request_since() {
                text.push_str(&format!("{} {name}\n", stamp(*stamped, 1)));
            }
        }
        let window = read_window(&text, cursor.at);
        let cap = cursor_cap(at(BASE + poll_at, 0));
        let (next, _) = cursor.after(&window, BASE + poll_at, cap);
        seen.extend(window.lines);
        cursor = next;
    }
    for want in ["before", "after 1", "after 2", "later"] {
        assert!(
            seen.iter().any(|l| l == want),
            "{want:?} was never delivered: {seen:?}"
        );
    }
}

// ---- the cap on the cursor ---------------------------------------------------------------------------------------------------

/// Whatever the sequence of answers, the cursor is never past the cap, and it never moves back unless the cap
/// itself is below it (an engine ahead of the agent's clock).
#[test]
fn the_cursor_never_passes_the_cap_and_never_goes_back_below_it() {
    let mut rng = Lcg(77);
    for _ in 0..2000 {
        let now = BASE + rng.below(1000) as i64;
        let cap = cursor_cap(at(now, 0));
        let mut cursor = Cursor::starting_at(now - 60);
        if rng.below(2) == 0 {
            cursor.at = Some(at(
                now + rng.below(100) as i64 - 20,
                rng.below(1_000_000_000) as u32,
            ));
        }
        let before = cursor.at;
        let mut text = String::new();
        for _ in 0..rng.below(6) {
            let off = rng.below(200) as i64 - 50;
            text.push_str(&format!(
                "{} x\n",
                stamp(now + off, rng.below(1_000_000_000) as u32)
            ));
        }
        if rng.below(5) == 0 {
            text.push_str("no stamp at all\n");
        }
        let window = read_window(&text, cursor.at);
        let (next, _) = cursor.after(&window, now, cap);
        if let Some(n) = next.at {
            assert!(n <= cap, "past the cap");
            if let Some(b) = before {
                assert!(
                    n >= b.min(cap),
                    "the cursor went back below both the old cursor and the cap"
                );
            }
        }
    }
}

/// The read-time fallback is for an answer in which NO line has a stamp. An answer of seen lines plus one line without a
/// stamp (placed with the seen line before it) is not that: the cursor stays where it is and nothing is noted
/// (plant Q-M1, `stamped == 0` dropped from the condition, was not caught by any test).
#[test]
fn seen_lines_and_an_unstamped_one_do_not_trigger_the_read_time_fallback() {
    let far = at(BASE + 1_000_000, 0);
    let cursor = Cursor {
        at: Some(at(BASE + 10, 0)),
        since_unix: BASE,
    };
    let text = format!("{} seen\nno stamp, after a seen line\n", stamp(BASE + 5, 1));
    let window = read_window(&text, cursor.at);
    assert_eq!((window.stamped, window.unstamped), (1, 1));
    assert!(window.lines.is_empty(), "both belong with the seen line");
    let (next, fell_back) = cursor.after(&window, BASE + 500, far);
    assert!(!fell_back, "no note for an answer that has stamps");
    assert_eq!(
        next.at, cursor.at,
        "the cursor did not move to the time of the read"
    );
}

/// The newest stamp of an answer is the MAXIMUM, not the stamp of its last line: the engine's file order is not stamp
/// order across stdout and stderr (measured: a line 3.7 ms behind its predecessor), and a cursor taken from the last
/// line would move back and deliver the line before it again (plant Q-M7 was not caught by any test).
#[test]
fn the_newest_stamp_is_the_maximum_when_the_file_order_is_not_the_stamp_order() {
    let text = format!(
        "{} late stamp\n{} earlier stamp, appended after it\n",
        stamp(BASE, 5_000_000),
        stamp(BASE, 1_000_000)
    );
    let window = read_window(&text, None);
    assert_eq!(window.lines.len(), 2);
    assert_eq!(window.newest, Some(at(BASE, 5_000_000)));
    // so the next poll, which sees the same two lines again, delivers neither
    let again = read_window(&text, window.newest);
    assert!(again.lines.is_empty());
}

// ---- a fuzz --------------------------------------------------------------------------------------------------------------------

#[test]
fn nothing_the_engine_or_a_container_writes_panics_the_reader() {
    let alphabet: Vec<char> = "0123T-:.Z+ \n\r\ta\u{e9}\u{44f}\u{65e5}\u{1f600}\u{fffd}"
        .chars()
        .collect();
    let mut rng = Lcg(2026);
    for round in 0..20_000 {
        let len = rng.below(120) as usize;
        let mut text: String = (0..len)
            .map(|_| alphabet[rng.below(alphabet.len() as u64) as usize])
            .collect();
        // a valid line in the middle half of the rounds, with the stamp mangled at a random place
        if round % 2 == 0 {
            let valid = format!(
                "{} {text}\n",
                stamp(
                    BASE + rng.below(100) as i64,
                    rng.below(1_000_000_000) as u32
                )
            );
            let mut chars: Vec<char> = valid.chars().collect();
            let at_ = rng.below(chars.len() as u64) as usize;
            chars[at_] = alphabet[rng.below(alphabet.len() as u64) as usize];
            text = chars.into_iter().collect();
        }
        let cursor = (round % 3 == 0).then(|| at(BASE + 50, 0));
        let window = read_window(&text, cursor);
        for l in &window.lines {
            assert!(!l.contains('\n'), "a line holds a break: {l:?}");
        }
        let _ = Cursor::starting_at(BASE).after(&window, BASE, at(BASE + 5, 0));
        let _ = split_stamp(&text);
    }
    // long lines around the piece offset, with the stamp text injected near it
    let st = stamp(BASE, 9);
    for round in 0..600 {
        let body: String = (0..16_380 + rng.below(40) as usize)
            .map(|_| alphabet[10 + rng.below(10) as usize])
            .filter(|c| *c != '\n')
            .collect();
        let mut line = format!("{st} {body}");
        let place = 31 + 16_380 + rng.below(12) as usize;
        if line.is_char_boundary(place) {
            line.insert_str(place, &format!("{st} "));
        }
        let window = read_window(&format!("{line}\n"), None);
        assert!(window.lines.len() <= 1, "round {round}");
    }
}
