//! The cursor of the Stream Web poll (VEZHA-208 E-CONT-6; tracker item T01), against the fake engine of the E-CONT-5
//! tests: the real `StreamWebState` (`reconcile`, `poll_and_snapshot`), the real inspect, the real log read and demux.
//!
//! The fake engine does what the real one does with the query: it cuts by `since` BY THE SECOND (inclusive), puts the
//! engine's stamp (nanoseconds, UTC) in front of every line for `timestamps=true`, lays the log out as frames or as a
//! terminal, and answers a raw log without stamps (the quirk the fallback is for).
//!
//! What is proven here: a line written in the second of the previous read is delivered exactly once; lines that share
//! a stamp; a poll that sees only lines it has seen; nanosecond order; a restart of the agent (the cursor is memory);
//! a line without a stamp; a line cut in the middle by the end of an answer; a container recreated under the same
//! name; a clock that stepped; an answer cut at the 8 MiB cap that the next poll goes on from.
//!
//! There is no wall-clock threshold. The one use of the clock is to put a line a few seconds AHEAD of now (so it is
//! on the far side of the old rule's cursor, the time of the read, however long the test takes to run) and to ask the
//! poll for the window it starts at; every assertion is about WHICH lines are delivered and WHAT the request says.

use super::*;

const KEY: &str = "container:web";

/// A second a few seconds ahead of the clock: a line stamped there is after the time of any read the poll makes
/// during the test, which is the case the old cursor (the time of the read) got wrong.
fn soon() -> i64 {
    now_unix_seconds() + 3
}

/// `count` access-log lines (2xx, the CLF the collector counts) stamped `ts` seconds and `ns` nanoseconds, `ns + 1`, ...
fn lines_at(ts: i64, ns: u32, count: usize) -> Vec<LogLine> {
    (0..count)
        .map(|n| LogLine {
            ts,
            ns: ns + n as u32,
            stream: 1 + (n % 2) as u8,
            text: clf(n).trim_end().to_string(),
        })
        .collect()
}

/// The `since` of every log request the fake has seen, in order, as (seconds, nanoseconds): since E-CONT-7 a request
/// with a cursor carries its stamp, `secs.nanos` (701.1: this read a whole second before).
fn sinces(fake: &Fake) -> Vec<(i64, u32)> {
    fake.log_requests()
        .iter()
        .map(|r| parse_since(&query_of(r)["since"]))
        .collect()
}

impl Rig {
    fn cursor(&self) -> cursor::Cursor {
        self.entry().cursor
    }

    /// Ask the next poll from the epoch: the lines of the test are in 2001 (or ahead of now), whatever the clock says.
    fn rewind(&mut self) {
        self.state
            .containers
            .get_mut(KEY)
            .expect("an entry")
            .cursor
            .since_unix = 0;
    }
}

fn web(id: &str, tty: bool, lines: Vec<LogLine>) -> Cont {
    cont_lines(id, Inspect::Tty(tty), tty, lines)
}

/// One line of the answer as the engine writes it: the stamp, a space, the text, a break; framed or as a terminal.
fn wire(tty: bool, stamp_at: (i64, u32), text: &str) -> Vec<u8> {
    let line = format!("{} {text}", engine_stamp(stamp_at.0, stamp_at.1));
    if tty {
        line.into_bytes()
    } else {
        frame(1, line.as_bytes())
    }
}

fn clf_text(n: usize) -> String {
    clf(n).trim_end().to_string()
}

// ---- the report: the boundary second -----------------------------------------------------------------------------------

/// The report: lines written in the second of the previous read were counted again by the next poll. Now, on both
/// layouts, they are delivered once: the lines of the second `t` that the first poll saw come back from the engine (it
/// cuts by the second) and are dropped; the lines of `t` that were written later, and of the next second, are new.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lines_in_the_boundary_second_are_delivered_exactly_once_across_two_polls() {
    for tty in [false, true] {
        let t = soon();
        let mut log = lines_at(t, 100, 6);
        let mut rig = Rig::new(vec![web("boundary0001", tty, log.clone())]);
        rig.reconcile().await;
        assert_eq!(rig.poll().await, 6, "tty {tty}: the first poll");
        // three more in the SAME second, later nanoseconds, and two in the next second
        log.extend(lines_at(t, 500, 3));
        log.extend(lines_at(t + 1, 0, 2));
        rig.fake.set(vec![web("boundary0001", tty, log.clone())]);
        assert_eq!(rig.poll().await, 5, "tty {tty}: only the new ones");
        assert_eq!(
            rig.poll().await,
            0,
            "tty {tty}: nothing new, nothing counted"
        );
        // the second poll asked from the second of the cursor, the third from the next second
        let asked = sinces(&rig.fake);
        assert_eq!(asked.len(), 3);
        assert!(
            asked[0].0 < t,
            "the first poll starts a window behind the discovery"
        );
        // (E-CONT-7: the stamp of the newest line seen, to the nanosecond: 105 is the sixth line, 1 the second of t + 1)
        assert_eq!(asked[1], (t, 105), "tty {tty}: the newest line seen");
        assert_eq!(asked[2], (t + 1, 1));
    }
}

/// The request carries the engine's stamps flag and nothing else new: both streams, the window, `timestamps=true`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_poll_asks_for_the_engines_stamps() {
    let mut rig = Rig::new(vec![web("asks00000001", true, lines_at(soon(), 0, 2))]);
    rig.reconcile().await;
    rig.poll().await;
    rig.poll().await;
    for request in rig.fake.log_requests() {
        let q = query_of(&request);
        assert_eq!(
            q.get("timestamps").map(String::as_str),
            Some("true"),
            "{request}"
        );
        assert_eq!(q.get("stdout").map(String::as_str), Some("true"));
        assert_eq!(q.get("stderr").map(String::as_str), Some("true"));
        assert!(!q.contains_key("tail"), "{request}");
        assert_eq!(q.len(), 4, "{request}");
    }
}

/// The collector gets the text of the line, not the engine's stamp: a line is counted only when it starts with the
/// address (`^(\S+) ...`), so a stamp left in front of it would count nothing; the offenders carry the address, not a
/// stamp.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_collector_sees_the_line_without_the_stamp() {
    for tty in [false, true] {
        let t = soon();
        let mut log: Vec<LogLine> = (0..4)
            .map(|n| LogLine {
                ts: t,
                ns: n,
                stream: 1,
                text: "10.9.8.7 - - [10/Oct/2000:13:55:36 +0000] \"GET /nope HTTP/1.1\" 404 12"
                    .to_string(),
            })
            .collect();
        log.extend(lines_at(t, 100, 3));
        let mut rig = Rig::new(vec![web("stripped0001", tty, log)]);
        rig.reconcile().await;
        assert_eq!(rig.poll().await, 3, "tty {tty}");
        let snap = rig.snapshots.lock().unwrap();
        assert_eq!(snap[0].status_4xx, 4, "tty {tty}");
        assert_eq!(snap[0].top_offenders.len(), 1);
        assert_eq!(snap[0].top_offenders[0].ip, "10.9.8.7");
    }
}

// ---- stamps that are equal, seen, in order ---------------------------------------------------------------------------

/// Several lines with ONE stamp (one second and one nanosecond) are all delivered by the poll that sees them; a line
/// that arrives later with the SAME stamp as the cursor is dropped (`>`), the price of an exact rule (module docs); the
/// next nanosecond is new.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lines_with_one_stamp_are_all_delivered_and_a_later_tie_is_dropped() {
    for tty in [false, true] {
        let t = soon();
        let same = |count: usize| -> Vec<LogLine> {
            (0..count)
                .map(|n| LogLine {
                    ts: t,
                    ns: 7,
                    stream: 1 + (n % 2) as u8,
                    text: clf_text(n),
                })
                .collect()
        };
        let mut log = same(10);
        let mut rig = Rig::new(vec![web("sameStamp001", tty, log.clone())]);
        rig.reconcile().await;
        assert_eq!(rig.poll().await, 10, "tty {tty}: ten lines, one stamp");
        log.extend(same(1)); // the same stamp again, later: it is at the cursor
        rig.fake.set(vec![web("sameStamp001", tty, log.clone())]);
        assert_eq!(
            rig.poll().await,
            0,
            "tty {tty}: a tie across polls is dropped"
        );
        log.extend(lines_at(t, 8, 1));
        rig.fake.set(vec![web("sameStamp001", tty, log.clone())]);
        assert_eq!(
            rig.poll().await,
            1,
            "tty {tty}: one nanosecond later is new"
        );
    }
}

/// A poll whose answer is only lines it has seen delivers nothing and keeps the cursor exactly where it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_that_returns_only_seen_lines_delivers_nothing_and_keeps_the_cursor() {
    for tty in [false, true] {
        let t = soon();
        let mut rig = Rig::new(vec![web("seenonly0001", tty, lines_at(t, 0, 5))]);
        rig.reconcile().await;
        assert_eq!(rig.poll().await, 5);
        let cursor = rig.cursor();
        assert_eq!(cursor.at.map(clock::unix_secs), Some(t));
        for _ in 0..3 {
            assert_eq!(rig.poll().await, 0, "tty {tty}");
            assert_eq!(rig.cursor(), cursor, "the cursor did not move");
        }
        // the engine really did send the seen lines again each time (the second of the cursor is inclusive)
        assert_eq!(rig.fake.log_requests().len(), 4);
        // (E-CONT-7: asked from the stamp of the newest line, the fifth: 4 ns)
        assert_eq!(&sinces(&rig.fake)[1..], &[(t, 4), (t, 4), (t, 4)]);
    }
}

/// An answer with no line at all (nothing written) keeps the cursor too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_answer_keeps_the_cursor() {
    let t = soon();
    let mut rig = Rig::new(vec![web("emptyans0001", true, lines_at(t, 0, 3))]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 3);
    let cursor = rig.cursor();
    // the engine is asked for a second after everything there is
    rig.fake.set(vec![web("emptyans0001", true, Vec::new())]);
    assert_eq!(rig.poll().await, 0);
    assert_eq!(rig.cursor(), cursor);
}

/// Nanoseconds order the lines of one second: a cursor in the middle of a second keeps the later nanoseconds of it, and
/// a line stamped before the cursor (an engine does not send one; the rule is what it would be) is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nanoseconds_order_the_lines_of_one_second() {
    for tty in [false, true] {
        let t = soon();
        let mut log = vec![
            LogLine {
                ts: t,
                ns: 999_999_998,
                stream: 1,
                text: clf_text(1),
            },
            LogLine {
                ts: t,
                ns: 999_999_999,
                stream: 1,
                text: clf_text(2),
            },
        ];
        let mut rig = Rig::new(vec![web("nanoorder001", tty, log.clone())]);
        rig.reconcile().await;
        assert_eq!(rig.poll().await, 2);
        assert_eq!(
            rig.cursor().at,
            crate::clock::from_unix(t, 999_999_999),
            "the cursor is the newest stamp to the nanosecond"
        );
        log.push(LogLine {
            ts: t,
            ns: 5,
            stream: 1,
            text: clf_text(3),
        }); // before the cursor
        log.push(LogLine {
            ts: t + 1,
            ns: 0,
            stream: 1,
            text: clf_text(4),
        }); // one nanosecond after the cursor
        rig.fake.set(vec![web("nanoorder001", tty, log)]);
        assert_eq!(
            rig.poll().await,
            1,
            "tty {tty}: only the one after the cursor"
        );
        assert_eq!(rig.cursor().at, crate::clock::from_unix(t + 1, 0));
    }
}

// ---- a restart ---------------------------------------------------------------------------------------------------------

/// DOCUMENTED LIMIT: the cursor is memory. An agent that restarts (here: a new state on the same engine) begins as it
/// did before this change: one window behind the discovery, so the lines of the last window are delivered a second time
/// (once, not on every poll), and the cursor is rebuilt from them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_of_the_poll_replays_the_window_once_and_then_goes_on_by_the_stamps() {
    let t = soon();
    let log = lines_at(t, 0, 4);
    let mut rig = Rig::new(vec![web("restart00001", true, log.clone())]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 4);
    assert_eq!(rig.poll().await, 0);
    // the agent restarts: the same engine, a state with no cursor
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut again = Rig {
        state: StreamWebState::on_socket(snapshots.clone(), &rig.fake.socket()),
        snapshots,
        fake: rig.fake,
    };
    again.reconcile().await;
    assert_eq!(again.cursor().at, None, "the cursor did not survive");
    assert_eq!(again.poll().await, 4, "the window is replayed once");
    assert_eq!(again.poll().await, 0, "and not again");
}

// ---- lines without a stamp -----------------------------------------------------------------------------------------------

/// A raw log is answered without stamps (the quirk): every line is delivered as it is (nothing to place it by), the
/// cursor falls back to the time of the read, and the agent says so ONCE for the container however many polls follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_without_stamps_falls_back_to_the_time_of_the_read_and_says_so_once() {
    let (_guard, log) = capture_logs();
    let mut rig = Rig::new(vec![cont(
        "unstamped001",
        Inspect::Tty(true),
        tty_log("", LINES),
    )]);
    rig.reconcile().await;
    for _ in 0..3 {
        let before = now_unix_seconds();
        assert_eq!(
            rig.poll().await,
            LINES as i64,
            "every line is delivered as it is"
        );
        let at = rig.cursor().at.map(clock::unix_secs).expect("a cursor");
        assert!(
            at >= before,
            "the cursor is the time of the read: {at} < {before}"
        );
    }
    let text = log.text();
    let says = "container log lines carry no engine timestamp";
    assert_eq!(text.matches(says).count(), 1, "{text}");
    assert!(text.contains("container=unstamped001"), "{text}");
}

/// The note is once per container, not once for the process: a second container says it too.
#[test]
fn the_unstamped_note_is_once_per_container_and_counted_every_time() {
    use std::sync::atomic::AtomicU64;
    let counter = AtomicU64::new(0);
    let noted: Mutex<std::collections::HashSet<String>> = Default::default();
    let note = |id: &str| crate::process::docker::note_unstamped_poll(id, 3, &counter, &noted);
    assert!(note("a"));
    assert!(!note("a"));
    assert!(!note("a"));
    assert!(note("b"));
    assert_eq!(
        counter.load(std::sync::atomic::Ordering::Relaxed),
        4,
        "every poll is counted"
    );
}

/// ONE line without a stamp among stamped ones (a quirk of a single line) is no reason to fall back: it is placed with
/// the stamped line before it, and the agent says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_unstamped_line_among_stamped_ones_is_placed_and_does_not_warn() {
    let (_guard, log) = capture_logs();
    let t = soon();
    let first: Vec<u8> = [
        wire(true, (t, 1), &format!("{}\n", clf_text(1))),
        // a line with no stamp (it follows the first, which the cursor will have seen)
        format!("{}\n", clf_text(2)).into_bytes(),
        wire(true, (t, 3), &format!("{}\n", clf_text(3))),
    ]
    .concat();
    let second = [
        first.clone(),
        wire(true, (t, 4), &format!("{}\n", clf_text(4))),
    ]
    .concat();
    let fake = Fake::start(vec![Cont {
        id: "oneodd000001".into(),
        name: "web".into(),
        inspect: Inspect::Tty(true),
        content: Content::Answers(Arc::new(Mutex::new(vec![first, second]))),
    }]);
    let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
    let mut rig = Rig {
        state: StreamWebState::on_socket(snapshots.clone(), &fake.socket()),
        snapshots,
        fake,
    };
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 3, "all three of the first answer");
    // the second answer repeats all three and adds one: the stamp-less line (placed after the line at t,1... which is
    // seen) is not delivered again
    assert_eq!(rig.poll().await, 1);
    assert!(
        !log.text().contains("carry no engine timestamp"),
        "{}",
        log.text()
    );
}

// ---- a line cut in the middle ---------------------------------------------------------------------------------------

/// A last line the answer ends in the middle of (no break after it) is not delivered and the cursor stays before it;
/// the next poll gets it whole and delivers it once. Both layouts (a frame may end anywhere in a line).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_last_line_is_held_back_and_read_whole_by_the_next_poll() {
    for tty in [false, true] {
        let t = soon();
        let l = |n: usize, ns: u32| wire(tty, (t, ns), &format!("{}\n", clf_text(n)));
        let whole_two = [l(1, 1), l(2, 2)].concat();
        // the third line is cut after its stamp and a piece of its text, with no line break
        let cut = wire(tty, (t, 3), &clf_text(3));
        let first = [whole_two.clone(), cut].concat();
        // the next answer: the two seen again (same second), the third whole, a fourth
        let second = [whole_two, l(3, 3), l(4, 4)].concat();
        let fake = Fake::start(vec![Cont {
            id: "partial00001".into(),
            name: "web".into(),
            inspect: Inspect::Tty(tty),
            content: Content::Answers(Arc::new(Mutex::new(vec![first, second]))),
        }]);
        let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
        let mut rig = Rig {
            state: StreamWebState::on_socket(snapshots.clone(), &fake.socket()),
            snapshots,
            fake,
        };
        rig.reconcile().await;
        assert_eq!(
            rig.poll().await,
            2,
            "tty {tty}: the half line is not counted"
        );
        assert_eq!(
            rig.cursor().at,
            crate::clock::from_unix(t, 2),
            "the cursor stays before the half line"
        );
        assert_eq!(
            rig.poll().await,
            2,
            "tty {tty}: the third (whole now) and the fourth, once each"
        );
        assert_eq!(
            sinces(&rig.fake)[1],
            (t, 2),
            "it was asked from the stamp of the cursor (E-CONT-7: it was the second of it)"
        );
    }
}

// ---- a container recreated under the same name ------------------------------------------------------------------------

/// A container recreated under the same key (a new id) begins again: no cursor, the start one window behind its discovery at
/// the most (E-CONT-10; at its discovery before). Its lines
/// are older than the cursor of the old container and are delivered all the same. The same container seen again by the
/// next reconcile keeps its cursor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_container_recreated_with_the_same_name_starts_again_without_the_old_cursor() {
    let t = soon();
    let mut rig = Rig::new(vec![web("recreated001", true, lines_at(t, 0, 5))]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 5);
    let cursor = rig.cursor();
    assert!(cursor.at.is_some());
    rig.reconcile().await;
    assert_eq!(rig.cursor(), cursor, "the same container keeps its cursor");

    // `docker compose up --force-recreate`: another id, the log begins again (its lines are OLDER than the cursor)
    let before = now_unix_seconds();
    rig.fake
        .set(vec![web("recreated002", true, lines_at(t - 1000, 0, 4))]);
    rig.reconcile().await;
    assert_eq!(rig.entry().id, "recreated002");
    assert_eq!(rig.cursor().at, None, "the old cursor is gone");
    // E-CONT-10 (F-QA9-2): it starts one window behind the engine's clock, like a new key (the new id has a log of its own,
    // so nothing of the old container's is counted twice); it used to start at the discovery and lost the lines the new
    // container wrote before the reconcile that found it
    assert!(
        rig.cursor().since_unix >= before - 61 && rig.cursor().since_unix <= before - 58,
        "it starts one window behind the discovery: {} (discovery {before})",
        rig.cursor().since_unix
    );
    rig.rewind();
    assert_eq!(
        rig.poll().await,
        4,
        "the new container's lines are not shut out by the old cursor"
    );
}

// ---- a clock that stepped ------------------------------------------------------------------------------------------------

/// A line stamped far ahead of the clock (a host clock that stepped back, a bad stamp) must not hold the cursor there for
/// ever. A line stamped in the year 2099 is delivered, the cursor stops at the clock plus the lead, and a line stamped in
/// the present after it is delivered (without the cap it was dropped as "before the cursor" until the year 2099). The
/// documented price: the line of 2099 comes back, and is delivered again, while the engine sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stamp_far_in_the_future_does_not_stall_the_cursor_for_ever() {
    let year_2099 = 4_070_908_800_i64;
    let mut log = lines_at(year_2099, 0, 1);
    let mut rig = Rig::new(vec![web("clockstep001", true, log.clone())]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, 1);
    // E-CONT-7 (701.1): with the engine's clock (`Date`) the far-future line does not move the cursor at all (it was held
    // AT the cap, above the real time, and dropped the lines written in the lead after each poll: F-QA6-7); the poll
    // starts again from the engine's second, so the line of 2099 comes again with every poll
    assert_eq!(
        rig.cursor().at,
        None,
        "the cursor did not follow the stamp, and did not stand at the cap either"
    );
    // the present, a second after the engine's second
    let present = rig.cursor().since_unix + 1;
    log.extend(lines_at(present, 0, 3));
    rig.fake.set(vec![web("clockstep001", true, log)]);
    // the three of the present, and the line of 2099 again (it is after the cursor, which is under it)
    assert_eq!(rig.poll().await, 4);
}

// ---- the cap ---------------------------------------------------------------------------------------------------------------

/// A window over the 8 MiB cap is read in pieces: the poll keeps the first 8 MiB, the cursor stands on the last line it
/// kept, and the next poll goes on from there. Every line is delivered exactly once over the polls (before this change
/// the cursor jumped to the time of the read and the rest of the window was lost for good). The marker is the agent's
/// own line, it is not counted and it is not a line "without a stamp" (no note).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_window_over_the_cap_is_read_in_pieces_each_line_exactly_once() {
    let (_guard, log) = capture_logs();
    // stamped in 2020 and asked from the epoch (`rewind`): the stamps are behind the clock, so the cap on the cursor
    // (the clock plus the lead) has no say in how far the cursor goes
    let t = 1_600_000_000_i64;
    let size = 120;
    let total = 12 * 1024 * 1024 / size + 1;
    for tty in [false, true] {
        // 10 000 lines to the second, 100 000 ns apart: distinct stamps, so the cut falls between two of them
        let lines: Vec<LogLine> = (0..total)
            .map(|n| LogLine {
                ts: t + (n / 10_000) as i64,
                ns: (n % 10_000) as u32 * 100_000,
                stream: 1,
                text: clf_of(n % 5000, size).trim_end().to_string(),
            })
            .collect();
        let mut rig = Rig::new(vec![web("capcursor001", tty, lines)]);
        rig.reconcile().await;
        rig.rewind();
        let mut delivered = 0;
        let mut polls = 0;
        loop {
            let got = rig.poll().await;
            polls += 1;
            assert!(polls <= 6, "tty {tty}: it must converge");
            if got == 0 {
                break;
            }
            delivered += got;
        }
        assert_eq!(
            delivered, total as i64,
            "tty {tty}: every line once, none lost"
        );
        // E-CONT-7 (701.1): the pieces are read one after the other in the SAME cycle, so the first poll delivers the
        // whole window (it was one piece a poll: `polls >= 3`) and the second finds nothing; the window still needed
        // more than one read of the engine
        assert_eq!(polls, 2, "tty {tty}: the first poll caught up");
        assert!(
            rig.fake.log_requests().len() >= 3,
            "tty {tty}: the window needed more than one read ({})",
            rig.fake.log_requests().len()
        );
    }
    assert!(
        !log.text().contains("carry no engine timestamp"),
        "the marker is not an unstamped line"
    );
}

// ---- the real engine ---------------------------------------------------------------------------------------------------------

/// A probe against a REAL engine, not run in CI (`--ignored`; `ECONT6_SOCK` the socket, `ECONT6_IDS` container ids that
/// write numbered lines `line-0`, `line-1`, ... over a few seconds). It polls the way the collector does (the real
/// request, the real answer, the cursor) every 700 ms until the container has stopped writing and prints what it got;
/// every number must come exactly once. Real time on purpose: it is the only way to cross second boundaries on an engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real engine: ECONT6_SOCK and ECONT6_IDS"]
async fn e6_real_engine_probe() {
    let sock = std::env::var("ECONT6_SOCK").expect("ECONT6_SOCK: the engine socket");
    let ids = std::env::var("ECONT6_IDS").expect("ECONT6_IDS: container ids, comma separated");
    let expect: usize = std::env::var("ECONT6_LINES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(40);
    for id in ids.split(',').filter(|i| !i.is_empty()) {
        let inspect = inspect_container_for(&sock, id, InspectUse::StreamWeb)
            .await
            .ok();
        let tty = inspect.as_ref().and_then(tty_of_inspect);
        let mut cursor = cursor::Cursor::starting_at(0);
        let mut got: Vec<String> = Vec::new();
        let mut first_raw = String::new();
        let mut polls = 0;
        let mut quiet = 0;
        while quiet < 3 && polls < 200 {
            polls += 1;
            let started = now_unix_seconds();
            let raw = fetch_logs_since_for(&sock, id, cursor.request_since(), tty)
                .await
                .expect("the poll");
            let text = log_text_for(&raw, tty);
            if first_raw.is_empty() {
                first_raw = text.chars().take(80).collect();
            }
            let window = cursor::read_window(&text, cursor.at);
            let cap = cursor::cursor_cap(clock::now());
            let (next, fell_back) = cursor.after(&window, started, cap);
            assert!(!fell_back, "{id}: the real engine's lines carry no stamp");
            quiet = if window.lines.is_empty() {
                quiet + 1
            } else {
                0
            };
            got.extend(window.lines.iter().map(|l| l.trim_end().to_string()));
            cursor = next;
            tokio::time::sleep(Duration::from_millis(700)).await;
        }
        let mut seen = std::collections::HashMap::new();
        for l in &got {
            *seen.entry(l.clone()).or_insert(0usize) += 1;
        }
        let dups = seen.values().filter(|n| **n > 1).count();
        let missing = (0..expect)
            .filter(|n| !seen.contains_key(&format!("line-{n}")))
            .count();
        println!(
            "PROBE6 {id}: Config.Tty {tty:?}, {polls} polls, {} lines delivered, {dups} duplicated, {missing} of {expect} missing, cursor {:?}, first answer starts {first_raw:?}",
            got.len(),
            cursor.at.map(clock::to_rfc3339)
        );
        assert_eq!(dups, 0, "{id}: a line delivered twice");
        assert_eq!(missing, 0, "{id}: a line lost");
        assert_eq!(got.len(), expect, "{id}");
    }
}
