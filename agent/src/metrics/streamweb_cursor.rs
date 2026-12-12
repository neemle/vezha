//! The cursor of the Stream Web log poll (VEZHA-208 E-CONT-6).
//!
//! # The problem
//!
//! The engine's `since` is inclusive and cuts by the SECOND, and the poll used to move its cursor to the time of the
//! READ. A line written in the second of that read was in the answer of this poll and in the answer of the next one,
//! so it was counted twice (a duplicate log line is a duplicate count in every log-derived metric).
//!
//! # The rule
//!
//! The poll asks the engine for `timestamps=true`, so every line of the answer starts with the time the engine
//! stamped it with (`2006-01-02T15:04:05.999999999Z `, nanoseconds, UTC). The cursor is the **newest stamp the poll
//! has seen** for the container, and a line is delivered to the collector only when its stamp is **after** the cursor
//! (`>`, never `>=`). The stamp is cut off before the line goes on: the collector sees the text it always saw.
//!
//! * `since` is sent as the cursor's own stamp, `secs.nanos` (E-CONT-7, F-QA6-0): the real engine reads it exactly and
//!   inclusively (measured on Docker 29.10.1), so the cursor line itself comes back and is dropped here, and nothing the
//!   poll has seen before it is read again. (E-CONT-6 sent the whole second of the cursor: a second with more than the
//!   8 MiB read cap of log was re-read from its start every poll and stalled the container for good.) Without a cursor
//!   it is the starting second, whole.
//! * The cursor only moves forward on the engine's own stamps: it is the maximum of the stamps seen, never the clock
//!   of the agent, so a container (or an engine VM) whose clock is behind or ahead of the agent's loses nothing by it.
//! * An answer with no new line keeps the cursor (and an answer that is empty keeps it too).
//! * The first poll of a container (no cursor) asks for one window behind its discovery (`CYCLE_SECS`, as before), a
//!   recreated container (a new id) starts again with no cursor, at its creation (the `Created` of the list) and one window
//!   behind its discovery at the most (VEZHA-208 E-CONT-10, F-QA9-2: it used to start at its discovery, `since` = now, and lost
//!   what it wrote before the reconcile that found it). Every line of such a
//!   first answer is delivered. "Behind its discovery" and "now" are the ENGINE's clock, the `Date` of the list the reconcile
//!   read (carried forward by the time since; the agent's clock only when the list had no usable `Date`): the engine compares
//!   `since` with its own clock, and an engine more than a window behind the agent's, asked from the agent's `now - 60`, was
//!   asked for lines from its own future, answered none and lost what the container wrote before the first read (E-CONT-9,
//!   F-QA8-2: 541, 524 and 522 of 600 lines counted at -3600, -300 and -60 s).
//! * **A restart of the agent loses the cursor** (it is memory, like the rest of the Stream Web state): the first poll
//!   after it replays the last window once. That is the same as before this change, and it is a limit, not a rule.
//! * **The clock is the engine's** (E-CONT-7, F-QA6-1 / -2): every answer of the engine carries a `Date` header (its own
//!   clock, whole seconds). The cap below and the starting second after an empty first answer are taken from it, so a
//!   VM or a remote engine whose clock is ahead of the agent's or behind it by any amount costs nothing (E-CONT-6 took
//!   the agent's clock: an engine 30 s ahead repeated 43% of the lines, 60 s ahead 93%; an engine behind lost the lines
//!   of its first seconds after an empty first poll). The header is read in any of the three HTTP date forms
//!   (IMF-fixdate, RFC 850, asctime; E-CONT-8), and an answer without one takes the clock of an earlier answer of the
//!   same cycle (the list of the reconcile, an earlier log read), carried forward by the time since. Only when NO answer
//!   of the cycle had a usable header does the agent's clock stand in for it, with the old rules and their old price (an
//!   engine far ahead repeats lines).
//! * **A clock step.** The one exception to "forward only": the cursor is never allowed past the engine's clock plus
//!   [`CURSOR_LEAD_SECS`] (the agent's, without a `Date`). A line stamped far in the future (the host clock stepped back
//!   after it was written, or a container wrote a bad time) would otherwise hold the cursor there and every later
//!   line, stamped in the real present, would be dropped until the clock caught up: for ever for a year-2099 stamp.
//!   With the engine's clock such a line does not move the cursor at all (the cursor goes to the newest stamp that is
//!   not past the cap): every other line is read once and none is lost, and the far-future line itself is delivered
//!   again by each following poll until the clock reaches it, counted (`Window::past_cap`) and warned about. Without a
//!   `Date` the cursor is held AT the cap, as in E-CONT-6: a line stamped beyond it is delivered again by the following
//!   polls, and the lines written in the lead after a poll have stamps below the cursor and are dropped (F-QA6-7,
//!   measured by the QA; accepted for the fallback).
//! * A line the engine delivers **without a stamp** (a quirk, or an engine that ignores `timestamps`) cannot be
//!   placed: it takes the stamp of the stamped line before it (so it is dropped or kept with it), and when it is the
//!   first line there is nothing to take, so it is delivered. When an answer has lines and NONE has a stamp, the
//!   cursor falls back to the time of the read (the behaviour before this change: a duplicate in the boundary second
//!   is possible again) and the agent says so once per container at WARN.
//! * The marker of an answer cut at the 8 MiB cap is the agent's own line, not the engine's: it is passed on as it
//!   is, and it is not a line "without a stamp".
//! * A last line that the answer ends in the middle of (no line break after it) is **held back**: it is not delivered
//!   and the cursor stays before it, so the next poll reads it whole. (The engine ends every line with a break; a
//!   missing one is an answer cut in the middle of a line.)
//! * A line over 16 KiB is stamped once per 16 KiB piece by the engine; the repeats inside the line are cut out
//!   too (`without_chunk_stamps`), so the collector sees the line as it always did.
//! * Lines that share one stamp are all delivered in the poll that sees them; lines that share the stamp of the
//!   cursor but arrive in a LATER poll are dropped (`>`): the stamps have nanoseconds, and a tie that crosses a poll
//!   is the price of an exact rule. The same holds for the tail of an answer cut at the cap: the next poll goes on
//!   after the last line that was kept.

use crate::clock::{self, Timestamp};
use crate::process::docker::LOG_CUT_MARKER_PREFIX;

/// How far past the clock of the agent the cursor may stand (seconds): the room for a clock of the engine (a VM) that
/// runs a little ahead; past it the cursor is held at the clock plus this, see the module docs.
pub(super) const CURSOR_LEAD_SECS: i64 = 5;

/// Where the poll of one container has read to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cursor {
    /// The newest engine stamp the poll has seen; `None` until a stamped line has been seen.
    pub(super) at: Option<Timestamp>,
    /// The second to ask `since` for while there is no cursor.
    pub(super) since_unix: i64,
}

/// One answer of the engine cut into what the collector reads.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Window {
    /// The lines for the collector: new ones only, the stamp cut off, in log order.
    pub(super) lines: Vec<String>,
    /// The newest stamp among the NEW lines.
    pub(super) newest: Option<Timestamp>,
    /// Lines of the answer that carried a stamp (new or already seen).
    pub(super) stamped: usize,
    /// Lines of the answer without a stamp (the marker of a cut is none of them).
    pub(super) unstamped: usize,
    /// A last line with no line break after it was left for the next poll.
    pub(super) held_back: bool,
    /// New lines whose stamp is past the cap (E-CONT-7, F-QA6-7; only counted when the caller gives a cap): the cursor
    /// stays below them, so the engine returns each of them again in the next poll and it is delivered again: the price
    /// of the cap (a stamp far ahead of the engine's own clock: a clock stepped back, a bad stamp).
    pub(super) past_cap: usize,
    /// The newest stamp among the NEW lines that are not past the cap given to [`read_window_capped`] (all of them when
    /// there is no cap): where the cursor goes when the answer carries the engine's clock ([`Cursor::after_answer`]).
    pub(super) newest_under_cap: Option<Timestamp>,
}

impl Cursor {
    /// A container that was just discovered: nothing is seen, the first request asks from `since_unix`.
    pub(super) fn starting_at(since_unix: i64) -> Self {
        Self {
            at: None,
            since_unix,
        }
    }

    /// The `since` of the next request, whole seconds: the second of the cursor, else the starting second.
    ///
    /// Since E-CONT-7 the poll asks with [`Self::request_since_exact`]; this whole-second form is what the model
    /// engines of the pure tests (which cut by the second) read.
    pub(super) fn request_since(&self) -> i64 {
        self.at.map(clock::unix_secs).unwrap_or(self.since_unix)
    }

    /// The `since` of the next request, exact (E-CONT-7, F-QA6-0): the cursor's OWN stamp, seconds and nanoseconds,
    /// else the starting second. The engine reads `since` as `secs.nanos`, exactly and inclusively, so the answer
    /// starts at the cursor line (which the `>` rule drops) and nothing the poll has seen before it is read again.
    /// With the whole second of the cursor, a second that holds more than the read cap (8 MiB) of log was re-read from
    /// its start every poll, the cut fell inside lines that were all seen, and the poll of that container stood still
    /// for good (measured on a real engine: 300 015 lines in a burst, 72 880 delivered, the 15 written after it never).
    pub(super) fn request_since_exact(&self) -> (i64, u32) {
        match self.at {
            Some(at) => (clock::unix_secs(at), clock::subsec_nanos(at)),
            None => (self.since_unix, 0),
        }
    }

    /// Moves the cursor ONE NANOSECOND past its stamp (VEZHA-208 E-CONT-8, F-QA7-1) and says whether there was a stamp to
    /// move. The poll does this when an answer cut at the read cap made no progress: the read starts AT the cursor
    /// (inclusive), so a line that the cap cuts, or a cursor line followed by one, came back from its start, cut at the same
    /// place, with nothing behind it, for ever. The engine reads `since` exactly, so the next read starts after the stamp.
    pub(super) fn step_past_stamp(&mut self) -> bool {
        let Some(at) = self.at else {
            return false;
        };
        let (secs, nanos) = (clock::unix_secs(at), clock::subsec_nanos(at));
        let stepped = if nanos < 999_999_999 {
            clock::from_unix(secs, nanos + 1)
        } else {
            clock::from_unix(secs + 1, 0)
        };
        match stepped {
            Some(next) => {
                self.at = Some(next);
                true
            }
            None => false,
        }
    }

    /// The cursor after an answer. `started_unix` is the second the poll began (before its request), `cap` the
    /// latest the cursor may stand at ([`cursor_cap`]). The second value says that the answer had lines and none of
    /// them a stamp, so the cursor fell back to the time of the read.
    #[cfg(test)]
    pub(super) fn after(&self, window: &Window, started_unix: i64, cap: Timestamp) -> (Self, bool) {
        self.after_answer(window, started_unix, cap, None)
    }

    /// [`Self::after`] with the clock of the ENGINE (E-CONT-7): `engine_secs` is the `Date` of the answer. It is the
    /// "time of the read" of the two rules that use one (the fallback of an answer with no stamp at all, and the
    /// starting second after an empty answer), because the engine compares `since` with ITS clock: with the agent's
    /// second, an engine that runs behind never returned the lines of its first seconds (F-QA6-2). `None` (the header
    /// is missing) is the agent's second, as before.
    pub(super) fn after_answer(
        &self,
        window: &Window,
        started_unix: i64,
        cap: Timestamp,
        engine_secs: Option<i64>,
    ) -> (Self, bool) {
        let read_secs = engine_secs.unwrap_or(started_unix);
        // With the engine's own clock (E-CONT-7) the cap says which stamps are NOT its own doing (a clock stepped back, a
        // bad stamp), so those lines do not move the cursor at all: it goes to the newest stamp that is not past the cap
        // and the far-future line stays after it, delivered again by each poll (counted: `Window::past_cap`), while
        // every other line is read once and none is lost. Holding the cursor AT the cap, as the agent's clock alone must
        // (`None`: the clock of the engine is not known), put it above the real time and dropped the lines written in the
        // lead after each poll (F-QA6-7).
        let newest = if engine_secs.is_some() {
            window.newest_under_cap
        } else {
            window.newest
        };
        if let Some(newest) = newest {
            let at = self.at.map_or(newest, |c| c.max(newest)).min(cap);
            return (
                Self {
                    at: Some(at),
                    ..*self
                },
                false,
            );
        }
        if window.stamped == 0 && window.unstamped > 0 {
            // nothing in the answer says when it was written: the time of the read is all there is (the old rule)
            let read = clock::from_unix(read_secs, 0).unwrap_or_default();
            let at = self.at.map_or(read, |c| c.max(read)).min(cap);
            return (
                Self {
                    at: Some(at),
                    ..*self
                },
                true,
            );
        }
        // no new line: the cursor stays (under the cap); with no cursor yet and nothing left over, the next request
        // may start where this one did, because nothing was seen after it
        let at = self.at.map(|c| c.min(cap));
        let since_unix = if at.is_none() && !window.held_back {
            read_secs
        } else {
            self.since_unix
        };
        (Self { at, since_unix }, false)
    }
}

/// The latest instant a cursor may stand at when the agent's clock reads `now`.
pub(super) fn cursor_cap(now: Timestamp) -> Timestamp {
    clock::from_unix(clock::unix_secs(now) + CURSOR_LEAD_SECS, 0).unwrap_or(now)
}

/// The cap of the cursor when the engine answered at `engine_secs` (the `Date` of its answer): that second plus
/// [`CURSOR_LEAD_SECS`], so an engine whose clock is ahead of the agent's, or behind it, by any amount is measured by
/// ITS OWN clock and a steady skew costs nothing (E-CONT-7, F-QA6-1). With no `Date` (`None`) the agent's clock is all
/// there is: [`cursor_cap`].
pub(super) fn cap_for(engine_secs: Option<i64>, agent_now: Timestamp) -> Timestamp {
    engine_secs
        .and_then(|secs| clock::from_unix(secs.saturating_add(CURSOR_LEAD_SECS), 0))
        .unwrap_or_else(|| cursor_cap(agent_now))
}

/// The engine's stamp at the front of a line and the rest of the line (`ts text`: one space after the stamp; a blank
/// line is `ts ` and its rest is empty). `None` when the line does not start with an RFC 3339 time.
pub(super) fn split_stamp(line: &str) -> Option<(Timestamp, &str)> {
    let (token, rest) = line.split_once(' ').unwrap_or((line, ""));
    // the shortest stamp is `2006-01-02T15:04:05Z`: 20 bytes with a `T` at 10; the checks keep the parser off a CLF line
    if token.len() < 20 || token.as_bytes()[10] != b'T' {
        return None;
    }
    Some((clock::parse_rfc3339(token)?, rest))
}

/// How many bytes of a line the engine writes as one piece (its log buffer, 16 KiB). A longer line is stored in
/// pieces, and with `timestamps=true` EVERY piece is stamped, with the stamp of the line: measured on Docker 29.10.1, a
/// line of 40 000 bytes comes back as `stamp`, 16 384 bytes, `stamp`, 16 384 bytes, `stamp`, the rest. Those inner
/// stamps are not part of the line.
const ENGINE_PIECE_BYTES: usize = 16 * 1024;

/// `rest` (the text of a line after its stamp `token`) with the repeats of the stamp that the engine puts between the
/// pieces of a line over [`ENGINE_PIECE_BYTES`] taken out: only a copy of the line's own stamp exactly where a piece
/// ends is one, so a line that happens to hold a time in its text keeps it. A character that a piece boundary split
/// cannot be told from the replacement the text was made with, so for such a line the stamp stays (the text is
/// garbled by a stamp, as it would be by the split, and the line is not an access-log line).
fn without_chunk_stamps<'a>(rest: &'a str, token: &str) -> std::borrow::Cow<'a, str> {
    if rest.len() <= ENGINE_PIECE_BYTES {
        return std::borrow::Cow::Borrowed(rest);
    }
    // what the engine puts in front of a piece: the stamp and one space
    let unit = format!("{token} ");
    let (bytes, stamp) = (rest.as_bytes(), unit.as_bytes());
    let mut at = ENGINE_PIECE_BYTES;
    let mut out: Option<Vec<u8>> = None;
    let mut copied = 0;
    while at + stamp.len() <= bytes.len() && &bytes[at..at + stamp.len()] == stamp {
        let out = out.get_or_insert_with(|| Vec::with_capacity(bytes.len()));
        out.extend_from_slice(&bytes[copied..at]);
        copied = at + stamp.len();
        at = copied + ENGINE_PIECE_BYTES;
    }
    match out {
        None => std::borrow::Cow::Borrowed(rest),
        Some(mut out) => {
            out.extend_from_slice(&bytes[copied..]);
            std::borrow::Cow::Owned(
                String::from_utf8(out)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
            )
        }
    }
}

/// Cut the text of an answer (the frames already taken out) into the lines the collector gets, against `cursor`.
#[cfg(test)]
pub(super) fn read_window(text: &str, cursor: Option<Timestamp>) -> Window {
    read_window_capped(text, cursor, None)
}

/// [`read_window`] that also counts the new lines stamped past `cap` ([`Window::past_cap`]), the lines the cap holds the
/// cursor below: the poll delivers each of them again until the engine's clock reaches it.
pub(super) fn read_window_capped(
    text: &str,
    cursor: Option<Timestamp>,
    cap: Option<Timestamp>,
) -> Window {
    // the engine ends every line with a break: what follows the last one is a line cut in the middle
    let (whole, tail) = text.rsplit_once('\n').unwrap_or(("", text));
    let mut window = Window {
        held_back: !tail.is_empty(),
        ..Window::default()
    };
    // the stamp of the stamped line before; None while there is none (or the cursor itself decides: kept)
    let mut previous: Option<Timestamp> = None;
    for line in whole.split('\n') {
        if line.is_empty() {
            continue;
        }
        match split_stamp(line) {
            Some((at, rest)) => {
                window.stamped += 1;
                previous = Some(at);
                if cursor.is_some_and(|c| at <= c) {
                    continue; // seen by an earlier poll
                }
                if cap.is_some_and(|cap| at > cap) {
                    window.past_cap += 1;
                } else {
                    window.newest_under_cap =
                        Some(window.newest_under_cap.map_or(at, |n| n.max(at)));
                }
                window.newest = Some(window.newest.map_or(at, |n| n.max(at)));
                if !rest.is_empty() {
                    let token = &line[..line.len() - rest.len() - 1];
                    window
                        .lines
                        .push(without_chunk_stamps(rest, token).into_owned());
                }
            }
            None if line.starts_with(LOG_CUT_MARKER_PREFIX) => window.lines.push(line.to_string()),
            None => {
                window.unstamped += 1;
                // it belongs with the stamped line before it; with none before it there is nothing to place it by
                if previous.is_none_or(|p| cursor.is_none_or(|c| p > c)) {
                    window.lines.push(line.to_string());
                }
            }
        }
    }
    window
}

#[cfg(test)]
#[path = "streamweb_cursor_tests.rs"]
mod tests;

/// QA of the cursor (VEZHA-208 E-CONT-6, run8-agent-econt6-qa): the layout of the real engine, a model of it, the clock.
#[cfg(test)]
#[path = "streamweb_cursor_qa_tests.rs"]
mod qa_tests;

/// E-CONT-7 (the exact `since`, the clock of the engine, the count of what the cap costs), pure.
#[cfg(test)]
#[path = "streamweb_cursor_econt7_tests.rs"]
mod econt7_tests;
