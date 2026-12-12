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
//! * `since` is sent as the whole second of the cursor (the engine cuts by the second; the lines of that second that
//!   were already delivered come back and are dropped here).
//! * The cursor only moves forward on the engine's own stamps: it is the maximum of the stamps seen, never the clock
//!   of the agent, so a container (or an engine VM) whose clock is behind or ahead of the agent's loses nothing by it.
//! * An answer with no new line keeps the cursor (and an answer that is empty keeps it too).
//! * The first poll of a container (no cursor) asks for one window behind its discovery (`CYCLE_SECS`, as before), a
//!   recreated container (a new id) starts again at its discovery: no cursor, `since` = now. Every line of such a
//!   first answer is delivered.
//! * **A restart of the agent loses the cursor** (it is memory, like the rest of the Stream Web state): the first poll
//!   after it replays the last window once. That is the same as before this change, and it is a limit, not a rule.
//! * **A clock step.** The one exception to "forward only": the cursor is never allowed past the agent's clock plus
//!   [`CURSOR_LEAD_SECS`]. A line stamped far in the future (the host clock stepped back after it was written, or a
//!   container wrote a bad time) would otherwise hold the cursor there and every later line, stamped in the real
//!   present, would be dropped until the clock caught up: for ever for a year-2099 stamp. With the cap the stall is at
//!   most [`CURSOR_LEAD_SECS`]. The price is that a line stamped beyond the cap is delivered again by the following
//!   polls until the clock reaches it (bounded by the size of the step, and nothing else is ever repeated).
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
    pub(super) fn request_since(&self) -> i64 {
        self.at.map(clock::unix_secs).unwrap_or(self.since_unix)
    }

    /// The cursor after an answer. `started_unix` is the second the poll began (before its request), `cap` the
    /// latest the cursor may stand at ([`cursor_cap`]). The second value says that the answer had lines and none of
    /// them a stamp, so the cursor fell back to the time of the read.
    pub(super) fn after(&self, window: &Window, started_unix: i64, cap: Timestamp) -> (Self, bool) {
        if let Some(newest) = window.newest {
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
            let read = clock::from_unix(started_unix, 0).unwrap_or_default();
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
            started_unix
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
pub(super) fn read_window(text: &str, cursor: Option<Timestamp>) -> Window {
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
