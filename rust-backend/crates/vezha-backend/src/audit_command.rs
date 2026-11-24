//! The cap on the command text an audit row stores (VEZHA-206).
//!
//! `audit_log.metadata` had no length bound: a pasted 399,000-character line was one row, and a
//! Viewer-sized read of such rows was a 403 KB body. The text of a typed terminal command is now
//! at most [`AUDIT_COMMAND_MAX_CHARS`] characters per row (4096, the canonical line limit of a
//! Linux tty) followed by a visible marker. The terminal parser keeps the VEZHA-156 design: a
//! long line is CUT into consecutive rows (nothing typed is hidden), each row but the last of
//! the line's budget (16 rows) ends with [`CUT_MARKER`]; the last row of the budget ends with
//! `…[truncated N chars]` that names how many characters were NOT stored.
//!
//! One helper for every writer of command text. The only audit row that carries typed text is
//! `TerminalCommand` (the other rows hold ids, a service name capped at 256, a container id
//! capped at 128, a path); it is capped in two places that use this module: the line parser
//! (`TerminalAuditCtx`, which also keeps the pending buffer bounded) and the writer task right
//! before the INSERT, the defence for a caller that queues a line the parser did not cap.
//!
//! The cap is char-boundary safe: it counts Unicode scalar values and cuts only between them
//! (the terminal parser keeps printable ASCII, but the helper does not rely on it). It is
//! idempotent: a text that already is a capped text (`cap(cap(x)) == cap(x)`) is returned as it
//! is, so the second application at the writer cannot cut the marker off again.

use std::borrow::Cow;

/// The most characters of a command that a row stores, before the marker.
pub(crate) const AUDIT_COMMAND_MAX_CHARS: usize = 4096;

/// The marker the terminal parser puts at the end of a row of a LONG line that goes on in the next
/// row (the VEZHA-156 cut-and-continue; its per-row cap is 4096 since VEZHA-206). A text of at most
/// 4096 characters followed by exactly this is a row the parser cut (the parser trims the blanks
/// at the end of the row first, so it can be shorter than 4096): it is stored as it is (the
/// writer's second application of the cap leaves it), like a text of at most 4096 characters
/// that ends with the truncation marker.
pub(crate) const CUT_MARKER: &str = " [cut: line over 4096 bytes, continues in the next row]";

const MARKER_PREFIX: &str = "…[truncated ";
const MARKER_SUFFIX: &str = " chars]";

/// The marker that ends a capped command; `dropped` is the number of characters not stored.
pub(crate) fn truncation_marker(dropped: usize) -> String {
    format!("{MARKER_PREFIX}{dropped}{MARKER_SUFFIX}")
}

/// Whether `tail` is exactly a marker (digits only between the fixed parts, at most 20 of them,
/// the width of a `u64`), so a text that already is a capped text is recognised, and nothing
/// else is.
fn is_marker(tail: &str) -> bool {
    tail == CUT_MARKER
        || tail
            .strip_prefix(MARKER_PREFIX)
            .and_then(|rest| rest.strip_suffix(MARKER_SUFFIX))
            .is_some_and(|digits| {
                (1..=20).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
            })
}

/// Whether `text` is a capped text: at most [`AUDIT_COMMAND_MAX_CHARS`] characters, then exactly
/// one marker. The part before the marker is NOT always the full cap: the terminal parser trims
/// the blanks at the end of a row before it appends the cut marker (`take_buffer`), so a cut row
/// holds 4096 characters or fewer; the same for the last row of a budget. A marker after MORE
/// than the cap (4097 characters and up) is only text and is cut like any other (the tail of such
/// a text is what the cap exists to bound).
fn ends_in_marker_within_cap(text: &str) -> bool {
    let within_cap = |head: &str| head.char_indices().nth(AUDIT_COMMAND_MAX_CHARS).is_none();
    if let Some(head) = text.strip_suffix(CUT_MARKER) {
        return within_cap(head);
    }
    // the last "…[truncated " is the marker's own start if the text ends in a marker at all
    match text.rfind(MARKER_PREFIX) {
        Some(at) => is_marker(&text[at..]) && within_cap(&text[..at]),
        None => false,
    }
}

/// `command` as the audit row stores it: unchanged when it has at most
/// [`AUDIT_COMMAND_MAX_CHARS`] characters (or already is a capped text), else its first
/// [`AUDIT_COMMAND_MAX_CHARS`] characters and the truncation marker.
pub(crate) fn cap_audit_command(command: &str) -> Cow<'_, str> {
    cap_audit_command_counted(command, 0)
}

/// [`cap_audit_command`] for a line whose end was not kept: `kept` is what the caller holds (at
/// most the cap in practice) and `already_dropped` the characters it counted and discarded
/// after it; the marker names the sum.
pub(crate) fn cap_audit_command_counted(kept: &str, already_dropped: usize) -> Cow<'_, str> {
    match kept.char_indices().nth(AUDIT_COMMAND_MAX_CHARS) {
        // at most the cap
        None if already_dropped == 0 => Cow::Borrowed(kept),
        None => Cow::Owned(format!("{kept}{}", truncation_marker(already_dropped))),
        // over the cap: `at` is the byte offset of the first character that is not stored
        Some((at, _)) => {
            if already_dropped == 0 && ends_in_marker_within_cap(kept) {
                return Cow::Borrowed(kept);
            }
            let dropped = kept[at..].chars().count().saturating_add(already_dropped);
            Cow::Owned(format!("{}{}", &kept[..at], truncation_marker(dropped)))
        }
    }
}
