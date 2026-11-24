//! The cap on the command text an audit row stores (VEZHA-206).
//!
//! `audit_log.metadata` had no length bound: a pasted 399,000-character line was one row, and a
//! Viewer-sized read of such rows was a 403 KB body. The text of a typed terminal command is now
//! at most [`AUDIT_COMMAND_MAX_CHARS`] characters (4096, the canonical line limit of a Linux
//! tty: a longer line is not one command the shell reads) followed by a visible marker
//! `…[truncated N chars]` that names how many characters were NOT stored.
//!
//! One helper for every writer of command text. The only audit row that carries typed text is
//! `TerminalCommand` (the other rows hold ids, a service name capped at 256, a container id
//! capped at 128, a path); it is capped in two places that use this module: the line parser
//! (`TerminalAuditCtx::take_line`, which also keeps the pending buffer bounded) and the writer
//! task right before the INSERT.
//!
//! The cap is char-boundary safe: it counts Unicode scalar values and cuts only between them
//! (the terminal parser keeps printable ASCII, but the helper does not rely on it). It is
//! idempotent: a text that already is a capped text (`cap(cap(x)) == cap(x)`) is returned as it
//! is, so the second application at the writer cannot cut the marker off again.

use std::borrow::Cow;

/// The most characters of a command that a row stores, before the marker.
pub(crate) const AUDIT_COMMAND_MAX_CHARS: usize = 4096;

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
    tail.strip_prefix(MARKER_PREFIX)
        .and_then(|rest| rest.strip_suffix(MARKER_SUFFIX))
        .is_some_and(|digits| {
            (1..=20).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
        })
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
            if already_dropped == 0 && is_marker(&kept[at..]) {
                return Cow::Borrowed(kept);
            }
            let dropped = kept[at..].chars().count().saturating_add(already_dropped);
            Cow::Owned(format!("{}{}", &kept[..at], truncation_marker(dropped)))
        }
    }
}
