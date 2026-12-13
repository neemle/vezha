//! The name of an alert group in a notice, and the bound on a new one (AUDIT-3, QA finding F5 of AUDIT-2).
//!
//! `alert_rule_groups.name` is `TEXT NOT NULL`; before this bound nothing but axum's 2 MiB request-body limit capped it, and the name is part of
//! the SUBJECT and the BODY of every notice of the group (the alert mail, the Telegram message, the webhook text). A Manager could name a group
//! with a million line feeds and make every alert mail of it two megabytes long: on lettre 0.11.24 that body cost 27.8 s of one core in
//! `build_message` (RUSTSEC-2026-0666), on 0.11.26 it still is a 2 MiB mail. Two bounds, for two different things:
//!
//! * the API refuses a NEW or RENAMED name of more than [`GROUP_NAME_MAX_CHARS`] characters, or one Postgres cannot store (a NUL;
//!   [`group_name_unstorable`], AUDIT-4) (400, `0x00050028`, after the role gate and the 404): the data stays small;
//! * a notice SHOWS at most [`GROUP_NAME_DISPLAY_CHARS`] characters of a name ([`display_group_name`], an ellipsis for the cut): a name stored
//!   before the bound, or written by a path that never went through the API, stays usable and cannot make a notice large. The display bound is
//!   higher than the API bound so that no name the API accepts is ever cut.

use std::borrow::Cow;

/// The longest group name, in characters (Unicode scalar values, the count a person sees), the API accepts when a group is created or renamed.
pub(crate) const GROUP_NAME_MAX_CHARS: usize = 200;

/// The most characters of a group name a notice shows, the ellipsis included.
pub(crate) const GROUP_NAME_DISPLAY_CHARS: usize = 256;

/// `true` when `name` is longer than the API accepts for a new or renamed group.
pub(crate) fn group_name_too_long(name: &str) -> bool {
    // `nth` stops after `GROUP_NAME_MAX_CHARS + 1` characters: a 2 MiB name is not counted to its end
    name.chars().nth(GROUP_NAME_MAX_CHARS).is_some()
}

/// `true` when Postgres cannot store `name` in a `TEXT` column: a NUL (`"a\u0000b"` is valid JSON). AUDIT-4 (QA finding N1 of AUDIT-3): the name
/// is judged in Rust, AFTER the role gate and the existence check, never as a comparison inside a statement that runs before them; the answer is
/// the 400 of the bound (`0x00050028`), with a text of its own.
pub(crate) fn group_name_unstorable(name: &str) -> bool {
    name.contains('\0')
}

/// `name` as a notice shows it: unchanged up to [`GROUP_NAME_DISPLAY_CHARS`] characters, otherwise its first
/// `GROUP_NAME_DISPLAY_CHARS - 1` characters and `…` (U+2026), so the result is at most [`GROUP_NAME_DISPLAY_CHARS`] characters. The cut is on a
/// character boundary, never inside a character.
pub(crate) fn display_group_name(name: &str) -> Cow<'_, str> {
    let mut chars = name.char_indices();
    // `cut`: where the character number `DISPLAY` (1-based) starts, so `name[..cut]` is the first `DISPLAY - 1` characters
    let Some((cut, _)) = chars.nth(GROUP_NAME_DISPLAY_CHARS - 1) else {
        return Cow::Borrowed(name);
    };
    if chars.next().is_none() {
        // exactly `GROUP_NAME_DISPLAY_CHARS` characters: it fits whole
        return Cow::Borrowed(name);
    }
    let mut shown = String::with_capacity(cut + '\u{2026}'.len_utf8());
    shown.push_str(&name[..cut]);
    shown.push('\u{2026}');
    Cow::Owned(shown)
}

/// The subject and the text of the notice of a NEW group incident: every condition of the group is met. The one place that writes them, so
/// that the name is shown through [`display_group_name`] in both (the subject is cut to 989 octets by the mail facade, the text is not cut at
/// all). Returns `(subject, text)`.
pub(crate) fn group_met_notice(
    server_display: &str,
    group_name: &str,
    severity: &str,
) -> (String, String) {
    let name = display_group_name(group_name);
    (
        format!("Alert Group: {name}"),
        format!("Server {server_display}: all conditions in '{name}' met ({severity})"),
    )
}

/// The subject and the text of the notice of a group incident that notifies AGAIN (the cooldown passed, or its severity was raised): the
/// STORED severity and the label of the repeat. Returns `(subject, text)`.
pub(crate) fn group_still_met_notice(
    server_display: &str,
    group_name: &str,
    stored: impl std::fmt::Display,
    label: impl std::fmt::Display,
) -> (String, String) {
    let name = display_group_name(group_name);
    (
        format!("Alert Group: {name} ({label})"),
        format!(
            "Server {server_display}: all conditions in '{name}' still met ({stored}), {label}"
        ),
    )
}
