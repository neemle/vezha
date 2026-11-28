//! What the directory-integrity proxies check of their input before anything is published to the
//! agent (VEZHA-128).
//!
//! The proxies forward four kinds of caller input to the agent: a snapshot stamp (the diff
//! routes), a watch id (every per-watch route), the watched directory and the include / exclude
//! patterns (watch create and update). VEZHA-47 recorded that each was only partly checked: any
//! 16 characters of digits, `T` and `Z` passed as a stamp, the root `/` could be watched, the
//! diff status / fetch / delete routes did not look at the watch id of their path, and a pattern
//! holding a newline reached the agent, which splits the patterns it receives at every newline
//! (`parse_pattern_list` in `agent/src/integrity.rs`) and so read it as two patterns.
//!
//! The helpers here are pure (no state, no I/O) and are called by the handlers in `main.rs`
//! AFTER the role and licence gates and BEFORE the agent command is built, so a refused request
//! publishes nothing and writes no audit row. What each one accepts is the intersection of what
//! the agent can safely handle and what it produces:
//!
//! * a stamp is the literal `baseline` or exactly what `clock::format_snapshot` writes,
//!   `YYYYMMDDTHHMMSSZ`, with a month, day, hour, minute and second that exist;
//! * a watched directory is not the filesystem root, however it is spelled (`/`, `//`, `/./`,
//!   `/a/..`, or the root of a Windows drive, `C:\`, `c:/`); every other directory is passed on
//!   exactly as written;
//! * a pattern holds no control character (NUL, newline, carriage return, tab, DEL, the C1
//!   range), because the agent treats a newline as the end of a pattern and a NUL cannot be part
//!   of a file name.
//!
//! The watch id is checked by `validate_report_id` in `main.rs`, the validator of the other
//! watch routes.

/// Why a snapshot stamp was refused. The handler maps the first to the code the length check
/// always had (`0x000D0044`) and the second to the one of the character check (`0x000D0045`), so
/// the answers of the stamps that were already refused did not change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StampRefusal {
    /// Not `baseline` and not 16 bytes long.
    WrongLength,
    /// 16 bytes, but not `YYYYMMDDTHHMMSSZ` of a date and time that exist.
    NotCanonical,
}

/// Why a pattern was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PatternRefusal {
    /// A NUL (kept apart: it has had its own answer since VEZHA-47).
    Nul,
    /// Any other control character, a newline and a carriage return included.
    ControlCharacter,
}

/// Accepts the literal `baseline` and a stamp in the exact shape the agent writes.
pub(crate) fn snapshot_stamp(ts: &str) -> Result<(), StampRefusal> {
    if ts == "baseline" {
        return Ok(());
    }
    let bytes = ts.as_bytes();
    if bytes.len() != 16 {
        return Err(StampRefusal::WrongLength);
    }
    let shaped = bytes.iter().enumerate().all(|(i, b)| match i {
        8 => *b == b'T',
        15 => *b == b'Z',
        _ => b.is_ascii_digit(),
    });
    if !shaped {
        return Err(StampRefusal::NotCanonical);
    }
    let number = |from: usize, to: usize| -> u32 {
        bytes[from..to]
            .iter()
            .fold(0, |acc, b| acc * 10 + u32::from(b - b'0'))
    };
    let (year, month, day) = (number(0, 4), number(4, 6), number(6, 8));
    let (hour, minute, second) = (number(9, 11), number(11, 13), number(13, 15));
    let exists = (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 59;
    if exists {
        Ok(())
    } else {
        Err(StampRefusal::NotCanonical)
    }
}

/// Days in `month` (1 to 12) of the proleptic Gregorian `year`.
fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// True when `path` is the filesystem root or only another way of writing it: separators and
/// `.` segments that add nothing, and `..` segments that climb back to it (`/a/..`; `..` of the
/// root is the root). The test is lexical: it never looks at the disk, and the path itself is
/// not rewritten.
///
/// The root of a Windows drive (`C:\`, `c:/`, `C:\a\..`) is a root too: the agent also runs on
/// Windows hosts, where such a path is an absolute watch root and both `\` and `/` separate its
/// segments (the handler accepts the form, `validate_watch_path`). On a Unix-form path (`/...`)
/// only `/` separates, as on the hosts that use it. A path that is neither (a relative one,
/// `C:x`, a UNC path) is not a root here; the other checks of the handler decide about it.
pub(crate) fn is_filesystem_root(path: &str) -> bool {
    let bytes = path.as_bytes();
    if path.starts_with('/') {
        return leaves_no_directory(path, |c| c == '/');
    }
    let drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\');
    drive && leaves_no_directory(&path[2..], |c| c == '/' || c == '\\')
}

/// True when the segments of `path` (split where `separator` says) climb back to where they
/// started: nothing but empty and `.` segments, and `..` segments that undo the others.
fn leaves_no_directory(path: &str, separator: impl Fn(char) -> bool) -> bool {
    let mut depth: usize = 0;
    for segment in path.split(separator) {
        match segment {
            "" | "." => {}
            ".." => depth = depth.saturating_sub(1),
            _ => depth += 1,
        }
    }
    depth == 0
}

/// True when `text` holds a control character (NUL, newline, carriage return, tab, DEL, the C1
/// range): what the path and the display name of a watch are checked for.
pub(crate) fn has_control_character(text: &str) -> bool {
    text.chars().any(char::is_control)
}

/// Accepts a pattern that is one pattern: no control character in it.
pub(crate) fn pattern(p: &str) -> Result<(), PatternRefusal> {
    if p.contains('\0') {
        return Err(PatternRefusal::Nul);
    }
    if has_control_character(p) {
        return Err(PatternRefusal::ControlCharacter);
    }
    Ok(())
}
