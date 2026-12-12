//! The text scan of the agent's source that backs up the clippy thread guard (VEZHA-26 E-VIEW-7).
//!
//! The PRIMARY guard is clippy's `disallowed-methods` (`agent/clippy.toml`, `deny` in Cargo.toml): it
//! resolves the path of a call. This scan is the BACKSTOP for what clippy does not see from one run:
//! code under another `cfg` than the one clippy was run for (macOS-only code, say). E-VIEW-6's version
//! was a line-by-line substring search and the QA walked around it with a renamed import, a `use`
//! list, a scope that is not called `scope`, a line break and a test module closed by `} // comment`
//! (F1). This one works on the whole text with comments and string literals blanked, a `#[cfg(test)]`
//! item cut out at its matching brace, and it reads `use` statements as a whole. It is still a text
//! scan (a macro that writes a call is not seen); clippy is what sees through a macro and a rename.
//!
//! The scan FAILS CLOSED where it cannot tell: a `#[cfg(test)]` on something it does not know how to
//! end panics instead of hiding the code behind it.
//!
//! E-VIEW-8 (the E-VIEW-7 QA, E7-QA-3 and E7-QA-4), the direction is always "when in doubt, scan the code":
//! `use std::thread::*;` is read as a spawner import; `#[cfg(any(test, X))]` is code (it is compiled when X
//! holds), only a predicate that holds ONLY in tests (`test`, `all(test, ..)`, an `any(..)` of such) hides an
//! item; an inner `#![cfg(test)]` hides the whole file only when it is one of the file's own inner attributes
//! (at its head), not when it belongs to a nested module further down; and the names of the raw OS thread
//! starters (`pthread_create`, `CreateThread`, `_beginthread`, `_beginthreadex`) are flagged wherever they
//! appear in code.

use regex::Regex;
use std::sync::OnceLock;

/// `text` with comments, string and char literals blanked (spaces; newlines and the quotes stay), so
/// that what is left is code, at the same line numbers.
pub(super) fn mask(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let blank = |ch: char| if ch == '\n' { '\n' } else { ' ' };
    let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        if ch == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if ch == '/' && next == Some('*') {
            let mut depth = 0;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(blank(c[i]));
                    i += 1;
                }
            }
        } else if (ch == 'r' || (ch == 'b' && next == Some('r')))
            && (i == 0 || !ident(c[i - 1]))
            && raw_string_start(&c, i).is_some()
        {
            // r"..", r#".."#, br#".."#
            let (hashes, open_end) = raw_string_start(&c, i).unwrap();
            while i < open_end {
                out.push(blank(c[i]));
                i += 1;
            }
            while i < c.len() {
                if c[i] == '"' && (0..hashes).all(|k| c.get(i + 1 + k) == Some(&'#')) {
                    out.push('"');
                    i += 1;
                    for _ in 0..hashes {
                        out.push('#');
                        i += 1;
                    }
                    break;
                }
                out.push(blank(c[i]));
                i += 1;
            }
        } else if ch == '"' {
            out.push('"');
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' && i + 1 < c.len() {
                    out.push(' ');
                    i += 1;
                }
                out.push(blank(c[i]));
                i += 1;
            }
            if i < c.len() {
                out.push('"');
                i += 1;
            }
        } else if ch == '\'' {
            // a char literal ('x', '\n', '\u{..}') or a lifetime ('a)
            let literal_end = if next == Some('\\') {
                (i + 2..c.len().min(i + 12)).find(|&k| c[k] == '\'')
            } else if c.get(i + 2) == Some(&'\'') && next != Some('\'') {
                Some(i + 2)
            } else {
                None
            };
            match literal_end {
                Some(end) => {
                    out.push('\'');
                    for _ in i + 1..end {
                        out.push(' ');
                    }
                    out.push('\'');
                    i = end + 1;
                }
                None => {
                    out.push('\'');
                    i += 1;
                }
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

/// At `i` (an `r` or the `b` of `br`): the number of `#` of a raw string and the index after its
/// opening quote, if one starts here.
fn raw_string_start(c: &[char], i: usize) -> Option<(usize, usize)> {
    let mut k = i;
    if c[k] == 'b' {
        k += 1;
    }
    if c.get(k) != Some(&'r') {
        return None;
    }
    k += 1;
    let mut hashes = 0;
    while c.get(k) == Some(&'#') {
        hashes += 1;
        k += 1;
    }
    (c.get(k) == Some(&'"')).then_some((hashes, k + 1))
}

/// Whether the predicate of a `cfg` (the text inside `cfg( .. )`) holds ONLY in a test build: `test`, an
/// `all(..)` with such a conjunct, an `any(..)` of which EVERY alternative is such. Anything else can hold
/// outside the tests and is code for the scan: a `not(..)`, a feature, a platform, and `any(test, X)` (E-VIEW-8,
/// E7-QA-3: compiled whenever X holds, tests or not). When in doubt: code.
pub(super) fn test_only(predicate: &str) -> bool {
    let p = predicate.trim();
    if p == "test" {
        return true;
    }
    let Some((head, rest)) = p.split_once('(') else {
        return false;
    };
    let Some(args) = rest.trim_end().strip_suffix(')') else {
        return false;
    };
    // the arguments, split at the commas outside any parenthesis
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0i32, 0usize);
    for (i, ch) in args.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&args[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&args[start..]);
    let parts: Vec<&str> = parts.into_iter().filter(|p| !p.trim().is_empty()).collect();
    match head.trim() {
        "all" => parts.iter().any(|p| test_only(p)),
        "any" => !parts.is_empty() && parts.iter().all(|p| test_only(p)),
        _ => false,
    }
}

/// Whether the file is test code as a whole: an inner `#![cfg(..)]` of the FILE (the inner attributes at its
/// head, before the first item) holds only in tests. An inner attribute further down belongs to a nested
/// module and says nothing about the rest of the file (E-VIEW-8, E7-QA-3: it used to blank all of it). The
/// nested module itself is then scanned: when in doubt, code.
pub(super) fn file_is_test_only(masked: &str) -> bool {
    static INNER_CFG: OnceLock<Regex> = OnceLock::new();
    let inner_cfg = INNER_CFG.get_or_init(|| Regex::new(r"(?s)^\s*cfg\s*\((.*)\)\s*$").unwrap());
    let b = masked.as_bytes();
    let mut k = 0;
    loop {
        while k < b.len() && b[k].is_ascii_whitespace() {
            k += 1;
        }
        if !masked[k..].starts_with("#![") {
            return false;
        }
        let close = matching(b, k + 2, b'[', b']');
        if let Some(m) = inner_cfg.captures(&masked[k + 3..close]) {
            if test_only(&m[1]) {
                return true;
            }
        }
        k = close + 1;
    }
}

/// `masked` (see [`mask`]) with every item under a `cfg` that holds only in tests blanked out, up to
/// its matching brace (or its `;`). Panics on an attribute target it cannot end (see the module doc).
pub(super) fn without_test_items(masked: &str) -> String {
    static CFG: OnceLock<Regex> = OnceLock::new();
    let cfg = CFG.get_or_init(|| Regex::new(r"#\s*\[\s*cfg\s*\(([^\]]*)\)\s*\]").unwrap());

    if file_is_test_only(masked) {
        return masked
            .chars()
            .map(|ch| if ch == '\n' { '\n' } else { ' ' })
            .collect();
    }
    let b = masked.as_bytes();
    let mut blanked = masked.as_bytes().to_vec();
    let mut from = 0;
    while let Some(m) = cfg.captures_at(masked, from) {
        let whole = m.get(0).unwrap();
        let inner = m.get(1).unwrap().as_str();
        from = whole.end();
        if !test_only(inner) {
            continue;
        }
        // the item: after further attributes, up to the matching `}` or the first `;`
        let mut k = whole.end();
        loop {
            while k < b.len() && b[k].is_ascii_whitespace() {
                k += 1;
            }
            if b.get(k) == Some(&b'#') && b.get(k + 1) == Some(&b'[') {
                k = matching(b, k + 1, b'[', b']') + 1;
            } else {
                break;
            }
        }
        let end = item_end(masked, k, whole.start());
        for byte in &mut blanked[whole.start()..end] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        from = end;
    }
    String::from_utf8(blanked).expect("blanking ASCII bytes keeps UTF-8")
}

/// The item keywords that can follow `pub`: `pub fn`, `pub mod` ... (a `pub` field is not one).
const ITEM_KEYWORDS: &[&str] = &[
    "mod",
    "fn",
    "use",
    "impl",
    "const",
    "static",
    "struct",
    "enum",
    "trait",
    "type",
    "extern",
    "unsafe",
    "async",
    "macro_rules",
];

/// Where the thing that a `#[cfg(test)]` applies to ends, as a byte index: `k` is its first byte in
/// `masked` and `attr_at` where the attribute starts (for the message). Knows an item (up to its
/// `;` or its matching `}`), a statement (up to its `;`, or its block and the `else` branches of it), a
/// struct field or an enum variant (up to its comma, or its block and the comma after it) and a match
/// arm (up to its comma, or its block). Panics on anything else: a hidden production item would be a
/// silent hole.
fn item_end(masked: &str, k: usize, attr_at: usize) -> usize {
    let b = masked.as_bytes();
    let head = &masked[k..];
    let first_word = |s: &str| -> String {
        s.trim_start()
            .chars()
            .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
            .collect()
    };
    let word = first_word(head);
    let is_item = if word == "pub" {
        // `pub(crate) fn`, `pub fn` are items; `pub field: T,` is not
        let after = head
            .trim_start()
            .strip_prefix("pub")
            .unwrap_or("")
            .trim_start();
        let after = match after.strip_prefix('(') {
            Some(rest) => rest.split_once(')').map_or("", |(_, tail)| tail),
            None => after,
        };
        ITEM_KEYWORDS.contains(&first_word(after).as_str())
    } else {
        ITEM_KEYWORDS.contains(&word.as_str())
    };
    let unknown = |why: &str| -> usize { unknown_item_end(&word, why, attr_at) };
    // the end of the block that opens at `open`, with the `else` branches of a statement and the comma
    // after the block of a variant or an arm
    let after_block = |open: usize| -> usize {
        let mut e = matching(b, open, b'{', b'}') + 1;
        loop {
            let mut n = e;
            while n < b.len() && b[n].is_ascii_whitespace() {
                n += 1;
            }
            if is_item {
                return e;
            }
            if masked[n..].starts_with("else") {
                match masked[n..].find('{') {
                    Some(o) => e = matching(b, n + o, b'{', b'}') + 1,
                    None => return unknown("an `else` without a block"),
                }
            } else if b.get(n) == Some(&b',') {
                return n + 1;
            } else {
                return e;
            }
        }
    };
    let mut paren = 0i32;
    let mut j = k;
    while j < b.len() {
        match b[j] {
            b'(' | b'[' => paren += 1,
            b')' | b']' => paren -= 1,
            b';' if paren == 0 => return j + 1,
            b'{' if paren == 0 => {
                let e = after_block(j);
                let mut n = e;
                while n < b.len() && b[n].is_ascii_whitespace() {
                    n += 1;
                }
                if !is_item && masked[n..].starts_with("=>") {
                    // the braces were the pattern of a match arm (`E::C { .. } => ..`)
                    j = n;
                    continue;
                }
                return e;
            }
            b',' if paren == 0 && !is_item => return j + 1,
            b'=' if paren == 0 && !is_item && b.get(j + 1) == Some(&b'>') => {
                // a match arm: `pat => { .. }` or `pat => expr,` (the last arm may have no comma)
                let mut n = j + 2;
                while n < b.len() && b[n].is_ascii_whitespace() {
                    n += 1;
                }
                if b.get(n) == Some(&b'{') {
                    return after_block(n);
                }
                let mut depth = 0i32;
                while n < b.len() {
                    match b[n] {
                        b'(' | b'[' | b'{' => depth += 1,
                        b')' | b']' => depth -= 1,
                        b'}' if depth == 0 => return n,
                        b'}' => depth -= 1,
                        b',' if depth == 0 => return n + 1,
                        _ => {}
                    }
                    n += 1;
                }
                return unknown("an arm that never ends");
            }
            b'}' if paren == 0 => return unknown("the enclosing block closes first"),
            _ => {}
        }
        j += 1;
    }
    unknown("no end")
}

/// The scan stops where it cannot tell what a `#[cfg(test)]` applies to (see the module doc).
fn unknown_item_end(word: &str, why: &str, at: usize) -> ! {
    panic!(
        "the scan does not know where an item that starts with {word:?} ends ({why}; cfg(test) at \
         byte {at}): extend `without_test_items`"
    )
}

/// The index of the bracket that closes the one at `open` (the text is masked, so brackets in strings and
/// comments are gone). Panics when there is none.
fn matching(b: &[u8], open: usize, o: u8, c: u8) -> usize {
    let mut depth = 0;
    for (k, &byte) in b.iter().enumerate().skip(open) {
        if byte == o {
            depth += 1;
        } else if byte == c {
            depth -= 1;
            if depth == 0 {
                return k;
            }
        }
    }
    panic!("unbalanced {} at byte {open}", o as char)
}

/// The production code of `text` as (1-based line number, masked line): no comments, no string
/// contents, no `#[cfg(test)]` item.
pub(crate) fn production_lines(text: &str) -> Vec<(usize, String)> {
    without_test_items(&mask(text))
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.to_string()))
        .filter(|(_, l)| !l.trim().is_empty())
        .collect()
}

fn line_of(text: &str, byte: usize) -> usize {
    text[..byte].bytes().filter(|b| *b == b'\n').count() + 1
}

/// The sites in `text` that start a thread or a runtime without going through `thread_heap`:
/// (1-based line, the source line, trimmed).
pub(crate) fn unhooked_sites(text: &str) -> Vec<(usize, String)> {
    let code = without_test_items(&mask(text));
    let mut hits: Vec<usize> = Vec::new();

    // the constructs themselves, whatever the white space between their tokens
    static CALLS: OnceLock<Vec<Regex>> = OnceLock::new();
    let calls = CALLS.get_or_init(|| {
        [
            r"\bthread\s*::\s*(spawn|Builder)\b",
            r"\.\s*spawn_(scoped|unchecked)\s*\(",
            r"\bBuilder\s*::\s*new_(current|multi)_thread\b",
            r"\bRuntime\s*::\s*new\s*\(",
            r"\bScope\s*::\s*spawn\b",
            r"\btokio\s*::\s*main\b",
            // the dev's E-VIEW-6 spellings of a scope variable, also when nothing shows its origin
            r"\b(scope|s)\s*\.\s*spawn\s*\(",
            // E-VIEW-8 (E7-QA-4): the raw OS thread starters, by NAME (clippy lists the paths of `libc` and
            // `winapi`, but only where the code is compiled; `windows-sys`, `windows` and a local
            // `extern` declaration spell the same names). A name is never legitimate in the agent.
            r"\b(pthread_create|CreateThread|_beginthreadex|_beginthread)\b",
        ]
        .iter()
        .map(|p| Regex::new(p).unwrap())
        .collect()
    });
    for re in calls {
        hits.extend(re.find_iter(&code).map(|m| m.start()));
    }

    // a `use` that renames or names a spawner: `use std::thread as t;`, `use std::thread::{spawn};`,
    // `use std::thread::{Builder as B};`, `use tokio::runtime::{Builder as Rt};`
    static USE: OnceLock<Regex> = OnceLock::new();
    let use_re = USE.get_or_init(|| Regex::new(r"\buse\b[^;]*;").unwrap());
    static THREAD: OnceLock<Regex> = OnceLock::new();
    let thread = THREAD.get_or_init(|| Regex::new(r"\bthread\b").unwrap());
    static SPAWNER: OnceLock<Regex> = OnceLock::new();
    let spawner = SPAWNER.get_or_init(|| {
        // `\*`: `use std::thread::*;` and `use std::{thread::*, io};` bring `spawn` in by a glob (E-VIEW-8,
        // E7-QA-3). It also flags `use std::{sync::*, thread}`: when in doubt, code.
        Regex::new(r"\b(spawn|spawn_scoped|spawn_unchecked|Builder|as)\b|\*").unwrap()
    });
    static RUNTIME: OnceLock<Regex> = OnceLock::new();
    let runtime = RUNTIME.get_or_init(|| Regex::new(r"\bruntime\b").unwrap());
    static RT_BUILDER: OnceLock<Regex> = OnceLock::new();
    let rt_builder =
        RT_BUILDER.get_or_init(|| Regex::new(r"\bBuilder\b|\*|\bRuntime\b[^,}]*\bas\b").unwrap());
    for m in use_re.find_iter(&code) {
        let stmt = m.as_str();
        if (thread.is_match(stmt) && spawner.is_match(stmt))
            || (runtime.is_match(stmt) && rt_builder.is_match(stmt))
        {
            hits.push(m.start());
        }
    }

    // a scope variable under any name: `std::thread::scope(|sc| { sc.spawn(..) })`, or a parameter
    // typed `&Scope<..>`
    static SCOPE_VAR: OnceLock<Regex> = OnceLock::new();
    let scope_var = SCOPE_VAR.get_or_init(|| {
        Regex::new(r"\bscope\s*\(\s*(?:move\s*)?\|\s*&?\s*(\w+)\s*(?::[^|]*)?\|").unwrap()
    });
    static SCOPE_PARAM: OnceLock<Regex> = OnceLock::new();
    let scope_param =
        SCOPE_PARAM.get_or_init(|| Regex::new(r"\b(\w+)\s*:\s*&[^,)]*\bScope\b").unwrap());
    let mut names: Vec<String> = scope_var
        .captures_iter(&code)
        .chain(scope_param.captures_iter(&code))
        .map(|c| c[1].to_string())
        .collect();
    names.sort();
    names.dedup();
    for name in names {
        let re = Regex::new(&format!(r"\b{}\s*\.\s*spawn\s*\(", regex::escape(&name))).unwrap();
        hits.extend(re.find_iter(&code).map(|m| m.start()));
    }

    let lines: Vec<&str> = text.lines().collect();
    let mut sites: Vec<(usize, String)> = hits
        .into_iter()
        .map(|byte| line_of(&code, byte))
        .map(|n| {
            (
                n,
                lines.get(n - 1).copied().unwrap_or("").trim().to_string(),
            )
        })
        .collect();
    sites.sort();
    sites.dedup();
    sites
}
