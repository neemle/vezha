//! The text of a notification, shaped for a destination (VEZHA-208 S7a). Pure functions: every channel builds its wire text from
//! these, so the rules (what is dropped, how a long text is cut, which links survive) are stated once.
//!
//! * Control characters (but not a line break or a tab) and the Unicode bidirectional overrides are dropped: they have no use in an
//!   alert and a hostile one can reorder the text a person reads (`U+202E`) or forge a second line in a one-line field.
//! * A cut is on a character boundary, never in the middle of one, and ends with `…` so a reader can see it was cut.
//! * Only absolute `http` / `https` links without user information are kept (`javascript:`, `data:`, a bare word and
//!   `https://user:password@host/` are not links), at most five, each at most 500 characters.

use std::collections::BTreeMap;

use reqwest::Url;
use sha2::{Digest, Sha256};
use vezha_application::{MessageLink, NotificationMessage, Severity};

const ELLIPSIS: char = '\u{2026}';

/// `text` without control characters (a line break and a tab stay; a carriage return goes) and without bidirectional overrides.
pub(crate) fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| match c {
            '\n' | '\t' => true,
            c if c.is_control() => false,
            '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{061c}' => false,
            _ => true,
        })
        .collect()
}

/// `text` cleaned, on one line (line breaks and tabs become spaces), for a field that is one line on the wire.
pub(crate) fn one_line(text: &str) -> String {
    clean(text)
        .chars()
        .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
        .collect()
}

/// At most `max` characters of `text`; when it was cut, the last of them is `…`.
pub(crate) fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    if max == 0 {
        return String::new();
    }
    let mut out: String = text.chars().take(max - 1).collect();
    out.push(ELLIPSIS);
    out
}

/// At most `max` BYTES of `text`, on a character boundary; when it was cut, it ends with `…` (the three bytes are inside `max`).
pub(crate) fn truncate_bytes(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let room = max.saturating_sub(ELLIPSIS.len_utf8());
    let mut end = room.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[..end].to_string();
    out.push(ELLIPSIS);
    out
}

/// A key a destination keeps (an alias, a dedup key) of at most `max` bytes: the key itself when it fits and is plain, else the
/// hex SHA-256 of it (stable: the same alert always maps to the same key, which is what de-duplication needs). An empty key falls
/// back to `fallback`.
pub(crate) fn fit_key(key: &str, max: usize, fallback: &str) -> String {
    if key.is_empty() {
        return fallback.to_string();
    }
    // `.` and `..` would be read as path steps where the key is a URL segment (Opsgenie's close call)
    let plain =
        key.len() <= max && key != "." && key != ".." && key.chars().all(|c| c.is_ascii_graphic());
    if plain {
        return key.to_string();
    }
    hex::encode(Sha256::digest(key.as_bytes()))
}

/// The word of a severity for a title.
pub(crate) fn severity_tag(severity: Severity) -> &'static str {
    match severity {
        Severity::Warning => "WARNING",
        Severity::Critical => "CRITICAL",
        Severity::Clear => "RESOLVED",
    }
}

/// A colour for a severity (`#RRGGBB`).
pub(crate) fn severity_color(severity: Severity) -> &'static str {
    match severity {
        Severity::Warning => "#f2a900",
        Severity::Critical => "#d00000",
        Severity::Clear => "#2e8b57",
    }
}

/// The links of a message a destination can show: absolute `http` / `https`, no user information, at most 5, URLs of at most 500
/// characters, the link text cleaned and cut at 100 characters. The URL is the parsed one (percent-encoded where the parser does).
pub(crate) fn usable_links(links: &[MessageLink]) -> Vec<(String, String)> {
    links
        .iter()
        .filter_map(|link| {
            let url = Url::parse(link.url.trim()).ok()?;
            let usable = matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none();
            let text = truncate_chars(&one_line(&link.text), 100);
            let url = url.to_string();
            (usable && url.chars().count() <= 500).then(|| {
                let text = if text.trim().is_empty() {
                    url.clone()
                } else {
                    text
                };
                (text, url)
            })
        })
        .take(5)
        .collect()
}

/// The labels as `(key, value)` lines: at most 20, each key cut at 50 and each value at 200 characters, on one line.
pub(crate) fn usable_labels(labels: &BTreeMap<String, String>) -> Vec<(String, String)> {
    labels
        .iter()
        .take(20)
        .map(|(k, v)| {
            (
                truncate_chars(&one_line(k), 50),
                truncate_chars(&one_line(v), 200),
            )
        })
        .collect()
}

/// The plain text of a message for a chat: `[SEVERITY] title`, the body, the labels, the links; at most `max` characters.
pub(crate) fn chat_text(message: &NotificationMessage, max: usize) -> String {
    let mut out = format!(
        "[{}] {}",
        severity_tag(message.severity),
        truncate_chars(&one_line(&message.title), 300)
    );
    let body = clean(&message.body);
    if !body.trim().is_empty() {
        out.push('\n');
        out.push_str(body.trim());
    }
    let labels = usable_labels(&message.labels);
    if !labels.is_empty() {
        out.push('\n');
        for (key, value) in labels {
            out.push_str(&format!("\n{key}: {value}"));
        }
    }
    let links = usable_links(&message.links);
    if !links.is_empty() {
        out.push('\n');
        for (text, url) in links {
            out.push_str(&format!("\n{text}: {url}"));
        }
    }
    truncate_chars(&out, max)
}

/// `text` with `@channel`, `@here` and `@all` (and the `<!channel>` forms) made inert (a zero-width space after the `@` or the `<`): a
/// chat that notifies everybody on those words must not be made to by the text of an alert.
pub(crate) fn defang_mentions(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('@') {
        out.push_str(&rest[..=at]);
        rest = &rest[at + 1..];
        let lower: String = rest
            .chars()
            .take(8)
            .collect::<String>()
            .to_ascii_lowercase();
        if ["channel", "here", "all", "everyone"]
            .iter()
            .any(|word| lower.starts_with(word))
        {
            out.push('\u{200b}');
        }
    }
    out.push_str(rest);
    // the Slack-style forms `<!channel>`, `<!here>`, `<!all>` notify everybody on Mattermost too (its incoming-webhook page says so)
    out.replace("<!", "<\u{200b}!")
}

/// `text` escaped for HTML text content.
pub(crate) fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}
