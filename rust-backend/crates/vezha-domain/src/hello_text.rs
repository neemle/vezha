//! The one sanitiser for the free text an agent sends about itself (VEZHA-169).
//!
//! An agent's join request and hello carry strings the backend stores and the UI shows: the
//! hostname (it becomes the server's `name` and `hostname`), `os`, `agent_version` and `arch`.
//! They are client-supplied, so before they are stored they are cut to a documented length
//! and stripped of the characters that break a line, a log, a table cell or the direction of
//! the text around them. The call is NEVER a rejection: an agent in the field keeps
//! connecting, and a value that is empty afterwards takes the same path an empty value always
//! took (`unknown` for a hostname, `NULL` for a version, "keep the old value" for an arch).
//!
//! # The rule
//!
//! * dropped (not replaced): every `char::is_control()` (C0 and C1 controls: NUL, tab, line
//!   feed, carriage return, ESC, DEL, ...), the bidirectional controls U+061C, U+200E, U+200F,
//!   U+202A..=U+202E and U+2066..=U+2069, the line and paragraph separators U+2028 and U+2029
//!   and the byte order mark U+FEFF;
//! * the invisible format characters that make a name look like another one (a name with a
//!   zero-width space inside is not the name next to it, and a blank-looking name cannot be
//!   told from no name): U+00AD soft hyphen, U+034F combining grapheme joiner, U+115F and
//!   U+1160 Hangul fillers, U+17B4 and U+17B5 Khmer inherent vowels, U+180E Mongolian vowel
//!   separator, U+200B zero width space, U+200C zero width non-joiner, U+200D zero width joiner,
//!   the whole block U+2060..=U+206F (word joiner, invisible operators, deprecated format
//!   characters), U+3164 Hangul filler, U+FFA0 halfwidth Hangul filler and the tag characters
//!   U+E0000..=U+E007F (they carry hidden ASCII text). NOT dropped: the variation selectors
//!   U+FE00..=U+FE0F (an emoji presentation is a legitimate part of a name) and the Mongolian
//!   U+180B..=U+180D, U+180F. Cost of the rule: a Persian or Indic name loses its zero width
//!   non-joiner, and a flag with a subdivision tag (England, Scotland, Wales) shows as the plain
//!   black flag; a hostname is an ASCII DNS name in practice, so an agent's text does not mind;
//! * the one exception, for a name an admin types (see [`sanitize_label_text`]): a zero width
//!   joiner that sits between two emoji is kept, so the family and profession emoji
//!   (man-woman-girl, woman technologist) survive; a joiner anywhere else (between letters, leading, trailing, or left
//!   dangling by the cut) is dropped like the rest;
//! * leading and trailing white space is trimmed;
//! * the result is cut at `max_bytes` on a `char` boundary (never in the middle of a multi-byte
//!   character);
//! * everything else is kept as it came: other Unicode (an IDN hostname, an accented OS name),
//!   spaces inside the text, and markup (`<script>`) as inert text. HTML escaping is the
//!   renderer's job (Angular interpolation escapes), not the store's: escaping here would
//!   change what an operator reads in an API client.
//!
//! The text is a value to hand to a database parameter, never to log: callers do not echo it.
//!
//! # Where it is applied
//!
//! At the two places where the client text becomes stored values, both AFTER the check that
//! says the caller may speak at all: `JoinWithOtp` (once the one-time code is accepted) and the
//! hello (once the identity HMAC is verified). The HMAC is computed over the raw bytes the
//! agent signed (`session_id`, the nonce, the timestamp), so nothing is sanitised before it.

/// A hostname: the longest DNS name (RFC 1035).
pub(crate) const HOSTNAME_MAX_BYTES: usize = 253;
/// An agent version: semver plus build metadata is far shorter.
pub(crate) const AGENT_VERSION_MAX_BYTES: usize = 64;
/// Any other free-text field that is stored (`os`, `arch`).
pub(crate) const OTHER_TEXT_MAX_BYTES: usize = 128;
/// A server name or alias an admin types in (`PUT .../servers/{id}`): the same bound as the
/// hostname a server is first named after, so a rename cannot be longer than an enrolment.
pub(crate) const SERVER_LABEL_MAX_BYTES: usize = 253;

/// True for a character `sanitize_hello_text` drops.
fn is_dropped(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{FEFF}'
                // invisible format characters (VEZHA-169 QA finding): see the module docs
                | '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

const ZERO_WIDTH_JOINER: char = '\u{200D}';

/// An emoji code point as far as a joiner is concerned: the pictograph blocks, the dingbats and
/// miscellaneous symbols (hearts, the gender signs), the technical and arrow blocks that hold a
/// few emoji (watch, hourglass, keyboard) and the miscellaneous symbols and arrows block (star).
/// The skin tone modifiers sit inside the pictograph range. Deliberately a bit generous: a
/// joiner kept between two symbols is harmless, a joiner dropped from a family emoji is not.
fn is_emoji(c: char) -> bool {
    matches!(
        c,
        '\u{1F000}'..='\u{1FAFF}'
            | '\u{2190}'..='\u{21FF}'
            | '\u{2300}'..='\u{23FF}'
            | '\u{2600}'..='\u{27BF}'
            | '\u{2B00}'..='\u{2BFF}'
    )
}

/// The shared pass. `keep_emoji_joiner`: keep a zero width joiner that follows an emoji (or an
/// emoji presentation selector) and is followed by an emoji.
fn clean(value: &str, max_bytes: usize, keep_emoji_joiner: bool) -> String {
    let mut out = String::with_capacity(max_bytes.min(value.len()));
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        let joins_emoji = keep_emoji_joiner
            && c == ZERO_WIDTH_JOINER
            && out
                .chars()
                .next_back()
                .is_some_and(|p| is_emoji(p) || p == '\u{FE0F}')
            && chars.peek().copied().is_some_and(is_emoji);
        if is_dropped(c) && !joins_emoji {
            continue;
        }
        if out.is_empty() && c.is_whitespace() {
            continue;
        }
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
    }
    // white space and a joiner left dangling at the end (by a drop or by the cut)
    while out.ends_with(ZERO_WIDTH_JOINER) || out.ends_with(char::is_whitespace) {
        out.pop();
    }
    out
}

/// `value` without the dropped characters, trimmed, and cut at the last `char` boundary that
/// fits in `max_bytes`. May be empty. Reads at most the characters it keeps plus the dropped
/// ones around them: a 100 000-byte value costs one pass and one allocation of `max_bytes`.
/// Every zero width joiner is dropped (the text an agent sends is a DNS name, a version, an OS
/// and an architecture).
pub(crate) fn sanitize_hello_text(value: &str, max_bytes: usize) -> String {
    clean(value, max_bytes, false)
}

/// [`sanitize_hello_text`] for a name or alias an admin types: the same rule, except that a zero
/// width joiner between two emoji is kept so that sequence emoji stay whole.
pub(crate) fn sanitize_label_text(value: &str, max_bytes: usize) -> String {
    clean(value, max_bytes, true)
}

/// [`sanitize_hello_text`], `None` when nothing is left (the "field not sent" path).
pub(crate) fn stored_hello_text(value: &str, max_bytes: usize) -> Option<String> {
    let clean = sanitize_hello_text(value, max_bytes);
    if clean.is_empty() { None } else { Some(clean) }
}
