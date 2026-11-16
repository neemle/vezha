//! TEST-ONLY snapshot support for the HTTP characterization suites (VEZHA-44).
//!
//! A *snapshot* is a reviewable text file that records what one request
//! returned, after every volatile value has been replaced by a deterministic
//! placeholder. An unintended response change makes a test fail with a line
//! diff against the file; an intended one is accepted by re-recording and
//! reviewing the diff in git.
//!
//! * [`Normalizer`] - pure, no I/O. Replaces, inside any string (JSON values
//!   and keys, header values, text bodies):
//!
//!   | class                          | placeholder        | numbered? |
//!   |--------------------------------|--------------------|-----------|
//!   | UUID                           | `<uuid-N>`         | yes, by first appearance within one snapshot, the same UUID always gets the same N |
//!   | RFC 3339 / `YYYY-MM-DD hh:mm:ss` timestamp | `<ts>` | no (two timestamps may or may not be equal from run to run) |
//!   | bare date `YYYY-MM-DD` (VEZHA-45: licence and activation dates) | `<date>` | no |
//!   | JWT (`eyJ...` three dotted segments) | `<jwt>`      | no (same reason) |
//!   | opaque token / nonce / code: a run of >= 32 `[A-Za-z0-9_-]` that has a letter and a digit | `<token>` | no |
//!   | `http(s)://127.0.0.1:PORT` (also `localhost`, `[::1]`) | `<origin>` | no |
//!   | value of a secret-named JSON key (`accessToken`, `refresh_token`, `password`, `otp`, `bootstrapToken`, `licenseKey`, ...) that no class above caught | `<secret>` | no |
//!   | an id that a fixture NAMED (VEZHA-45, [`Normalizer::with_names`]) | `<label>` | no: named ids do not consume a `<uuid-N>` number |
//!   | the number under a day-count key (VEZHA-46: `licenseDaysRemaining` = end date - today) | `"<days>"` | no (null stays null) |
//!
//!   JSON objects are rebuilt with their keys sorted. Placeholders never match
//!   a class, so normalising twice gives the same text (idempotent).
//!   Limitation: object KEYS that themselves contain random ids are sorted by
//!   their raw text, so the numbering of such ids is only stable when the raw
//!   order is; no response of the covered routes has such keys.
//!   Headers go through an explicit allowlist ([`ALLOWED_HEADERS`]); every
//!   other header is dropped. `Set-Cookie` keeps its name and attributes but
//!   never the value (`name=<value>`; an empty value, as in a clearing cookie,
//!   stays empty) and a non-zero `Max-Age` becomes `Max-Age=<secs>`.
//! * [`render`] - the stable text form of one request/response pair.
//! * [`check_snapshot`] / [`assert_snapshot`] - compare with
//!   `<CARGO_MANIFEST_DIR>/snapshots/<suite>/<name>.snap`. A missing file FAILS
//!   (a snapshot never records itself); files are rewritten ONLY when the
//!   caller asks for update mode, which [`assert_snapshot`] derives from the
//!   environment variable `VEZHA_UPDATE_SNAPSHOTS=1` (exactly `1`). Line
//!   endings are LF-normalised on read and write, so Windows `autocrlf`
//!   cannot cause false diffs. All file functions take the base directory as a
//!   parameter, so unit tests run in a temp dir and never set process-global
//!   state.
//!
//! No dependency was added for this: the diff is a small LCS written here.

use super::http_harness::HttpResponse;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Normalizer
// ---------------------------------------------------------------------------

/// Headers that are recorded; everything else is dropped. Names are
/// lower-case. `date`, `content-length`, `server`, `etag`, `last-modified` and
/// the like are volatile or derived and deliberately absent.
pub(crate) const ALLOWED_HEADERS: &[&str] = &[
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
    "allow",
    "cache-control",
    "content-disposition",
    "content-security-policy",
    "content-type",
    "location",
    "referrer-policy",
    "retry-after",
    "set-cookie",
    "vary",
    "www-authenticate",
    "x-content-type-options",
    "x-frame-options",
];

/// JSON keys (same comparison) that carry the server's CURRENT agent release
/// (`LATEST_AGENT_VERSION`), which changes with routine releases and must not
/// be baked into snapshots (TL review of VEZHA-45).
const LATEST_VERSION_KEYS: &[&str] = &["latestagentversion", "targetversion"];

/// JSON keys (compared lower-case, without `_` and `-`) whose string value is
/// a secret: it is replaced even when it matches no other class.
const SECRET_KEYS: &[&str] = &[
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "token",
    "clientsecret",
    "secret",
    "password",
    "authorization",
    "csrftoken",
    // VEZHA-45: one-time enrolment codes (`otp` in the join / reconnect OTP
    // responses) and the credentials the next suites will meet.
    "otp",
    "otpcode",
    "bootstraptoken",
    "licensekey",
    "invitetoken",
    "invitationtoken",
];

/// JSON keys (same comparison) whose NUMBER is a count of days from today
/// (VEZHA-46): it changes every day, so it is recorded as `"<days>"`.
const DAY_COUNT_KEYS: &[&str] = &["licensedaysremaining"];

fn is_day_count_key(key: &str) -> bool {
    let key: String = key
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    DAY_COUNT_KEYS.contains(&key.as_str())
}

const TOKEN_MIN_LEN: usize = 32;

#[derive(Default)]
pub(crate) struct Normalizer {
    /// UUIDs seen so far (lower-case), in order of first appearance.
    uuids: Vec<String>,
    /// Ids that have a name (lower-case uuid, label): they become `<label>`
    /// instead of a numbered `<uuid-N>` and do not consume a number.
    names: Vec<(String, String)>,
}

fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_jwt_char(b: u8) -> bool {
    is_token_char(b) || b == b'.'
}

/// Replaces every non-overlapping match. `find(bytes, i)` returns the match
/// length when a match starts at `i`. Matches consist of ASCII bytes only, so
/// every cut is on a char boundary.
fn replace_matches(
    s: &str,
    find: impl Fn(&[u8], usize) -> Option<usize>,
    mut replacement: impl FnMut(&str) -> String,
) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = find(bytes, i).filter(|len| *len > 0) {
            out.push_str(&s[copied..i]);
            out.push_str(&replacement(&s[i..i + len]));
            i += len;
            copied = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&s[copied..]);
    out
}

fn digits(bytes: &[u8], from: usize, count: usize) -> bool {
    bytes.len() >= from + count && bytes[from..from + count].iter().all(u8::is_ascii_digit)
}

/// `8-4-4-4-12` hex at `i`, not glued to alphanumerics on either side.
fn uuid_at(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.len() < i + 36 || (i > 0 && is_alnum(bytes[i - 1])) {
        return None;
    }
    for (k, b) in bytes[i..i + 36].iter().enumerate() {
        let ok = match k {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        };
        if !ok {
            return None;
        }
    }
    if bytes.get(i + 36).is_some_and(|b| is_alnum(*b)) {
        return None;
    }
    Some(36)
}

/// `YYYY-MM-DD(T| )hh:mm:ss` + optional `.fraction` + optional `Z`/`+hh:mm`/`+hh`.
fn timestamp_at(bytes: &[u8], i: usize) -> Option<usize> {
    if i > 0 && is_alnum(bytes[i - 1]) {
        return None;
    }
    if !(digits(bytes, i, 4)
        && bytes.get(i + 4) == Some(&b'-')
        && digits(bytes, i + 5, 2)
        && bytes.get(i + 7) == Some(&b'-')
        && digits(bytes, i + 8, 2)
        && matches!(bytes.get(i + 10), Some(b'T') | Some(b' '))
        && digits(bytes, i + 11, 2)
        && bytes.get(i + 13) == Some(&b':')
        && digits(bytes, i + 14, 2)
        && bytes.get(i + 16) == Some(&b':')
        && digits(bytes, i + 17, 2))
    {
        return None;
    }
    let mut end = i + 19;
    if bytes.get(end) == Some(&b'.') {
        let mut j = end + 1;
        while bytes.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        if j > end + 1 {
            end = j;
        }
    }
    match bytes.get(end) {
        Some(b'Z') => end += 1,
        Some(b'+') | Some(b'-') if digits(bytes, end + 1, 2) => {
            end += 3;
            if bytes.get(end) == Some(&b':') && digits(bytes, end + 1, 2) {
                end += 3;
            }
        }
        _ => {}
    }
    Some(end - i)
}

/// A bare calendar date `YYYY-MM-DD` (VEZHA-45: license start / end dates and
/// "tomorrow" activation dates), not glued to digits or letters on the left
/// and not followed by a digit. Timestamps are replaced before this rule runs.
fn date_at(bytes: &[u8], i: usize) -> Option<usize> {
    if i > 0 && is_alnum(bytes[i - 1]) {
        return None;
    }
    let shape = digits(bytes, i, 4)
        && bytes.get(i + 4) == Some(&b'-')
        && digits(bytes, i + 5, 2)
        && bytes.get(i + 7) == Some(&b'-')
        && digits(bytes, i + 8, 2);
    if !shape || bytes.get(i + 10).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some(10)
}

/// `http(s)://` optional, host `127.0.0.1` / `localhost` / `[::1]`, `:port`.
fn origin_at(bytes: &[u8], i: usize) -> Option<usize> {
    if i > 0 && is_alnum(bytes[i - 1]) {
        return None;
    }
    let mut j = i;
    for scheme in [&b"https://"[..], &b"http://"[..]] {
        if bytes[j..].starts_with(scheme) {
            j += scheme.len();
            break;
        }
    }
    let host = [&b"127.0.0.1"[..], &b"localhost"[..], &b"[::1]"[..]]
        .into_iter()
        .find(|h| bytes[j..].starts_with(h))?;
    j += host.len();
    if bytes.get(j) != Some(&b':') {
        return None;
    }
    let start = j + 1;
    let mut k = start;
    while bytes.get(k).is_some_and(u8::is_ascii_digit) {
        k += 1;
    }
    (k > start).then_some(k - i)
}

/// A JWT starting at `i`: `eyJ...` + two more dotted non-empty segments.
fn jwt_at(bytes: &[u8], i: usize) -> Option<usize> {
    if (i > 0 && is_jwt_char(bytes[i - 1])) || !bytes[i..].starts_with(b"eyJ") {
        return None;
    }
    let mut end = i;
    while bytes.get(end).is_some_and(|b| is_jwt_char(*b)) {
        end += 1;
    }
    let run = &bytes[i..end];
    let parts: Vec<&[u8]> = run.split(|b| *b == b'.').collect();
    (parts.len() == 3 && parts.iter().all(|p| !p.is_empty())).then_some(end - i)
}

/// An opaque token: a maximal run of token characters, long enough, with both
/// a letter and a digit (so ordinary long words and plain numbers are safe).
fn opaque_token_at(bytes: &[u8], i: usize) -> Option<usize> {
    if i > 0 && is_token_char(bytes[i - 1]) {
        return None;
    }
    let mut end = i;
    while bytes.get(end).is_some_and(|b| is_token_char(*b)) {
        end += 1;
    }
    let run = &bytes[i..end];
    (run.len() >= TOKEN_MIN_LEN
        && run.iter().any(u8::is_ascii_digit)
        && run.iter().any(u8::is_ascii_alphabetic))
    .then_some(end - i)
}

fn is_placeholder(s: &str) -> bool {
    s.len() > 2 && s.starts_with('<') && s.ends_with('>') && !s[1..s.len() - 1].contains(['<', '>'])
}

impl Normalizer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// A normaliser that shows the given `(uuid, label)` ids as `<label>`
    /// (VEZHA-45): fixtures with well-known ids make a snapshot say WHICH
    /// user or server a response is about. Labels must be plain words
    /// (`[a-z0-9-]`) so that the placeholder cannot match another class.
    pub(crate) fn with_names(names: &[(String, String)]) -> Self {
        Self {
            uuids: Vec::new(),
            names: names
                .iter()
                .map(|(id, label)| (id.to_ascii_lowercase(), label.clone()))
                .collect(),
        }
    }

    /// Replaces the volatile values inside free text.
    pub(crate) fn text(&mut self, input: &str) -> String {
        // Order matters: origins first (they contain digits and dots), then
        // JWTs (dots), then UUIDs and timestamps, and the generic opaque-token
        // rule last because a UUID or a timestamp would also look like one.
        let s = replace_matches(input, origin_at, |_| "<origin>".to_string());
        let s = replace_matches(&s, jwt_at, |_| "<jwt>".to_string());
        let uuids = &mut self.uuids;
        let names = &self.names;
        let s = replace_matches(&s, uuid_at, |m| {
            let lower = m.to_ascii_lowercase();
            if let Some((_, label)) = names.iter().find(|(id, _)| *id == lower) {
                return format!("<{label}>");
            }
            let index = match uuids.iter().position(|u| *u == lower) {
                Some(index) => index,
                None => {
                    uuids.push(lower);
                    uuids.len() - 1
                }
            };
            format!("<uuid-{}>", index + 1)
        });
        let s = replace_matches(&s, timestamp_at, |_| "<ts>".to_string());
        let s = replace_matches(&s, date_at, |_| "<date>".to_string());
        replace_matches(&s, opaque_token_at, |_| "<token>".to_string())
    }

    /// Recursively normalised copy of `value`, object keys sorted.
    pub(crate) fn json(&mut self, value: &Value) -> Value {
        self.json_under(None, value)
    }

    fn json_under(&mut self, key: Option<&str>, value: &Value) -> Value {
        match value {
            Value::String(s) => {
                let scrubbed = self.text(s);
                let secret_key = key.is_some_and(|k| {
                    let k: String = k
                        .chars()
                        .filter(|c| *c != '_' && *c != '-')
                        .collect::<String>()
                        .to_ascii_lowercase();
                    SECRET_KEYS.contains(&k.as_str())
                });
                let version_key = key.is_some_and(|k| {
                    let k: String = k
                        .chars()
                        .filter(|c| *c != '_' && *c != '-')
                        .collect::<String>()
                        .to_ascii_lowercase();
                    LATEST_VERSION_KEYS.contains(&k.as_str())
                });
                if secret_key && !scrubbed.is_empty() && !is_placeholder(&scrubbed) {
                    Value::String("<secret>".to_string())
                } else if version_key && !scrubbed.is_empty() && !is_placeholder(&scrubbed) {
                    Value::String("<latest-agent-version>".to_string())
                } else {
                    Value::String(scrubbed)
                }
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.json_under(key, v)).collect())
            }
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                let mut out = serde_json::Map::new();
                for k in keys {
                    let new_key = self.text(k);
                    let new_value = self.json_under(Some(k), &map[k]);
                    out.insert(new_key, new_value);
                }
                Value::Object(out)
            }
            Value::Number(_) if key.is_some_and(is_day_count_key) => {
                Value::String("<days>".to_string())
            }
            other => other.clone(),
        }
    }

    /// The recorded form of a response header, or `None` when the header is
    /// not on the allowlist.
    pub(crate) fn header(&mut self, name: &str, value: &str) -> Option<String> {
        let name = name.to_ascii_lowercase();
        if !ALLOWED_HEADERS.contains(&name.as_str()) {
            return None;
        }
        if name == "set-cookie" {
            return Some(self.set_cookie(value));
        }
        Some(self.text(value))
    }

    fn set_cookie(&mut self, value: &str) -> String {
        let mut parts = value.split(';').map(str::trim);
        let first = parts.next().unwrap_or("");
        let mut out = match first.split_once('=') {
            Some((name, v)) if !v.is_empty() => format!("{name}=<value>"),
            _ => first.to_string(),
        };
        for attr in parts {
            out.push_str("; ");
            match attr.split_once('=') {
                Some((k, v)) if k.eq_ignore_ascii_case("max-age") && v != "0" => {
                    out.push_str(&format!("{k}=<secs>"));
                }
                Some((k, _)) if k.eq_ignore_ascii_case("expires") => {
                    out.push_str(&format!("{k}=<date>"));
                }
                _ => out.push_str(&self.text(attr)),
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// How the response body is recorded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BodyView {
    /// Full text: pretty JSON (keys sorted) or the text itself.
    Full,
    /// Only the size and the SHA-256, for large static bodies whose content is
    /// reviewed in the repository file they come from (e.g. the Swagger spec).
    Digest,
}

/// What a snapshot says about the request.
pub(crate) struct SnapCase<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    /// Free-form lines describing the request (credentials used, stub
    /// behaviour, ...); recorded as `> line`.
    pub(crate) notes: Vec<String>,
    /// The request body, recorded after normalisation.
    pub(crate) request_body: Option<&'a str>,
}

fn pretty_json(value: &Value) -> String {
    serde_json::to_string_pretty(value).expect("a JSON value serialises")
}

fn render_body(n: &mut Normalizer, response: &HttpResponse, view: BodyView) -> String {
    if response.body.is_empty() {
        return "<empty body>".to_string();
    }
    if view == BodyView::Digest {
        // LF-normalised first: a body built from `include_str!` of a file
        // checked out with CRLF (Windows autocrlf) must give the same digest
        // as on Linux.
        let bytes = match std::str::from_utf8(&response.body) {
            Ok(text) => lf(text).into_bytes(),
            Err(_) => response.body.to_vec(),
        };
        let digest = hex::encode(Sha256::digest(&bytes));
        return format!(
            "<body not recorded: {} bytes after LF normalisation, sha256 {digest}>",
            bytes.len()
        );
    }
    let is_json = response
        .header("content-type")
        .is_some_and(|ct| ct.contains("json"));
    let parsed = if is_json {
        serde_json::from_slice::<Value>(&response.body).ok()
    } else {
        None
    };
    if let Some(value) = parsed {
        return pretty_json(&n.json(&value));
    }
    match std::str::from_utf8(&response.body) {
        Ok(text) => {
            let text = text.replace("\r\n", "\n");
            let (body, newline) = match text.strip_suffix('\n') {
                Some(stripped) => (stripped.to_string(), true),
                None => (text, false),
            };
            let mut out = n.text(&body);
            if newline {
                out.push_str("\n<ends with a newline>");
            }
            out
        }
        Err(_) => format!("<binary body, {} bytes>", response.body.len()),
    }
}

/// The stable text form of one request and its response. Ends with exactly one
/// newline; never contains `\r`.
pub(crate) fn render(case: &SnapCase<'_>, response: &HttpResponse, view: BodyView) -> String {
    render_named(case, response, view, &[])
}

/// [`render`] with named ids (see [`Normalizer::with_names`]).
pub(crate) fn render_named(
    case: &SnapCase<'_>,
    response: &HttpResponse,
    view: BodyView,
    names: &[(String, String)],
) -> String {
    let mut n = Normalizer::with_names(names);
    let mut out = String::new();
    out.push_str(&n.text(&format!("{} {}", case.method, case.path)));
    out.push('\n');
    for note in &case.notes {
        out.push_str("> ");
        out.push_str(&n.text(note));
        out.push('\n');
    }
    if let Some(body) = case.request_body {
        let shown = match serde_json::from_str::<Value>(body) {
            Ok(value) => serde_json::to_string(&n.json(&value)).expect("serialises"),
            Err(_) => n.text(body),
        };
        out.push_str("> body: ");
        out.push_str(&shown);
        out.push('\n');
    }
    out.push('\n');
    out.push_str(&format!(
        "{} {}\n",
        response.status.as_u16(),
        response.status.canonical_reason().unwrap_or("")
    ));
    let mut lines: Vec<(String, String)> = Vec::new();
    for (name, value) in response.headers.iter() {
        let shown = value
            .to_str()
            .ok()
            .and_then(|value| n.header(name.as_str(), value));
        if let Some(shown) = shown {
            lines.push((name.as_str().to_ascii_lowercase(), shown));
        }
    }
    // Stable sort: sorted by name, the order of repeated headers is kept.
    lines.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, value) in lines {
        out.push_str(&format!("{name}: {value}\n"));
    }
    out.push('\n');
    out.push_str(&render_body(&mut n, response, view).replace("\r\n", "\n"));
    out.push('\n');
    out
}

// ---------------------------------------------------------------------------
// Line diff
// ---------------------------------------------------------------------------

enum Op<'a> {
    Same(&'a str),
    Del(&'a str),
    Add(&'a str),
}

/// Longest-common-subsequence line diff. Snapshots are small; above 4M cells
/// the table is not built and the whole text is reported as replaced.
fn diff_ops<'a>(expected: &[&'a str], actual: &[&'a str]) -> Vec<Op<'a>> {
    let (n, m) = (expected.len(), actual.len());
    if n.saturating_mul(m) > 4_000_000 {
        let mut ops: Vec<Op<'a>> = expected.iter().copied().map(Op::Del).collect();
        ops.extend(actual.iter().copied().map(Op::Add));
        return ops;
    }
    // lcs[i][j]: LCS length of expected[i..] and actual[j..].
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if expected[i] == actual[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut ops = Vec::new();
    while i < n && j < m {
        if expected[i] == actual[j] {
            ops.push(Op::Same(expected[i]));
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            ops.push(Op::Del(expected[i]));
            i += 1;
        } else {
            ops.push(Op::Add(actual[j]));
            j += 1;
        }
    }
    ops.extend(expected[i..].iter().copied().map(Op::Del));
    ops.extend(actual[j..].iter().copied().map(Op::Add));
    ops
}

const DIFF_CONTEXT: usize = 2;
const DIFF_MAX_LINES: usize = 80;

/// A unified-style diff (`-` expected, `+` actual) with line numbers in the
/// hunk headers, `DIFF_CONTEXT` lines of context and at most
/// `DIFF_MAX_LINES` output lines. Empty when the texts are equal.
pub(crate) fn line_diff(expected: &str, actual: &str) -> String {
    let expected_lines: Vec<&str> = expected.lines().collect();
    let actual_lines: Vec<&str> = actual.lines().collect();
    let ops = diff_ops(&expected_lines, &actual_lines);

    // Line numbers (1-based) of the next line on each side, per op.
    let mut positions = Vec::with_capacity(ops.len());
    let (mut e, mut a) = (1usize, 1usize);
    for op in &ops {
        positions.push((e, a));
        match op {
            Op::Same(_) => {
                e += 1;
                a += 1;
            }
            Op::Del(_) => e += 1,
            Op::Add(_) => a += 1,
        }
    }
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, op)| !matches!(op, Op::Same(_)))
        .map(|(i, _)| i)
        .collect();
    if changed.is_empty() {
        return String::new();
    }

    // Hunks: merge changed ops whose context windows touch.
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for &idx in &changed {
        let start = idx.saturating_sub(DIFF_CONTEXT);
        let end = (idx + DIFF_CONTEXT + 1).min(ops.len());
        match hunks.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => hunks.push((start, end)),
        }
    }

    let mut out: Vec<String> = Vec::new();
    for (start, end) in hunks {
        let (e0, a0) = positions[start];
        out.push(format!("@@ expected line {e0}, actual line {a0} @@"));
        for op in &ops[start..end] {
            out.push(match op {
                Op::Same(l) => format!("  {l}"),
                Op::Del(l) => format!("- {l}"),
                Op::Add(l) => format!("+ {l}"),
            });
        }
    }
    if out.len() > DIFF_MAX_LINES {
        let more = out.len() - DIFF_MAX_LINES;
        out.truncate(DIFF_MAX_LINES);
        out.push(format!("... ({more} more diff lines not shown)"));
    }
    out.join("\n")
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// `\r\n` -> `\n`, and no lone `\r` survives.
pub(crate) fn lf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// `<crate>/snapshots`, from `CARGO_MANIFEST_DIR` at compile time.
pub(crate) fn snapshots_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("snapshots")
}

/// Update mode: only the exact value `1` of `VEZHA_UPDATE_SNAPSHOTS` counts, so
/// a stray or empty variable can never make a failing snapshot pass.
pub(crate) fn update_requested() -> bool {
    std::env::var("VEZHA_UPDATE_SNAPSHOTS").as_deref() == Ok("1")
}

fn valid_component(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// `<base>/<suite>/<name>.snap`; suite and name are restricted to
/// `[A-Za-z0-9_-]` so a case name can never escape the snapshot directory.
pub(crate) fn snapshot_path(base: &Path, suite: &str, name: &str) -> Result<PathBuf, String> {
    if !valid_component(suite) || !valid_component(name) {
        return Err(format!(
            "invalid snapshot suite/name `{suite}`/`{name}`: use only A-Z a-z 0-9 _ -"
        ));
    }
    Ok(base.join(suite).join(format!("{name}.snap")))
}

/// Names (without `.snap`) of the snapshots recorded for `suite`, sorted.
pub(crate) fn recorded_names(base: &Path, suite: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(base.join(suite))
        .map(|dir| {
            dir.filter_map(|entry| entry.ok())
                .filter_map(|entry| {
                    let file = entry.file_name().to_string_lossy().into_owned();
                    file.strip_suffix(".snap").map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SnapshotOutcome {
    Matched,
    /// Update mode wrote a file that did not exist.
    Created,
    /// Update mode replaced a file whose content differed.
    Updated,
}

/// Compares `rendered` with the recorded snapshot.
///
/// * recorded text equal (after LF-normalisation) -> `Matched`
/// * differs, `update == false` -> `Err` with a readable line diff naming the file
/// * missing, `update == false` -> `Err` (never records on its own)
/// * `update == true` -> writes (LF) and returns `Created` / `Updated` / `Matched`
pub(crate) fn check_snapshot(
    base: &Path,
    suite: &str,
    name: &str,
    rendered: &str,
    update: bool,
) -> Result<SnapshotOutcome, String> {
    let path = snapshot_path(base, suite, name)?;
    let actual = lf(rendered);
    let recorded = match std::fs::read_to_string(&path) {
        Ok(text) => Some(lf(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot read snapshot {}: {e}", path.display())),
    };
    match (&recorded, update) {
        (Some(text), _) if *text == actual => Ok(SnapshotOutcome::Matched),
        (_, true) => {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
            }
            std::fs::write(&path, actual.as_bytes())
                .map_err(|e| format!("cannot write snapshot {}: {e}", path.display()))?;
            Ok(if recorded.is_some() {
                SnapshotOutcome::Updated
            } else {
                SnapshotOutcome::Created
            })
        }
        (None, false) => Err(format!(
            "snapshot missing for `{suite}/{name}`\n  file: {}\n  A snapshot never records itself. If this case is new, record it with \
             VEZHA_UPDATE_SNAPSHOTS=1, review the new file and commit it.\n  actual output was:\n{}",
            path.display(),
            indent(&actual)
        )),
        (Some(text), false) => Err(format!(
            "snapshot mismatch for `{suite}/{name}`\n  file: {}\n  `-` = recorded snapshot, `+` = this run\n{}\n  If the change is intentional, re-record with \
             VEZHA_UPDATE_SNAPSHOTS=1 and review the diff in git.",
            path.display(),
            indent(&line_diff(text, &actual))
        )),
    }
}

fn indent(text: &str) -> String {
    text.lines()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// [`check_snapshot`] against the repository's `snapshots` directory, update
/// mode from the environment. Failures come back as `Err` so that a suite can
/// run every case and report all of them at once.
pub(crate) fn verify_snapshot(suite: &str, name: &str, rendered: &str) -> Result<(), String> {
    let outcome = check_snapshot(&snapshots_dir(), suite, name, rendered, update_requested())?;
    if outcome != SnapshotOutcome::Matched {
        eprintln!("snapshot {suite}/{name}: {outcome:?}");
    }
    Ok(())
}

/// [`verify_snapshot`] that panics with the readable diff.
#[allow(dead_code)] // the suites use `verify_snapshot` to report all failures at once
pub(crate) fn assert_snapshot(suite: &str, name: &str, rendered: &str) {
    if let Err(message) = verify_snapshot(suite, name, rendered) {
        panic!("{message}");
    }
}

// ---------------------------------------------------------------------------
// Tests (no database, no network, no process-global state)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue, StatusCode};

    fn norm(s: &str) -> String {
        Normalizer::new().text(s)
    }

    const UUID_A: &str = "3f2b8c1e-9a4d-4e6f-8b1a-0c2d3e4f5a6b";
    const UUID_B: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const JWT: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl";

    #[test]
    fn the_current_agent_release_is_redacted_by_key() {
        let value = serde_json::json!({
            "latestAgentVersion": "9.9.9",
            "target_version": "9.9.9",
            "agentVersion": "0.8.30",
        });
        let out = Normalizer::new().json(&value);
        assert_eq!(out["latestAgentVersion"], "<latest-agent-version>");
        assert_eq!(out["target_version"], "<latest-agent-version>");
        // A server's own installed version is data, not the current release.
        assert_eq!(out["agentVersion"], "0.8.30");
    }

    #[test]
    fn a_days_remaining_count_is_redacted_by_key() {
        // (VEZHA-46) `licenseDaysRemaining` = end date - today: it changes
        // every day. A null (no licence) stays visible; other numbers are data.
        let value = serde_json::json!({
            "licenseDaysRemaining": 26000,
            "items": [{ "license_days_remaining": 5 }, { "licenseDaysRemaining": null }],
            "durationMonths": 12,
        });
        let out = Normalizer::new().json(&value);
        assert_eq!(out["licenseDaysRemaining"], "<days>");
        assert_eq!(out["items"][0]["license_days_remaining"], "<days>");
        assert!(out["items"][1]["licenseDaysRemaining"].is_null());
        assert_eq!(out["durationMonths"], 12);
    }

    #[test]
    fn uuids_become_numbered_placeholders_by_first_appearance() {
        let mut n = Normalizer::new();
        let s = format!("{UUID_B} then {UUID_A} then {UUID_B} again");
        assert_eq!(
            n.text(&s),
            "<uuid-1> then <uuid-2> then <uuid-1> again",
            "the same UUID keeps its number"
        );
        // Case-insensitive identity.
        assert_eq!(
            Normalizer::new().text(&format!("{} {}", UUID_A.to_uppercase(), UUID_A)),
            "<uuid-1> <uuid-1>"
        );
        // Inside a path and glued to punctuation.
        assert_eq!(
            norm(&format!("/api/clusters/{UUID_A}/servers")),
            "/api/clusters/<uuid-1>/servers"
        );
    }

    #[test]
    fn named_ids_show_their_label_and_do_not_consume_a_number() {
        let names = [(UUID_A.to_string(), "owner".to_string())];
        let mut n = Normalizer::with_names(&names);
        assert_eq!(
            n.text(&format!(
                "{UUID_B} {UUID_A} {} {UUID_B}",
                UUID_A.to_uppercase()
            )),
            "<uuid-1> <owner> <owner> <uuid-1>",
            "the label wins in any letter case and the numbering of the rest is unchanged"
        );
        // idempotent: a label is not a class
        let once = Normalizer::with_names(&names).text(&format!("/x/{UUID_A}"));
        assert_eq!(once, "/x/<owner>");
        assert_eq!(Normalizer::with_names(&names).text(&once), once);
        // and inside JSON keys and values
        let input = serde_json::json!({ UUID_A: UUID_A, "other": UUID_B });
        let out = Normalizer::with_names(&names).json(&input);
        assert_eq!(
            serde_json::to_string(&out).unwrap(),
            r#"{"<owner>":"<owner>","other":"<uuid-1>"}"#
        );
    }

    #[test]
    fn uuid_like_runs_that_are_not_uuids_stay() {
        // glued to more alphanumerics: not a UUID, but the run is long and
        // mixed, so the generic opaque-token rule still redacts it
        assert_eq!(norm(&format!("x{UUID_A}")), "<token>");
        // wrong grouping and short: left alone
        assert_eq!(norm("3f2b8c1e-9a4d-4e6f-8b1a"), "3f2b8c1e-9a4d-4e6f-8b1a");
    }

    #[test]
    fn timestamps_in_the_supported_shapes_become_ts() {
        for ts in [
            "2026-11-16T10:11:12Z",
            "2026-11-16T10:11:12.123456789+00:00",
            "2026-11-16T10:11:12.5-05:30",
            "2026-11-16 10:11:12+00",
            "2026-11-16T10:11:12",
        ] {
            assert_eq!(norm(&format!("at {ts}!")), "at <ts>!", "{ts}");
        }
        // two different timestamps are NOT numbered: equality is not stable
        assert_eq!(
            norm("2026-11-16T10:11:12Z 2027-01-01T00:00:00Z"),
            "<ts> <ts>"
        );
        // a bare date is not a timestamp: it has its own class
        assert_eq!(norm("2026-11-16"), "<date>");
    }

    #[test]
    fn bare_dates_become_date_but_other_digit_runs_stay() {
        assert_eq!(
            norm("activates 2026-11-17, ends 2099-12-31."),
            "activates <date>, ends <date>."
        );
        // a timestamp is one `<ts>`, not a `<ts>` plus a leftover date
        assert_eq!(norm("at 2026-11-16T10:11:12Z"), "at <ts>");
        // too long on the right, glued on the left, or the wrong shape: left alone
        assert_eq!(norm("2026-11-160"), "2026-11-160");
        assert_eq!(norm("v2026-11-16"), "v2026-11-16");
        assert_eq!(norm("2026-1-16"), "2026-1-16");
        // idempotent
        assert_eq!(norm(&norm("on 2026-11-16")), "on <date>");
    }

    #[test]
    fn otp_like_keys_are_redacted_whatever_the_value_looks_like() {
        let input = serde_json::json!({
            "otp": "482913", "otpCode": "1", "bootstrap_token": "b", "licenseKey": "k",
            "inviteToken": "i", "expiresAt": "2026-11-16T10:11:12Z",
        });
        let out = Normalizer::new().json(&input);
        for key in [
            "otp",
            "otpCode",
            "bootstrap_token",
            "licenseKey",
            "inviteToken",
        ] {
            assert_eq!(out[key], "<secret>", "{key}");
        }
        assert_eq!(out["expiresAt"], "<ts>");
    }

    #[test]
    fn jwts_become_jwt() {
        assert_eq!(norm(&format!("Bearer {JWT}")), "Bearer <jwt>");
        assert_eq!(norm(&format!("a={JWT}; b")), "a=<jwt>; b");
        // not three segments
        assert_eq!(
            norm("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0"),
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0"
        );
    }

    #[test]
    fn opaque_tokens_become_token_but_ordinary_text_stays() {
        let csrf = "dGhpcy1pcy1hLXRlc3QtY3NyZi10b2tlbi12YWx1ZQ0123456789";
        assert_eq!(norm(&format!("csrf_token={csrf};")), "csrf_token=<token>;");
        assert_eq!(norm("refresh-0123456789abcdef0123456789abcdef"), "<token>");
        // below the length floor, or no digit, or no letter
        assert_eq!(
            norm("vezha-agent-linux-musl-x86_64"),
            "vezha-agent-linux-musl-x86_64"
        );
        assert_eq!(
            norm("self-serve-registration-is-disabled-by-the-administrators"),
            "self-serve-registration-is-disabled-by-the-administrators"
        );
        assert_eq!(norm(&"1".repeat(40)), "1".repeat(40));
    }

    #[test]
    fn the_stub_origin_is_replaced_with_and_without_scheme() {
        assert_eq!(
            norm("http://127.0.0.1:54321/realms/vezha-test"),
            "<origin>/realms/vezha-test"
        );
        assert_eq!(
            norm("connect to 127.0.0.1:8080 failed"),
            "connect to <origin> failed"
        );
        assert_eq!(norm("http://localhost:3000/x"), "<origin>/x");
        assert_eq!(norm("http://[::1]:9/x"), "<origin>/x");
        // a public host is left alone
        assert_eq!(
            norm("https://auth.vezha.test/realms/vezha-test"),
            "https://auth.vezha.test/realms/vezha-test"
        );
    }

    #[test]
    fn json_is_normalised_recursively_with_sorted_keys() {
        let input = serde_json::json!({
            "zeta": 1,
            "alpha": { "id": UUID_A, "again": UUID_A, "other": UUID_B },
            "list": [ { "expiresAt": "2026-11-16T10:11:12.5+00:00" }, "plain" ],
            "number": 42,
            "flag": true,
            "nothing": null,
        });
        let out = Normalizer::new().json(&input);
        let text = serde_json::to_string(&out).unwrap();
        assert_eq!(
            text,
            r#"{"alpha":{"again":"<uuid-1>","id":"<uuid-1>","other":"<uuid-2>"},"flag":true,"list":[{"expiresAt":"<ts>"},"plain"],"nothing":null,"number":42,"zeta":1}"#
        );
    }

    #[test]
    fn secret_named_keys_are_redacted_even_without_a_known_shape() {
        let input = serde_json::json!({
            "accessToken": JWT,
            "refreshToken": "short-opaque",
            "refresh_token": "x",
            "password": "pw",
            "client-secret": "s",
            "empty": "",
            "emptyToken": "",
            "token": "",
            "name": "visible",
        });
        let out = Normalizer::new().json(&input);
        assert_eq!(
            out["accessToken"], "<jwt>",
            "a recognised class keeps its own placeholder"
        );
        assert_eq!(out["refreshToken"], "<secret>");
        assert_eq!(out["refresh_token"], "<secret>");
        assert_eq!(out["password"], "<secret>");
        assert_eq!(out["client-secret"], "<secret>");
        assert_eq!(out["token"], "", "an empty value says there is no secret");
        assert_eq!(out["name"], "visible");
    }

    #[test]
    fn normalising_is_idempotent() {
        let input = serde_json::json!({
            "id": UUID_A, "t": "2026-11-16T10:11:12Z", "jwt": JWT,
            "u": "http://127.0.0.1:1234/x", "accessToken": "abc",
            "tok": "0123456789abcdef0123456789abcdef0123",
        });
        let once = Normalizer::new().json(&input);
        let twice = Normalizer::new().json(&once);
        assert_eq!(once, twice);
        let text = "a 2026-11-16T10:11:12Z b http://127.0.0.1:5/y c ".to_string() + UUID_A;
        let once = norm(&text);
        assert_eq!(norm(&once), once);
    }

    #[test]
    fn header_allowlist_drops_everything_else() {
        let mut n = Normalizer::new();
        assert_eq!(
            n.header("Content-Type", "application/json"),
            Some("application/json".to_string())
        );
        assert_eq!(
            n.header("Location", &format!("http://127.0.0.1:99/a/{UUID_A}")),
            Some("<origin>/a/<uuid-1>".to_string())
        );
        for dropped in [
            "date",
            "content-length",
            "server",
            "x-request-id",
            "authorization",
            "etag",
        ] {
            assert_eq!(n.header(dropped, "whatever"), None, "{dropped}");
        }
    }

    #[test]
    fn set_cookie_keeps_name_and_attributes_but_never_the_value() {
        let mut n = Normalizer::new();
        assert_eq!(
            n.header(
                "set-cookie",
                &format!(
                    "auth_token={JWT}; HttpOnly; SameSite=Strict; Path=/; Max-Age=299; Secure"
                )
            ),
            Some(
                "auth_token=<value>; HttpOnly; SameSite=Strict; Path=/; Max-Age=<secs>; Secure"
                    .to_string()
            )
        );
        // a clearing cookie: empty value and Max-Age=0 are kept, they carry meaning
        assert_eq!(
            n.header(
                "set-cookie",
                "csrf_token=; SameSite=Strict; Path=/; Max-Age=0; Secure"
            ),
            Some("csrf_token=; SameSite=Strict; Path=/; Max-Age=0; Secure".to_string())
        );
        assert_eq!(
            n.header(
                "set-cookie",
                "a=b; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/"
            ),
            Some("a=<value>; Expires=<date>; Path=/".to_string())
        );
    }

    fn response(status: u16, headers: &[(&str, &str)], body: &str) -> HttpResponse {
        let mut map = HeaderMap::new();
        for (k, v) in headers {
            map.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        HttpResponse {
            status: StatusCode::from_u16(status).unwrap(),
            headers: map,
            body: body.as_bytes().to_vec().into(),
        }
    }

    fn case(method: &'static str, path: &'static str) -> SnapCase<'static> {
        SnapCase {
            method,
            path,
            notes: vec![],
            request_body: None,
        }
    }

    #[test]
    fn render_is_stable_sorted_and_redacted() {
        let body = format!(
            r#"{{"userId":"{UUID_A}","accessToken":"{JWT}","expiresAt":"2026-11-16T10:11:12Z"}}"#
        );
        let r = response(
            200,
            &[
                ("content-type", "application/json"),
                ("set-cookie", "csrf_token=abc; Path=/; Max-Age=300"),
                ("set-cookie", "auth_token=def; Path=/; Max-Age=300"),
                ("date", "Mon, 16 Nov 2026 10:11:12 GMT"),
                ("content-length", "12345"),
            ],
            &body,
        );
        let mut c = case("POST", "/api/auth/login");
        c.notes = vec!["auth: none".to_string()];
        c.request_body = Some(r#"{"password":"pw","email":"u@vezha.test"}"#);
        let rendered = render(&c, &r, BodyView::Full);
        let expected = "\
POST /api/auth/login
> auth: none
> body: {\"email\":\"u@vezha.test\",\"password\":\"<secret>\"}

200 OK
content-type: application/json
set-cookie: csrf_token=<value>; Path=/; Max-Age=<secs>
set-cookie: auth_token=<value>; Path=/; Max-Age=<secs>

{
  \"accessToken\": \"<jwt>\",
  \"expiresAt\": \"<ts>\",
  \"userId\": \"<uuid-1>\"
}
";
        assert_eq!(rendered, expected);
        assert_eq!(render(&c, &r, BodyView::Full), rendered, "deterministic");
        assert!(!rendered.contains('\r'));
    }

    #[test]
    fn render_handles_text_empty_binary_and_digest_bodies() {
        let text = render(
            &case("GET", "/healthz"),
            &response(200, &[("content-type", "text/plain")], "ok"),
            BodyView::Full,
        );
        assert!(text.ends_with("\nok\n"), "{text}");
        let nl = render(
            &case("GET", "/x"),
            &response(200, &[], "ok\n"),
            BodyView::Full,
        );
        assert!(nl.ends_with("\nok\n<ends with a newline>\n"), "{nl}");
        let empty = render(&case("GET", "/x"), &response(404, &[], ""), BodyView::Full);
        assert!(
            empty.ends_with("404 Not Found\n\n<empty body>\n"),
            "{empty}"
        );
        let mut bin = response(200, &[], "");
        bin.body = vec![0xff, 0xfe, 0x00].into();
        assert!(
            render(&case("GET", "/x"), &bin, BodyView::Full).ends_with("<binary body, 3 bytes>\n")
        );
        let big = response(200, &[("content-type", "application/json")], r#"{"a":1}"#);
        let digest = render(&case("GET", "/x"), &big, BodyView::Digest);
        assert!(
            digest.contains("<body not recorded: 7 bytes after LF normalisation, sha256 "),
            "{digest}"
        );
        // a changed byte changes the digest
        let other = response(200, &[("content-type", "application/json")], r#"{"a":2}"#);
        assert_ne!(digest, render(&case("GET", "/x"), &other, BodyView::Digest));
        // CRLF and LF checkouts of the same text give the same digest
        let crlf = response(200, &[], "{\r\n\"a\": 1\r\n}\r\n");
        let lf_only = response(200, &[], "{\n\"a\": 1\n}\n");
        assert_eq!(
            render(&case("GET", "/x"), &crlf, BodyView::Digest),
            render(&case("GET", "/x"), &lf_only, BodyView::Digest)
        );
    }

    #[test]
    fn render_numbers_uuids_across_request_and_response() {
        let r = response(
            200,
            &[("content-type", "application/json")],
            &format!(r#"{{"id":"{UUID_A}"}}"#),
        );
        let path = format!("/api/x/{UUID_A}");
        let c = SnapCase {
            method: "GET",
            path: &path,
            notes: vec![],
            request_body: None,
        };
        let rendered = render(&c, &r, BodyView::Full);
        assert!(rendered.starts_with("GET /api/x/<uuid-1>\n"), "{rendered}");
        assert!(rendered.contains("\"id\": \"<uuid-1>\""), "{rendered}");
    }

    // ---- diff -------------------------------------------------------------

    #[test]
    fn diff_is_empty_for_equal_texts_and_readable_otherwise() {
        assert_eq!(line_diff("a\nb\n", "a\nb\n"), "");
        let diff = line_diff(
            "one\ntwo\nthree\nfour\nfive\n",
            "one\ntwo\nTHREE\nfour\nfive\n",
        );
        assert_eq!(
            diff,
            "@@ expected line 1, actual line 1 @@\n  one\n  two\n- three\n+ THREE\n  four\n  five"
        );
    }

    #[test]
    fn diff_shows_insertions_and_deletions_with_line_numbers() {
        let expected: String = (1..=20).map(|i| format!("line {i}\n")).collect();
        let mut lines: Vec<String> = (1..=20).map(|i| format!("line {i}")).collect();
        lines.remove(14); // delete "line 15"
        lines.insert(2, "inserted".to_string());
        let actual = lines.join("\n") + "\n";
        let diff = line_diff(&expected, &actual);
        assert!(diff.contains("+ inserted"), "{diff}");
        assert!(diff.contains("- line 15"), "{diff}");
        assert_eq!(diff.matches("@@").count(), 4, "two separate hunks: {diff}");
        assert!(
            diff.contains("@@ expected line 1, actual line 1 @@"),
            "{diff}"
        );
        assert!(
            !diff.contains("line 9"),
            "far lines are not dragged in: {diff}"
        );
    }

    #[test]
    fn diff_is_capped() {
        let expected: String = (0..500).map(|i| format!("a{i}\n")).collect();
        let actual: String = (0..500).map(|i| format!("b{i}\n")).collect();
        let diff = line_diff(&expected, &actual);
        assert!(diff.lines().count() <= DIFF_MAX_LINES + 1);
        assert!(diff.contains("more diff lines not shown"));
    }

    // ---- files ------------------------------------------------------------

    /// A unique temp directory removed on drop (our own, under the OS temp).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "vezha-snapshot-test-{label}-{}",
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_missing_snapshot_fails_and_never_records_itself() {
        let tmp = TempDir::new("missing");
        let err = check_snapshot(&tmp.0, "suite", "case", "hello\n", false).unwrap_err();
        assert!(err.contains("snapshot missing for `suite/case`"), "{err}");
        assert!(err.contains("case.snap"), "names the file: {err}");
        assert!(err.contains("VEZHA_UPDATE_SNAPSHOTS=1"), "{err}");
        assert!(err.contains("hello"), "shows the actual output: {err}");
        assert!(
            !tmp.0.join("suite").join("case.snap").exists(),
            "nothing was written"
        );
    }

    #[test]
    fn a_matching_snapshot_passes_and_leaves_the_file_alone() {
        let tmp = TempDir::new("match");
        check_snapshot(&tmp.0, "s", "c", "a\nb\n", true).unwrap();
        let path = tmp.0.join("s").join("c.snap");
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(
            check_snapshot(&tmp.0, "s", "c", "a\nb\n", false),
            Ok(SnapshotOutcome::Matched)
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
    }

    #[test]
    fn a_mismatch_fails_with_a_readable_diff_naming_the_file() {
        let tmp = TempDir::new("mismatch");
        check_snapshot(&tmp.0, "s", "c", "status: 200\nbody: ok\n", true).unwrap();
        let err = check_snapshot(&tmp.0, "s", "c", "status: 500\nbody: ok\n", false).unwrap_err();
        assert!(err.contains("snapshot mismatch for `s/c`"), "{err}");
        assert!(err.contains("c.snap"), "names the file: {err}");
        assert!(err.contains("- status: 200"), "{err}");
        assert!(err.contains("+ status: 500"), "{err}");
        assert!(err.contains("VEZHA_UPDATE_SNAPSHOTS=1"), "{err}");
        // and the file is untouched
        let on_disk = std::fs::read_to_string(tmp.0.join("s").join("c.snap")).unwrap();
        assert_eq!(on_disk, "status: 200\nbody: ok\n");
    }

    #[test]
    fn update_mode_creates_then_updates_then_reports_matched() {
        let tmp = TempDir::new("update");
        assert_eq!(
            check_snapshot(&tmp.0, "s", "c", "v1\n", true),
            Ok(SnapshotOutcome::Created)
        );
        assert_eq!(
            check_snapshot(&tmp.0, "s", "c", "v2\n", true),
            Ok(SnapshotOutcome::Updated)
        );
        assert_eq!(
            check_snapshot(&tmp.0, "s", "c", "v2\n", true),
            Ok(SnapshotOutcome::Matched)
        );
        assert_eq!(
            std::fs::read_to_string(tmp.0.join("s/c.snap")).unwrap(),
            "v2\n"
        );
        // without the switch the old value is a failure again
        assert!(check_snapshot(&tmp.0, "s", "c", "v3\n", false).is_err());
    }

    #[test]
    fn line_endings_are_normalised_on_read_and_write() {
        let tmp = TempDir::new("eol");
        // A snapshot checked out with CRLF (autocrlf) still matches...
        let path = tmp.0.join("s").join("c.snap");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "a\r\nb\r\n").unwrap();
        assert_eq!(
            check_snapshot(&tmp.0, "s", "c", "a\nb\n", false),
            Ok(SnapshotOutcome::Matched)
        );
        // ...and so does CRLF output; writing always stores LF.
        assert_eq!(
            check_snapshot(&tmp.0, "s", "c", "a\r\nb\r\n", false),
            Ok(SnapshotOutcome::Matched)
        );
        check_snapshot(&tmp.0, "s", "d", "x\r\ny\r\n", true).unwrap();
        assert_eq!(std::fs::read(tmp.0.join("s/d.snap")).unwrap(), b"x\ny\n");
    }

    #[test]
    fn suite_and_case_names_cannot_escape_the_snapshot_directory() {
        let base = Path::new("base");
        for bad in ["", "../x", "a/b", "a\\b", "a.b", "a b"] {
            assert!(snapshot_path(base, "s", bad).is_err(), "{bad:?}");
            assert!(snapshot_path(base, bad, "c").is_err(), "{bad:?}");
        }
        assert!(snapshot_path(base, "health_auth", "login-ok_1").is_ok());
    }

    #[test]
    fn recorded_names_lists_snap_files_only() {
        let tmp = TempDir::new("list");
        check_snapshot(&tmp.0, "s", "b", "1\n", true).unwrap();
        check_snapshot(&tmp.0, "s", "a", "1\n", true).unwrap();
        std::fs::write(tmp.0.join("s").join("notes.txt"), "x").unwrap();
        assert_eq!(
            recorded_names(&tmp.0, "s"),
            vec!["a".to_string(), "b".to_string()]
        );
        assert!(recorded_names(&tmp.0, "absent").is_empty());
    }

    #[test]
    fn only_the_exact_value_one_requests_an_update() {
        // `update_requested` reads the process environment, which parallel
        // tests must not mutate; this test therefore only asserts the
        // contract on the current (unset or set) value without changing it.
        let value = std::env::var("VEZHA_UPDATE_SNAPSHOTS").ok();
        assert_eq!(update_requested(), value.as_deref() == Some("1"));
    }
}
