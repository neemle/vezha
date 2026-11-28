//! The read tools (VEZHA-25 A5): `list_servers`, `list_directory`, `stat_path`, `read_file`, each
//! mapped to the agent's file commands (`FS_LIST`, `FS_STAT`, `FS_READ`) through the platform's own
//! command path (`execute_agent_command`: the local hub, or the relay when the agent is on another
//! node). The wire contract is `agent_control.proto`; what this file adds is the READER of the agent's
//! answer, the envelope of what the client gets, and the rules around the call.
//!
//! # The reader (requirements N1 and N10 of the A1 QA, R1 of the A1 TL review)
//!
//! `CommandResult.success` and `CommandResult.error` are the AUTHORITY: a failure carries the string
//! `mcp_fs_<code>`, which is mapped by [`AGENT_CODES`]. An answer is trusted only when `success` is true,
//! the body is standard base64 with padding (strict), decodes as the expected message, and its RAW `error`
//! field is 0 (the generated accessor of a code this build does not know reads as 0 = "no error", so the
//! raw number is what is tested, through `mcp::agent_answer_failed`). A truncated body (a valid EMPTY
//! message) is a failure wherever the message has a field that must be there (the `sha256` of a read, the
//! `entry` of a stat); a read whose data does not hash to its `sha256`, whose offset is not the one asked
//! for, that is longer than asked or whose next offset does not follow from its data is a failure; a text
//! read whose data is not UTF-8 is a failure, never converted. Residual: an EMPTY directory encodes to an
//! empty message, which cannot be told from a truncated one, so an empty listing is accepted (it can
//! only show less, never more).
//!
//! # The envelope
//!
//! Everything a client gets from a file tool is data from a host that may hold text written by an
//! attacker, so it is a typed envelope: `{untrusted: true, kind, server_id, path, ..., bytes, truncated,
//! sha256}`. File content is only ever a JSON string inside it. Control characters other than newline
//! and tab and escape sequences are escaped, and every invisible character (the class
//! `token::is_unsafe_char`: the Unicode tag block, the variation selectors, bidirectional controls,
//! zero-width and format characters) is removed from the TEXT shown (`sanitized` says so); `bytes` and
//! `sha256` are those of the raw chunk as the host read it (of the PREFIX that is shown when the size cap
//! below cut the text), so an owner can prove what a client received without the platform keeping it.
//! The same two numbers go in the audit row, and nothing else of the content.
//!
//! A result is at most [`RESULT_MAX_BYTES`] (512 KiB) serialised, both copies of the body counted and
//! every escape: what does not fit is cut at an entry or a character and flagged `truncated` and `capped`
//! (QA-7, QA-6).

use std::collections::HashMap;
use std::sync::Arc;

use axum::http::StatusCode;
use base64::Engine as _;
use prost::Message;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{
    Args, Caller, Done, Failure, Plan, ReadSlot, ToolDef, ToolReply, audit_refused, charge_daily,
    listed, performed, refused, too_many,
};
use crate::AppState;
use crate::mcp::audit::{Outcome, Permit};
use crate::mcp::authz::{self, Denial, FS_READ, Granted};
use crate::mcp::repo::{Db, GrantRow};
use crate::mcp::token::is_unsafe_char;
use crate::proto::v1 as grpc;

/// The longest path (bytes), the cap of the proto.
pub(crate) const PATH_MAX_BYTES: usize = 4096;
/// The longest cursor (bytes).
pub(crate) const CURSOR_MAX_BYTES: usize = 1024;
/// Entries per page: the tool's default and the agent's cap.
pub(crate) const LIST_DEFAULT: u32 = 200;
pub(crate) const LIST_MAX: u32 = 1000;
/// Bytes per read: the tool's default (a chunk of 256 KiB is about 65 000 tokens of context), the cap of
/// a text read and the cap of a base64 read.
pub(crate) const READ_DEFAULT: u32 = 32 * 1024;
pub(crate) const READ_MAX_TEXT: u32 = 256 * 1024;
pub(crate) const READ_MAX_BINARY: u32 = 64 * 1024;
/// The longest base64 text of an answer (the contract's cap).
pub(crate) const ANSWER_MAX_CHARS: usize = 400_000;
/// The roots one command may carry (the proto's caps).
const ROOTS_MAX: usize = 64;

/// Is `path` a path this endpoint forwards: absolute, 1 to 4096 bytes, no NUL, no `..` component? The
/// agent checks the same and more; refusing here saves the round trip and is a guard of its own.
pub(crate) fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= PATH_MAX_BYTES
        && path.starts_with('/')
        && !path.contains('\0')
        && !path.split('/').any(|component| component == "..")
}

/// The roots of a call from the stored cloud roots (a JSON array of strings): only those within the
/// proto's caps, at most 64. Empty means there is nothing to grant, and no file command is sent.
pub(crate) fn roots_of(json: Option<&str>) -> Vec<String> {
    let Some(list) = json.and_then(|text| serde_json::from_str::<Vec<String>>(text).ok()) else {
        return Vec::new();
    };
    let mut roots: Vec<String> = Vec::new();
    for root in list {
        if root.starts_with('/')
            && root.len() <= PATH_MAX_BYTES
            && !root.contains('\0')
            && !roots.contains(&root)
        {
            roots.push(root);
        }
        if roots.len() == ROOTS_MAX {
            break;
        }
    }
    roots
}

// ---------------------------------------------------------------------------------------------
// the text a client is shown
// ---------------------------------------------------------------------------------------------

/// The most a RESULT of a file tool may be once serialised, the structured body AND the text copy of it
/// together (QA-7). A chunk of control characters is escaped to 6 bytes each, and the result carries the
/// body twice, so without a cap 256 KiB read was answered with about 3.5 MiB. The text shown is cut at
/// what fits, whole characters only, and the answer says so (`truncated`, `capped`).
pub(crate) const RESULT_MAX_BYTES: usize = 512 * 1024;

/// Is `c` removed from shown text (QA-8)? Every character that is invisible or reorders text, as a class
/// (`token::is_unsafe_char`: the one predicate of the names, the roots and this text) except the control
/// characters, which are escaped to a visible form instead.
fn is_invisible(c: char) -> bool {
    is_unsafe_char(c) && !c.is_control()
}

/// The text of `raw` as shown to a client, and whether it differs from `raw`: a control character other
/// than newline and tab (an ANSI escape sequence is made of them) becomes its visible `\u{..}` form, and
/// an invisible character is removed. (The reader of a file chunk uses [`sanitize_within`], the same with a
/// budget; this is the plain form the tests drive.)
#[cfg(test)]
pub(crate) fn sanitize(raw: &str) -> (String, bool) {
    let (text, changed, _) = sanitize_within(raw, true, usize::MAX);
    (text, changed)
}

/// [`sanitize`] for a NAME (a path, a file name, a server name): one line, so a newline and a tab are
/// escaped too.
pub(crate) fn sanitize_line(raw: &str) -> String {
    sanitize_within(raw, false, usize::MAX).0
}

/// What one character costs in a serialised RESULT, both copies of it: in the body (a JSON string) and
/// again in the text copy (the JSON of the body inside a JSON string). A plain character costs its UTF-8
/// length twice, a quote or a backslash 2 + 4, a newline or a tab 2 + 3. The escape the sanitiser writes
/// for a control character is made of plain characters (a backslash among them), so it is charged by
/// the characters it is made of.
fn rendered_cost(c: char) -> usize {
    match c {
        '"' | '\\' => 6,
        '\n' | '\t' => 5,
        c if u32::from(c) < 0x20 => 13,
        c => 2 * c.len_utf8(),
    }
}

/// The sanitiser, cut at a budget: the shown text, whether it differs from `raw`, and how many bytes of
/// `raw` it stands for (`raw.len()` unless the next character would not fit in `budget` rendered bytes).
fn sanitize_within(raw: &str, keep_whitespace: bool, budget: usize) -> (String, bool, usize) {
    let mut out = String::with_capacity(raw.len().min(budget));
    let mut changed = false;
    let mut spent = 0usize;
    for (index, c) in raw.char_indices() {
        let whitespace = c == '\n' || c == '\t';
        if is_invisible(c) {
            changed = true;
        } else if c.is_control() && !(whitespace && keep_whitespace) {
            let escape = format!("\\u{{{:x}}}", u32::from(c));
            let cost: usize = escape.chars().map(rendered_cost).sum();
            if spent.saturating_add(cost) > budget {
                return (out, changed, index);
            }
            spent += cost;
            changed = true;
            out.push_str(&escape);
        } else {
            let cost = rendered_cost(c);
            if spent.saturating_add(cost) > budget {
                return (out, changed, index);
            }
            spent += cost;
            out.push(c);
        }
    }
    (out, changed, raw.len())
}

/// What a serialised JSON text costs in a result, both copies of it (see [`rendered_cost`]): its length
/// twice and one more byte for every quote and backslash (escaped again in the text copy).
fn rendered_len(json: &str) -> usize {
    2 * json.len() + json.bytes().filter(|b| matches!(b, b'"' | b'\\')).count()
}

/// The size of a finished reply as it goes out: the whole `result` object of `tools/call`.
fn result_len(reply: &ToolReply) -> usize {
    reply.clone().into_result().to_string().len()
}

/// A reply that is over [`RESULT_MAX_BYTES`] (a bug of the budgets above if it ever happens) is not
/// sent: the answer is "over a size limit" and the row says so.
fn within_the_cap(done: Done) -> Done {
    within_the_cap_of(done, RESULT_MAX_BYTES)
}

fn within_the_cap_of(done: Done, cap: usize) -> Done {
    if done.outcome == Outcome::Ok && result_len(&done.reply) > cap {
        return failed(Fail::Agent(4));
    }
    done
}

/// Is `path` inside one of `roots` (equal, or below one by whole components, `//` and `/./` collapsed;
/// `/` covers everything)? A lexical check on what the platform sent; the agent decides on the real path.
pub(crate) fn within_roots(roots: &[String], path: &str) -> bool {
    fn components(path: &str) -> Vec<&str> {
        path.split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect()
    }
    let wanted = components(path);
    roots.iter().any(|root| {
        let root = components(root);
        root.len() <= wanted.len() && wanted[..root.len()] == root[..]
    })
}

/// The re-check of the roots (QA-4): the same SET of roots as the call was sent with is the decision the
/// agent enforced; a different set lets the bytes out only when `path` is still inside one of the roots
/// of now (an unknown path, or no roots at all, stops them).
pub(crate) fn roots_still_cover(sent: Option<&str>, now: Option<&str>, path: Option<&str>) -> bool {
    let (mut sent, mut now) = (roots_of(sent), roots_of(now));
    sent.sort();
    now.sort();
    sent == now || path.is_some_and(|path| within_roots(&now, path))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

// ---------------------------------------------------------------------------------------------
// the reader of the agent's answer
// ---------------------------------------------------------------------------------------------

/// What `execute_agent_command` handed back, before any of it is believed.
#[derive(Clone, Debug, Default)]
pub(crate) struct Answer {
    pub(crate) success: bool,
    pub(crate) output: Option<String>,
    pub(crate) error: Option<String>,
}

/// Why a call to the agent did not give a usable answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fail {
    /// The agent refused with this RAW code (a number this build may not know).
    Agent(i32),
    /// A refusal text that names no code this build knows (a later contract, or nonsense).
    Unknown,
    /// The answer is not one the contract allows (not base64, not the message, truncated, hash or
    /// offset that does not match, a text that disagrees with itself).
    BadResponse,
    /// Nothing came back within the tool's deadline.
    Timeout,
    /// The agent is not connected, or the way to it broke.
    Unavailable,
}

/// The table of the agent's error codes: raw number, the stable word (`mcp_fs_<code>`, the agent's own
/// string), the fixed message a client gets and whether trying again later may work. Complete for every
/// `FsErrorCode` but 0 (a test walks the generated enum). The messages never carry a path, a detail of
/// the host or an error text.
pub(crate) const AGENT_CODES: [(i32, &str, &str, bool); 11] = [
    (
        1,
        "mcp_fs_disabled",
        "file access is not enabled on this host",
        false,
    ),
    (
        2,
        "mcp_fs_denied",
        "the path is not allowed on this host",
        false,
    ),
    (3, "mcp_fs_not_found", "the path does not exist", false),
    (
        4,
        "mcp_fs_too_large",
        "the request or the answer is over a size limit",
        false,
    ),
    (
        5,
        "mcp_fs_not_regular",
        "the path is not of the kind this tool works on",
        false,
    ),
    (
        6,
        "mcp_fs_binary",
        "the file looks binary: read it with encoding=base64",
        false,
    ),
    (
        7,
        "mcp_fs_io_error",
        "the host could not read the path",
        false,
    ),
    (
        8,
        "mcp_fs_unsupported_platform",
        "this host cannot offer file access",
        false,
    ),
    (
        9,
        "mcp_fs_bad_request",
        "the host did not accept the request",
        false,
    ),
    (
        10,
        "mcp_fs_busy",
        "the host is serving the most file requests it may: try again shortly",
        true,
    ),
    (
        11,
        "mcp_fs_timeout",
        "the host gave up before it finished: try again",
        true,
    ),
];

const UNKNOWN_CODE: (&str, &str, bool) = (
    "mcp_fs_unknown",
    "the host answered with an error this server does not know",
    false,
);

impl Fail {
    /// The stable word, the fixed message and the retry hint of a failure.
    pub(crate) fn info(self) -> (&'static str, &'static str, bool) {
        match self {
            Fail::Agent(raw) => AGENT_CODES
                .iter()
                .find(|(code, ..)| *code == raw)
                .map_or(UNKNOWN_CODE, |(_, reason, message, retry)| {
                    (*reason, *message, *retry)
                }),
            Fail::Unknown => UNKNOWN_CODE,
            Fail::BadResponse => (
                "agent_bad_response",
                "the host's answer was not one the protocol allows and was dropped",
                false,
            ),
            Fail::Timeout => (
                "timeout",
                "the host did not answer in time: try again",
                true,
            ),
            Fail::Unavailable => (
                "agent_unavailable",
                "the agent of this server is not reachable",
                true,
            ),
        }
    }

    /// How the audit row calls the end: a refusal of the path is `denied`, everything else `error`.
    fn outcome(self) -> Outcome {
        match self {
            Fail::Agent(2) => Outcome::Denied,
            _ => Outcome::Error,
        }
    }
}

/// The raw code a `mcp_fs_<name>` text names, when this build knows the name and it is not 0.
pub(crate) fn code_from_text(text: &str) -> Option<i32> {
    let name = text.strip_prefix("mcp_fs_")?;
    (1..=255).find(|raw| {
        grpc::FsErrorCode::try_from(*raw).is_ok_and(|code| {
            code.as_str_name()
                .strip_prefix("FS_ERROR_CODE_")
                .is_some_and(|short| short.eq_ignore_ascii_case(name))
        })
    })
}

/// Decodes the body of an answer: at most [`ANSWER_MAX_CHARS`], standard base64 with padding (strict:
/// no other alphabet, no missing padding, no blanks, no stray bits), then the message.
pub(crate) fn decode_body<M: Message + Default>(text: &str) -> Result<M, Fail> {
    if text.len() > ANSWER_MAX_CHARS {
        return Err(Fail::BadResponse);
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| Fail::BadResponse)?;
    M::decode(bytes.as_slice()).map_err(|_| Fail::BadResponse)
}

/// The reader rules of the contract, in one place. `raw_error` reads the RAW `error` field of the body;
/// `body_required` is whether an answer with no body at all can be a success (a directory listing of an
/// empty directory has none).
pub(crate) fn read_answer<M: Message + Default>(
    answer: &Answer,
    raw_error: impl Fn(&M) -> i32,
    body_required: bool,
) -> Result<M, Fail> {
    let text = answer.error.as_deref().filter(|text| !text.is_empty());
    if !answer.success {
        let Some(text) = text else {
            return Err(Fail::BadResponse);
        };
        let Some(code) = code_from_text(text) else {
            return Err(Fail::Unknown);
        };
        // the text decides; a body that says another code is reported, not believed
        if let Some(body) = answer.output.as_deref().filter(|body| !body.is_empty())
            && let Ok(body) = decode_body::<M>(body)
        {
            let echoed = raw_error(&body);
            if echoed != 0 && echoed != code {
                tracing::warn!(
                    text_code = code,
                    body_code = echoed,
                    "mcp: the agent's answer disagrees with itself"
                );
            }
        }
        return Err(Fail::Agent(code));
    }
    if text.is_some() {
        return Err(Fail::BadResponse);
    }
    let body = match answer.output.as_deref().filter(|output| !output.is_empty()) {
        Some(output) => decode_body::<M>(output)?,
        None if body_required => return Err(Fail::BadResponse),
        None => M::default(),
    };
    let raw = raw_error(&body);
    if crate::mcp::agent_answer_failed(true, raw) {
        return Err(Fail::Agent(raw));
    }
    Ok(body)
}

fn failed(fail: Fail) -> Done {
    let (reason, message, retryable) = fail.info();
    Done {
        reply: ToolReply::error(reason, message, retryable),
        outcome: fail.outcome(),
        reason: Some(reason),
        bytes: None,
        sha256: None,
    }
}

/// A name that is a last path component: not empty, no `/`, no NUL, at most the longest path.
fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= PATH_MAX_BYTES && !name.contains(['/', '\0'])
}

fn entry_type(raw: i32) -> &'static str {
    match raw {
        1 => "file",
        2 => "directory",
        3 => "symlink",
        // (UNSPECIFIED and a number of a later contract read as OTHER)
        _ => "other",
    }
}

fn entry_json(entry: &grpc::FsEntry) -> Option<Value> {
    if !valid_name(&entry.name) {
        return None;
    }
    let name = sanitize_line(&entry.name);
    Some(json!({
        "name": name,
        "type": entry_type(entry.r#type),
        "size": entry.size,
        "modified_unix": entry.mtime_unix,
        "mode": format!("{:04o}", entry.mode & 0o7777),
    }))
}

// ---------------------------------------------------------------------------------------------
// shaping one answer into the envelope (pure: the plain tier drives every rule)
// ---------------------------------------------------------------------------------------------

/// The room a result keeps for the fields that change with what is shown (counts, digits of offsets, the
/// `capped` flag): the budgets below are taken from a skeleton and this much is left over.
const RESULT_MARGIN: usize = 8 * 1024;

/// The envelope of a `list_directory` answer.
pub(crate) fn shape_list(server: Uuid, path: &str, answer: Result<Answer, Fail>) -> Done {
    shape_list_within(server, path, answer, RESULT_MAX_BYTES)
}

/// [`shape_list`] with the size cap of the whole result as a parameter (a test makes it small). A page
/// whose entries do not all fit is cut at an entry, shown as `truncated` with `capped: true` and NO
/// `next_cursor` (the agent's cursor stands for the end of the whole page, so using it would skip the
/// entries that were cut: ask again with a smaller `limit`); a page cut to nothing is therefore never
/// shown as an empty directory (QA-6).
pub(crate) fn shape_list_within(
    server: Uuid,
    path: &str,
    answer: Result<Answer, Fail>,
    cap: usize,
) -> Done {
    let answer = match answer {
        Ok(answer) => answer,
        Err(fail) => return failed(fail),
    };
    let response = match read_answer::<grpc::FsListResponse>(&answer, |m| m.error, false) {
        Ok(response) => response,
        Err(fail) => return failed(fail),
    };
    if response.entries.len() > LIST_MAX as usize
        || response.next_cursor.len() > CURSOR_MAX_BYTES
        || response.next_cursor.chars().any(char::is_control)
    {
        return failed(Fail::BadResponse);
    }
    let mut all = Vec::with_capacity(response.entries.len());
    for entry in &response.entries {
        match entry_json(entry) {
            Some(entry) => all.push(entry),
            None => return failed(Fail::BadResponse),
        }
    }
    let list_body = |entries: Vec<Value>, capped: bool| {
        let count = entries.len();
        let entries = Value::Array(entries);
        let serialised = entries.to_string();
        let sha256 = sha256_hex(serialised.as_bytes());
        let bytes = serialised.len() as u64;
        let truncated = capped || !response.next_cursor.is_empty();
        let mut body = json!({
            "untrusted": true,
            "kind": "directory",
            "server_id": server,
            "path": sanitize_line(path),
            "entries": entries,
            "count": count,
            "skipped": response.skipped,
            "bytes": bytes,
            "truncated": truncated,
            "sha256": sha256,
        });
        if capped {
            body["capped"] = json!(true);
        } else if truncated {
            body["next_cursor"] = json!(response.next_cursor);
        }
        (body, bytes, sha256)
    };
    // what the answer costs with no entry in it, and what is left for the entries
    let (skeleton, ..) = list_body(Vec::new(), false);
    let mut room = cap
        .saturating_sub(result_len(&ToolReply::ok(skeleton)))
        .saturating_sub(RESULT_MARGIN);
    let mut kept = Vec::with_capacity(all.len());
    for entry in &all {
        let cost = rendered_len(&entry.to_string()) + 2;
        if cost > room {
            break;
        }
        room -= cost;
        kept.push(entry.clone());
    }
    let capped = kept.len() < all.len();
    let (body, bytes, sha256) = list_body(kept, capped);
    within_the_cap_of(
        Done {
            reply: ToolReply::ok(body),
            outcome: Outcome::Ok,
            reason: None,
            bytes: Some(bytes),
            sha256: Some(sha256),
        },
        cap,
    )
}

/// The envelope of a `stat_path` answer.
pub(crate) fn shape_stat(server: Uuid, path: &str, answer: Result<Answer, Fail>) -> Done {
    let answer = match answer {
        Ok(answer) => answer,
        Err(fail) => return failed(fail),
    };
    let response = match read_answer::<grpc::FsStatResponse>(&answer, |m| m.error, true) {
        Ok(response) => response,
        Err(fail) => return failed(fail),
    };
    // (a truncated answer is a valid message with no entry)
    let Some(entry) = response.entry.as_ref().and_then(entry_json) else {
        return failed(Fail::BadResponse);
    };
    let serialised = entry.to_string();
    let sha256 = sha256_hex(serialised.as_bytes());
    let bytes = serialised.len() as u64;
    let body = json!({
        "untrusted": true,
        "kind": "stat",
        "server_id": server,
        "path": sanitize_line(path),
        "entry": entry,
        "bytes": bytes,
        "truncated": false,
        "sha256": sha256,
    });
    within_the_cap(Done {
        reply: ToolReply::ok(body),
        outcome: Outcome::Ok,
        reason: None,
        bytes: Some(bytes),
        sha256: Some(sha256),
    })
}

/// What a read asked for, to be compared with what came back.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReadAsk {
    pub(crate) offset: u64,
    pub(crate) length: u32,
    pub(crate) base64: bool,
}

/// The envelope of a `read_file` answer.
pub(crate) fn shape_read(
    server: Uuid,
    path: &str,
    ask: ReadAsk,
    answer: Result<Answer, Fail>,
) -> Done {
    shape_read_within(server, path, ask, answer, RESULT_MAX_BYTES)
}

/// [`shape_read`] with the size cap of the whole result as a parameter (a test makes it small). A text
/// chunk whose shown form does not fit (the escapes of control characters are longer than the bytes
/// they stand for) is cut at a character: the answer then stands for the PREFIX of the chunk that is
/// shown (`bytes` and `sha256` are those of that prefix, so what a client got can still be proved),
/// `truncated` and `capped` are true and `next_offset` continues right after it.
pub(crate) fn shape_read_within(
    server: Uuid,
    path: &str,
    ask: ReadAsk,
    answer: Result<Answer, Fail>,
    result_cap: usize,
) -> Done {
    let answer = match answer {
        Ok(answer) => answer,
        Err(fail) => return failed(fail),
    };
    let response = match read_answer::<grpc::FsReadResponse>(&answer, |m| m.error, true) {
        Ok(response) => response,
        Err(fail) => return failed(fail),
    };
    let data = response.data.as_slice();
    let cap = if ask.base64 {
        READ_MAX_BINARY
    } else {
        READ_MAX_TEXT
    };
    let length_ok = data.len() <= ask.length.min(cap) as usize;
    let hash_ok = response.sha256 == sha256_hex(data);
    let offset_ok = response.offset == ask.offset;
    // (while there is more, the next chunk starts exactly where this one ends)
    let next_ok =
        response.eof || response.next_offset == response.offset.saturating_add(data.len() as u64);
    if !(length_ok && hash_ok && offset_ok && next_ok) {
        return failed(Fail::BadResponse);
    }
    let file_body = |content: &str, sanitized: bool, encoding: &str, shown: &[u8], capped: bool| {
        let eof = response.eof && !capped;
        let digest = if capped {
            sha256_hex(shown)
        } else {
            response.sha256.clone()
        };
        let mut body = json!({
            "untrusted": true,
            "kind": "file",
            "server_id": server,
            "path": sanitize_line(path),
            "encoding": encoding,
            "content": content,
            "sanitized": sanitized,
            "offset": response.offset,
            "bytes": shown.len(),
            "sha256": digest,
            "truncated": !eof,
            "eof": eof,
            "total_size": response.total_size,
            "modified_unix": response.mtime_unix,
        });
        if capped {
            body["capped"] = json!(true);
            body["next_offset"] = json!(response.offset.saturating_add(shown.len() as u64));
        } else if !response.eof {
            body["next_offset"] = json!(response.next_offset);
        }
        body
    };
    let (content, sanitized, encoding, shown) = if ask.base64 {
        (
            base64::engine::general_purpose::STANDARD.encode(data),
            false,
            "base64",
            data,
        )
    } else {
        let Ok(text) = std::str::from_utf8(data) else {
            // the host promised text: bytes that are not are never converted
            return failed(Fail::BadResponse);
        };
        // what the answer costs with no content, and what is left for the content
        let room = result_cap
            .saturating_sub(result_len(&ToolReply::ok(file_body(
                "",
                false,
                "utf-8",
                &[],
                false,
            ))))
            .saturating_sub(RESULT_MARGIN);
        let (text, changed, consumed) = sanitize_within(text, true, room);
        (text, changed, "utf-8", &data[..consumed])
    };
    let capped = shown.len() < data.len();
    if capped && shown.is_empty() {
        // not even one character fits: nothing to show that could be continued from
        return failed(Fail::Agent(4));
    }
    let body = file_body(&content, sanitized, encoding, shown, capped);
    within_the_cap_of(
        Done {
            reply: ToolReply::ok(body),
            outcome: Outcome::Ok,
            reason: None,
            bytes: Some(shown.len() as u64),
            sha256: Some(if capped {
                sha256_hex(shown)
            } else {
                response.sha256.clone()
            }),
        },
        result_cap,
    )
}

// ---------------------------------------------------------------------------------------------
// asking the agent
// ---------------------------------------------------------------------------------------------

/// The EXECUTOR: sends one file command and waits for its answer, at most the tool's deadline. It takes
/// the `&Permit` (TL-A3-01: no permit, no call) and reads the server and the roots from it; `build` makes
/// the protobuf request from those roots. The request is the protobuf bytes in standard base64 under
/// `req` (the contract's carriage). Nothing of the answer is logged.
async fn ask_mcp_agent(
    state: &AppState,
    permit: &Permit<'_>,
    command: grpc::CommandType,
    build: impl FnOnce(Vec<String>) -> Vec<u8>,
) -> Result<Answer, Fail> {
    let server = permit.granted().server_id();
    let request = build(roots_of(permit.granted().roots_json()));
    let params = HashMap::from([(
        "req".to_string(),
        base64::engine::general_purpose::STANDARD.encode(request),
    )]);
    let call = crate::execute_agent_command(state, server, command as i32, params);
    match tokio::time::timeout(state.mcp.tool_timeout, call).await {
        Err(_) => Err(Fail::Timeout),
        Ok(Err(err)) => {
            tracing::warn!(%server, status = %err.status, "mcp: the agent could not be asked");
            Err(if err.status == StatusCode::GATEWAY_TIMEOUT {
                Fail::Timeout
            } else {
                Fail::Unavailable
            })
        }
        Ok(Ok(axum::Json(result))) => Ok(Answer {
            success: result.success,
            output: result.output,
            error: result.error,
        }),
    }
}

// ---------------------------------------------------------------------------------------------
// the tools
// ---------------------------------------------------------------------------------------------

/// What a call to a server needs before it may be sent: the grant (the roots are in it, and the executor
/// reads them from the `Permit` built on it) and a place at the gate.
struct Prepared {
    granted: Granted,
    slot: ReadSlot,
}

/// What `prepare` ends with when the call is not carried out: the answer for the client as it is.
type Early = Result<ToolReply, Failure>;

/// The rules before a call to ONE server is sent: the authorisation (every fact read again), the roots,
/// the per-server gate and, for a read, the byte budget of the token. Whatever refuses is written to the
/// audit through the coalescer and nothing is sent.
async fn prepare(
    state: &Arc<AppState>,
    caller: &Caller,
    def: &ToolDef,
    server: Uuid,
    path: &str,
    read_bytes: Option<u64>,
) -> Result<Prepared, Early> {
    let plan = |server: Option<Uuid>| Plan {
        tool: def.name,
        server,
        path: Some(path.to_string()),
        offset: None,
        length: read_bytes,
    };
    let guard = state.business_db.get().await.map_err(|err| {
        tracing::warn!(
            code = format_args!("0x{:08X}", err.code),
            "mcp: no database connection"
        );
        Err(Failure::Http(Denial::Unavailable.into_api_error()))
    })?;
    let decision = authz::authorize(Db::new(&guard), &caller.token, server, FS_READ).await;
    drop(guard);
    let granted = match decision {
        Ok(granted) => granted,
        Err(denial) => {
            // a server that is not the token's answers like one that does not exist, and its id is not
            // written into the row
            let named = (denial != Denial::ServerNotFound).then_some(server);
            audit_refused(
                state,
                caller,
                &plan(named),
                Outcome::Denied,
                denial.reason(),
            )
            .await;
            return Err(refused(denial));
        }
    };
    if roots_of(granted.roots_json()).is_empty() {
        // never a file command without roots to grant: the agent would read an empty list as "no access"
        audit_refused(
            state,
            caller,
            &plan(Some(server)),
            Outcome::Error,
            "roots_not_configured",
        )
        .await;
        return Err(Ok(ToolReply::error(
            "roots_not_configured",
            "no root directory is configured for file access on this server",
            false,
        )));
    }
    let Some(slot) = state.mcp.reads.try_acquire(server) else {
        audit_refused(state, caller, &plan(Some(server)), Outcome::Error, "busy").await;
        return Err(Ok(ToolReply::error(
            "busy",
            "this server is serving the most file requests it may: try again shortly",
            true,
        )));
    };
    if let Some(bytes) = read_bytes
        && let Err(retry) =
            state
                .mcp
                .tokens
                .try_read_bytes(caller.token.id, bytes, std::time::Instant::now())
    {
        state.mcp.metrics.refusal("byte_budget");
        audit_refused(
            state,
            caller,
            &plan(Some(server)),
            Outcome::Denied,
            "rate_limited",
        )
        .await;
        return Err(Err(too_many(retry)));
    }
    // the ceiling of the cluster per day is charged LAST (QA-5): only a call that has passed every other
    // rule, and goes on to ask the agent, spends it; the slot is given back when `slot` drops here
    if let Err(failure) = charge_daily(state, caller, &plan(Some(server))).await {
        // TL-V25-05: the bytes reserved above are given back; a refused call burns nothing
        if let Some(bytes) = read_bytes {
            state
                .mcp
                .tokens
                .refund_read_bytes(caller.token.id, bytes, std::time::Instant::now());
        }
        return Err(Err(failure));
    }
    Ok(Prepared { granted, slot })
}

/// `list_directory`.
pub(crate) async fn list_directory(
    state: &Arc<AppState>,
    caller: &Caller,
    def: &ToolDef,
    args: Args,
) -> Result<ToolReply, Failure> {
    let (Some(server), Some(path)) = (args.server_id, args.path.clone()) else {
        return Err(Failure::Rpc(crate::mcp::protocol::Fault::invalid_params(
            "server_id and path are required",
        )));
    };
    let prepared = match prepare(state, caller, def, server, &path, None).await {
        Ok(prepared) => prepared,
        Err(early) => return early,
    };
    let plan = Plan {
        tool: def.name,
        server: Some(server),
        path: Some(path.clone()),
        offset: None,
        length: None,
    };
    let (cursor, limit) = (
        args.cursor.unwrap_or_default(),
        args.limit.unwrap_or(LIST_DEFAULT),
    );
    let state_for_task = Arc::clone(state);
    let Prepared { granted, slot } = prepared;
    performed(state, caller, granted, plan, 0, move |permit| {
        Box::pin(async move {
            let _held = slot;
            let answer = ask_mcp_agent(
                &state_for_task,
                permit,
                grpc::CommandType::FsList,
                |roots| {
                    grpc::FsListRequest {
                        path: path.clone(),
                        cursor,
                        limit,
                        roots,
                    }
                    .encode_to_vec()
                },
            )
            .await;
            shape_list(server, &path, answer)
        })
    })
    .await
}

/// `stat_path`.
pub(crate) async fn stat_path(
    state: &Arc<AppState>,
    caller: &Caller,
    def: &ToolDef,
    args: Args,
) -> Result<ToolReply, Failure> {
    let (Some(server), Some(path)) = (args.server_id, args.path.clone()) else {
        return Err(Failure::Rpc(crate::mcp::protocol::Fault::invalid_params(
            "server_id and path are required",
        )));
    };
    let prepared = match prepare(state, caller, def, server, &path, None).await {
        Ok(prepared) => prepared,
        Err(early) => return early,
    };
    let plan = Plan {
        tool: def.name,
        server: Some(server),
        path: Some(path.clone()),
        offset: None,
        length: None,
    };
    let state_for_task = Arc::clone(state);
    let Prepared { granted, slot } = prepared;
    performed(state, caller, granted, plan, 0, move |permit| {
        Box::pin(async move {
            let _held = slot;
            let answer = ask_mcp_agent(
                &state_for_task,
                permit,
                grpc::CommandType::FsStat,
                |roots| {
                    grpc::FsStatRequest {
                        path: path.clone(),
                        roots,
                    }
                    .encode_to_vec()
                },
            )
            .await;
            shape_stat(server, &path, answer)
        })
    })
    .await
}

/// `read_file`.
pub(crate) async fn read_file(
    state: &Arc<AppState>,
    caller: &Caller,
    def: &ToolDef,
    args: Args,
) -> Result<ToolReply, Failure> {
    let (Some(server), Some(path)) = (args.server_id, args.path.clone()) else {
        return Err(Failure::Rpc(crate::mcp::protocol::Fault::invalid_params(
            "server_id and path are required",
        )));
    };
    let length = args.length.unwrap_or(READ_DEFAULT);
    let prepared = match prepare(state, caller, def, server, &path, Some(u64::from(length))).await {
        Ok(prepared) => prepared,
        Err(early) => return early,
    };
    let plan = Plan {
        tool: def.name,
        server: Some(server),
        path: Some(path.clone()),
        offset: Some(args.offset),
        length: Some(u64::from(length)),
    };
    let ask = ReadAsk {
        offset: args.offset,
        length,
        base64: args.base64,
    };
    let state_for_task = Arc::clone(state);
    let Prepared { granted, slot } = prepared;
    performed(
        state,
        caller,
        granted,
        plan,
        u64::from(length),
        move |permit| {
            Box::pin(async move {
                let _held = slot;
                let answer = ask_mcp_agent(
                    &state_for_task,
                    permit,
                    grpc::CommandType::FsRead,
                    |roots| {
                        grpc::FsReadRequest {
                            path: path.clone(),
                            offset: ask.offset,
                            length,
                            allow_binary: ask.base64,
                            roots,
                        }
                        .encode_to_vec()
                    },
                )
                .await;
                shape_read(server, &path, ask, answer)
            })
        },
    )
    .await
}

/// `list_servers`: the servers the token holds a grant on, each one put through the SAME decision as a
/// call to it (`authz::authorize`, every fact read again): a server the call would be refused on is not
/// shown. Only servers of the token's own cluster are ever looked at. The row is the one of a call that
/// names no server.
pub(crate) async fn list_servers(
    state: &Arc<AppState>,
    caller: &Caller,
    grants: Vec<GrantRow>,
) -> Result<ToolReply, Failure> {
    let plan = Plan::bare("list_servers");
    // a listing writes a row of its own for every call, so it spends the ceiling of the cluster (QA-5)
    charge_daily(state, caller, &plan).await?;
    let state_for_task = Arc::clone(state);
    let who = caller.clone();
    listed(state, caller, plan, || async move {
        let guard = match state_for_task.business_db.get().await {
            Ok(guard) => guard,
            Err(_) => return failed_unavailable(),
        };
        // QA-15 (accepted): every grant (at most `GRANTS_CONSIDERED`, 100, with `truncated` when the token
        // holds that many) goes through the same decision as a call, two statements each on this one
        // connection: up to 200 sequential statements a call, which the per-token limit (120 calls a
        // minute) and the 100 cap bound. Reading the facts of all the grants in one statement is a
        // later optimisation, not a defect. The SIZE of the listing is capped here (QA-7): the servers
        // that do not fit are not listed and `truncated` says so.
        let mut servers = Vec::new();
        let mut room = RESULT_MAX_BYTES - RESULT_MARGIN;
        let mut cut = false;
        for grant in &grants {
            match authz::authorize(Db::new(&guard), &who.token, grant.server_id, FS_READ).await {
                Ok(granted) => {
                    let server = server_json(grant, &granted);
                    let cost = rendered_len(&server.to_string()) + 2;
                    if cost > room {
                        cut = true;
                        break;
                    }
                    room -= cost;
                    servers.push(server);
                }
                Err(Denial::Unavailable | Denial::LicenceUnavailable) => {
                    tracing::warn!("mcp: list_servers could not read the facts of a server");
                    return failed_unavailable();
                }
                // a server the call would be refused on is simply not listed
                Err(_) => {}
            }
        }
        drop(guard);
        let servers = Value::Array(servers);
        let serialised = servers.to_string();
        let sha256 = sha256_hex(serialised.as_bytes());
        let bytes = serialised.len() as u64;
        let body = json!({
            "untrusted": true,
            "kind": "servers",
            "count": servers.as_array().map_or(0, Vec::len),
            "servers": servers,
            "bytes": bytes,
            "truncated": cut || grants.len() as i64 >= super::GRANTS_CONSIDERED,
            "sha256": sha256,
        });
        within_the_cap(Done {
            reply: ToolReply::ok(body),
            outcome: Outcome::Ok,
            reason: None,
            bytes: Some(bytes),
            sha256: Some(sha256),
        })
    })
    .await
}

fn failed_unavailable() -> Done {
    Done {
        reply: ToolReply::error("unavailable", Denial::Unavailable.text(), true),
        outcome: Outcome::Error,
        reason: Some("unavailable"),
        bytes: None,
        sha256: None,
    }
}

fn server_json(grant: &GrantRow, granted: &Granted) -> Value {
    let roots: Vec<String> = roots_of(granted.roots_json())
        .iter()
        .map(|root| sanitize_line(root))
        .collect();
    json!({
        "server_id": grant.server_id,
        "name": sanitize_line(&grant.name),
        "hostname": grant.hostname.as_deref().map(sanitize_line),
        "os": grant.os.as_deref().map(sanitize_line),
        "roots": roots,
    })
}
