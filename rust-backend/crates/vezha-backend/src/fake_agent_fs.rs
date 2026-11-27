//! TEST-ONLY: what the fake agent (`fake_agent.rs`) answers to the MCP file commands (VEZHA-25 A5):
//! `FS_LIST` (35), `FS_STAT` (36), `FS_READ` (37), `MCP_PROBE` (38). The contract is the proto's: the
//! request is the protobuf bytes of the `Fs*` message in standard base64 in `params["req"]`, the answer
//! is the response message in standard base64 in `CommandResult.output`, a refusal is
//! `success = false` with `error = "mcp_fs_<code>"`.
//!
//! [`FsScript::Files`] serves a small in-memory tree ([`TREE`]) and honours the `roots` of the request
//! the way the agent does (a path outside them is `denied`, whether or not it exists); the other
//! scripts are the deliberately WRONG answers the reader of the backend must not believe (an unknown
//! error code, a truncated body, a hash that does not match, a text that disagrees with the body, a
//! base64 that is not the standard one).

use base64::Engine as _;
use prost::Message;
use sha2::{Digest, Sha256};

use crate::fake_agent::Answer;
use crate::proto::v1 as grpc;

/// What a fake agent does with a file command.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FsScript {
    /// Serves [`TREE`] inside the request's roots.
    Files,
    /// [`FsScript::Files`], after waiting this many milliseconds (the agent loop is serial).
    Slow(u64),
    /// `success = false`, `error = "mcp_fs_denied"`, no body.
    DeniedText,
    /// `success = true`, a body whose raw `error` is this number (a code of a later contract: 99).
    BodyCode(i32),
    /// `success = false`, `error = "mcp_fs_<name of this code>"`, the body of that code.
    Refuses(i32),
    /// `success = true` and no output at all: a truncated answer, a valid EMPTY message.
    Truncated,
    /// `success = true`, the standard answer in the URL-safe alphabet without padding.
    UrlSafeBase64,
    /// A read whose `sha256` is not the hash of its data.
    WrongHash,
    /// A read that answers more bytes than were asked for.
    TooMuch,
    /// `success = false`, an error text that names no code this build knows.
    UnknownText,
    /// `success = false`, `error = "mcp_fs_denied"`, a body that says `not_found`.
    Disagrees,
    /// `success = true` but with an error text as well.
    SuccessWithText,
    /// Never answers.
    NoAnswer,
    /// Chooses by the REQUEST: a path that ends in `#directive` is answered by the script the directive
    /// names (see [`from_directive`]), any other path by [`FsScript::Files`]. One connected agent can
    /// then play every case of a test, and the `#...` of the path is cut off before the tree is read.
    Magic,
}

/// The script a `#directive` of a path names: `bodycode<N>`, `refuses<N>`, `slow<ms>`, `truncated`,
/// `deniedtext`, `unknowntext`, `disagrees`, `successtext`, `urlsafe`, `wronghash`, `toomuch`, `silent`.
pub(crate) fn from_directive(directive: &str) -> FsScript {
    let number = |prefix: &str| directive.strip_prefix(prefix)?.parse::<i64>().ok();
    if let Some(code) = number("bodycode") {
        return FsScript::BodyCode(code as i32);
    }
    if let Some(code) = number("refuses") {
        return FsScript::Refuses(code as i32);
    }
    if let Some(ms) = number("slow") {
        return FsScript::Slow(ms as u64);
    }
    match directive {
        "truncated" => FsScript::Truncated,
        "deniedtext" => FsScript::DeniedText,
        "unknowntext" => FsScript::UnknownText,
        "disagrees" => FsScript::Disagrees,
        "successtext" => FsScript::SuccessWithText,
        "urlsafe" => FsScript::UrlSafeBase64,
        "wronghash" => FsScript::WrongHash,
        "toomuch" => FsScript::TooMuch,
        "silent" => FsScript::NoAnswer,
        _ => FsScript::Files,
    }
}

/// The path of the request of `command` (any of the three), with its `#directive` if it has one.
fn raw_path(command: &grpc::Command) -> Option<String> {
    match command.command_type {
        35 => request::<grpc::FsListRequest>(command).map(|r| r.path),
        36 => request::<grpc::FsStatRequest>(command).map(|r| r.path),
        37 => request::<grpc::FsReadRequest>(command).map(|r| r.path),
        _ => None,
    }
}

/// The script that really answers `command`: `script`, or for [`FsScript::Magic`] the one the path asks for.
pub(crate) fn effective(script: FsScript, command: &grpc::Command) -> FsScript {
    match script {
        FsScript::Magic => raw_path(command)
            .and_then(|path| path.split_once('#').map(|(_, d)| from_directive(d)))
            .unwrap_or(FsScript::Files),
        other => other,
    }
}

/// `path` without its `#directive`.
fn clean(path: &str) -> String {
    path.split('#').next().unwrap_or("").to_string()
}

/// The planted secret of the tree: it must never reach an audit row or a log line.
pub(crate) const SECRET: &str = "hunter2-CANARY25";

/// A file of [`TREE`].
pub(crate) struct Node {
    pub(crate) path: &'static str,
    pub(crate) bytes: &'static [u8],
}

/// The files of the fake host. Directories are the prefixes of these paths.
pub(crate) const TREE: &[Node] = &[
    Node {
        path: "/var/log/app.log",
        bytes: b"2026-11-27T10:00:00Z login ok\n2026-11-27T10:00:01Z config password=hunter2-CANARY25 token=sk_live_CANARY25\nlast line\n",
    },
    Node {
        path: "/var/log/empty.log",
        bytes: b"",
    },
    Node {
        path: "/var/log/binary.bin",
        bytes: &[0, 1, 2, 3, 0xff, 0xfe, 0, 7],
    },
    Node {
        path: "/var/log/evil.log",
        // an ANSI escape, a tag-block character (U+E0041), a right-to-left override, a zero-width space
        bytes: "plain \u{1b}[31mred\u{1b}[0m tag\u{e0041} bidi\u{202e}evil zero\u{200b}width\n".as_bytes(),
    },
    Node {
        path: "/var/log/nginx/access.log",
        bytes: b"127.0.0.1 - - GET / 200\n",
    },
    Node {
        path: "/var/log/nginx/error.log",
        bytes: b"",
    },
    Node {
        path: "/etc/outside.conf",
        bytes: b"outside the roots\n",
    },
];

/// The big file of the tree: 40 000 lines of 11 bytes, built on demand (the chunk tests read it).
pub(crate) const BIG_PATH: &str = "/var/log/big.log";
const BIG_LINES: usize = 40_000;

fn big() -> Vec<u8> {
    (0..BIG_LINES)
        .flat_map(|i| format!("line {i:05}\n").into_bytes())
        .collect()
}

fn content_of(path: &str) -> Option<Vec<u8>> {
    if path == BIG_PATH {
        return Some(big());
    }
    TREE.iter()
        .find(|node| node.path == path)
        .map(|node| node.bytes.to_vec())
}

fn is_dir(path: &str) -> bool {
    let prefix = format!("{}/", path.trim_end_matches('/'));
    path == "/"
        || TREE.iter().any(|node| node.path.starts_with(&prefix))
        || BIG_PATH.starts_with(&prefix)
}

fn all_paths() -> impl Iterator<Item = &'static str> {
    TREE.iter().map(|node| node.path).chain([BIG_PATH])
}

fn inside(path: &str, roots: &[String]) -> bool {
    roots.iter().any(|root| {
        path == root
            || path
                .strip_prefix(root.as_str())
                .is_some_and(|rest| rest.starts_with('/') || root.ends_with('/'))
    })
}

fn code_name(code: i32) -> String {
    let name = grpc::FsErrorCode::try_from(code)
        .map(|c| c.as_str_name())
        .unwrap_or("FS_ERROR_CODE_UNKNOWN");
    format!(
        "mcp_fs_{}",
        name.strip_prefix("FS_ERROR_CODE_")
            .unwrap_or(name)
            .to_ascii_lowercase()
    )
}

fn b64(bytes: Vec<u8>) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn ok(message: impl Message) -> Answer {
    Answer {
        success: true,
        output: b64(message.encode_to_vec()),
        error: String::new(),
    }
}

/// A refusal as the agent gives it: the text is `mcp_fs_<code>` and the body carries the code.
fn refusal(command: i32, code: i32) -> Answer {
    let body = match command {
        35 => grpc::FsListResponse {
            error: code,
            ..Default::default()
        }
        .encode_to_vec(),
        36 => grpc::FsStatResponse {
            error: code,
            ..Default::default()
        }
        .encode_to_vec(),
        _ => grpc::FsReadResponse {
            error: code,
            ..Default::default()
        }
        .encode_to_vec(),
    };
    Answer {
        success: false,
        output: b64(body),
        error: code_name(code),
    }
}

fn request<M: Message + Default>(command: &grpc::Command) -> Option<M> {
    let text = command.params.get("req")?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .ok()?;
    M::decode(bytes.as_slice()).ok()
}

fn entry(name: &str, kind: i32, size: u64) -> grpc::FsEntry {
    grpc::FsEntry {
        name: name.to_string(),
        r#type: kind,
        size,
        mtime_unix: 1_767_225_600,
        mode: 0o644,
    }
}

fn list(roots: &[String], req: &grpc::FsListRequest) -> Answer {
    let command = 35;
    if !inside(&req.path, roots) {
        return refusal(command, 2);
    }
    if content_of(&req.path).is_some() {
        return refusal(command, 5);
    }
    if !is_dir(&req.path) {
        return refusal(command, 3);
    }
    let prefix = format!("{}/", req.path.trim_end_matches('/'));
    let mut children: std::collections::BTreeMap<String, grpc::FsEntry> = Default::default();
    for path in all_paths() {
        let Some(rest) = path.strip_prefix(&prefix) else {
            continue;
        };
        match rest.split_once('/') {
            Some((dir, _)) => {
                children.insert(dir.to_string(), entry(dir, 2, 0));
            }
            None => {
                let size = content_of(path).map_or(0, |bytes| bytes.len() as u64);
                children.insert(rest.to_string(), entry(rest, 1, size));
            }
        }
    }
    let after = hex::decode(&req.cursor)
        .ok()
        .and_then(|b| String::from_utf8(b).ok());
    let limit = if req.limit == 0 {
        1000
    } else {
        req.limit.min(1000)
    } as usize;
    let mut page: Vec<grpc::FsEntry> = children
        .into_values()
        .filter(|e| after.as_ref().is_none_or(|a| e.name.as_str() > a.as_str()))
        .collect();
    let more = page.len() > limit;
    page.truncate(limit);
    let next_cursor = if more {
        page.last()
            .map(|e| hex::encode(&e.name))
            .unwrap_or_default()
    } else {
        String::new()
    };
    ok(grpc::FsListResponse {
        error: 0,
        detail: String::new(),
        entries: page,
        next_cursor,
        skipped: 0,
    })
}

fn stat(roots: &[String], req: &grpc::FsStatRequest) -> Answer {
    let command = 36;
    if !inside(&req.path, roots) {
        return refusal(command, 2);
    }
    let found = match content_of(&req.path) {
        Some(bytes) => Some(entry(
            req.path.rsplit('/').next().unwrap_or(""),
            1,
            bytes.len() as u64,
        )),
        None if is_dir(&req.path) => Some(entry(req.path.rsplit('/').next().unwrap_or(""), 2, 0)),
        None => None,
    };
    match found {
        Some(entry) => ok(grpc::FsStatResponse {
            error: 0,
            detail: String::new(),
            entry: Some(entry),
        }),
        None => refusal(command, 3),
    }
}

fn read(script: FsScript, roots: &[String], req: &grpc::FsReadRequest) -> Answer {
    let command = 37;
    if !inside(&req.path, roots) {
        return refusal(command, 2);
    }
    let Some(bytes) = content_of(&req.path) else {
        return refusal(command, if is_dir(&req.path) { 5 } else { 3 });
    };
    let binary = bytes.contains(&0) || std::str::from_utf8(&bytes).is_err();
    if binary && !req.allow_binary {
        return refusal(command, 6);
    }
    let cap = if req.allow_binary { 65_536 } else { 262_144 };
    let length = if req.length == 0 {
        cap
    } else {
        req.length.min(cap)
    } as usize;
    let total = bytes.len();
    let start = (req.offset as usize).min(total);
    let mut end = (start + length).min(total);
    if !req.allow_binary {
        // a text read never splits a UTF-8 sequence
        while end > start && end < total && (bytes[end] & 0xC0) == 0x80 {
            end -= 1;
        }
    }
    let mut data = bytes[start..end].to_vec();
    if script == FsScript::TooMuch {
        // one byte more than was asked for (the hash below is of what is sent, so only the size is wrong)
        data.resize(length + 1, b'x');
    }
    let sha256 = if script == FsScript::WrongHash {
        hex::encode(Sha256::digest(b"not the data"))
    } else {
        hex::encode(Sha256::digest(&data))
    };
    ok(grpc::FsReadResponse {
        error: 0,
        detail: String::new(),
        // (as the agent does: the offset is the one asked for, even past the end of the file)
        offset: req.offset,
        total_size: total as u64,
        next_offset: req.offset + data.len() as u64,
        eof: req.offset + data.len() as u64 >= total as u64,
        data,
        sha256,
        mtime_unix: 1_767_225_600,
        mtime_nsec: 0,
    })
}

/// The answer of `script` to `command` (`None` for a command that is not a file command).
pub(crate) fn answer(script: FsScript, command: &grpc::Command) -> Option<Answer> {
    let n = command.command_type;
    if !(35..=38).contains(&n) {
        return Some(Answer {
            success: true,
            output: format!("agent output for command {n}"),
            error: String::new(),
        });
    }
    let script = effective(script, command);
    match script {
        FsScript::NoAnswer => return None,
        FsScript::DeniedText => {
            return Some(Answer {
                success: false,
                output: String::new(),
                error: "mcp_fs_denied".to_string(),
            });
        }
        FsScript::BodyCode(code) => {
            let body = match n {
                35 => grpc::FsListResponse {
                    error: code,
                    ..Default::default()
                }
                .encode_to_vec(),
                36 => grpc::FsStatResponse {
                    error: code,
                    ..Default::default()
                }
                .encode_to_vec(),
                _ => grpc::FsReadResponse {
                    error: code,
                    ..Default::default()
                }
                .encode_to_vec(),
            };
            return Some(Answer {
                success: true,
                output: b64(body),
                error: String::new(),
            });
        }
        FsScript::Refuses(code) => return Some(refusal(n, code)),
        FsScript::Truncated => {
            return Some(Answer {
                success: true,
                output: String::new(),
                error: String::new(),
            });
        }
        FsScript::UnknownText => {
            return Some(Answer {
                success: false,
                output: String::new(),
                error: "mcp_fs_from_the_future".to_string(),
            });
        }
        FsScript::Disagrees => {
            let mut answer = refusal(n, 3);
            answer.error = "mcp_fs_denied".to_string();
            return Some(answer);
        }
        FsScript::SuccessWithText => {
            return Some(Answer {
                success: true,
                output: b64(grpc::FsReadResponse::default().encode_to_vec()),
                error: "mcp_fs_denied".to_string(),
            });
        }
        _ => {}
    }
    // the honest scripts: Files, Slow, UrlSafeBase64, WrongHash, TooMuch
    let mut answer = match n {
        35 => request::<grpc::FsListRequest>(command).map(|mut r| {
            r.path = clean(&r.path);
            list(&r.roots, &r)
        }),
        36 => request::<grpc::FsStatRequest>(command).map(|mut r| {
            r.path = clean(&r.path);
            stat(&r.roots, &r)
        }),
        37 => request::<grpc::FsReadRequest>(command).map(|mut r| {
            r.path = clean(&r.path);
            read(script, &r.roots, &r)
        }),
        _ => Some(ok(grpc::McpProbeResponse {
            error: 0,
            root_count: 1,
            max_read_bytes: 262_144,
            max_list_entries: 1000,
            platform_supported: true,
            capabilities: vec!["mcp_fs_v1".to_string()],
        })),
    }
    .unwrap_or_else(|| refusal(n, 9));
    if script == FsScript::UrlSafeBase64 && answer.success {
        let standard = answer.output.clone();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&standard)
            .unwrap_or_default();
        answer.output = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        // (the text must differ from the standard one, or the script proves nothing: an answer whose
        // two spellings are the same gets one character more, which no strict reader accepts either)
        if answer.output == standard {
            answer.output.push('-');
        }
    }
    Some(answer)
}

/// How long the agent waits before it answers (the `Slow` script).
pub(crate) fn delay(script: FsScript, command: &grpc::Command) -> Option<std::time::Duration> {
    match effective(script, command) {
        FsScript::Slow(ms) => Some(std::time::Duration::from_millis(ms)),
        _ => None,
    }
}
