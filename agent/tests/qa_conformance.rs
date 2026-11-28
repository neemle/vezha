//! Independent QA of the wire conformance set. `conformance.rs` proves that the recorded frames decode
//! and encode to the same bytes. It cannot see three things, and this file closes them:
//!
//! 1. an ENUM whose number moved. prost keeps an enum field as an `i32`, so a frame that holds `9` decodes to `9` and
//!    encodes to `9` whatever the `.proto` now calls 9: the round trip is green for any renumbered enum.
//!    `qa_conformance_enum_fields_carry_the_variant_the_frame_was_recorded_with` reads every populated enum field and
//!    names the variant it must be.
//! 2. a field (or an enum value) that no frame sets. A field that is dropped, renumbered or retyped in the `.proto`
//!    passes while no fixture populates it. `qa_conformance_coverage_*` walks the raw bytes of every frame against the
//!    schema parsed from `proto/vezha/v1/*.proto` and compares what the frames exercise with what the messages
//!    reachable from the two stream envelopes, the Enrollment calls and the file messages that travel inside a frame
//!    declare: a field added to the contract without a fixture, or a fixture that starts to cover a waived field, fails
//!    until `WAIVED_FIELDS` / `WAIVED_ENUM_VALUES` say so (a decision in the same commit, like a pin).
//! 3. FORWARD compatibility. The recorded frames are the old peer's bytes; `conformance.rs` plants an unknown field only
//!    to see it fail. A newer peer appends fields the agent does not know: the agent must decode, drop them and keep the
//!    rest (`qa_conformance_a_frame_with_an_unknown_field_still_decodes_to_the_same_message`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use prost::Message;

#[allow(dead_code)]
mod proto {
    tonic::include_proto!("vezha.v1");
}

use proto::{agent_to_server, server_to_agent};

// ---------------------------------------------------------------------------------------------------------------
// files

fn proto_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../proto")
}

fn frame_names() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(proto_dir().join("conformance"))
        .expect("proto/conformance")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter_map(|n| n.strip_suffix(".frame.hex").map(str::to_string))
        .collect();
    names.sort();
    names
}

/// The protobuf message of a frame (the 5-byte header removed).
fn message_of(name: &str) -> Vec<u8> {
    let path = proto_dir()
        .join("conformance")
        .join(format!("{name}.frame.hex"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let line = text.trim_end_matches(['\r', '\n']);
    assert!(
        line.len().is_multiple_of(2) && line.len() >= 10,
        "{name}: not a frame"
    );
    let bytes: Vec<u8> = (0..line.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).expect("hex"))
        .collect();
    assert_eq!(bytes[0], 0, "{name}: compressed");
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    assert_eq!(bytes.len(), 5 + len, "{name}: header length");
    bytes[5..].to_vec()
}

/// The message type a frame is, by name. A frame that is not here must be added on purpose.
fn root_of(name: &str) -> &'static str {
    if name.starts_with("agent_") {
        return "AgentToServer";
    }
    if name.starts_with("server_") {
        return "ServerToAgent";
    }
    match name {
        "enrol_join_with_otp_request" => "JoinWithOtpRequest",
        "enrol_join_with_otp_response" => "JoinWithOtpResponse",
        "enrol_reconnect_with_otp_request" => "ReconnectWithOtpRequest",
        "enrol_reconnect_with_otp_response" => "ReconnectWithOtpResponse",
        "enrol_mint_cert_request" | "enrol_mint_cert_renewal_request" => "MintCertRequest",
        "enrol_mint_cert_response" | "enrol_mint_cert_renewal_response" => "MintCertResponse",
        "enrol_acknowledge_identity_rotation_request" => "AcknowledgeIdentityRotationRequest",
        "enrol_acknowledge_identity_rotation_response" => "AcknowledgeIdentityRotationResponse",
        other => panic!("frame {other}: add its message type to root_of() (qa_conformance.rs)"),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// a small reader of the .proto files (the shapes of this contract only: top-level messages and enums, `oneof`, `map<>`)

struct Field {
    name: String,
    ty: String,
    number: u32,
}

struct Schema {
    messages: BTreeMap<String, Vec<Field>>,
    enums: BTreeMap<String, Vec<(String, i64)>>,
    /// service name -> the message types its rpcs take and return
    services: BTreeMap<String, BTreeSet<String>>,
}

fn strip_comments(src: &str) -> String {
    src.lines()
        .map(|l| l.find("//").map_or(l, |i| &l[..i]))
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_schema() -> Schema {
    let mut schema = Schema {
        messages: BTreeMap::new(),
        enums: BTreeMap::new(),
        services: BTreeMap::new(),
    };
    // the one external message the contract uses
    schema.messages.insert(
        "google.protobuf.Timestamp".to_string(),
        vec![
            Field {
                name: "seconds".into(),
                ty: "int64".into(),
                number: 1,
            },
            Field {
                name: "nanos".into(),
                ty: "int32".into(),
                number: 2,
            },
        ],
    );
    let mut files: Vec<PathBuf> = std::fs::read_dir(proto_dir().join("vezha/v1"))
        .expect("proto/vezha/v1")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "proto"))
        .collect();
    files.sort();
    assert!(
        files.len() >= 5,
        "the contract has at least five .proto files"
    );
    for file in files {
        let text = strip_comments(&std::fs::read_to_string(&file).expect("proto file"));
        let mut block: Option<(String, String, Vec<String>)> = None; // (keyword, name, lines)
        for line in text.lines() {
            if let Some((kw, name, lines)) = block.as_mut() {
                if line.trim_end() == "}" {
                    let (kw, name, lines) = (kw.clone(), name.clone(), std::mem::take(lines));
                    block = None;
                    close_block(&mut schema, &kw, name, lines);
                } else {
                    lines.push(line.to_string());
                }
                continue;
            }
            for kw in ["message", "enum", "service"] {
                if let Some(rest) = line.strip_prefix(&format!("{kw} ")) {
                    if let Some(name) = rest.trim_end().strip_suffix('{') {
                        block = Some((kw.to_string(), name.trim().to_string(), Vec::new()));
                    }
                }
            }
        }
        assert!(
            block.is_none(),
            "{}: a block is not closed at column 0",
            file.display()
        );
    }
    schema
}

fn close_block(schema: &mut Schema, kw: &str, name: String, lines: Vec<String>) {
    match kw {
        "message" => {
            let mut fields = Vec::new();
            for line in lines {
                let t = line.trim();
                if t.is_empty()
                    || t == "}"
                    || t.starts_with("oneof ")
                    || t.starts_with("reserved")
                    || t.starts_with("option")
                {
                    continue;
                }
                let t = t.trim_end_matches(';').trim();
                let (left, right) = t
                    .split_once('=')
                    .unwrap_or_else(|| panic!("message {name}: cannot read `{t}`"));
                let number: String = right
                    .trim()
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                let mut tokens: Vec<&str> = left.split_whitespace().collect();
                let field_name = tokens
                    .pop()
                    .unwrap_or_else(|| panic!("message {name}: no field name in `{t}`"));
                if tokens.first() == Some(&"repeated") {
                    tokens.remove(0);
                }
                fields.push(Field {
                    name: field_name.to_string(),
                    ty: tokens.join(""),
                    number: number
                        .parse()
                        .unwrap_or_else(|_| panic!("message {name}: no number in `{t}`")),
                });
            }
            schema.messages.insert(name, fields);
        }
        "enum" => {
            let mut values = Vec::new();
            for line in lines {
                let t = line.trim().trim_end_matches(';').trim();
                if t.is_empty() || t.starts_with("option") || t.starts_with("reserved") {
                    continue;
                }
                let (n, v) = t
                    .split_once('=')
                    .unwrap_or_else(|| panic!("enum {name}: cannot read `{t}`"));
                values.push((
                    n.trim().to_string(),
                    v.trim()
                        .parse()
                        .unwrap_or_else(|_| panic!("enum {name}: `{t}`")),
                ));
            }
            schema.enums.insert(name, values);
        }
        _ => {
            let mut types = BTreeSet::new();
            for line in lines {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("rpc ") {
                    let (req, rest) = rest
                        .split_once('(')
                        .and_then(|(_, r)| r.split_once(')'))
                        .expect("rpc request");
                    let resp = rest
                        .split_once("returns")
                        .and_then(|(_, r)| r.split_once('('))
                        .and_then(|(_, r)| r.split_once(')'))
                        .expect("rpc response")
                        .0;
                    for ty in [req, resp] {
                        types.insert(ty.trim().trim_start_matches("stream ").trim().to_string());
                    }
                }
            }
            schema.services.insert(name, types);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// a reader of raw protobuf wire bytes against the schema

fn varint(b: &[u8], i: &mut usize) -> Result<u64, String> {
    let (mut value, mut shift) = (0u64, 0u32);
    loop {
        let byte = *b.get(*i).ok_or("a varint is cut off")?;
        *i += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > 63 {
            return Err("a varint longer than ten bytes".into());
        }
    }
}

#[derive(Default)]
struct Seen {
    fields: BTreeSet<String>,
    enum_values: BTreeSet<String>,
    /// `Message.field=value` of every leaf field of every frame, the value rendered by the NAME the .proto gives it
    values: BTreeSet<String>,
    /// `Message.field=NAME` of every enum leaf in wire order, duplicates kept (the sets above lose the order and the
    /// count: two values of one enum that swap numbers are invisible there when both appear in the frames)
    enum_seq: Vec<String>,
}

fn walk(schema: &Schema, msg: &str, bytes: &[u8], seen: &mut Seen) -> Result<(), String> {
    let fields = schema
        .messages
        .get(msg)
        .ok_or_else(|| format!("no message {msg} in the .proto files"))?;
    let mut i = 0;
    while i < bytes.len() {
        let tag = varint(bytes, &mut i)?;
        let (number, wire) = ((tag >> 3) as u32, tag & 7);
        let field = fields
            .iter()
            .find(|f| f.number == number)
            .ok_or_else(|| format!("{msg}: the frame holds field {number}, the .proto has none"))?;
        seen.fields.insert(format!("{msg}.{}", field.name));
        let mut value = 0u64;
        let mut payload: &[u8] = &[];
        match wire {
            0 => value = varint(bytes, &mut i)?,
            1 => {
                payload = bytes.get(i..i + 8).ok_or("a fixed64 field is cut off")?;
                i += 8;
            }
            5 => {
                payload = bytes.get(i..i + 4).ok_or("a fixed32 field is cut off")?;
                i += 4;
            }
            2 => {
                let len = varint(bytes, &mut i)? as usize;
                payload = bytes
                    .get(i..i + len)
                    .ok_or("a length-delimited field is cut off")?;
                i += len;
            }
            other => return Err(format!("{msg}.{}: wire type {other}", field.name)),
        }
        if field.ty.starts_with("map<") {
            // one entry: key = 1, value = 2
            let (mut key, mut val) = (String::new(), String::new());
            let mut j = 0;
            while j < payload.len() {
                let t = varint(payload, &mut j)?;
                let (n, w) = (t >> 3, t & 7);
                let text = if w == 0 {
                    varint(payload, &mut j)?.to_string()
                } else if w == 2 {
                    let l = varint(payload, &mut j)? as usize;
                    let s = String::from_utf8_lossy(
                        payload.get(j..j + l).ok_or("a map entry is cut off")?,
                    )
                    .into_owned();
                    j += l;
                    s
                } else {
                    return Err(format!(
                        "{msg}.{}: a map entry with wire type {w}",
                        field.name
                    ));
                };
                if n == 1 {
                    key = text;
                } else {
                    val = text;
                }
            }
            seen.values
                .insert(format!("{msg}.{}[{key:?}]={val:?}", field.name));
            continue;
        }
        if schema.messages.contains_key(&field.ty) {
            if wire != 2 {
                return Err(format!(
                    "{msg}.{}: a message field with wire type {wire}",
                    field.name
                ));
            }
            walk(schema, &field.ty, payload, seen)?;
        } else if let Some(values) = schema.enums.get(&field.ty) {
            let mut raw = Vec::new();
            if wire == 0 {
                raw.push(value);
            } else if wire == 2 {
                let mut j = 0;
                while j < payload.len() {
                    raw.push(varint(payload, &mut j)?);
                }
            }
            for v in raw {
                let name = values
                    .iter()
                    .find(|(_, n)| *n == v as i64)
                    .map_or_else(|| format!("{v} (not in the enum)"), |(n, _)| n.clone());
                seen.enum_values.insert(format!("{}.{name}", field.ty));
                seen.values.insert(format!("{msg}.{}={name}", field.name));
                seen.enum_seq.push(format!("{msg}.{}={name}", field.name));
            }
        } else {
            let text = match (wire, field.ty.as_str()) {
                (0, "bool") => (value != 0).to_string(),
                (0, "int32" | "int64") => (value as i64).to_string(),
                // zigzag: a field retyped to sint32 / sint64 keeps its Rust type and its varint, but not its value
                (0, "sint32" | "sint64") => {
                    ((value >> 1) as i64 ^ -((value & 1) as i64)).to_string()
                }
                (0, _) => value.to_string(),
                (1, "double") => format!(
                    "{:?}",
                    f64::from_le_bytes(payload.try_into().expect("8 bytes"))
                ),
                (2, "string") => format!("{:?}", String::from_utf8_lossy(payload)),
                (2, _) => {
                    let hex: String = payload
                        .iter()
                        .take(16)
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    format!("bytes[{}]:{hex}", payload.len())
                }
                (w, _) => format!("wire{w}:{payload:02x?}"),
            };
            seen.values.insert(format!("{msg}.{}={text}", field.name));
        }
    }
    Ok(())
}

/// Every `Message.field` and every non-zero `Enum.VALUE` that the messages reachable from `roots` declare.
fn declared(schema: &Schema, roots: &BTreeSet<String>) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut messages: BTreeSet<String> = BTreeSet::new();
    let mut todo: Vec<String> = roots.iter().cloned().collect();
    while let Some(m) = todo.pop() {
        if !messages.insert(m.clone()) {
            continue;
        }
        for f in schema
            .messages
            .get(&m)
            .unwrap_or_else(|| panic!("no message {m}"))
        {
            if schema.messages.contains_key(&f.ty) {
                todo.push(f.ty.clone());
            }
        }
    }
    let (mut fields, mut values) = (BTreeSet::new(), BTreeSet::new());
    for m in &messages {
        for f in &schema.messages[m] {
            fields.insert(format!("{m}.{}", f.name));
            if let Some(vs) = schema.enums.get(&f.ty) {
                for (n, v) in vs {
                    if *v != 0 {
                        values.insert(format!("{}.{n}", f.ty));
                    }
                }
            }
        }
    }
    (fields, values)
}

/// What the frames exercise, against what the messages of the contract declare.
struct Coverage {
    unseen_fields: BTreeSet<String>,
    unseen_values: BTreeSet<String>,
    seen_fields: BTreeSet<String>,
    seen_enum_values: BTreeSet<String>,
    values: BTreeSet<String>,
}

/// The file messages of the MCP read-only access travel as protobuf then base64 inside a string of a frame
/// (`Command.params["req"]`, `CommandResult.output`): they are no field of any message, so the walk reads them out of
/// the frames that carry them. The message type of the carried body, by frame name.
fn carried_root(name: &str) -> Option<&'static str> {
    Some(match name {
        "server_command_fs_list" => "FsListRequest",
        "server_command_fs_stat" => "FsStatRequest",
        "server_command_fs_read" => "FsReadRequest",
        "server_command_mcp_probe" => "McpProbeRequest",
        "agent_command_result_fs_list" => "FsListResponse",
        "agent_command_result_fs_stat" => "FsStatResponse",
        "agent_command_result_fs_read" => "FsReadResponse",
        "agent_command_result_mcp_probe" => "McpProbeResponse",
        _ => {
            // the answers of an agent that refused: the four response messages take turns over the 11 codes
            let code = name.strip_prefix("agent_command_result_fs_error_")?;
            match code {
                "disabled" | "not_regular" | "bad_request" => "FsStatResponse",
                "denied" | "binary" | "busy" => "FsReadResponse",
                "not_found" | "io_error" | "timeout" => "McpProbeResponse",
                "too_large" | "unsupported_platform" => "FsListResponse",
                other => panic!("{name}: add the body type of the code {other} to carried_root()"),
            }
        }
    })
}

/// The carried message of a frame: its type and its bytes (the base64 text decoded).
fn carried(name: &str) -> Option<(&'static str, Vec<u8>)> {
    let root = carried_root(name)?;
    let text = if name.starts_with("server_") {
        let server_to_agent::Payload::Command(c) = server_payload(name) else {
            panic!("{name}: not a command")
        };
        c.params
            .get("req")
            .unwrap_or_else(|| panic!("{name}: no params[\"req\"]"))
            .clone()
    } else {
        let agent_to_server::Payload::CommandResult(r) = agent_payload(name) else {
            panic!("{name}: not a command result")
        };
        r.output
    };
    let bytes = STANDARD
        .decode(&text)
        .unwrap_or_else(|e| panic!("{name}: the carried message is not base64: {e}"));
    Some((root, bytes))
}

/// The messages that travel inside a frame: they are roots of the coverage although no rpc names them.
const CARRIED_ROOTS: &[&str] = &[
    "FsListRequest",
    "FsListResponse",
    "FsStatRequest",
    "FsStatResponse",
    "FsReadRequest",
    "FsReadResponse",
    "McpProbeRequest",
    "McpProbeResponse",
];

fn coverage() -> Coverage {
    let schema = parse_schema();
    let mut seen = Seen::default();
    let mut roots: BTreeSet<String> = BTreeSet::new();
    // the stream envelopes and every message of the Enrollment service are roots, whether or not a frame exists
    for service in ["AgentControl", "Enrollment"] {
        roots.extend(
            schema
                .services
                .get(service)
                .unwrap_or_else(|| panic!("no service {service}"))
                .iter()
                .cloned(),
        );
    }
    for name in frame_names() {
        let root = root_of(&name);
        assert!(
            roots.contains(root),
            "{name}: {root} is not a message of the AgentControl or Enrollment service"
        );
        let mut frame = Seen::default();
        walk(&schema, root, &message_of(&name), &mut frame)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        if let Some((inner, bytes)) = carried(&name) {
            // the base64 text is the same information as the walk of the body below: keep it out of the golden list
            frame.values.retain(|v| {
                !v.starts_with("Command.params[\"req\"]=")
                    && !v.starts_with("CommandResult.output=")
            });
            walk(&schema, inner, &bytes, &mut frame)
                .unwrap_or_else(|e| panic!("{name}: the carried {inner}: {e}"));
        }
        seen.fields.extend(frame.fields);
        seen.enum_values.extend(frame.enum_values);
        seen.values.extend(frame.values);
    }
    roots.extend(CARRIED_ROOTS.iter().map(|s| s.to_string()));
    let (fields, values) = declared(&schema, &roots);
    Coverage {
        unseen_fields: fields.difference(&seen.fields).cloned().collect(),
        unseen_values: values.difference(&seen.enum_values).cloned().collect(),
        seen_fields: seen.fields,
        seen_enum_values: seen.enum_values,
        values: seen.values,
    }
}

/// Fields of the wire contract (reachable from the AgentControl and Enrollment rpcs, and the file messages that travel
/// inside a frame) that NO recorded frame sets: a change to such a field (dropped, renumbered, retyped) is invisible to
/// `conformance.rs`. EMPTY since the added frames set every field; a field joins it only by a decision (a frame
/// is the alternative), and the test below fails when a new field of the contract has no frame.
const WAIVED_FIELDS: &[&str] = &[];

/// Non-zero values of the enums that the messages of the wire contract use, and that no recorded frame carries (the
/// ones of the commands, the container states, the rejection reasons ... a renumbered or removed value passes
/// `conformance.rs`). A value leaves this list when a frame carries it.
const WAIVED_ENUM_VALUES: &[&str] = &[];

#[test]
fn qa_conformance_coverage_every_field_of_the_contract_is_in_a_frame_or_waived() {
    let Coverage {
        unseen_fields,
        seen_fields,
        ..
    } = coverage();
    let waived: BTreeSet<String> = WAIVED_FIELDS.iter().map(|s| s.to_string()).collect();
    let new: Vec<_> = unseen_fields.difference(&waived).collect();
    let stale: Vec<_> = waived.difference(&unseen_fields).collect();
    assert!(
        new.is_empty(),
        "fields that the messages of the wire contract declare and that NO frame of proto/conformance sets (a change to them passes conformance.rs): {new:?}\nAdd a frame that sets them (the backend recorder first), or waive them in WAIVED_FIELDS."
    );
    assert!(
        stale.is_empty(),
        "fields in WAIVED_FIELDS that a frame sets now (or that the .proto no longer has): {stale:?}: remove them from the list"
    );
    assert!(
        seen_fields.len() > 150,
        "the walk saw only {} fields: the schema reader is broken",
        seen_fields.len()
    );
}

#[test]
fn qa_conformance_coverage_every_enum_value_of_the_contract_is_in_a_frame_or_waived() {
    let Coverage {
        unseen_values,
        seen_enum_values: seen_values,
        ..
    } = coverage();
    let waived: BTreeSet<String> = WAIVED_ENUM_VALUES.iter().map(|s| s.to_string()).collect();
    let new: Vec<_> = unseen_values.difference(&waived).collect();
    let stale: Vec<_> = waived.difference(&unseen_values).collect();
    assert!(
        new.is_empty(),
        "enum values of the wire contract that no frame carries (a renumbered or removed value passes conformance.rs): {new:?}\nAdd a frame, or waive them in WAIVED_ENUM_VALUES."
    );
    assert!(
        stale.is_empty(),
        "values in WAIVED_ENUM_VALUES that a frame carries now: {stale:?}: remove them"
    );
    assert!(
        seen_values.len() > 20,
        "the walk saw only {} enum values: the schema reader is broken",
        seen_values.len()
    );
}

/// What the frames say, by the NAMES of the .proto files: `Message.field=value` of every leaf field (an enum by its
/// variant name, a map as `field[key]=value`). `conformance.rs` re-encodes what it decoded, so it cannot see two fields of
/// one type that swapped numbers (hostname 3 <-> os 4 decode swapped and encode swapped back: the same bytes); an enum
/// that moved; a field that kept its number and lost its name. This list ties each value the recorder wrote to the field
/// it wrote it to: the schema read from the `.proto` files must decode every frame to exactly these.
const GOLDEN_VALUES: &[&str] = &[
    "AcknowledgeIdentityRotationRequest.identity_hmac_hex=\"abababababababababababababababababababababababababababababababab\"",
    "AcknowledgeIdentityRotationRequest.identity_nonce_hex=\"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\"",
    "AcknowledgeIdentityRotationRequest.identity_timestamp=1800000000",
    "AcknowledgeIdentityRotationRequest.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "AcknowledgeIdentityRotationResponse.promoted=true",
    "Command.command_id=\"cmd-1\"",
    "Command.command_id=\"command_id-220\"",
    "Command.command_id=\"command_id-222\"",
    "Command.command_id=\"command_id-224\"",
    "Command.command_id=\"command_id-226\"",
    "Command.command_id=\"command_id-228\"",
    "Command.command_id=\"command_id-230\"",
    "Command.command_id=\"command_id-232\"",
    "Command.command_id=\"command_id-233\"",
    "Command.command_id=\"command_id-235\"",
    "Command.command_id=\"command_id-237\"",
    "Command.command_id=\"command_id-239\"",
    "Command.command_id=\"command_id-241\"",
    "Command.command_id=\"command_id-243\"",
    "Command.command_id=\"command_id-245\"",
    "Command.command_id=\"command_id-247\"",
    "Command.command_id=\"command_id-249\"",
    "Command.command_id=\"command_id-251\"",
    "Command.command_id=\"command_id-252\"",
    "Command.command_id=\"command_id-254\"",
    "Command.command_id=\"command_id-256\"",
    "Command.command_id=\"command_id-258\"",
    "Command.command_id=\"command_id-260\"",
    "Command.command_id=\"command_id-262\"",
    "Command.command_id=\"command_id-264\"",
    "Command.command_id=\"command_id-266\"",
    "Command.command_id=\"command_id-268\"",
    "Command.command_id=\"command_id-270\"",
    "Command.command_id=\"command_id-272\"",
    "Command.command_id=\"command_id-274\"",
    "Command.command_id=\"command_id-276\"",
    "Command.command_id=\"command_id-278\"",
    "Command.command_id=\"command_id-280\"",
    "Command.command_id=\"command_id-282\"",
    "Command.command_id=\"command_id-283\"",
    "Command.command_id=\"command_id-289\"",
    "Command.command_id=\"command_id-293\"",
    "Command.command_id=\"command_id-299\"",
    "Command.command_type=COMMAND_TYPE_CERT_RENEW",
    "Command.command_type=COMMAND_TYPE_DIR_DIFF_DELETE",
    "Command.command_type=COMMAND_TYPE_DIR_DIFF_FETCH",
    "Command.command_type=COMMAND_TYPE_DIR_DIFF_START",
    "Command.command_type=COMMAND_TYPE_DIR_DIFF_STATUS",
    "Command.command_type=COMMAND_TYPE_DIR_SNAPSHOT_LIST",
    "Command.command_type=COMMAND_TYPE_DIR_SNAPSHOT_RUN_NOW",
    "Command.command_type=COMMAND_TYPE_DIR_WATCH_DELETE",
    "Command.command_type=COMMAND_TYPE_DIR_WATCH_GET",
    "Command.command_type=COMMAND_TYPE_DIR_WATCH_LIST",
    "Command.command_type=COMMAND_TYPE_DIR_WATCH_RESET_BASELINE",
    "Command.command_type=COMMAND_TYPE_DIR_WATCH_SET",
    "Command.command_type=COMMAND_TYPE_DOCKER_CONTAINER_LOGS",
    "Command.command_type=COMMAND_TYPE_DOCKER_CONTAINER_RESTART",
    "Command.command_type=COMMAND_TYPE_DOCKER_CONTAINER_START",
    "Command.command_type=COMMAND_TYPE_DOCKER_CONTAINER_STOP",
    "Command.command_type=COMMAND_TYPE_DOCKER_EXEC_START",
    "Command.command_type=COMMAND_TYPE_DOCKER_EXEC_STOP",
    "Command.command_type=COMMAND_TYPE_DOCKER_IMAGE_PRUNE",
    "Command.command_type=COMMAND_TYPE_EXEC_SHELL",
    "Command.command_type=COMMAND_TYPE_FS_LIST",
    "Command.command_type=COMMAND_TYPE_FS_READ",
    "Command.command_type=COMMAND_TYPE_FS_STAT",
    "Command.command_type=COMMAND_TYPE_MCP_PROBE",
    "Command.command_type=COMMAND_TYPE_RESTART_SERVICE",
    "Command.command_type=COMMAND_TYPE_SSH_KEY_ADD",
    "Command.command_type=COMMAND_TYPE_SSH_KEY_REMOVE",
    "Command.command_type=COMMAND_TYPE_START_SERVICE",
    "Command.command_type=COMMAND_TYPE_STOP_SERVICE",
    "Command.command_type=COMMAND_TYPE_TERMINAL_START",
    "Command.command_type=COMMAND_TYPE_TERMINAL_STOP",
    "Command.command_type=COMMAND_TYPE_UPGRADE_AGENT",
    "Command.command_type=COMMAND_TYPE_VNC_START",
    "Command.command_type=COMMAND_TYPE_VNC_STOP",
    "Command.command_type=COMMAND_TYPE_WEB_FORENSIC_DELETE",
    "Command.command_type=COMMAND_TYPE_WEB_FORENSIC_FETCH",
    "Command.command_type=COMMAND_TYPE_WEB_FORENSIC_START",
    "Command.command_type=COMMAND_TYPE_WEB_FORENSIC_STATUS",
    "Command.params[\"command\"]=\"command-223\"",
    "Command.params[\"container_id\"]=\"container_id-240\"",
    "Command.params[\"container_id\"]=\"container_id-242\"",
    "Command.params[\"container_id\"]=\"container_id-244\"",
    "Command.params[\"container_id\"]=\"container_id-246\"",
    "Command.params[\"container_id\"]=\"container_id-248\"",
    "Command.params[\"days\"]=\"days-255\"",
    "Command.params[\"download_url\"]=\"download_url-253\"",
    "Command.params[\"from_ts\"]=\"from_ts-273\"",
    "Command.params[\"name\"]=\"name-221\"",
    "Command.params[\"name\"]=\"name-236\"",
    "Command.params[\"name\"]=\"name-238\"",
    "Command.params[\"path\"]=\"path-265\"",
    "Command.params[\"public_key\"]=\"public_key-229\"",
    "Command.params[\"public_key\"]=\"public_key-231\"",
    "Command.params[\"report_id\"]=\"report_id-257\"",
    "Command.params[\"report_id\"]=\"report_id-259\"",
    "Command.params[\"report_id\"]=\"report_id-261\"",
    "Command.params[\"report_id\"]=\"report_id-275\"",
    "Command.params[\"report_id\"]=\"report_id-277\"",
    "Command.params[\"report_id\"]=\"report_id-279\"",
    "Command.params[\"session_id\"]=\"marker\"",
    "Command.params[\"session_id\"]=\"session_id-225\"",
    "Command.params[\"session_id\"]=\"session_id-227\"",
    "Command.params[\"session_id\"]=\"session_id-234\"",
    "Command.params[\"session_id\"]=\"session_id-250\"",
    "Command.params[\"watch_id\"]=\"watch_id-263\"",
    "Command.params[\"watch_id\"]=\"watch_id-267\"",
    "Command.params[\"watch_id\"]=\"watch_id-269\"",
    "Command.params[\"watch_id\"]=\"watch_id-271\"",
    "Command.params[\"watch_id\"]=\"watch_id-281\"",
    "CommandResult.command_id=\"cmd-1\"",
    "CommandResult.command_id=\"command_id-124\"",
    "CommandResult.command_id=\"command_id-126\"",
    "CommandResult.command_id=\"command_id-164\"",
    "CommandResult.command_id=\"command_id-183\"",
    "CommandResult.command_id=\"command_id-189\"",
    "CommandResult.command_id=\"command_id-195\"",
    "CommandResult.command_id=\"command_id-201\"",
    "CommandResult.command_id=\"command_id-203\"",
    "CommandResult.command_id=\"command_id-204\"",
    "CommandResult.command_id=\"command_id-206\"",
    "CommandResult.command_id=\"command_id-208\"",
    "CommandResult.command_id=\"command_id-210\"",
    "CommandResult.command_id=\"command_id-211\"",
    "CommandResult.command_id=\"command_id-213\"",
    "CommandResult.command_id=\"command_id-215\"",
    "CommandResult.command_id=\"command_id-217\"",
    "CommandResult.command_id=\"command_id-218\"",
    "CommandResult.command_id=\"command_id-219\"",
    "CommandResult.error=\"err\"",
    "CommandResult.error=\"error-128\"",
    "CommandResult.error=\"mcp_fs_bad_request\"",
    "CommandResult.error=\"mcp_fs_binary\"",
    "CommandResult.error=\"mcp_fs_busy\"",
    "CommandResult.error=\"mcp_fs_denied\"",
    "CommandResult.error=\"mcp_fs_disabled\"",
    "CommandResult.error=\"mcp_fs_io_error\"",
    "CommandResult.error=\"mcp_fs_not_found\"",
    "CommandResult.error=\"mcp_fs_not_regular\"",
    "CommandResult.error=\"mcp_fs_timeout\"",
    "CommandResult.error=\"mcp_fs_too_large\"",
    "CommandResult.error=\"mcp_fs_unsupported_platform\"",
    "CommandResult.exit_code=-1",
    "CommandResult.exit_code=229",
    "CommandResult.output=\"out\"",
    "CommandResult.output=\"output-125\"",
    "CommandResult.output=\"output-127\"",
    "CommandResult.success=true",
    "ContainerInfo.container_id=\"c0ffee\"",
    "ContainerInfo.container_id=\"container_id-57\"",
    "ContainerInfo.container_id=\"container_id-74\"",
    "ContainerInfo.container_id=\"container_id-76\"",
    "ContainerInfo.container_id=\"container_id-78\"",
    "ContainerInfo.container_id=\"container_id-80\"",
    "ContainerInfo.container_id=\"container_id-82\"",
    "ContainerInfo.cpu_pct=0.5",
    "ContainerInfo.cpu_pct=68.1",
    "ContainerInfo.created=1700000000",
    "ContainerInfo.created=8589934653",
    "ContainerInfo.health_status=\"health_status-71\"",
    "ContainerInfo.health_status=\"healthy\"",
    "ContainerInfo.image=\"image-59\"",
    "ContainerInfo.image=\"nginx:1\"",
    "ContainerInfo.memory_limit_mib=512.0",
    "ContainerInfo.memory_limit_mib=70.1",
    "ContainerInfo.memory_mib=12.5",
    "ContainerInfo.memory_mib=69.1",
    "ContainerInfo.name=\"name-58\"",
    "ContainerInfo.name=\"name-75\"",
    "ContainerInfo.name=\"name-77\"",
    "ContainerInfo.name=\"name-79\"",
    "ContainerInfo.name=\"name-81\"",
    "ContainerInfo.name=\"name-83\"",
    "ContainerInfo.name=\"web\"",
    "ContainerInfo.read_kib_s=3.0",
    "ContainerInfo.read_kib_s=72.1",
    "ContainerInfo.service_name=\"service_name-63\"",
    "ContainerInfo.service_name=\"web\"",
    "ContainerInfo.stack_name=\"stack\"",
    "ContainerInfo.stack_name=\"stack_name-62\"",
    "ContainerInfo.state=CONTAINER_STATE_CREATED",
    "ContainerInfo.state=CONTAINER_STATE_DEAD",
    "ContainerInfo.state=CONTAINER_STATE_EXITED",
    "ContainerInfo.state=CONTAINER_STATE_PAUSED",
    "ContainerInfo.state=CONTAINER_STATE_REMOVING",
    "ContainerInfo.state=CONTAINER_STATE_RESTARTING",
    "ContainerInfo.state=CONTAINER_STATE_RUNNING",
    "ContainerInfo.status=\"Up 2 hours\"",
    "ContainerInfo.status=\"status-60\"",
    "ContainerInfo.write_kib_s=4.0",
    "ContainerInfo.write_kib_s=73.1",
    "ContainerPort.ip=\"0.0.0.0\"",
    "ContainerPort.ip=\"ip-67\"",
    "ContainerPort.private_port=164",
    "ContainerPort.private_port=80",
    "ContainerPort.protocol=\"protocol-66\"",
    "ContainerPort.protocol=\"tcp\"",
    "ContainerPort.public_port=165",
    "ContainerPort.public_port=65535",
    "FsEntry.mode=268",
    "FsEntry.mode=272",
    "FsEntry.mode=276",
    "FsEntry.mode=280",
    "FsEntry.mode=287",
    "FsEntry.mtime_unix=8589934759",
    "FsEntry.mtime_unix=8589934763",
    "FsEntry.mtime_unix=8589934767",
    "FsEntry.mtime_unix=8589934771",
    "FsEntry.mtime_unix=8589934778",
    "FsEntry.name=\"name-165\"",
    "FsEntry.name=\"name-169\"",
    "FsEntry.name=\"name-173\"",
    "FsEntry.name=\"name-177\"",
    "FsEntry.name=\"name-184\"",
    "FsEntry.size=1099511627942",
    "FsEntry.size=1099511627946",
    "FsEntry.size=1099511627950",
    "FsEntry.size=1099511627954",
    "FsEntry.size=1099511627961",
    "FsEntry.type=FS_ENTRY_TYPE_DIRECTORY",
    "FsEntry.type=FS_ENTRY_TYPE_FILE",
    "FsEntry.type=FS_ENTRY_TYPE_OTHER",
    "FsEntry.type=FS_ENTRY_TYPE_SYMLINK",
    "FsListRequest.cursor=\"cursor-285\"",
    "FsListRequest.limit=386",
    "FsListRequest.path=\"/path-284\"",
    "FsListRequest.roots=\"/root-287\"",
    "FsListRequest.roots=\"/root-288\"",
    "FsListResponse.detail=\"detail-205\"",
    "FsListResponse.detail=\"detail-212\"",
    "FsListResponse.error=FS_ERROR_CODE_TOO_LARGE",
    "FsListResponse.error=FS_ERROR_CODE_UNSUPPORTED_PLATFORM",
    "FsListResponse.next_cursor=\"next_cursor-181\"",
    "FsListResponse.skipped=282",
    "FsReadRequest.allow_binary=true",
    "FsReadRequest.length=396",
    "FsReadRequest.offset=1099511628071",
    "FsReadRequest.path=\"/path-294\"",
    "FsReadRequest.roots=\"/root-297\"",
    "FsReadRequest.roots=\"/root-298\"",
    "FsReadResponse.data=bytes[5]:ff0080bcc3",
    "FsReadResponse.detail=\"detail-202\"",
    "FsReadResponse.detail=\"detail-209\"",
    "FsReadResponse.detail=\"detail-216\"",
    "FsReadResponse.eof=true",
    "FsReadResponse.error=FS_ERROR_CODE_BINARY",
    "FsReadResponse.error=FS_ERROR_CODE_BUSY",
    "FsReadResponse.error=FS_ERROR_CODE_DENIED",
    "FsReadResponse.mtime_nsec=294",
    "FsReadResponse.mtime_unix=8589934785",
    "FsReadResponse.next_offset=1099511627968",
    "FsReadResponse.offset=1099511627966",
    "FsReadResponse.sha256=\"6e94005f3d603bf0db91cd690a655b872341fe2d978a6f40333294bd94029fb9\"",
    "FsReadResponse.total_size=1099511627967",
    "FsStatRequest.path=\"/path-290\"",
    "FsStatRequest.roots=\"/root-291\"",
    "FsStatRequest.roots=\"/root-292\"",
    "FsStatResponse.detail=\"detail-200\"",
    "FsStatResponse.detail=\"detail-207\"",
    "FsStatResponse.detail=\"detail-214\"",
    "FsStatResponse.error=FS_ERROR_CODE_BAD_REQUEST",
    "FsStatResponse.error=FS_ERROR_CODE_DISABLED",
    "FsStatResponse.error=FS_ERROR_CODE_NOT_REGULAR",
    "HeartbeatEvent.seq=7",
    "HeartbeatEvent.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "HeartbeatEvent.session_id=\"wire-fixture-session\"",
    "Hello.agent_public_ip=\"203.0.113.9\"",
    "Hello.agent_public_ip=\"agent_public_ip-7\"",
    "Hello.agent_version=\"0.8.31\"",
    "Hello.agent_version=\"agent_version-1\"",
    "Hello.arch=\"arch-5\"",
    "Hello.arch=\"x86_64\"",
    "Hello.capabilities=\"capability-13\"",
    "Hello.capabilities=\"mcp_fs_v1\"",
    "Hello.has_gui=true",
    "Hello.hostname=\"hostname-2\"",
    "Hello.hostname=\"wire-fixture-host\"",
    "Hello.identity_hmac_hex=\"abababababababababababababababababababababababababababababababab\"",
    "Hello.identity_hmac_hex=\"identity_hmac_hex-11\"",
    "Hello.identity_nonce_hex=\"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\"",
    "Hello.identity_nonce_hex=\"identity_nonce_hex-12\"",
    "Hello.identity_timestamp=1700000000",
    "Hello.identity_timestamp=4000000000",
    "Hello.local_ips=\"10.0.0.4\"",
    "Hello.local_ips=\"fe80::1\"",
    "Hello.local_ips=\"local_ip-8\"",
    "Hello.local_ips=\"local_ip-9\"",
    "Hello.os=\"linux\"",
    "Hello.os=\"os-3\"",
    "Hello.os_version=\"6.1\"",
    "Hello.os_version=\"os_version-4\"",
    "Hello.proxy_in_use=true",
    "Hello.proxy_type=\"http\"",
    "Hello.proxy_type=\"proxy_type-6\"",
    "Hello.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "Hello.session_id=\"session_id-10\"",
    "Hello.session_id=\"wire-fixture-session\"",
    "JoinWithOtpRequest.arch=\"x86_64\"",
    "JoinWithOtpRequest.cluster_id=\"7a1b2c3d-0000-4000-8000-000000000001\"",
    "JoinWithOtpRequest.hostname=\"wire-fixture-host\"",
    "JoinWithOtpRequest.os=\"linux\"",
    "JoinWithOtpRequest.os_version=\"6.1\"",
    "JoinWithOtpRequest.otp=\"123456\"",
    "JoinWithOtpResponse.bootstrap_token=\"bootstrap-token-fixture\"",
    "JoinWithOtpResponse.cluster_name=\"Fixture cluster\"",
    "JoinWithOtpResponse.pinned_ip=\"203.0.113.9\"",
    "JoinWithOtpResponse.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "McpProbeRequest.contract_minor=400",
    "McpProbeResponse.capabilities=\"capability-199\"",
    "McpProbeResponse.capabilities=\"mcp_fs_v1\"",
    "McpProbeResponse.error=FS_ERROR_CODE_IO_ERROR",
    "McpProbeResponse.error=FS_ERROR_CODE_NOT_FOUND",
    "McpProbeResponse.error=FS_ERROR_CODE_TIMEOUT",
    "McpProbeResponse.max_list_entries=298",
    "McpProbeResponse.max_read_bytes=297",
    "McpProbeResponse.platform_supported=true",
    "McpProbeResponse.root_count=296",
    "MetricConfig.active_collectors=COLLECTION_FEATURE_CONTAINERS",
    "MetricConfig.active_collectors=COLLECTION_FEATURE_CPU",
    "MetricConfig.active_collectors=COLLECTION_FEATURE_DISK_IO",
    "MetricConfig.active_collectors=COLLECTION_FEATURE_FILESYSTEM",
    "MetricConfig.active_collectors=COLLECTION_FEATURE_MEMORY",
    "MetricConfig.active_collectors=COLLECTION_FEATURE_NETWORK",
    "MetricConfig.active_collectors=COLLECTION_FEATURE_PROCESSES",
    "MetricConfig.active_collectors=COLLECTION_FEATURE_SERVICES",
    "MetricConfig.active_collectors=COLLECTION_FEATURE_SSL",
    "MetricConfig.active_collectors=COLLECTION_FEATURE_WEB_STATS",
    "MetricConfig.favorite_cmdlines=\"favorite_cmdline-312\"",
    "MetricConfig.favorite_cmdlines=\"favorite_cmdline-313\"",
    "MetricConfig.favorite_cmdlines=\"nginx\"",
    "MetricConfig.favorite_cmdlines=\"postgres: main\"",
    "MetricConfig.metric_windows[\"cpu.total_pct\"]=\"60\"",
    "MetricConfig.metric_windows[\"window_key-305\"]=\"406\"",
    "MetricConfig.process_entry_limit=411",
    "MetricConfig.process_entry_limit=50",
    "MetricConfig.topn_size=10",
    "MetricConfig.topn_size=404",
    "MetricConfig.watch_ttl_seconds=30",
    "MetricConfig.watch_ttl_seconds=410",
    "MetricPoint.labels[\"core\"]=\"0\"",
    "MetricPoint.labels[\"iface\"]=\"eth0\"",
    "MetricPoint.labels[\"label-18\"]=\"label_value-19\"",
    "MetricPoint.labels[\"label-22\"]=\"label_value-23\"",
    "MetricPoint.labels[\"label-29\"]=\"label_value-30\"",
    "MetricPoint.labels[\"label-36\"]=\"label_value-37\"",
    "MetricPoint.metric_key=\"cpu\"",
    "MetricPoint.metric_key=\"cpu.total_pct\"",
    "MetricPoint.metric_key=\"mem.used_pct\"",
    "MetricPoint.metric_key=\"metric_key-17\"",
    "MetricPoint.metric_key=\"metric_key-21\"",
    "MetricPoint.metric_key=\"metric_key-28\"",
    "MetricPoint.metric_key=\"metric_key-35\"",
    "MetricPoint.metric_key=\"net.rx_kib_s\"",
    "MetricPoint.value=0.1",
    "MetricPoint.value=12.5",
    "MetricPoint.value=1e308",
    "MetricPoint.value=2.2250738585072014e-308",
    "MetricPoint.value=20.1",
    "MetricPoint.value=24.1",
    "MetricPoint.value=31.1",
    "MetricPoint.value=38.1",
    "MintCertRequest.bootstrap_token=\"bootstrap-token-fixture\"",
    "MintCertRequest.identity_hmac_hex=\"abababababababababababababababababababababababababababababababab\"",
    "MintCertRequest.identity_nonce_hex=\"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\"",
    "MintCertRequest.identity_timestamp=1800000000",
    "MintCertRequest.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "MintCertResponse.ca_chain_pem=bytes[5]:636861696e",
    "MintCertResponse.client_cert_pem=bytes[4]:63657274",
    "MintCertResponse.client_key_pem=bytes[3]:6b6579",
    "MintCertResponse.identity_secret_hex=\"efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef\"",
    "MintCertResponse.identity_secret_pending=true",
    "MintCertResponse.serial=\"0a1b2c\"",
    "PolicyUpdate.effective_license=LICENSE_LEVEL_360",
    "PolicyUpdate.effective_license=LICENSE_LEVEL_720",
    "PolicyUpdate.effective_license=LICENSE_LEVEL_TOTAL",
    "PolicyUpdate.ignore_reasons=IGNORE_REASON_GEO_BLOCKED",
    "PolicyUpdate.ignore_reasons=IGNORE_REASON_IP_MISMATCH",
    "PolicyUpdate.ignore_reasons=IGNORE_REASON_LICENSE_EXPIRED",
    "PolicyUpdate.ignore_reasons=IGNORE_REASON_PLATFORM_PAUSED",
    "PolicyUpdate.ingest_mode=INGEST_MODE_ACTIVE",
    "PolicyUpdate.ingest_mode=INGEST_MODE_IGNORE",
    "PolicyUpdate.ip_mismatch_policy=IP_MISMATCH_POLICY_ALLOW",
    "PolicyUpdate.ip_mismatch_policy=IP_MISMATCH_POLICY_IGNORE",
    "PolicyUpdate.ip_mismatch_policy=IP_MISMATCH_POLICY_REJECT",
    "ProcessEntry.cmdline=\"cmdline-43\"",
    "ProcessEntry.cmdline=\"nginx: master\"",
    "ProcessEntry.cpu_pct=1.5",
    "ProcessEntry.cpu_pct=46.1",
    "ProcessEntry.exe=\"/exe-42\"",
    "ProcessEntry.exe=\"/usr/sbin/nginx\"",
    "ProcessEntry.iowait_ticks=1099511627828",
    "ProcessEntry.iowait_ticks=7",
    "ProcessEntry.name=\"name-41\"",
    "ProcessEntry.name=\"nginx\"",
    "ProcessEntry.pid=139",
    "ProcessEntry.pid=4294967295",
    "ProcessEntry.ppid=1",
    "ProcessEntry.ppid=140",
    "ProcessEntry.read_bytes_sec=1.0",
    "ProcessEntry.read_bytes_sec=49.1",
    "ProcessEntry.rss_mib=20.25",
    "ProcessEntry.rss_mib=47.1",
    "ProcessEntry.start_time=1099511627827",
    "ProcessEntry.start_time=18446744073709551615",
    "ProcessEntry.status=\"S\"",
    "ProcessEntry.status=\"status-44\"",
    "ProcessEntry.user=\"root\"",
    "ProcessEntry.user=\"user-45\"",
    "ProcessEntry.virt_mib=100.0",
    "ProcessEntry.virt_mib=48.1",
    "ProcessEntry.write_bytes_sec=2.0",
    "ProcessEntry.write_bytes_sec=50.1",
    "ProcessGroupSample.group_id=\"abc\"",
    "ProcessGroupSample.group_id=\"group_id-25\"",
    "ProcessGroupSample.group_id=\"group_id-32\"",
    "ProcessGroupSample.group_kind=PROCESS_GROUP_KIND_DOCKER",
    "ProcessGroupSample.group_kind=PROCESS_GROUP_KIND_HOST",
    "ProcessGroupSample.is_watched=true",
    "ProcessGroupSample.labels[\"group_label-26\"]=\"group_label_value-27\"",
    "ProcessGroupSample.labels[\"group_label-33\"]=\"group_label_value-34\"",
    "ProcessGroupSample.labels[\"image\"]=\"nginx:1\"",
    "ProcessWatch.group_id=\"abc\"",
    "ProcessWatch.group_id=\"group_id-308\"",
    "ProcessWatch.group_kind=PROCESS_GROUP_KIND_DOCKER",
    "ProcessWatch.group_kind=PROCESS_GROUP_KIND_HOST",
    "ProcessWatch.include_children=true",
    "ProcessWatch.watch_id=\"watch-1\"",
    "ProcessWatch.watch_id=\"watch_id-307\"",
    "ReconnectWithOtpRequest.reconnect_otp=\"654321\"",
    "ReconnectWithOtpRequest.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "ReconnectWithOtpResponse.bootstrap_token=\"bootstrap-token-fixture\"",
    "RemovableStorageEvent.device_id=\"/dev/sdb1\"",
    "RemovableStorageEvent.device_id=\"device_id-143\"",
    "RemovableStorageEvent.event_type=REMOVABLE_STORAGE_EVENT_TYPE_MOUNTED",
    "RemovableStorageEvent.event_type=REMOVABLE_STORAGE_EVENT_TYPE_UNMOUNTED",
    "RemovableStorageEvent.free_bytes=1",
    "RemovableStorageEvent.free_bytes=8589934739",
    "RemovableStorageEvent.free_delta_available=true",
    "RemovableStorageEvent.free_delta_bytes=-1",
    "RemovableStorageEvent.free_delta_bytes=-8589934740",
    "RemovableStorageEvent.fs_type=\"fs_type-145\"",
    "RemovableStorageEvent.fs_type=\"vfat\"",
    "RemovableStorageEvent.mountpoint=\"/media/usb\"",
    "RemovableStorageEvent.mountpoint=\"/mountpoint-144\"",
    "RemovableStorageEvent.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "RemovableStorageEvent.session_id=\"session_id-142\"",
    "RemovableStorageEvent.session_id=\"wire-fixture-session\"",
    "RemovableStorageEvent.total_bytes=8589934738",
    "RemovableStorageEvent.total_bytes=9223372036854775807",
    "ServiceInfo.description=\"description-56\"",
    "ServiceInfo.description=\"web\"",
    "ServiceInfo.display_name=\"display_name-54\"",
    "ServiceInfo.display_name=\"nginx\"",
    "ServiceInfo.enabled=true",
    "ServiceInfo.is_agent=true",
    "ServiceInfo.name=\"name-53\"",
    "ServiceInfo.name=\"nginx.service\"",
    "ServiceInfo.status=\"running\"",
    "ServiceInfo.status=\"status-55\"",
    "SessionEvicted.reason=\"another session took over\"",
    "StreamWebEntry.container_key=\"container_key-104\"",
    "StreamWebEntry.container_key=\"web\"",
    "StreamWebEntry.container_name=\"container_name-105\"",
    "StreamWebEntry.container_name=\"web\"",
    "StreamWebEntry.error_rate_pct=112.1",
    "StreamWebEntry.error_rate_pct=60.0",
    "StreamWebEntry.format=\"format-106\"",
    "StreamWebEntry.format=\"traefik-json\"",
    "StreamWebEntry.offender_count=1",
    "StreamWebEntry.offender_count=8589934711",
    "StreamWebEntry.requests_per_min=5",
    "StreamWebEntry.requests_per_min=8589934699",
    "StreamWebEntry.server_type=\"server_type-103\"",
    "StreamWebEntry.server_type=\"traefik\"",
    "StreamWebEntry.status_2xx=1",
    "StreamWebEntry.status_2xx=8589934700",
    "StreamWebEntry.status_3xx=1",
    "StreamWebEntry.status_3xx=8589934701",
    "StreamWebEntry.status_4xx=1",
    "StreamWebEntry.status_4xx=8589934702",
    "StreamWebEntry.status_5xx=2",
    "StreamWebEntry.status_5xx=8589934703",
    "StreamWebEntry.worst_error_rate_pct=100.0",
    "StreamWebEntry.worst_error_rate_pct=120.1",
    "TelemetrySample.seq=1099511627791",
    "TelemetrySample.seq=18446744073709551615",
    "TelemetrySample.seq=42",
    "TelemetrySample.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "TelemetrySample.session_id=\"session_id-14\"",
    "TelemetrySample.session_id=\"wire-fixture-session\"",
    "TerminalData.action=TERMINAL_ACTION_DATA",
    "TerminalData.action=TERMINAL_ACTION_EXITED",
    "TerminalData.action=TERMINAL_ACTION_RESIZE",
    "TerminalData.action=TERMINAL_ACTION_STARTED",
    "TerminalData.data=bytes[14]:6c73202d6c610d0a1b5b306dff00",
    "TerminalData.data=bytes[5]:ff00809dc3",
    "TerminalData.data=bytes[5]:ff00809fc3",
    "TerminalData.data=bytes[5]:ff0080a1c3",
    "TerminalData.data=bytes[5]:ff0080a3c3",
    "TerminalData.data=bytes[7]:1b5b324ae282ac",
    "TerminalData.input_mode=TERMINAL_INPUT_MODE_ECHO",
    "TerminalData.input_mode=TERMINAL_INPUT_MODE_NO_ECHO",
    "TerminalData.session_id=\"session_id-156\"",
    "TerminalData.session_id=\"session_id-158\"",
    "TerminalData.session_id=\"session_id-160\"",
    "TerminalData.session_id=\"session_id-162\"",
    "TerminalData.session_id=\"term-1\"",
    "UserSessionEvent.event_type=USER_SESSION_EVENT_TYPE_LOGIN_FAILURE",
    "UserSessionEvent.event_type=USER_SESSION_EVENT_TYPE_LOGIN_SUCCESS",
    "UserSessionEvent.event_type=USER_SESSION_EVENT_TYPE_LOGOUT",
    "UserSessionEvent.logon_id=\"42\"",
    "UserSessionEvent.logon_id=\"logon_id-134\"",
    "UserSessionEvent.logon_id=\"logon_id-140\"",
    "UserSessionEvent.method=\"method-132\"",
    "UserSessionEvent.method=\"method-138\"",
    "UserSessionEvent.method=\"ssh\"",
    "UserSessionEvent.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "UserSessionEvent.session_id=\"session_id-130\"",
    "UserSessionEvent.session_id=\"session_id-136\"",
    "UserSessionEvent.session_id=\"wire-fixture-session\"",
    "UserSessionEvent.source_ip=\"198.51.100.7\"",
    "UserSessionEvent.source_ip=\"source_ip-133\"",
    "UserSessionEvent.source_ip=\"source_ip-139\"",
    "UserSessionEvent.username=\"alice\"",
    "UserSessionEvent.username=\"username-131\"",
    "UserSessionEvent.username=\"username-137\"",
    "VncData.action=VNC_ACTION_ERROR",
    "VncData.action=VNC_ACTION_FRAME",
    "VncData.action=VNC_ACTION_INPUT",
    "VncData.action=VNC_ACTION_STARTED",
    "VncData.action=VNC_ACTION_STOPPED",
    "VncData.data=bytes[256]:000102030405060708090a0b0c0d0e0f",
    "VncData.data=bytes[256]:fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0",
    "VncData.data=bytes[5]:ff008097c3",
    "VncData.data=bytes[5]:ff008099c3",
    "VncData.data=bytes[5]:ff00809bc3",
    "VncData.session_id=\"session_id-150\"",
    "VncData.session_id=\"session_id-152\"",
    "VncData.session_id=\"session_id-154\"",
    "VncData.session_id=\"vnc-1\"",
    "WebOffenderIp.count_4xx=1",
    "WebOffenderIp.count_4xx=8589934706",
    "WebOffenderIp.count_5xx=2",
    "WebOffenderIp.count_5xx=8589934707",
    "WebOffenderIp.error_rate_pct=100.0",
    "WebOffenderIp.error_rate_pct=117.1",
    "WebOffenderIp.ip=\"198.51.100.9\"",
    "WebOffenderIp.ip=\"ip-113\"",
    "WebOffenderIp.total=3",
    "WebOffenderIp.total=8589934708",
    "WebServerDiscovery.logs_disabled=\"log_disabled-123\"",
    "WebServerDiscovery.logs_disabled=\"old\"",
    "WebServerDiscovery.native_detected=true",
    "WebServerDiscovery.streamed_containers=\"api\"",
    "WebServerDiscovery.streamed_containers=\"streamed_container-121\"",
    "WebServerDiscovery.streamed_containers=\"streamed_container-122\"",
    "WebServerDiscovery.streamed_containers=\"web\"",
    "WebServerDiscovery.streamed_detected=true",
    "WebStatsEntry.avg_response_time_ms=12.5",
    "WebStatsEntry.avg_response_time_ms=91.1",
    "WebStatsEntry.bytes_sent=1099511627776",
    "WebStatsEntry.bytes_sent=8589934684",
    "WebStatsEntry.requests_per_min=100",
    "WebStatsEntry.requests_per_min=8589934678",
    "WebStatsEntry.server_type=\"nginx\"",
    "WebStatsEntry.server_type=\"server_type-84\"",
    "WebStatsEntry.status_2xx=8589934679",
    "WebStatsEntry.status_2xx=90",
    "WebStatsEntry.status_3xx=5",
    "WebStatsEntry.status_3xx=8589934680",
    "WebStatsEntry.status_4xx=4",
    "WebStatsEntry.status_4xx=8589934681",
    "WebStatsEntry.status_5xx=1",
    "WebStatsEntry.status_5xx=8589934682",
    "WebStatsEntry.vhost=\"_\"",
    "WebStatsEntry.vhost=\"vhost-85\"",
    "WebTopUrl.avg_time_ms=0.1",
    "WebTopUrl.avg_time_ms=100.1",
    "WebTopUrl.avg_time_ms=95.1",
    "WebTopUrl.bytes=8589934688",
    "WebTopUrl.bytes=8589934693",
    "WebTopUrl.bytes=9223372036854775807",
    "WebTopUrl.count=8589934686",
    "WebTopUrl.count=8589934691",
    "WebTopUrl.count=9",
    "WebTopUrl.path=\"/a\"",
    "WebTopUrl.path=\"/b\"",
    "WebTopUrl.path=\"/c\"",
    "WebTopUrl.path=\"/path-93\"",
    "WebTopUrl.path=\"/path-98\"",
    "WebTopUrl.status=-1",
    "WebTopUrl.status=197",
    "WebTopUrl.status=202",
    "Welcome.admission=ADMISSION_STATUS_ADMITTED",
    "Welcome.admission=ADMISSION_STATUS_REJECTED",
    "Welcome.effective_ip=\"203.0.113.9\"",
    "Welcome.effective_ip=\"effective_ip-302\"",
    "Welcome.effective_ip=\"effective_ip-315\"",
    "Welcome.effective_license=LICENSE_LEVEL_360",
    "Welcome.effective_license=LICENSE_LEVEL_720",
    "Welcome.effective_license=LICENSE_LEVEL_TOTAL",
    "Welcome.ignore_reasons=IGNORE_REASON_GEO_BLOCKED",
    "Welcome.ignore_reasons=IGNORE_REASON_IP_MISMATCH",
    "Welcome.ignore_reasons=IGNORE_REASON_LICENSE_EXPIRED",
    "Welcome.ignore_reasons=IGNORE_REASON_PLATFORM_PAUSED",
    "Welcome.ingest_mode=INGEST_MODE_ACTIVE",
    "Welcome.ingest_mode=INGEST_MODE_IGNORE",
    "Welcome.ip_mismatch_policy=IP_MISMATCH_POLICY_ALLOW",
    "Welcome.ip_mismatch_policy=IP_MISMATCH_POLICY_IGNORE",
    "Welcome.ip_mismatch_policy=IP_MISMATCH_POLICY_REJECT",
    "Welcome.pinned_ip=\"203.0.113.10\"",
    "Welcome.pinned_ip=\"203.0.113.9\"",
    "Welcome.pinned_ip=\"pinned_ip-303\"",
    "Welcome.pinned_ip=\"pinned_ip-316\"",
    "Welcome.rejection_message=\"[0x000C0016] identity verification failed (check the server id, the identity secret and the clock, or re-enrol the agent)\"",
    "Welcome.rejection_message=\"fixture refusal text\"",
    "Welcome.rejection_message=\"rejection_message-317\"",
    "Welcome.rejection_message=\"rejection_message-318\"",
    "Welcome.rejection_message=\"rejection_message-319\"",
    "Welcome.rejection_reason=REJECTION_REASON_CLUSTER_DISABLED",
    "Welcome.rejection_reason=REJECTION_REASON_INVALID_CERT",
    "Welcome.rejection_reason=REJECTION_REASON_IP_MISMATCH_REJECTED",
    "Welcome.rejection_reason=REJECTION_REASON_SERVER_NOT_FOUND",
    "google.protobuf.Timestamp.nanos=118",
    "google.protobuf.Timestamp.nanos=135",
    "google.protobuf.Timestamp.nanos=141",
    "google.protobuf.Timestamp.nanos=149",
    "google.protobuf.Timestamp.nanos=16",
    "google.protobuf.Timestamp.nanos=301",
    "google.protobuf.Timestamp.nanos=309",
    "google.protobuf.Timestamp.nanos=314",
    "google.protobuf.Timestamp.nanos=320",
    "google.protobuf.Timestamp.nanos=321",
    "google.protobuf.Timestamp.nanos=5",
    "google.protobuf.Timestamp.nanos=999999999",
    "google.protobuf.Timestamp.seconds=1700000000",
    "google.protobuf.Timestamp.seconds=1700000016",
    "google.protobuf.Timestamp.seconds=1700000050",
    "google.protobuf.Timestamp.seconds=1700000060",
    "google.protobuf.Timestamp.seconds=1700000090",
    "google.protobuf.Timestamp.seconds=1700000118",
    "google.protobuf.Timestamp.seconds=1700000120",
    "google.protobuf.Timestamp.seconds=1700000130",
    "google.protobuf.Timestamp.seconds=1700000135",
    "google.protobuf.Timestamp.seconds=1700000141",
    "google.protobuf.Timestamp.seconds=1700000149",
    "google.protobuf.Timestamp.seconds=1700000301",
    "google.protobuf.Timestamp.seconds=1700000309",
    "google.protobuf.Timestamp.seconds=1700000314",
    "google.protobuf.Timestamp.seconds=1700000320",
    "google.protobuf.Timestamp.seconds=1700000321",
    "google.protobuf.Timestamp.seconds=1700000500",
    "google.protobuf.Timestamp.seconds=1700086400",
    "google.protobuf.Timestamp.seconds=1800000000",
];

#[test]
fn qa_conformance_the_names_of_the_proto_files_decode_every_frame_to_the_recorded_values() {
    let seen = coverage().values;
    let golden: BTreeSet<String> = GOLDEN_VALUES.iter().map(|s| s.to_string()).collect();
    let new: Vec<&String> = seen.difference(&golden).collect();
    let gone: Vec<&String> = golden.difference(&seen).collect();
    let show = |v: &[&String]| {
        v.iter()
            .map(|s| format!("    {s:?},"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(
        new.is_empty() && gone.is_empty(),
        "the .proto files read the frames differently from the recorder.\nIn the frames, not in GOLDEN_VALUES (a field swapped numbers, an enum moved, or a frame changed):\n{}\nIn GOLDEN_VALUES, not in the frames:\n{}",
        show(&new),
        show(&gone)
    );
}

#[test]
fn qa_conformance_every_service_and_every_frame_root_is_known() {
    let schema = parse_schema();
    let services: BTreeSet<&str> = schema.services.keys().map(String::as_str).collect();
    assert_eq!(
        services,
        BTreeSet::from(["AgentControl", "Enrollment", "LiveView"]),
        "a service was added or removed: decide whether it needs frames (the walk above only covers AgentControl and Enrollment)"
    );
    let enrolment = &schema.services["Enrollment"];
    let framed: BTreeSet<String> = frame_names()
        .iter()
        .map(|n| root_of(n).to_string())
        .collect();
    let unframed: Vec<_> = enrolment.iter().filter(|m| !framed.contains(*m)).collect();
    assert!(
        unframed.is_empty(),
        "Enrollment messages without any frame: {unframed:?}"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// 1. enum numbers

fn is<E: TryFrom<i32> + PartialEq>(raw: i32, want: E) -> bool {
    E::try_from(raw).map(|e| e == want).unwrap_or(false)
}

fn agent_payload(name: &str) -> agent_to_server::Payload {
    proto::AgentToServer::decode(message_of(name).as_slice())
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .payload
        .unwrap_or_else(|| panic!("{name}: no payload"))
}

fn server_payload(name: &str) -> server_to_agent::Payload {
    proto::ServerToAgent::decode(message_of(name).as_slice())
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .payload
        .unwrap_or_else(|| panic!("{name}: no payload"))
}

#[test]
fn qa_conformance_enum_fields_carry_the_variant_the_frame_was_recorded_with() {
    use proto::*;

    for name in [
        "server_welcome_admitted",
        "server_welcome_rejected",
        "server_welcome_full",
        "server_welcome_to_unknown_server_wire",
    ] {
        let server_to_agent::Payload::Welcome(w) = server_payload(name) else {
            panic!("{name}: not a welcome")
        };
        let (admission, reason) = match name {
            "server_welcome_admitted" => (AdmissionStatus::Admitted, None),
            "server_welcome_to_unknown_server_wire" => (
                AdmissionStatus::Rejected,
                Some(RejectionReason::InvalidCert),
            ),
            _ => (
                AdmissionStatus::Rejected,
                Some(RejectionReason::ServerNotFound),
            ),
        };
        assert!(
            is(w.admission, admission),
            "{name}: admission {} is not {admission:?}",
            w.admission
        );
        if let Some(reason) = reason {
            assert!(
                is(w.rejection_reason, reason),
                "{name}: rejection_reason {} is not {reason:?}",
                w.rejection_reason
            );
        }
        if name != "server_welcome_rejected" && name != "server_welcome_to_unknown_server_wire" {
            assert!(
                is(w.ingest_mode, IngestMode::Active),
                "{name}: ingest_mode {}",
                w.ingest_mode
            );
            assert!(
                is(w.effective_license, LicenseLevel::Total),
                "{name}: effective_license {}",
                w.effective_license
            );
            assert!(
                is(w.ip_mismatch_policy, IpMismatchPolicy::Ignore),
                "{name}: ip_mismatch_policy {}",
                w.ip_mismatch_policy
            );
            assert!(
                is(w.ignore_reasons[0], IgnoreReason::LicenseExpired),
                "{name}: ignore_reasons[0] {}",
                w.ignore_reasons[0]
            );
        }
        if name == "server_welcome_full" {
            assert!(
                is(w.ignore_reasons[1], IgnoreReason::PlatformPaused),
                "{name}: ignore_reasons[1] {}",
                w.ignore_reasons[1]
            );
        }
    }

    // the metric config of the full welcome and of the config update: every CollectionFeature, in the recorded order
    let features = [
        CollectionFeature::Processes,
        CollectionFeature::Containers,
        CollectionFeature::Services,
        CollectionFeature::Cpu,
        CollectionFeature::Memory,
        CollectionFeature::DiskIo,
        CollectionFeature::Network,
        CollectionFeature::Filesystem,
        CollectionFeature::Ssl,
        CollectionFeature::WebStats,
    ];
    let server_to_agent::Payload::ConfigUpdate(update) = server_payload("server_config_update")
    else {
        panic!("not a config update")
    };
    let config = update.metric_config.expect("a metric config");
    assert_eq!(config.active_collectors.len(), features.len());
    for (raw, want) in config.active_collectors.iter().zip(features) {
        assert!(is(*raw, want), "active_collectors: {raw} is not {want:?}");
    }
    assert!(
        is(config.watches[0].group_kind, ProcessGroupKind::Docker),
        "watch group_kind {}",
        config.watches[0].group_kind
    );

    let server_to_agent::Payload::PolicyUpdate(policy) = server_payload("server_policy_update")
    else {
        panic!("not a policy update")
    };
    assert!(is(policy.ingest_mode, IngestMode::Active));
    assert!(is(policy.effective_license, LicenseLevel::Total));
    assert!(is(policy.ip_mismatch_policy, IpMismatchPolicy::Ignore));
    assert!(is(policy.ignore_reasons[0], IgnoreReason::LicenseExpired));
    assert!(is(policy.ignore_reasons[1], IgnoreReason::PlatformPaused));

    let server_to_agent::Payload::Command(command) = server_payload("server_command") else {
        panic!("not a command")
    };
    assert!(
        is(command.command_type, CommandType::TerminalStop),
        "command_type {} is not TerminalStop",
        command.command_type
    );

    let agent_to_server::Payload::VncData(v) = agent_payload("agent_vnc_data") else {
        panic!("not vnc")
    };
    assert!(
        is(v.action, VncAction::Frame),
        "agent vnc action {}",
        v.action
    );
    let server_to_agent::Payload::VncData(v) = server_payload("server_vnc_data") else {
        panic!("not vnc")
    };
    assert!(
        is(v.action, VncAction::Input),
        "server vnc action {}",
        v.action
    );
    let agent_to_server::Payload::TerminalData(t) = agent_payload("agent_terminal_data") else {
        panic!("not terminal")
    };
    assert!(
        is(t.action, TerminalAction::Data),
        "agent terminal action {}",
        t.action
    );
    let server_to_agent::Payload::TerminalData(t) = server_payload("server_terminal_data") else {
        panic!("not terminal")
    };
    assert!(
        is(t.action, TerminalAction::Resize),
        "server terminal action {}",
        t.action
    );

    let agent_to_server::Payload::UserSessionEvent(e) = agent_payload("agent_user_session_event")
    else {
        panic!("not a user session event")
    };
    assert!(
        is(e.event_type, UserSessionEventType::LoginSuccess),
        "event_type {}",
        e.event_type
    );
    let agent_to_server::Payload::RemovableStorageEvent(e) =
        agent_payload("agent_removable_storage_event")
    else {
        panic!("not a storage event")
    };
    assert!(
        is(e.event_type, RemovableStorageEventType::Mounted),
        "event_type {}",
        e.event_type
    );

    let agent_to_server::Payload::Telemetry(t) = agent_payload("agent_telemetry_full") else {
        panic!("not telemetry")
    };
    assert!(
        is(t.process_groups[0].group_kind, ProcessGroupKind::Docker),
        "group_kind {}",
        t.process_groups[0].group_kind
    );
    assert!(
        is(t.containers[0].state, ContainerState::Running),
        "container state {}",
        t.containers[0].state
    );
}

// ---------------------------------------------------------------------------------------------------------------
// 3. forward compatibility

fn reencode(root: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
    macro_rules! rt {
        ($t:ident) => {
            proto::$t::decode(bytes)
                .map(|m| m.encode_to_vec())
                .map_err(|e| e.to_string())
        };
    }
    match root {
        "AgentToServer" => rt!(AgentToServer),
        "ServerToAgent" => rt!(ServerToAgent),
        "JoinWithOtpRequest" => rt!(JoinWithOtpRequest),
        "JoinWithOtpResponse" => rt!(JoinWithOtpResponse),
        "ReconnectWithOtpRequest" => rt!(ReconnectWithOtpRequest),
        "ReconnectWithOtpResponse" => rt!(ReconnectWithOtpResponse),
        "MintCertRequest" => rt!(MintCertRequest),
        "MintCertResponse" => rt!(MintCertResponse),
        "AcknowledgeIdentityRotationRequest" => rt!(AcknowledgeIdentityRotationRequest),
        "AcknowledgeIdentityRotationResponse" => rt!(AcknowledgeIdentityRotationResponse),
        other => panic!("no decoder for {other}"),
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Fields that a newer peer could add: a varint (number 111), a length-delimited string (112), a fixed64 (113), a fixed32 (114).
fn unknown_fields() -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, 111 << 3);
    put_varint(&mut out, 1);
    put_varint(&mut out, (112 << 3) | 2);
    put_varint(&mut out, 3);
    out.extend_from_slice(b"new");
    put_varint(&mut out, (113 << 3) | 1);
    out.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    put_varint(&mut out, (114 << 3) | 5);
    out.extend_from_slice(&[9, 9, 9, 9]);
    out
}

#[test]
fn qa_conformance_a_frame_with_an_unknown_field_still_decodes_to_the_same_message() {
    let extra = unknown_fields();
    for name in frame_names() {
        let root = root_of(&name);
        let message = message_of(&name);
        let want = reencode(root, &message).unwrap_or_else(|e| panic!("{name}: {e}"));

        // appended at the top level of the message (a newer envelope or request/response)
        let mut top = message.clone();
        top.extend_from_slice(&extra);
        let got = reencode(root, &top)
            .unwrap_or_else(|e| panic!("{name}: with unknown top-level fields: {e}"));
        assert_eq!(
            got, want,
            "{name}: unknown top-level fields changed what the agent understood"
        );

        // inside the payload of a stream envelope (a newer Welcome, Command, TelemetrySample ...): [tag][len][inner]
        if root == "AgentToServer" || root == "ServerToAgent" {
            let mut i = 0;
            let tag = varint(&message, &mut i).expect("tag");
            let len = varint(&message, &mut i).expect("len") as usize;
            assert_eq!(i + len, message.len(), "{name}: one payload per envelope");
            let mut inner = message[i..].to_vec();
            inner.extend_from_slice(&extra);
            let mut nested = Vec::new();
            put_varint(&mut nested, tag);
            put_varint(&mut nested, inner.len() as u64);
            nested.extend_from_slice(&inner);
            let got = reencode(root, &nested)
                .unwrap_or_else(|e| panic!("{name}: with unknown fields inside the payload: {e}"));
            assert_eq!(
                got, want,
                "{name}: unknown fields inside the payload changed what the agent understood"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 4. the ORDER of the enum values of a frame
//
// `GOLDEN_VALUES` is a SET of `Message.field=value`: it loses the order and the count. Two values of one enum that swap
// numbers (`VNC_ACTION_STARTED` <-> `VNC_ACTION_STOPPED`, `FS_ENTRY_TYPE_DIRECTORY` <-> `FS_ENTRY_TYPE_SYMLINK`,
// `CONTAINER_STATE_PAUSED` <-> `CONTAINER_STATE_RESTARTING`, `TERMINAL_ACTION_STARTED` <-> `EXITED`,
// `USER_SESSION_EVENT_TYPE_LOGIN_FAILURE` <-> `LOGOUT`) leave the set unchanged when each of the two appears in some frame,
// and the round trip is symmetric, so every test above stayed green on all of them (only a server implementation that
// encodes the enum constants sees them). This table is what
// `protoc --decode` prints for each frame: the enum leaves in wire order, `field=VARIANT`, the carried file message after
// the envelope. A frame with no enum leaf is absent from the table and must have none.

const ENUM_SEQUENCES: &[(&str, &str)] = &[
    (
        "agent_command_result_fs_error_bad_request",
        "error=FS_ERROR_CODE_BAD_REQUEST",
    ),
    (
        "agent_command_result_fs_error_binary",
        "error=FS_ERROR_CODE_BINARY",
    ),
    (
        "agent_command_result_fs_error_busy",
        "error=FS_ERROR_CODE_BUSY",
    ),
    (
        "agent_command_result_fs_error_denied",
        "error=FS_ERROR_CODE_DENIED",
    ),
    (
        "agent_command_result_fs_error_disabled",
        "error=FS_ERROR_CODE_DISABLED",
    ),
    (
        "agent_command_result_fs_error_io_error",
        "error=FS_ERROR_CODE_IO_ERROR",
    ),
    (
        "agent_command_result_fs_error_not_found",
        "error=FS_ERROR_CODE_NOT_FOUND",
    ),
    (
        "agent_command_result_fs_error_not_regular",
        "error=FS_ERROR_CODE_NOT_REGULAR",
    ),
    (
        "agent_command_result_fs_error_timeout",
        "error=FS_ERROR_CODE_TIMEOUT",
    ),
    (
        "agent_command_result_fs_error_too_large",
        "error=FS_ERROR_CODE_TOO_LARGE",
    ),
    (
        "agent_command_result_fs_error_unsupported_platform",
        "error=FS_ERROR_CODE_UNSUPPORTED_PLATFORM",
    ),
    (
        "agent_command_result_fs_list",
        "type=FS_ENTRY_TYPE_FILE type=FS_ENTRY_TYPE_DIRECTORY type=FS_ENTRY_TYPE_SYMLINK type=FS_ENTRY_TYPE_OTHER",
    ),
    ("agent_command_result_fs_stat", "type=FS_ENTRY_TYPE_FILE"),
    (
        "agent_removable_storage_event",
        "event_type=REMOVABLE_STORAGE_EVENT_TYPE_MOUNTED",
    ),
    (
        "agent_removable_storage_event_unmounted",
        "event_type=REMOVABLE_STORAGE_EVENT_TYPE_UNMOUNTED",
    ),
    (
        "agent_telemetry_distinct",
        "group_kind=PROCESS_GROUP_KIND_HOST group_kind=PROCESS_GROUP_KIND_DOCKER state=CONTAINER_STATE_EXITED state=CONTAINER_STATE_PAUSED state=CONTAINER_STATE_RESTARTING state=CONTAINER_STATE_CREATED state=CONTAINER_STATE_REMOVING state=CONTAINER_STATE_DEAD",
    ),
    (
        "agent_telemetry_full",
        "group_kind=PROCESS_GROUP_KIND_DOCKER state=CONTAINER_STATE_RUNNING",
    ),
    ("agent_terminal_data", "action=TERMINAL_ACTION_DATA"),
    (
        "agent_terminal_data_echo",
        "action=TERMINAL_ACTION_DATA input_mode=TERMINAL_INPUT_MODE_ECHO",
    ),
    (
        "agent_terminal_data_no_echo",
        "action=TERMINAL_ACTION_DATA input_mode=TERMINAL_INPUT_MODE_NO_ECHO",
    ),
    (
        "agent_terminal_exited",
        "action=TERMINAL_ACTION_EXITED input_mode=TERMINAL_INPUT_MODE_NO_ECHO",
    ),
    (
        "agent_terminal_started",
        "action=TERMINAL_ACTION_STARTED input_mode=TERMINAL_INPUT_MODE_ECHO",
    ),
    (
        "agent_user_session_event",
        "event_type=USER_SESSION_EVENT_TYPE_LOGIN_SUCCESS",
    ),
    (
        "agent_user_session_event_login_failure",
        "event_type=USER_SESSION_EVENT_TYPE_LOGIN_FAILURE",
    ),
    (
        "agent_user_session_event_logout",
        "event_type=USER_SESSION_EVENT_TYPE_LOGOUT",
    ),
    ("agent_vnc_data", "action=VNC_ACTION_FRAME"),
    ("agent_vnc_data_error", "action=VNC_ACTION_ERROR"),
    ("agent_vnc_data_started", "action=VNC_ACTION_STARTED"),
    ("agent_vnc_data_stopped", "action=VNC_ACTION_STOPPED"),
    ("server_command", "command_type=COMMAND_TYPE_TERMINAL_STOP"),
    (
        "server_command_cert_renew",
        "command_type=COMMAND_TYPE_CERT_RENEW",
    ),
    (
        "server_command_dir_diff_delete",
        "command_type=COMMAND_TYPE_DIR_DIFF_DELETE",
    ),
    (
        "server_command_dir_diff_fetch",
        "command_type=COMMAND_TYPE_DIR_DIFF_FETCH",
    ),
    (
        "server_command_dir_diff_start",
        "command_type=COMMAND_TYPE_DIR_DIFF_START",
    ),
    (
        "server_command_dir_diff_status",
        "command_type=COMMAND_TYPE_DIR_DIFF_STATUS",
    ),
    (
        "server_command_dir_snapshot_list",
        "command_type=COMMAND_TYPE_DIR_SNAPSHOT_LIST",
    ),
    (
        "server_command_dir_snapshot_run_now",
        "command_type=COMMAND_TYPE_DIR_SNAPSHOT_RUN_NOW",
    ),
    (
        "server_command_dir_watch_delete",
        "command_type=COMMAND_TYPE_DIR_WATCH_DELETE",
    ),
    (
        "server_command_dir_watch_get",
        "command_type=COMMAND_TYPE_DIR_WATCH_GET",
    ),
    (
        "server_command_dir_watch_list",
        "command_type=COMMAND_TYPE_DIR_WATCH_LIST",
    ),
    (
        "server_command_dir_watch_reset_baseline",
        "command_type=COMMAND_TYPE_DIR_WATCH_RESET_BASELINE",
    ),
    (
        "server_command_dir_watch_set",
        "command_type=COMMAND_TYPE_DIR_WATCH_SET",
    ),
    (
        "server_command_docker_container_logs",
        "command_type=COMMAND_TYPE_DOCKER_CONTAINER_LOGS",
    ),
    (
        "server_command_docker_container_restart",
        "command_type=COMMAND_TYPE_DOCKER_CONTAINER_RESTART",
    ),
    (
        "server_command_docker_container_start",
        "command_type=COMMAND_TYPE_DOCKER_CONTAINER_START",
    ),
    (
        "server_command_docker_container_stop",
        "command_type=COMMAND_TYPE_DOCKER_CONTAINER_STOP",
    ),
    (
        "server_command_docker_exec_start",
        "command_type=COMMAND_TYPE_DOCKER_EXEC_START",
    ),
    (
        "server_command_docker_exec_stop",
        "command_type=COMMAND_TYPE_DOCKER_EXEC_STOP",
    ),
    (
        "server_command_docker_image_prune",
        "command_type=COMMAND_TYPE_DOCKER_IMAGE_PRUNE",
    ),
    (
        "server_command_exec_shell",
        "command_type=COMMAND_TYPE_EXEC_SHELL",
    ),
    (
        "server_command_fs_list",
        "command_type=COMMAND_TYPE_FS_LIST",
    ),
    (
        "server_command_fs_read",
        "command_type=COMMAND_TYPE_FS_READ",
    ),
    (
        "server_command_fs_stat",
        "command_type=COMMAND_TYPE_FS_STAT",
    ),
    (
        "server_command_mcp_probe",
        "command_type=COMMAND_TYPE_MCP_PROBE",
    ),
    (
        "server_command_restart_service",
        "command_type=COMMAND_TYPE_RESTART_SERVICE",
    ),
    (
        "server_command_ssh_key_add",
        "command_type=COMMAND_TYPE_SSH_KEY_ADD",
    ),
    (
        "server_command_ssh_key_remove",
        "command_type=COMMAND_TYPE_SSH_KEY_REMOVE",
    ),
    (
        "server_command_start_service",
        "command_type=COMMAND_TYPE_START_SERVICE",
    ),
    (
        "server_command_stop_service",
        "command_type=COMMAND_TYPE_STOP_SERVICE",
    ),
    (
        "server_command_terminal_start",
        "command_type=COMMAND_TYPE_TERMINAL_START",
    ),
    (
        "server_command_upgrade_agent",
        "command_type=COMMAND_TYPE_UPGRADE_AGENT",
    ),
    (
        "server_command_vnc_start",
        "command_type=COMMAND_TYPE_VNC_START",
    ),
    (
        "server_command_vnc_stop",
        "command_type=COMMAND_TYPE_VNC_STOP",
    ),
    (
        "server_command_web_forensic_delete",
        "command_type=COMMAND_TYPE_WEB_FORENSIC_DELETE",
    ),
    (
        "server_command_web_forensic_fetch",
        "command_type=COMMAND_TYPE_WEB_FORENSIC_FETCH",
    ),
    (
        "server_command_web_forensic_start",
        "command_type=COMMAND_TYPE_WEB_FORENSIC_START",
    ),
    (
        "server_command_web_forensic_status",
        "command_type=COMMAND_TYPE_WEB_FORENSIC_STATUS",
    ),
    (
        "server_config_update",
        "group_kind=PROCESS_GROUP_KIND_DOCKER active_collectors=COLLECTION_FEATURE_PROCESSES active_collectors=COLLECTION_FEATURE_CONTAINERS active_collectors=COLLECTION_FEATURE_SERVICES active_collectors=COLLECTION_FEATURE_CPU active_collectors=COLLECTION_FEATURE_MEMORY active_collectors=COLLECTION_FEATURE_DISK_IO active_collectors=COLLECTION_FEATURE_NETWORK active_collectors=COLLECTION_FEATURE_FILESYSTEM active_collectors=COLLECTION_FEATURE_SSL active_collectors=COLLECTION_FEATURE_WEB_STATS",
    ),
    (
        "server_policy_update",
        "ingest_mode=INGEST_MODE_ACTIVE ignore_reasons=IGNORE_REASON_LICENSE_EXPIRED ignore_reasons=IGNORE_REASON_PLATFORM_PAUSED effective_license=LICENSE_LEVEL_TOTAL ip_mismatch_policy=IP_MISMATCH_POLICY_IGNORE",
    ),
    (
        "server_policy_update_720_allow",
        "ingest_mode=INGEST_MODE_ACTIVE effective_license=LICENSE_LEVEL_720 ip_mismatch_policy=IP_MISMATCH_POLICY_ALLOW",
    ),
    (
        "server_policy_update_ignore",
        "ingest_mode=INGEST_MODE_IGNORE ignore_reasons=IGNORE_REASON_LICENSE_EXPIRED ignore_reasons=IGNORE_REASON_PLATFORM_PAUSED ignore_reasons=IGNORE_REASON_GEO_BLOCKED ignore_reasons=IGNORE_REASON_IP_MISMATCH effective_license=LICENSE_LEVEL_360 ip_mismatch_policy=IP_MISMATCH_POLICY_REJECT",
    ),
    ("server_terminal_data", "action=TERMINAL_ACTION_RESIZE"),
    ("server_vnc_data", "action=VNC_ACTION_INPUT"),
    (
        "server_welcome_admitted",
        "admission=ADMISSION_STATUS_ADMITTED ingest_mode=INGEST_MODE_ACTIVE ignore_reasons=IGNORE_REASON_LICENSE_EXPIRED effective_license=LICENSE_LEVEL_TOTAL ip_mismatch_policy=IP_MISMATCH_POLICY_IGNORE active_collectors=COLLECTION_FEATURE_CPU active_collectors=COLLECTION_FEATURE_MEMORY",
    ),
    (
        "server_welcome_full",
        "admission=ADMISSION_STATUS_REJECTED rejection_reason=REJECTION_REASON_SERVER_NOT_FOUND ingest_mode=INGEST_MODE_ACTIVE ignore_reasons=IGNORE_REASON_LICENSE_EXPIRED ignore_reasons=IGNORE_REASON_PLATFORM_PAUSED effective_license=LICENSE_LEVEL_TOTAL ip_mismatch_policy=IP_MISMATCH_POLICY_IGNORE group_kind=PROCESS_GROUP_KIND_DOCKER active_collectors=COLLECTION_FEATURE_PROCESSES active_collectors=COLLECTION_FEATURE_CONTAINERS active_collectors=COLLECTION_FEATURE_SERVICES active_collectors=COLLECTION_FEATURE_CPU active_collectors=COLLECTION_FEATURE_MEMORY active_collectors=COLLECTION_FEATURE_DISK_IO active_collectors=COLLECTION_FEATURE_NETWORK active_collectors=COLLECTION_FEATURE_FILESYSTEM active_collectors=COLLECTION_FEATURE_SSL active_collectors=COLLECTION_FEATURE_WEB_STATS",
    ),
    (
        "server_welcome_ignore_geo_360",
        "admission=ADMISSION_STATUS_ADMITTED ingest_mode=INGEST_MODE_IGNORE ignore_reasons=IGNORE_REASON_LICENSE_EXPIRED ignore_reasons=IGNORE_REASON_PLATFORM_PAUSED ignore_reasons=IGNORE_REASON_GEO_BLOCKED ignore_reasons=IGNORE_REASON_IP_MISMATCH effective_license=LICENSE_LEVEL_360 ip_mismatch_policy=IP_MISMATCH_POLICY_REJECT group_kind=PROCESS_GROUP_KIND_HOST active_collectors=COLLECTION_FEATURE_PROCESSES active_collectors=COLLECTION_FEATURE_CONTAINERS active_collectors=COLLECTION_FEATURE_SERVICES active_collectors=COLLECTION_FEATURE_CPU active_collectors=COLLECTION_FEATURE_MEMORY active_collectors=COLLECTION_FEATURE_DISK_IO active_collectors=COLLECTION_FEATURE_NETWORK active_collectors=COLLECTION_FEATURE_FILESYSTEM active_collectors=COLLECTION_FEATURE_SSL active_collectors=COLLECTION_FEATURE_WEB_STATS",
    ),
    (
        "server_welcome_license_720_allow",
        "admission=ADMISSION_STATUS_ADMITTED ingest_mode=INGEST_MODE_ACTIVE effective_license=LICENSE_LEVEL_720 ip_mismatch_policy=IP_MISMATCH_POLICY_ALLOW",
    ),
    (
        "server_welcome_rejected",
        "admission=ADMISSION_STATUS_REJECTED rejection_reason=REJECTION_REASON_SERVER_NOT_FOUND",
    ),
    (
        "server_welcome_rejected_cluster_disabled",
        "admission=ADMISSION_STATUS_REJECTED rejection_reason=REJECTION_REASON_CLUSTER_DISABLED",
    ),
    (
        "server_welcome_rejected_invalid_cert",
        "admission=ADMISSION_STATUS_REJECTED rejection_reason=REJECTION_REASON_INVALID_CERT",
    ),
    (
        "server_welcome_rejected_ip_mismatch",
        "admission=ADMISSION_STATUS_REJECTED rejection_reason=REJECTION_REASON_IP_MISMATCH_REJECTED",
    ),
    (
        "server_welcome_to_unknown_server_wire",
        "admission=ADMISSION_STATUS_REJECTED rejection_reason=REJECTION_REASON_INVALID_CERT",
    ),
];

/// The enum leaves of one frame in wire order as `field=VARIANT` (the message name dropped), the envelope first and the
/// carried file message (if any) after it.
fn enum_sequence_of(schema: &Schema, name: &str) -> Vec<String> {
    let mut frame = Seen::default();
    walk(schema, root_of(name), &message_of(name), &mut frame)
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    if let Some((inner, bytes)) = carried(name) {
        walk(schema, inner, &bytes, &mut frame)
            .unwrap_or_else(|e| panic!("{name}: the carried {inner}: {e}"));
    }
    frame
        .enum_seq
        .iter()
        .map(|t| {
            t.rsplit_once('.')
                .map_or(t.as_str(), |(_, rest)| rest)
                .to_string()
        })
        .collect()
}

#[test]
fn qa_conformance_every_frame_carries_its_enum_values_in_the_recorded_order() {
    let schema = parse_schema();
    let table: BTreeMap<&str, &str> = ENUM_SEQUENCES.iter().copied().collect();
    assert_eq!(
        table.len(),
        ENUM_SEQUENCES.len(),
        "a frame is listed twice in ENUM_SEQUENCES"
    );
    let names = frame_names();
    let stale: Vec<&&str> = table
        .keys()
        .filter(|n| !names.iter().any(|f| f == **n))
        .collect();
    assert!(
        stale.is_empty(),
        "ENUM_SEQUENCES names frames that are not in proto/conformance: {stale:?}"
    );
    let mut wrong = Vec::new();
    for name in &names {
        let got = enum_sequence_of(&schema, name).join(" ");
        let want = table.get(name.as_str()).copied().unwrap_or("");
        if got != want {
            wrong.push(format!(
                "  {name}\n    the .proto files read: {got}\n    recorded (protoc):     {want}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "frames whose enum values read differently from what protoc prints for the recorded bytes (an enum value moved or two swapped numbers; a new frame with an enum field needs a row):\n{}",
        wrong.join("\n")
    );
}

#[test]
fn qa_conformance_the_reader_decodes_sint_fields_as_zigzag() {
    // a field retyped from int64 to sint64 keeps its Rust type and its varint but reads as another number: the reader
    // must say so (it printed the raw varint, so the retype was invisible to the golden values)
    let mut schema = Schema {
        messages: BTreeMap::new(),
        enums: BTreeMap::new(),
        services: BTreeMap::new(),
    };
    schema.messages.insert(
        "M".to_string(),
        vec![
            Field {
                name: "a".into(),
                ty: "sint64".into(),
                number: 1,
            },
            Field {
                name: "b".into(),
                ty: "sint32".into(),
                number: 2,
            },
            Field {
                name: "c".into(),
                ty: "int64".into(),
                number: 3,
            },
        ],
    );
    let mut seen = Seen::default();
    // a = 3 -> zigzag -2, b = 4 -> 2, c = 3 -> 3
    walk(
        &schema,
        "M",
        &[0x08, 0x03, 0x10, 0x04, 0x18, 0x03],
        &mut seen,
    )
    .expect("walk");
    let values: Vec<&str> = seen.values.iter().map(String::as_str).collect();
    assert_eq!(values, ["M.a=-2", "M.b=2", "M.c=3"]);
}

/// `live_view.proto` (the `LiveView` service: a server-streaming `Subscribe` between a server and a browser) has no frame
/// because no implementation compiles it: a frame would prove nothing about any of its messages. The day a build script
/// lists it, its messages are on the wire of an implementation and this test turns red until they have frames (and
/// `root_of` / the walk know them).
#[test]
fn qa_conformance_live_view_has_no_frame_only_while_no_build_script_compiles_it() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut scripts = vec![manifest.join("build.rs")];
    // the server implementation sits beside the agent in the full repository, not in the published one
    let server = manifest.join("../rust-backend/crates/vezha-backend/build.rs");
    if server.is_file() {
        scripts.push(server);
    }
    for script in scripts {
        let text = std::fs::read_to_string(&script)
            .unwrap_or_else(|e| panic!("{}: {e}", script.display()));
        assert!(
            !text.contains("live_view"),
            "{} compiles live_view.proto: record frames for LiveViewRequest, LiveViewResponse and LiveViewStatus (proto/conformance), \
             let the walk of this file read them, and retire this check",
            script.display()
        );
    }
}
