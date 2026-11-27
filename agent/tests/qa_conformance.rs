//! Independent QA of the wire conformance set (VEZHA-59 M5). `conformance.rs` proves that the 29 recorded frames decode
//! and encode to the same bytes. It cannot see three things, and this file closes them:
//!
//! 1. an ENUM whose number moved. prost keeps an enum field as an `i32`, so a frame that holds `9` decodes to `9` and
//!    encodes to `9` whatever the `.proto` now calls 9: the round trip is green for any renumbered enum.
//!    `qa_conformance_enum_fields_carry_the_variant_the_frame_was_recorded_with` reads every populated enum field and
//!    names the variant it must be.
//! 2. a field (or an enum value) that no frame sets. A field that is dropped, renumbered or retyped in the `.proto`
//!    passes while no fixture populates it. `qa_conformance_coverage_*` walks the raw bytes of every frame against the
//!    schema parsed from `proto/vezha/v1/*.proto` and compares what the frames exercise with what the messages
//!    reachable from the two stream envelopes and the Enrollment calls declare: a field added to the contract without a
//!    fixture, or a fixture that starts to cover a waived field, fails until `WAIVED_FIELDS` / `WAIVED_ENUM_VALUES`
//!    say so (a decision in the same commit, like a pin).
//! 3. FORWARD compatibility. The recorded frames are the old peer's bytes; `conformance.rs` plants an unknown field only
//!    to see it fail. A newer peer appends fields the agent does not know: the agent must decode, drop them and keep the
//!    rest (`qa_conformance_a_frame_with_an_unknown_field_still_decodes_to_the_same_message`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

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
            }
        } else {
            let text = match (wire, field.ty.as_str()) {
                (0, "bool") => (value != 0).to_string(),
                (0, "int32" | "int64") => (value as i64).to_string(),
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
        walk(&schema, root, &message_of(&name), &mut seen)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    let (fields, values) = declared(&schema, &roots);
    Coverage {
        unseen_fields: fields.difference(&seen.fields).cloned().collect(),
        unseen_values: values.difference(&seen.enum_values).cloned().collect(),
        seen_fields: seen.fields,
        seen_enum_values: seen.enum_values,
        values: seen.values,
    }
}

/// Fields of the wire contract (reachable from the AgentControl and Enrollment rpcs) that NO recorded frame sets.
/// A change to such a field (dropped, renumbered, retyped) is invisible to `conformance.rs`. Emptying this list is the
/// goal; a field joins it only by a decision (a fixture is the alternative).
const WAIVED_FIELDS: &[&str] = &[
    "CommandResult.success",
    "Hello.capabilities",
    "TerminalData.input_mode",
];

/// Non-zero values of the enums that the messages of the wire contract use, and that no recorded frame carries (the
/// ones of the commands, the container states, the rejection reasons ... a renumbered or removed value passes
/// `conformance.rs`). A value leaves this list when a frame carries it.
const WAIVED_ENUM_VALUES: &[&str] = &[
    "CommandType.COMMAND_TYPE_CERT_RENEW",
    "CommandType.COMMAND_TYPE_DIR_DIFF_DELETE",
    "CommandType.COMMAND_TYPE_DIR_DIFF_FETCH",
    "CommandType.COMMAND_TYPE_DIR_DIFF_START",
    "CommandType.COMMAND_TYPE_DIR_DIFF_STATUS",
    "CommandType.COMMAND_TYPE_DIR_SNAPSHOT_LIST",
    "CommandType.COMMAND_TYPE_DIR_SNAPSHOT_RUN_NOW",
    "CommandType.COMMAND_TYPE_DIR_WATCH_DELETE",
    "CommandType.COMMAND_TYPE_DIR_WATCH_GET",
    "CommandType.COMMAND_TYPE_DIR_WATCH_LIST",
    "CommandType.COMMAND_TYPE_DIR_WATCH_RESET_BASELINE",
    "CommandType.COMMAND_TYPE_DIR_WATCH_SET",
    "CommandType.COMMAND_TYPE_DOCKER_CONTAINER_LOGS",
    "CommandType.COMMAND_TYPE_DOCKER_CONTAINER_RESTART",
    "CommandType.COMMAND_TYPE_DOCKER_CONTAINER_START",
    "CommandType.COMMAND_TYPE_DOCKER_CONTAINER_STOP",
    "CommandType.COMMAND_TYPE_DOCKER_EXEC_START",
    "CommandType.COMMAND_TYPE_DOCKER_EXEC_STOP",
    "CommandType.COMMAND_TYPE_DOCKER_IMAGE_PRUNE",
    "CommandType.COMMAND_TYPE_EXEC_SHELL",
    "CommandType.COMMAND_TYPE_FS_LIST",
    "CommandType.COMMAND_TYPE_FS_READ",
    "CommandType.COMMAND_TYPE_FS_STAT",
    "CommandType.COMMAND_TYPE_MCP_PROBE",
    "CommandType.COMMAND_TYPE_RESTART_SERVICE",
    "CommandType.COMMAND_TYPE_SSH_KEY_ADD",
    "CommandType.COMMAND_TYPE_SSH_KEY_REMOVE",
    "CommandType.COMMAND_TYPE_START_SERVICE",
    "CommandType.COMMAND_TYPE_STOP_SERVICE",
    "CommandType.COMMAND_TYPE_TERMINAL_START",
    "CommandType.COMMAND_TYPE_UPGRADE_AGENT",
    "CommandType.COMMAND_TYPE_VNC_START",
    "CommandType.COMMAND_TYPE_VNC_STOP",
    "CommandType.COMMAND_TYPE_WEB_FORENSIC_DELETE",
    "CommandType.COMMAND_TYPE_WEB_FORENSIC_FETCH",
    "CommandType.COMMAND_TYPE_WEB_FORENSIC_START",
    "CommandType.COMMAND_TYPE_WEB_FORENSIC_STATUS",
    "ContainerState.CONTAINER_STATE_CREATED",
    "ContainerState.CONTAINER_STATE_DEAD",
    "ContainerState.CONTAINER_STATE_EXITED",
    "ContainerState.CONTAINER_STATE_PAUSED",
    "ContainerState.CONTAINER_STATE_REMOVING",
    "ContainerState.CONTAINER_STATE_RESTARTING",
    "IgnoreReason.IGNORE_REASON_GEO_BLOCKED",
    "IgnoreReason.IGNORE_REASON_IP_MISMATCH",
    "IngestMode.INGEST_MODE_IGNORE",
    "IpMismatchPolicy.IP_MISMATCH_POLICY_ALLOW",
    "IpMismatchPolicy.IP_MISMATCH_POLICY_REJECT",
    "LicenseLevel.LICENSE_LEVEL_360",
    "LicenseLevel.LICENSE_LEVEL_720",
    "ProcessGroupKind.PROCESS_GROUP_KIND_HOST",
    "RejectionReason.REJECTION_REASON_CLUSTER_DISABLED",
    "RejectionReason.REJECTION_REASON_IP_MISMATCH_REJECTED",
    "RemovableStorageEventType.REMOVABLE_STORAGE_EVENT_TYPE_UNMOUNTED",
    "TerminalAction.TERMINAL_ACTION_EXITED",
    "TerminalAction.TERMINAL_ACTION_STARTED",
    "TerminalInputMode.TERMINAL_INPUT_MODE_ECHO",
    "TerminalInputMode.TERMINAL_INPUT_MODE_NO_ECHO",
    "UserSessionEventType.USER_SESSION_EVENT_TYPE_LOGIN_FAILURE",
    "UserSessionEventType.USER_SESSION_EVENT_TYPE_LOGOUT",
    "VncAction.VNC_ACTION_ERROR",
    "VncAction.VNC_ACTION_STARTED",
    "VncAction.VNC_ACTION_STOPPED",
];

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

/// What the 29 frames say, by the NAMES of the .proto files: `Message.field=value` of every leaf field (an enum by its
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
    "Command.command_type=COMMAND_TYPE_TERMINAL_STOP",
    "Command.params[\"session_id\"]=\"marker\"",
    "CommandResult.command_id=\"cmd-1\"",
    "CommandResult.error=\"err\"",
    "CommandResult.exit_code=-1",
    "CommandResult.output=\"out\"",
    "ContainerInfo.container_id=\"c0ffee\"",
    "ContainerInfo.cpu_pct=0.5",
    "ContainerInfo.created=1700000000",
    "ContainerInfo.health_status=\"healthy\"",
    "ContainerInfo.image=\"nginx:1\"",
    "ContainerInfo.memory_limit_mib=512.0",
    "ContainerInfo.memory_mib=12.5",
    "ContainerInfo.name=\"web\"",
    "ContainerInfo.read_kib_s=3.0",
    "ContainerInfo.service_name=\"web\"",
    "ContainerInfo.stack_name=\"stack\"",
    "ContainerInfo.state=CONTAINER_STATE_RUNNING",
    "ContainerInfo.status=\"Up 2 hours\"",
    "ContainerInfo.write_kib_s=4.0",
    "ContainerPort.ip=\"0.0.0.0\"",
    "ContainerPort.private_port=80",
    "ContainerPort.protocol=\"tcp\"",
    "ContainerPort.public_port=65535",
    "HeartbeatEvent.seq=7",
    "HeartbeatEvent.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "HeartbeatEvent.session_id=\"wire-fixture-session\"",
    "Hello.agent_public_ip=\"203.0.113.9\"",
    "Hello.agent_version=\"0.8.31\"",
    "Hello.arch=\"x86_64\"",
    "Hello.has_gui=true",
    "Hello.hostname=\"wire-fixture-host\"",
    "Hello.identity_hmac_hex=\"abababababababababababababababababababababababababababababababab\"",
    "Hello.identity_nonce_hex=\"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\"",
    "Hello.identity_timestamp=1700000000",
    "Hello.local_ips=\"10.0.0.4\"",
    "Hello.local_ips=\"fe80::1\"",
    "Hello.os=\"linux\"",
    "Hello.os_version=\"6.1\"",
    "Hello.proxy_in_use=true",
    "Hello.proxy_type=\"http\"",
    "Hello.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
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
    "MetricConfig.favorite_cmdlines=\"nginx\"",
    "MetricConfig.favorite_cmdlines=\"postgres: main\"",
    "MetricConfig.metric_windows[\"cpu.total_pct\"]=\"60\"",
    "MetricConfig.process_entry_limit=50",
    "MetricConfig.topn_size=10",
    "MetricConfig.watch_ttl_seconds=30",
    "MetricPoint.labels[\"core\"]=\"0\"",
    "MetricPoint.labels[\"iface\"]=\"eth0\"",
    "MetricPoint.metric_key=\"cpu\"",
    "MetricPoint.metric_key=\"cpu.total_pct\"",
    "MetricPoint.metric_key=\"mem.used_pct\"",
    "MetricPoint.metric_key=\"net.rx_kib_s\"",
    "MetricPoint.value=0.1",
    "MetricPoint.value=12.5",
    "MetricPoint.value=1e308",
    "MetricPoint.value=2.2250738585072014e-308",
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
    "PolicyUpdate.effective_license=LICENSE_LEVEL_TOTAL",
    "PolicyUpdate.ignore_reasons=IGNORE_REASON_LICENSE_EXPIRED",
    "PolicyUpdate.ignore_reasons=IGNORE_REASON_PLATFORM_PAUSED",
    "PolicyUpdate.ingest_mode=INGEST_MODE_ACTIVE",
    "PolicyUpdate.ip_mismatch_policy=IP_MISMATCH_POLICY_IGNORE",
    "ProcessEntry.cmdline=\"nginx: master\"",
    "ProcessEntry.cpu_pct=1.5",
    "ProcessEntry.exe=\"/usr/sbin/nginx\"",
    "ProcessEntry.iowait_ticks=7",
    "ProcessEntry.name=\"nginx\"",
    "ProcessEntry.pid=4294967295",
    "ProcessEntry.ppid=1",
    "ProcessEntry.read_bytes_sec=1.0",
    "ProcessEntry.rss_mib=20.25",
    "ProcessEntry.start_time=18446744073709551615",
    "ProcessEntry.status=\"S\"",
    "ProcessEntry.user=\"root\"",
    "ProcessEntry.virt_mib=100.0",
    "ProcessEntry.write_bytes_sec=2.0",
    "ProcessGroupSample.group_id=\"abc\"",
    "ProcessGroupSample.group_kind=PROCESS_GROUP_KIND_DOCKER",
    "ProcessGroupSample.is_watched=true",
    "ProcessGroupSample.labels[\"image\"]=\"nginx:1\"",
    "ProcessWatch.group_id=\"abc\"",
    "ProcessWatch.group_kind=PROCESS_GROUP_KIND_DOCKER",
    "ProcessWatch.include_children=true",
    "ProcessWatch.watch_id=\"watch-1\"",
    "ReconnectWithOtpRequest.reconnect_otp=\"654321\"",
    "ReconnectWithOtpRequest.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "ReconnectWithOtpResponse.bootstrap_token=\"bootstrap-token-fixture\"",
    "RemovableStorageEvent.device_id=\"/dev/sdb1\"",
    "RemovableStorageEvent.event_type=REMOVABLE_STORAGE_EVENT_TYPE_MOUNTED",
    "RemovableStorageEvent.free_bytes=1",
    "RemovableStorageEvent.free_delta_available=true",
    "RemovableStorageEvent.free_delta_bytes=-1",
    "RemovableStorageEvent.fs_type=\"vfat\"",
    "RemovableStorageEvent.mountpoint=\"/media/usb\"",
    "RemovableStorageEvent.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "RemovableStorageEvent.session_id=\"wire-fixture-session\"",
    "RemovableStorageEvent.total_bytes=9223372036854775807",
    "ServiceInfo.description=\"web\"",
    "ServiceInfo.display_name=\"nginx\"",
    "ServiceInfo.enabled=true",
    "ServiceInfo.is_agent=true",
    "ServiceInfo.name=\"nginx.service\"",
    "ServiceInfo.status=\"running\"",
    "SessionEvicted.reason=\"another session took over\"",
    "StreamWebEntry.container_key=\"web\"",
    "StreamWebEntry.container_name=\"web\"",
    "StreamWebEntry.error_rate_pct=60.0",
    "StreamWebEntry.format=\"traefik-json\"",
    "StreamWebEntry.offender_count=1",
    "StreamWebEntry.requests_per_min=5",
    "StreamWebEntry.server_type=\"traefik\"",
    "StreamWebEntry.status_2xx=1",
    "StreamWebEntry.status_3xx=1",
    "StreamWebEntry.status_4xx=1",
    "StreamWebEntry.status_5xx=2",
    "StreamWebEntry.worst_error_rate_pct=100.0",
    "TelemetrySample.seq=18446744073709551615",
    "TelemetrySample.seq=42",
    "TelemetrySample.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "TelemetrySample.session_id=\"wire-fixture-session\"",
    "TerminalData.action=TERMINAL_ACTION_DATA",
    "TerminalData.action=TERMINAL_ACTION_RESIZE",
    "TerminalData.data=bytes[14]:6c73202d6c610d0a1b5b306dff00",
    "TerminalData.data=bytes[7]:1b5b324ae282ac",
    "TerminalData.session_id=\"term-1\"",
    "UserSessionEvent.event_type=USER_SESSION_EVENT_TYPE_LOGIN_SUCCESS",
    "UserSessionEvent.logon_id=\"42\"",
    "UserSessionEvent.method=\"ssh\"",
    "UserSessionEvent.server_id=\"5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f\"",
    "UserSessionEvent.session_id=\"wire-fixture-session\"",
    "UserSessionEvent.source_ip=\"198.51.100.7\"",
    "UserSessionEvent.username=\"alice\"",
    "VncData.action=VNC_ACTION_FRAME",
    "VncData.action=VNC_ACTION_INPUT",
    "VncData.data=bytes[256]:000102030405060708090a0b0c0d0e0f",
    "VncData.data=bytes[256]:fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0",
    "VncData.session_id=\"vnc-1\"",
    "WebOffenderIp.count_4xx=1",
    "WebOffenderIp.count_5xx=2",
    "WebOffenderIp.error_rate_pct=100.0",
    "WebOffenderIp.ip=\"198.51.100.9\"",
    "WebOffenderIp.total=3",
    "WebServerDiscovery.logs_disabled=\"old\"",
    "WebServerDiscovery.native_detected=true",
    "WebServerDiscovery.streamed_containers=\"api\"",
    "WebServerDiscovery.streamed_containers=\"web\"",
    "WebServerDiscovery.streamed_detected=true",
    "WebStatsEntry.avg_response_time_ms=12.5",
    "WebStatsEntry.bytes_sent=1099511627776",
    "WebStatsEntry.requests_per_min=100",
    "WebStatsEntry.server_type=\"nginx\"",
    "WebStatsEntry.status_2xx=90",
    "WebStatsEntry.status_3xx=5",
    "WebStatsEntry.status_4xx=4",
    "WebStatsEntry.status_5xx=1",
    "WebStatsEntry.vhost=\"_\"",
    "WebTopUrl.avg_time_ms=0.1",
    "WebTopUrl.bytes=9223372036854775807",
    "WebTopUrl.count=9",
    "WebTopUrl.path=\"/a\"",
    "WebTopUrl.path=\"/b\"",
    "WebTopUrl.path=\"/c\"",
    "WebTopUrl.status=-1",
    "Welcome.admission=ADMISSION_STATUS_ADMITTED",
    "Welcome.admission=ADMISSION_STATUS_REJECTED",
    "Welcome.effective_ip=\"203.0.113.9\"",
    "Welcome.effective_license=LICENSE_LEVEL_TOTAL",
    "Welcome.ignore_reasons=IGNORE_REASON_LICENSE_EXPIRED",
    "Welcome.ignore_reasons=IGNORE_REASON_PLATFORM_PAUSED",
    "Welcome.ingest_mode=INGEST_MODE_ACTIVE",
    "Welcome.ip_mismatch_policy=IP_MISMATCH_POLICY_IGNORE",
    "Welcome.pinned_ip=\"203.0.113.10\"",
    "Welcome.pinned_ip=\"203.0.113.9\"",
    "Welcome.rejection_message=\"[0x000C0016] identity verification failed (check the server id, the identity secret and the clock, or re-enrol the agent)\"",
    "Welcome.rejection_message=\"fixture refusal text\"",
    "Welcome.rejection_reason=REJECTION_REASON_INVALID_CERT",
    "Welcome.rejection_reason=REJECTION_REASON_SERVER_NOT_FOUND",
    "google.protobuf.Timestamp.nanos=5",
    "google.protobuf.Timestamp.nanos=999999999",
    "google.protobuf.Timestamp.seconds=1700000000",
    "google.protobuf.Timestamp.seconds=1700000050",
    "google.protobuf.Timestamp.seconds=1700000060",
    "google.protobuf.Timestamp.seconds=1700000090",
    "google.protobuf.Timestamp.seconds=1700000120",
    "google.protobuf.Timestamp.seconds=1700000130",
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
