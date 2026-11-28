//! Wire conformance of the agent: every recorded gRPC frame of `proto/conformance/` is read with the
//! agent's own client types and written back to the same bytes.
//!
//! The frames are the shared contract data of the wire (see `proto/conformance/README.md`): the requests an agent sends and
//! the responses a server sends, recorded by the server implementation from typed messages (the backend reads the same
//! directory), one `<name>.frame.hex` file per frame (lower-case hex of the 5-byte gRPC header and the protobuf message).
//! The agent builds the same generated code as the binary (`tonic::include_proto!`, the build script of this package), so
//! what is proved here is what an agent in the field does with these bytes:
//!
//! * it DECODES the message into the type the list below names (an `AgentToServer` whose payload is the named variant,
//!   not just any message);
//! * it ENCODES the decoded value to exactly the recorded bytes, header included. prost drops a field it does not know,
//!   so a recorded field that the agent's `.proto` lacks (a drifted contract) shows up as a different encoding;
//! * a message that travels as protobuf then base64 inside a string of a frame (the MCP file messages in
//!   `Command.params["req"]` and `CommandResult.output`) is decoded and written back the same way.
//!
//! The directory and the list must agree both ways: a file that no case names, or a case whose file is missing, fails the
//! run (`conformance_the_directory_and_the_list_agree`). The path is `../proto/conformance` from this package, the same
//! relative layout as `build.rs` uses for the `.proto` files, so the test needs nothing outside the exported tree.
//!
//! Every map in a fixture has ONE entry: prost keeps map fields in a `HashMap`, whose iteration order is random per
//! process, so a re-encode of a two-entry map would differ from run to run (`conformance_a_two_entry_map_is_refused`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use prost::Message;
use sha2::{Digest, Sha256};

/// The generated code, exactly as `src/grpc/mod.rs` includes it. Dead code: the client stubs are not called here.
#[allow(dead_code)]
mod proto {
    tonic::include_proto!("vezha.v1");
}

use proto::{agent_to_server, server_to_agent};

/// The files of the directory that are not frames: the description, the sha256 pins the recorder writes, and the log of
/// changed frames.
const README: &str = "README.md";
const PINS_FILE: &str = "pins.txt";
const CHANGES: &str = "CHANGES.md";
const NOT_FRAMES: [&str; 3] = [README, PINS_FILE, CHANGES];
/// Every fixture file is `<name>` plus this suffix.
const SUFFIX: &str = ".frame.hex";

/// Decodes the message bytes as one type, checks the shape the case names, and encodes the value again.
type Roundtrip = Box<dyn Fn(&[u8]) -> Result<Vec<u8>, String>>;

struct Case {
    /// File name without the suffix.
    name: String,
    /// The message type of the frame (documented in the README).
    message: String,
    roundtrip: Roundtrip,
}

/// A frame whose message is one plain protobuf message (the Enrollment calls, unary).
macro_rules! plain {
    ($name:literal, $ty:ident) => {
        Case {
            name: $name.to_string(),
            message: stringify!($ty).to_string(),
            roundtrip: Box::new(|bytes| {
                let message = proto::$ty::decode(bytes).map_err(|e| e.to_string())?;
                Ok(message.encode_to_vec())
            }),
        }
    };
}

/// A frame whose message is one of the two stream envelopes; the payload must be the named variant.
macro_rules! envelope {
    ($name:literal, $ty:ident, $payload:path, $variant:literal) => {
        Case {
            name: $name.to_string(),
            message: concat!(stringify!($ty), ".", $variant).to_string(),
            roundtrip: Box::new(|bytes| {
                let message = proto::$ty::decode(bytes).map_err(|e| e.to_string())?;
                match &message.payload {
                    Some($payload(_)) => Ok(message.encode_to_vec()),
                    other => Err(format!(
                        "the payload is not {}: {}",
                        $variant,
                        short(&format!("{other:?}"))
                    )),
                }
            }),
        }
    };
}

fn short(text: &str) -> String {
    text.chars().take(80).collect()
}

// ---- the file messages of the MCP read-only file access: protobuf, then base64, inside a string of a frame --------

/// The carried message of `ty`, decoded and written again.
fn carried_again(ty: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
    macro_rules! one {
        ($t:ident) => {
            proto::$t::decode(bytes)
                .map(|m| m.encode_to_vec())
                .map_err(|e| e.to_string())
        };
    }
    match ty {
        "FsListRequest" => one!(FsListRequest),
        "FsListResponse" => one!(FsListResponse),
        "FsStatRequest" => one!(FsStatRequest),
        "FsStatResponse" => one!(FsStatResponse),
        "FsReadRequest" => one!(FsReadRequest),
        "FsReadResponse" => one!(FsReadResponse),
        "McpProbeRequest" => one!(McpProbeRequest),
        "McpProbeResponse" => one!(McpProbeResponse),
        other => Err(format!("{other} is not a carried message type")),
    }
}

/// The raw `error` field of a carried response (every response of the file messages has one).
fn carried_error(ty: &str, bytes: &[u8]) -> Result<i32, String> {
    macro_rules! error_of {
        ($t:ident) => {
            proto::$t::decode(bytes)
                .map(|m| m.error)
                .map_err(|e| e.to_string())
        };
    }
    match ty {
        "FsListResponse" => error_of!(FsListResponse),
        "FsStatResponse" => error_of!(FsStatResponse),
        "FsReadResponse" => error_of!(FsReadResponse),
        "McpProbeResponse" => error_of!(McpProbeResponse),
        other => Err(format!("{other} is not a carried response type")),
    }
}

/// `text` is the standard base64 (alphabet and padding as the contract says) of a protobuf message of `ty`, which
/// the agent reads and writes back to the same bytes. Returns the message bytes.
fn carried_roundtrip(ty: &str, text: &str) -> Result<Vec<u8>, String> {
    let raw = STANDARD
        .decode(text)
        .map_err(|e| format!("the carried {ty} is not base64: {e}"))?;
    if STANDARD.encode(&raw) != text {
        return Err(format!(
            "the carried {ty} is not the canonical standard base64 (with padding)"
        ));
    }
    let again = carried_again(ty, &raw)?;
    if again != raw {
        return Err(format!("the agent writes the carried {ty} as other bytes"));
    }
    Ok(raw)
}

/// A `Command` frame: the type must be the one the file is named after; the file messages carry a request.
fn command_case(command: proto::CommandType, carried: Option<&'static str>) -> Case {
    let name = format!(
        "server_command_{}",
        command
            .as_str_name()
            .trim_start_matches("COMMAND_TYPE_")
            .to_lowercase()
    );
    Case {
        name,
        message: match carried {
            Some(ty) => format!("ServerToAgent.command (params[\"req\"]: {ty})"),
            None => "ServerToAgent.command".to_string(),
        },
        roundtrip: Box::new(move |bytes| {
            let message = proto::ServerToAgent::decode(bytes).map_err(|e| e.to_string())?;
            let Some(server_to_agent::Payload::Command(c)) = &message.payload else {
                return Err("the payload is not command".to_string());
            };
            if c.command_type != command as i32 {
                return Err(format!(
                    "command_type is {}, the frame is named for {} ({})",
                    c.command_type,
                    command.as_str_name(),
                    command as i32
                ));
            }
            if let Some(ty) = carried {
                let text = c.params.get("req").ok_or("no params[\"req\"]")?;
                carried_roundtrip(ty, text)?;
            }
            Ok(message.encode_to_vec())
        }),
    }
}

/// A `CommandResult` frame. `success` and `error` are what the frame says (an answer to a file command carries
/// `mcp_fs_<code>` when it failed); `carried` is the response message in `output` (None: no body), and `code` the
/// `FsErrorCode` that body must repeat.
fn result_case(
    name: &str,
    success: bool,
    error: Option<&str>,
    carried: Option<&'static str>,
    code: Option<&'static str>,
) -> Case {
    let (error, code) = (error.map(str::to_string), code.map(str::to_string));
    Case {
        name: name.to_string(),
        message: match carried {
            Some(ty) => format!("AgentToServer.command_result (output: {ty})"),
            None => "AgentToServer.command_result".to_string(),
        },
        roundtrip: Box::new(move |bytes| {
            let message = proto::AgentToServer::decode(bytes).map_err(|e| e.to_string())?;
            let Some(agent_to_server::Payload::CommandResult(r)) = &message.payload else {
                return Err("the payload is not command_result".to_string());
            };
            if r.success != success || error.as_ref().is_some_and(|e| *e != r.error) {
                return Err(format!(
                    "success {} and error {:?} are not the recorded {success} and {error:?}",
                    r.success, r.error
                ));
            }
            match carried {
                Some(ty) => {
                    let raw = carried_roundtrip(ty, &r.output)?;
                    if let Some(code) = &code {
                        let want =
                            proto::FsErrorCode::from_str_name(&format!("FS_ERROR_CODE_{code}"))
                                .ok_or("an error code the contract does not have")?;
                        let got = carried_error(ty, &raw)?;
                        if got != want as i32 {
                            return Err(format!(
                                "the body of {ty} holds error {got}, the frame is named for {} ({})",
                                want.as_str_name(),
                                want as i32
                            ));
                        }
                    }
                }
                None if code.is_some() && !r.output.is_empty() => {
                    return Err("a refusal before decoding has no body".to_string());
                }
                None => {}
            }
            Ok(message.encode_to_vec())
        }),
    }
}

/// The frames that the first recording (29 frames, the contract before 1.1.0) did not hold: every field of the
/// messages, every enum value, one `Command` per `CommandType`, the file messages as they travel.
fn more_cases() -> Vec<Case> {
    use agent_to_server::Payload as A;
    use proto::CommandType as C;
    use server_to_agent::Payload as S;
    let mut cases = vec![
        envelope!("agent_hello_capabilities", AgentToServer, A::Hello, "hello"),
        envelope!(
            "agent_telemetry_distinct",
            AgentToServer,
            A::Telemetry,
            "telemetry"
        ),
        result_case("agent_command_result_success", true, Some(""), None, None),
        result_case("agent_command_result_full", true, None, None, None),
        envelope!(
            "agent_user_session_event_login_failure",
            AgentToServer,
            A::UserSessionEvent,
            "user_session_event"
        ),
        envelope!(
            "agent_user_session_event_logout",
            AgentToServer,
            A::UserSessionEvent,
            "user_session_event"
        ),
        envelope!(
            "agent_removable_storage_event_unmounted",
            AgentToServer,
            A::RemovableStorageEvent,
            "removable_storage_event"
        ),
        envelope!(
            "agent_vnc_data_started",
            AgentToServer,
            A::VncData,
            "vnc_data"
        ),
        envelope!(
            "agent_vnc_data_stopped",
            AgentToServer,
            A::VncData,
            "vnc_data"
        ),
        envelope!(
            "agent_vnc_data_error",
            AgentToServer,
            A::VncData,
            "vnc_data"
        ),
        envelope!(
            "agent_terminal_data_echo",
            AgentToServer,
            A::TerminalData,
            "terminal_data"
        ),
        envelope!(
            "agent_terminal_data_no_echo",
            AgentToServer,
            A::TerminalData,
            "terminal_data"
        ),
        envelope!(
            "agent_terminal_started",
            AgentToServer,
            A::TerminalData,
            "terminal_data"
        ),
        envelope!(
            "agent_terminal_exited",
            AgentToServer,
            A::TerminalData,
            "terminal_data"
        ),
        result_case(
            "agent_command_result_fs_list",
            true,
            Some(""),
            Some("FsListResponse"),
            None,
        ),
        result_case(
            "agent_command_result_fs_stat",
            true,
            Some(""),
            Some("FsStatResponse"),
            None,
        ),
        result_case(
            "agent_command_result_fs_read",
            true,
            Some(""),
            Some("FsReadResponse"),
            None,
        ),
        result_case(
            "agent_command_result_mcp_probe",
            true,
            Some(""),
            Some("McpProbeResponse"),
            None,
        ),
        result_case(
            "agent_command_result_fs_refused_before_decoding",
            false,
            Some("mcp_fs_disabled"),
            None,
            Some("DISABLED"),
        ),
        envelope!(
            "server_welcome_ignore_geo_360",
            ServerToAgent,
            S::Welcome,
            "welcome"
        ),
        envelope!(
            "server_welcome_license_720_allow",
            ServerToAgent,
            S::Welcome,
            "welcome"
        ),
        envelope!(
            "server_welcome_rejected_invalid_cert",
            ServerToAgent,
            S::Welcome,
            "welcome"
        ),
        envelope!(
            "server_welcome_rejected_ip_mismatch",
            ServerToAgent,
            S::Welcome,
            "welcome"
        ),
        envelope!(
            "server_welcome_rejected_cluster_disabled",
            ServerToAgent,
            S::Welcome,
            "welcome"
        ),
        envelope!(
            "server_policy_update_ignore",
            ServerToAgent,
            S::PolicyUpdate,
            "policy_update"
        ),
        envelope!(
            "server_policy_update_720_allow",
            ServerToAgent,
            S::PolicyUpdate,
            "policy_update"
        ),
    ];
    // the answers of an agent that refused a file command: the code the text names, the body that repeats it. The four
    // response messages take turns, so each carries `error` (and `detail`) in some frame.
    for (code, body) in [
        ("DISABLED", "FsStatResponse"),
        ("DENIED", "FsReadResponse"),
        ("NOT_FOUND", "McpProbeResponse"),
        ("TOO_LARGE", "FsListResponse"),
        ("NOT_REGULAR", "FsStatResponse"),
        ("BINARY", "FsReadResponse"),
        ("IO_ERROR", "McpProbeResponse"),
        ("UNSUPPORTED_PLATFORM", "FsListResponse"),
        ("BAD_REQUEST", "FsStatResponse"),
        ("BUSY", "FsReadResponse"),
        ("TIMEOUT", "McpProbeResponse"),
    ] {
        let lower = code.to_lowercase();
        cases.push(result_case(
            &format!("agent_command_result_fs_error_{lower}"),
            false,
            Some(&format!("mcp_fs_{lower}")),
            Some(body),
            Some(code),
        ));
    }
    // one Command per CommandType (TERMINAL_STOP is the frame `server_command` of the first recording)
    for n in 1..=38 {
        let command = proto::CommandType::try_from(n).expect("a command type of the contract");
        let carried = match command {
            C::TerminalStop => continue,
            C::FsList => Some("FsListRequest"),
            C::FsStat => Some("FsStatRequest"),
            C::FsRead => Some("FsReadRequest"),
            C::McpProbe => Some("McpProbeRequest"),
            _ => None,
        };
        cases.push(command_case(command, carried));
    }
    cases
}

/// All frames: the first 29 (the order of the README table), then the ones of `more_cases`.
fn cases() -> Vec<Case> {
    let mut all = first_cases();
    all.extend(more_cases());
    all
}

/// The first 29 frames.
fn first_cases() -> Vec<Case> {
    use agent_to_server::Payload as A;
    use server_to_agent::Payload as S;
    vec![
        // AgentStream, agent to server
        envelope!("agent_hello", AgentToServer, A::Hello, "hello"),
        envelope!("agent_telemetry", AgentToServer, A::Telemetry, "telemetry"),
        envelope!(
            "agent_telemetry_full",
            AgentToServer,
            A::Telemetry,
            "telemetry"
        ),
        envelope!("agent_heartbeat", AgentToServer, A::Heartbeat, "heartbeat"),
        envelope!(
            "agent_command_result",
            AgentToServer,
            A::CommandResult,
            "command_result"
        ),
        envelope!(
            "agent_user_session_event",
            AgentToServer,
            A::UserSessionEvent,
            "user_session_event"
        ),
        envelope!(
            "agent_removable_storage_event",
            AgentToServer,
            A::RemovableStorageEvent,
            "removable_storage_event"
        ),
        envelope!("agent_vnc_data", AgentToServer, A::VncData, "vnc_data"),
        envelope!(
            "agent_terminal_data",
            AgentToServer,
            A::TerminalData,
            "terminal_data"
        ),
        // AgentStream, server to agent
        envelope!(
            "server_welcome_admitted",
            ServerToAgent,
            S::Welcome,
            "welcome"
        ),
        envelope!(
            "server_welcome_rejected",
            ServerToAgent,
            S::Welcome,
            "welcome"
        ),
        envelope!("server_welcome_full", ServerToAgent, S::Welcome, "welcome"),
        envelope!(
            "server_welcome_to_unknown_server_wire",
            ServerToAgent,
            S::Welcome,
            "welcome"
        ),
        envelope!("server_command", ServerToAgent, S::Command, "command"),
        envelope!(
            "server_session_evicted",
            ServerToAgent,
            S::SessionEvicted,
            "session_evicted"
        ),
        envelope!(
            "server_policy_update",
            ServerToAgent,
            S::PolicyUpdate,
            "policy_update"
        ),
        envelope!(
            "server_config_update",
            ServerToAgent,
            S::ConfigUpdate,
            "config_update"
        ),
        envelope!("server_vnc_data", ServerToAgent, S::VncData, "vnc_data"),
        envelope!(
            "server_terminal_data",
            ServerToAgent,
            S::TerminalData,
            "terminal_data"
        ),
        // Enrollment (unary)
        plain!("enrol_join_with_otp_request", JoinWithOtpRequest),
        plain!("enrol_join_with_otp_response", JoinWithOtpResponse),
        plain!("enrol_reconnect_with_otp_request", ReconnectWithOtpRequest),
        plain!(
            "enrol_reconnect_with_otp_response",
            ReconnectWithOtpResponse
        ),
        plain!("enrol_mint_cert_request", MintCertRequest),
        plain!("enrol_mint_cert_response", MintCertResponse),
        plain!("enrol_mint_cert_renewal_request", MintCertRequest),
        plain!("enrol_mint_cert_renewal_response", MintCertResponse),
        plain!(
            "enrol_acknowledge_identity_rotation_request",
            AcknowledgeIdentityRotationRequest
        ),
        plain!(
            "enrol_acknowledge_identity_rotation_response",
            AcknowledgeIdentityRotationResponse
        ),
    ]
}

fn sha256_hex(bytes: &[u8]) -> String {
    encode_hex(&Sha256::digest(bytes))
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../proto/conformance")
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The strict reader of a fixture file: one line of lower-case hex (an even number of digits), a line end (`\n` or
/// `\r\n`: a checkout that rewrote the line ends is no reason to fail) and nothing else.
fn parse_hex_file(text: &str) -> Result<Vec<u8>, String> {
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .ok_or("no line end at the end of the file")?;
    if line.is_empty() {
        return Err("empty".to_string());
    }
    if line.len() % 2 != 0 {
        return Err("an odd number of hex digits".to_string());
    }
    if !line.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("not lower-case hex on one line".to_string());
    }
    Ok((0..line.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).expect("two hex digits"))
        .collect())
}

/// The message bytes of a frame, after checking the 5-byte gRPC header: an uncompressed frame (flag 0) whose big-endian
/// length is exactly the rest of the bytes.
fn payload_of(frame: &[u8]) -> Result<&[u8], String> {
    if frame.len() < 5 {
        return Err(format!(
            "{} bytes: shorter than the 5-byte gRPC header",
            frame.len()
        ));
    }
    if frame[0] != 0 {
        return Err(format!(
            "compression flag {}: a fixture frame is uncompressed",
            frame[0]
        ));
    }
    let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    if frame.len() != 5 + len {
        return Err(format!(
            "the header names {len} message bytes, the frame has {}",
            frame.len() - 5
        ));
    }
    Ok(&frame[5..])
}

/// The header and the message again, as the gRPC client writes them.
fn framed(message: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + message.len());
    frame.push(0);
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(message);
    frame
}

fn read_frame(name: &str) -> Vec<u8> {
    let path = dir().join(format!("{name}{SUFFIX}"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "the conformance fixture {} cannot be read: {e}",
            path.display()
        )
    });
    parse_hex_file(&text).unwrap_or_else(|e| panic!("{name}{SUFFIX}: {e}"))
}

/// What the directory and the list disagree about: (files that no case names, cases whose file is missing).
fn directory_difference(
    listed: &BTreeSet<String>,
    found: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut expected: BTreeSet<String> = listed.iter().map(|n| format!("{n}{SUFFIX}")).collect();
    expected.extend(NOT_FRAMES.iter().map(|n| n.to_string()));
    let unlisted = found.difference(&expected).cloned().collect();
    let missing = expected.difference(found).cloned().collect();
    (unlisted, missing)
}

fn files_in_directory() -> BTreeSet<String> {
    let dir = dir();
    std::fs::read_dir(&dir)
        .unwrap_or_else(|e| {
            panic!(
                "the conformance directory {} cannot be read: {e}",
                dir.display()
            )
        })
        .map(|entry| {
            entry
                .expect("a directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

#[test]
fn conformance_the_directory_and_the_list_agree() {
    let listed: BTreeSet<String> = cases().iter().map(|c| c.name.clone()).collect();
    assert_eq!(listed.len(), cases().len(), "a case name is used twice");
    // a frame name is lower-case ASCII without anything git quotes (scripts/ci/check-conformance-changes.sh compares the
    // names verbatim; M5b QA Q8); the rule itself is checked on both sides of the line first
    let clean = |n: &str| {
        !n.is_empty()
            && n.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
    };
    assert!(clean("agent_hello") && clean("a-b.c_1"));
    assert!(!clean("caf\u{e9}") && !clean("my frame") && !clean("Agent") && !clean(""));
    let on_disk: Vec<String> = files_in_directory()
        .iter()
        .filter_map(|f| f.strip_suffix(SUFFIX).map(str::to_string))
        .collect();
    for n in listed.iter().chain(on_disk.iter()) {
        assert!(
            clean(n),
            "the frame name {n:?} has characters outside [a-z0-9_.-]"
        );
    }
    let (unlisted, missing) = directory_difference(&listed, &files_in_directory());
    assert!(
        unlisted.is_empty(),
        "files in proto/conformance that no case of agent/tests/conformance.rs names (add a case, or remove the file): {unlisted:?}"
    );
    assert!(
        missing.is_empty(),
        "cases whose fixture file is missing from proto/conformance: {missing:?}"
    );
}

#[test]
fn conformance_every_frame_decodes_and_encodes_to_the_same_bytes() {
    let mut failures = Vec::new();
    for case in cases() {
        let frame = read_frame(&case.name);
        let message = match payload_of(&frame) {
            Ok(message) => message,
            Err(e) => {
                failures.push(format!("{}: {e}", case.name));
                continue;
            }
        };
        match (case.roundtrip)(message) {
            Err(e) => failures.push(format!("{} ({}): does not decode: {e}", case.name, case.message)),
            Ok(again) if again != message => failures.push(format!(
                "{} ({}): the agent writes other bytes than the recorded ones\n    recorded {}\n    written  {}",
                case.name,
                case.message,
                encode_hex(&frame),
                encode_hex(&framed(&again))
            )),
            Ok(again) => assert_eq!(framed(&again), frame, "{}: header", case.name),
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} frames do not conform:\n{}",
        failures.len(),
        cases().len(),
        failures.join("\n")
    );
}

/// The pin file the recorder writes: one line `<64 lower-case hex digits>` two spaces `<name>.frame.hex`, sorted by name,
/// a line feed after each, nothing else. Returns (file name, sha256).
fn parse_pins(text: &str) -> Result<Vec<(String, String)>, String> {
    let text = text.replace("\r\n", "\n");
    let body = text.strip_suffix('\n').ok_or("no line end at the end")?;
    let mut pins: Vec<(String, String)> = Vec::new();
    for line in body.split('\n') {
        let (hash, file) = line
            .split_once("  ")
            .ok_or_else(|| format!("not `<sha256>  <file>`: {line:?}"))?;
        if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(format!("not a lower-case sha256: {hash:?}"));
        }
        if !file.ends_with(SUFFIX) || file.contains('/') || file.contains(' ') {
            return Err(format!("not a frame file name: {file:?}"));
        }
        pins.push((file.to_string(), hash.to_string()));
    }
    if pins.windows(2).any(|w| w[0].0 >= w[1].0) {
        return Err("not sorted by name, or a frame pinned twice".to_string());
    }
    Ok(pins)
}

/// A changed byte that still decodes (a letter of a string, a digit of a number) re-encodes to itself, so the round trip
/// alone would not see it: the pins do. They are written by the recorder in the same run as the frames, so a re-recording
/// moves both; a hand edit of a frame or of a pin is red.
#[test]
fn conformance_every_frame_is_the_pinned_frame() {
    let path = dir().join(PINS_FILE);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the pin file {} cannot be read: {e}", path.display()));
    let pins = parse_pins(&text).unwrap_or_else(|e| panic!("{PINS_FILE}: {e}"));
    let listed: BTreeSet<String> = cases()
        .iter()
        .map(|c| format!("{}{SUFFIX}", c.name))
        .collect();
    let pinned: BTreeSet<String> = pins.iter().map(|(file, _)| file.clone()).collect();
    assert_eq!(
        listed, pinned,
        "the cases and the pins name different frames"
    );
    let changed: Vec<String> = pins
        .iter()
        .filter_map(|(file, pin)| {
            let name = file.trim_end_matches(SUFFIX);
            let now = sha256_hex(&read_frame(name));
            (now != *pin).then(|| format!("{name}: pinned {pin}, the file is {now}"))
        })
        .collect();
    assert!(
        changed.is_empty(),
        "a recorded frame changed (a wire change: review it, record it with the server implementation, which writes the pins in the same run):\n{}",
        changed.join("\n")
    );
}

/// The decode is real, not a default message that happens to encode to nothing: a few frames are read field by field
/// against the values the recorder wrote.
#[test]
fn conformance_decoded_values_are_the_recorded_values() {
    let server = "5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f";
    let message = |name: &str| read_frame(name)[5..].to_vec();

    let hello = proto::AgentToServer::decode(message("agent_hello").as_slice()).expect("hello");
    let Some(agent_to_server::Payload::Hello(hello)) = hello.payload else {
        panic!("not a hello");
    };
    assert_eq!(hello.server_id, server);
    assert_eq!(hello.agent_version, "0.8.31");
    assert_eq!(hello.local_ips.len(), 2);
    assert_eq!(hello.identity_timestamp, 1_700_000_000);
    assert_eq!(hello.identity_hmac_hex, "ab".repeat(32));
    assert!(
        hello.capabilities.is_empty(),
        "the recorded Hello is the one of an agent before contract 1.1.0"
    );

    let result =
        proto::AgentToServer::decode(message("agent_command_result").as_slice()).expect("result");
    let Some(agent_to_server::Payload::CommandResult(result)) = result.payload else {
        panic!("not a command result");
    };
    assert_eq!(result.command_id, "cmd-1");
    assert!(!result.success);
    assert_eq!(result.exit_code, -1);

    let welcome = proto::ServerToAgent::decode(message("server_welcome_admitted").as_slice())
        .expect("welcome");
    let Some(server_to_agent::Payload::Welcome(welcome)) = welcome.payload else {
        panic!("not a welcome");
    };
    assert_eq!(welcome.admission, proto::AdmissionStatus::Admitted as i32);
    assert_eq!(welcome.effective_ip, "203.0.113.9");
    assert_eq!(
        welcome.metric_config.expect("a metric config").topn_size,
        10
    );

    let command =
        proto::ServerToAgent::decode(message("server_command").as_slice()).expect("command");
    let Some(server_to_agent::Payload::Command(command)) = command.payload else {
        panic!("not a command");
    };
    assert_eq!(command.command_id, "cmd-1");
    assert_eq!(
        command.params.get("session_id").map(String::as_str),
        Some("marker")
    );

    let renewal =
        proto::MintCertRequest::decode(message("enrol_mint_cert_renewal_request").as_slice())
            .expect("renewal");
    assert_eq!(renewal.server_id, server);
    assert_eq!(renewal.identity_timestamp, 1_800_000_000);
    assert!(renewal.bootstrap_token.is_empty());
}

/// `tests/fixtures/mcp_fs/old_*.hex` (the MCP file messages) hold the message bytes of four of these frames, recorded by the same
/// build, without the header. They stay where the A1 wire tests read them (see the README of proto/conformance); this
/// keeps the two copies from drifting apart.
#[test]
fn conformance_the_old_mcp_fs_messages_are_the_message_bytes_of_these_frames() {
    let mcp = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mcp_fs");
    for (old, frame) in [
        ("old_agent_hello", "agent_hello"),
        ("old_agent_command_result", "agent_command_result"),
        ("old_server_command", "server_command"),
        ("old_server_welcome", "server_welcome_admitted"),
    ] {
        let path = mcp.join(format!("{old}.hex"));
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let message = parse_hex_file(&text).unwrap_or_else(|e| panic!("{old}.hex: {e}"));
        let recorded = read_frame(frame);
        assert_eq!(
            message,
            payload_of(&recorded).expect("a frame"),
            "{old}.hex is no longer the message of {frame}{SUFFIX}"
        );
    }
}

/// The reader refuses what the recorder never writes, so a hand edit that keeps the frame decodable is still red.
#[test]
fn conformance_the_reader_refuses_a_damaged_file() {
    assert_eq!(
        parse_hex_file("00000000020801\n").expect("good"),
        vec![0, 0, 0, 0, 2, 8, 1]
    );
    assert_eq!(
        parse_hex_file("0001\r\n").expect("a CRLF checkout"),
        vec![0, 1]
    );
    for (text, why) in [
        ("0001", "no line end"),
        ("0001\n\n", "two line ends"),
        ("00 01\n", "a space"),
        ("000\n", "odd"),
        ("00A1\n", "upper case"),
        ("00g1\n", "not hex"),
        ("\n", "empty"),
        ("0001\n0002\n", "two lines"),
    ] {
        assert!(parse_hex_file(text).is_err(), "{why}: {text:?}");
    }
    assert!(
        payload_of(&[0, 0, 0, 0]).is_err(),
        "shorter than the header"
    );
    assert!(payload_of(&[1, 0, 0, 0, 0]).is_err(), "a compressed frame");
    assert!(
        payload_of(&[0, 0, 0, 0, 2, 8]).is_err(),
        "a length that names more bytes than there are"
    );
    assert!(
        payload_of(&[0, 0, 0, 0, 1, 8, 1]).is_err(),
        "a length that names fewer bytes than there are"
    );
    assert_eq!(
        payload_of(&[0, 0, 0, 0, 0]).expect("an empty message"),
        &[] as &[u8]
    );
}

/// The directory check itself: a file nobody lists and a listed file that is missing are both found.
#[test]
fn conformance_the_directory_check_finds_both_kinds_of_difference() {
    let set = |names: &[&str]| {
        names
            .iter()
            .map(|n| n.to_string())
            .collect::<BTreeSet<String>>()
    };
    let listed = set(&["a", "b"]);
    let ok = set(&["a.frame.hex", "b.frame.hex", README, PINS_FILE, CHANGES]);
    assert_eq!(directory_difference(&listed, &ok), (vec![], vec![]));
    let extra = set(&[
        "a.frame.hex",
        "b.frame.hex",
        README,
        PINS_FILE,
        CHANGES,
        "c.frame.hex",
        "notes.txt",
    ]);
    assert_eq!(
        directory_difference(&listed, &extra),
        (
            vec!["c.frame.hex".to_string(), "notes.txt".to_string()],
            vec![]
        )
    );
    let gone = set(&["a.frame.hex", README, PINS_FILE, CHANGES]);
    assert_eq!(
        directory_difference(&listed, &gone),
        (vec![], vec!["b.frame.hex".to_string()])
    );
    let no_other_files = set(&["a.frame.hex", "b.frame.hex"]);
    assert_eq!(
        directory_difference(&listed, &no_other_files),
        (
            vec![],
            vec![
                CHANGES.to_string(),
                README.to_string(),
                PINS_FILE.to_string()
            ]
        )
    );
}

/// The README table names every frame (with the message it holds) and nothing else: a frame without a row, or a row
/// without a frame, is red, so the description cannot drift from the directory.
#[test]
fn conformance_the_readme_lists_every_frame_and_only_the_frames() {
    let path = dir().join(README);
    let readme =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let rows: BTreeSet<String> = readme
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|rest| rest.split_once("` |"))
        .map(|(name, _)| name.to_string())
        .collect();
    let listed: BTreeSet<String> = cases().iter().map(|c| c.name.clone()).collect();
    let unlisted: Vec<_> = listed.difference(&rows).collect();
    let phantom: Vec<_> = rows.difference(&listed).collect();
    assert!(
        unlisted.is_empty(),
        "frames without a row in the table of proto/conformance/README.md: {unlisted:?}"
    );
    assert!(
        phantom.is_empty(),
        "rows of the table of proto/conformance/README.md that name no frame: {phantom:?}"
    );
}

/// Two frames with the same bytes are a trap (decoding one as the other type passes), so the set may hold them only by
/// a decision: `MintCertRequest { bootstrap_token }` and `ReconnectWithOtpResponse { bootstrap_token }` have the same
/// shape, and the two first-recording frames hold the same token. Their type is the file name and the case; the README
/// says so. Any other pair is red.
#[test]
fn conformance_frames_with_identical_bytes_are_the_declared_pair() {
    let mut by_bytes: std::collections::BTreeMap<Vec<u8>, Vec<String>> = Default::default();
    for case in cases() {
        by_bytes
            .entry(read_frame(&case.name))
            .or_default()
            .push(case.name.clone());
    }
    let mut twins: Vec<Vec<String>> = by_bytes
        .into_values()
        .filter(|names| names.len() > 1)
        .map(|mut names| {
            names.sort();
            names
        })
        .collect();
    twins.sort();
    assert_eq!(
        twins,
        vec![vec![
            "enrol_mint_cert_request".to_string(),
            "enrol_reconnect_with_otp_response".to_string()
        ]],
        "frames with identical bytes: only the declared pair may share them (README, 'Frames with the same bytes')"
    );
    let readme = std::fs::read_to_string(dir().join(README)).expect("the README");
    assert!(
        readme.contains("Frames with the same bytes"),
        "the README must explain the declared pair"
    );
}

/// The pin file reader refuses what the recorder never writes.
#[test]
fn conformance_the_pin_reader_refuses_a_damaged_file() {
    let hash = "ab".repeat(32);
    let good = format!("{hash}  a.frame.hex\n{hash}  b.frame.hex\n");
    assert_eq!(parse_pins(&good).expect("good").len(), 2);
    assert!(
        parse_pins(&good.replace('\n', "\r\n")).is_ok(),
        "CRLF checkout"
    );
    for (text, why) in [
        (good.trim_end().to_string(), "no line end"),
        (format!("{hash} a.frame.hex\n"), "one space"),
        (format!("{}  a.frame.hex\n", "AB".repeat(32)), "upper case"),
        (format!("{}  a.frame.hex\n", "ab".repeat(31)), "short hash"),
        (format!("{hash}  a.txt\n"), "not a frame"),
        (
            format!("{hash}  b.frame.hex\n{hash}  a.frame.hex\n"),
            "not sorted",
        ),
        (
            format!("{hash}  a.frame.hex\n{hash}  a.frame.hex\n"),
            "pinned twice",
        ),
        (format!("{hash}  a.frame.hex\n\n"), "an empty line"),
    ] {
        assert!(parse_pins(&text).is_err(), "{why}: {text:?}");
    }
}

/// A map with two entries has no stable encoding in prost (a `HashMap`): the re-encode of a recorded frame that holds
/// one would differ from run to run. Every recorded map has one entry; a frame with more must not join the set.
#[test]
fn conformance_a_two_entry_map_is_refused() {
    for case in cases() {
        let frame = read_frame(&case.name);
        let message = payload_of(&frame).expect("a frame");
        let mut counts: Vec<usize> = Vec::new();
        if case.name.starts_with("server_") {
            match proto::ServerToAgent::decode(message)
                .expect("a server frame")
                .payload
            {
                Some(server_to_agent::Payload::Command(c)) => counts.push(c.params.len()),
                Some(server_to_agent::Payload::Welcome(w)) => {
                    counts.extend(w.metric_config.map(|c| c.metric_windows.len()));
                }
                Some(server_to_agent::Payload::ConfigUpdate(u)) => {
                    counts.extend(u.metric_config.map(|c| c.metric_windows.len()));
                }
                _ => {}
            }
        } else if case.name.starts_with("agent_") {
            if let Some(agent_to_server::Payload::Telemetry(t)) =
                proto::AgentToServer::decode(message)
                    .expect("an agent frame")
                    .payload
            {
                counts.extend(t.metrics.iter().map(|p| p.labels.len()));
                for group in &t.process_groups {
                    counts.push(group.labels.len());
                    counts.extend(group.metrics.iter().map(|p| p.labels.len()));
                }
            }
        }
        assert!(
            counts.iter().all(|n| *n <= 1),
            "{}: a map with more than one entry has no stable encoding",
            case.name
        );
    }
}
