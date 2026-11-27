//! Wire conformance of the agent: every recorded gRPC frame of `proto/conformance/` is read with the
//! agent's own client types and written back to the same bytes.
//!
//! The frames are the shared contract data of the wire (see `proto/conformance/README.md`): the requests an agent sends and
//! the responses a server sends, recorded by the server implementation before its tonic/prost bump, one `<name>.frame.hex` file per
//! frame (lower-case hex of the 5-byte gRPC header and the protobuf message). The agent builds the same generated code
//! as the binary (`tonic::include_proto!`, the build script of this package), so what is proved here is what an agent in
//! the field does with these bytes:
//!
//! * it DECODES the message into the type the list below names (an `AgentToServer` whose payload is the named variant,
//!   not just any message);
//! * it ENCODES the decoded value to exactly the recorded bytes, header included. prost drops a field it does not know,
//!   so a recorded field that the agent's `.proto` lacks (a drifted contract) shows up as a different encoding.
//!
//! The directory and the list must agree both ways: a file that no case names, or a case whose file is missing, fails the
//! run (`conformance_the_directory_and_the_list_agree`). The path is `../proto/conformance` from this package, the same
//! relative layout as `build.rs` uses for the `.proto` files, so the test needs nothing outside the exported tree.
//!
//! Every map in a fixture has ONE entry: prost keeps map fields in a `HashMap`, whose iteration order is random per
//! process, so a re-encode of a two-entry map would differ from run to run (`conformance_a_two_entry_map_is_refused`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use prost::Message;
use sha2::{Digest, Sha256};

/// The generated code, exactly as `src/grpc/mod.rs` includes it. Dead code: the client stubs are not called here.
#[allow(dead_code)]
mod proto {
    tonic::include_proto!("vezha.v1");
}

use proto::{agent_to_server, server_to_agent};

/// The name of the one non-fixture file of the directory.
const README: &str = "README.md";
/// Every fixture file is `<name>` plus this suffix.
const SUFFIX: &str = ".frame.hex";

/// Decodes the message bytes as one type, checks the shape the case names, and encodes the value again.
type Roundtrip = fn(&[u8]) -> Result<Vec<u8>, String>;

struct Case {
    /// File name without the suffix.
    name: &'static str,
    /// The message type of the frame (documented in the README).
    message: &'static str,
    roundtrip: Roundtrip,
}

/// A frame whose message is one plain protobuf message (the Enrollment calls, unary).
macro_rules! plain {
    ($name:literal, $ty:ident) => {
        Case {
            name: $name,
            message: stringify!($ty),
            roundtrip: |bytes| {
                let message = proto::$ty::decode(bytes).map_err(|e| e.to_string())?;
                Ok(message.encode_to_vec())
            },
        }
    };
}

/// A frame whose message is one of the two stream envelopes; the payload must be the named variant.
macro_rules! envelope {
    ($name:literal, $ty:ident, $payload:path, $variant:literal) => {
        Case {
            name: $name,
            message: concat!(stringify!($ty), ".", $variant),
            roundtrip: |bytes| {
                let message = proto::$ty::decode(bytes).map_err(|e| e.to_string())?;
                match &message.payload {
                    Some($payload(_)) => Ok(message.encode_to_vec()),
                    other => Err(format!(
                        "the payload is not {}: {}",
                        $variant,
                        short(&format!("{other:?}"))
                    )),
                }
            },
        }
    };
}

fn short(text: &str) -> String {
    text.chars().take(80).collect()
}

/// All 29 frames, in the order of the README table.
fn cases() -> Vec<Case> {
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

/// The sha256 of the frame bytes (the decoded hex, header included) of every fixture. A changed byte that still decodes
/// (a letter of a string, a digit of a number) re-encodes to itself, so the round trip alone would not see it: the pin
/// does. Moving a pin is a decision made in the same commit as the file (the failing test prints the new value).
const PINS: &[(&str, &str)] = &[
    (
        "agent_command_result",
        "6ee89e79a6119284e0b3a1b6c11ec22df5ea7ea3232419035e85335f4a7460be",
    ),
    (
        "agent_heartbeat",
        "f4738573e129e84e1d3c6cd2ff62c9c94faf6cd0f445ebeee54be50f9f851450",
    ),
    (
        "agent_hello",
        "ab202c2a82b74ad29c2e7e75d5a8b8c5f0ae30517d37595c7e19b9109087232c",
    ),
    (
        "agent_removable_storage_event",
        "6a4759762b84e628923fd2257109615c30b445b3852ae605cc8f49315f758829",
    ),
    (
        "agent_telemetry",
        "ed4cb455d97cf2868b2b3275072ed4616bb29cb9d7be32218e00fdd8a8f41ebb",
    ),
    (
        "agent_telemetry_full",
        "d21a89e3d170acd5d9689401be4d8806f8883bff3e67c96da6775a00f9dfb00a",
    ),
    (
        "agent_terminal_data",
        "42a86130d861d7a9e6eb837bbd6660ecf67467c5b6e5f00b4324ddb2f0a010e3",
    ),
    (
        "agent_user_session_event",
        "3e21ebb4d846f6e9781a91c7afef9cc23bec8e91c43e799b1532f9a379d05cf3",
    ),
    (
        "agent_vnc_data",
        "f17e0cd707742d30cbced3683ef4410053ee2403c9571a49b38523b0eee5d17e",
    ),
    (
        "enrol_acknowledge_identity_rotation_request",
        "42487acd41eee797ddf54116d700abff51df3e02b42a058e6a8596e702ea5c3d",
    ),
    (
        "enrol_acknowledge_identity_rotation_response",
        "28e42c4efba69ce7a06a22537e52b1068083c1048fe28f06bb549ac4ac3723f1",
    ),
    (
        "enrol_join_with_otp_request",
        "b0902a9c36a5edde223a436bdc38b50e765bb5dfaeb977f364d1bc2f6076dcb0",
    ),
    (
        "enrol_join_with_otp_response",
        "267ffde6cc70d4f3fd5e5873c8023bb702f5e3896e1c881061e2de804a3b9a6b",
    ),
    (
        "enrol_mint_cert_renewal_request",
        "3f3aeff296916c105822050262b878ed91fd84cc8ba07ce1133b9eae9f5f65bf",
    ),
    (
        "enrol_mint_cert_renewal_response",
        "3a6adb69e36771d5ae746988b65eab52e66f9b13febfa55343f8f8742fde88c0",
    ),
    (
        "enrol_mint_cert_request",
        "3334aa449d9284790aa77dddb1687e253dff0286803668134726c320d75253cb",
    ),
    (
        "enrol_mint_cert_response",
        "29e8d30a6f7a72d98d3209c1082b7b8b30e641b818c1c8dff69dabbb6194920f",
    ),
    (
        "enrol_reconnect_with_otp_request",
        "5c87caeb036149d6f8100a22d13aae84c2a3d9abba04da8fcdd6124b7606c75d",
    ),
    (
        "enrol_reconnect_with_otp_response",
        "3334aa449d9284790aa77dddb1687e253dff0286803668134726c320d75253cb",
    ),
    (
        "server_command",
        "b8f2cf213b6eb1836cbcd4230ba996b8e91c18a29930a273b26484a2a1fdaa17",
    ),
    (
        "server_config_update",
        "81a52eae31c552a37976e37af80a4662131d46d65a2e68a675244f8d73ac27a4",
    ),
    (
        "server_policy_update",
        "058bf8f39b3c56f8de3a7094f5e57bd1eb9951a0163cf36fa0cc209835ee2b7f",
    ),
    (
        "server_session_evicted",
        "4f7c118c0265a92202dc546aebb5645e9d88b31eead3c73cd04d68264217b0b3",
    ),
    (
        "server_terminal_data",
        "3933fccb46737c57d20499413dd0762c93af275ec97f8d1cef66ceec4c812dc1",
    ),
    (
        "server_vnc_data",
        "b630cf55876334afe5af8da4fc66c996021f59eb91943ea1e5df9fcc720b4ba4",
    ),
    (
        "server_welcome_admitted",
        "e99a57f1ab87c6b039d0a57a3550af519835ea9466b265fe05b495d5fd05962a",
    ),
    (
        "server_welcome_full",
        "be4b1b97d6feccc44caa90fe4b16bc121601d2d644a0984854776b7be996fba5",
    ),
    (
        "server_welcome_rejected",
        "b8aef314715aeb99415f6fc0a37aacb3ec9888084b49cdad1e4fd1994b4dcdba",
    ),
    (
        "server_welcome_to_unknown_server_wire",
        "3d0c644023c320b1ef8ed4ab8a359c61bd31d56f5e7077635925f4facaa58ecd",
    ),
];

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
    expected.insert(README.to_string());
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
    let listed: BTreeSet<String> = cases().iter().map(|c| c.name.to_string()).collect();
    assert_eq!(listed.len(), cases().len(), "a case name is used twice");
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
        let frame = read_frame(case.name);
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

#[test]
fn conformance_every_frame_is_the_pinned_frame() {
    let listed: BTreeSet<&str> = cases().iter().map(|c| c.name).collect();
    let pinned: BTreeSet<&str> = PINS.iter().map(|(name, _)| *name).collect();
    assert_eq!(pinned.len(), PINS.len(), "a frame is pinned twice");
    assert_eq!(
        listed, pinned,
        "the cases and the pins name different frames"
    );
    let changed: Vec<String> = PINS
        .iter()
        .filter_map(|(name, pin)| {
            let now = sha256_hex(&read_frame(name));
            (now != *pin).then(|| format!("{name}: pinned {pin}, the file is {now}"))
        })
        .collect();
    assert!(
        changed.is_empty(),
        "a recorded frame changed (a wire change: review it, then move the pin in the same commit):\n{}",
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
    let ok = set(&["a.frame.hex", "b.frame.hex", README]);
    assert_eq!(directory_difference(&listed, &ok), (vec![], vec![]));
    let extra = set(&[
        "a.frame.hex",
        "b.frame.hex",
        README,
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
    let gone = set(&["a.frame.hex", README]);
    assert_eq!(
        directory_difference(&listed, &gone),
        (vec![], vec!["b.frame.hex".to_string()])
    );
    let no_readme = set(&["a.frame.hex", "b.frame.hex"]);
    assert_eq!(
        directory_difference(&listed, &no_readme),
        (vec![], vec![README.to_string()])
    );
}

/// A map with two entries has no stable encoding in prost (a `HashMap`): the re-encode of a recorded frame that holds
/// one would differ from run to run. Every recorded map has one entry; a frame with more must not join the set.
#[test]
fn conformance_a_two_entry_map_is_refused() {
    for case in cases() {
        let frame = read_frame(case.name);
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
