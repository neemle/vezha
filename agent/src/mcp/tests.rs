//! The command entry point and the capability gate (VEZHA-25 A1).

use super::*;
use crate::grpc::proto::FsErrorCode;
use std::collections::HashMap;

const FS_COMMANDS: [CommandType; 4] = [
    CommandType::FsList,
    CommandType::FsStat,
    CommandType::FsRead,
    CommandType::McpProbe,
];

fn command(command_type: CommandType, id: &str) -> Command {
    Command {
        command_id: id.to_string(),
        command_type: command_type as i32,
        // garbage on purpose: while the feature is off nothing may look at it
        params: HashMap::from([(
            "req".to_string(),
            "!!not base64, not a message!!".to_string(),
        )]),
    }
}

fn abs(rest: &str) -> String {
    if cfg!(windows) {
        format!("C:\\{}", rest.replace('/', "\\"))
    } else {
        format!("/{rest}")
    }
}

fn cfg(enabled: bool, roots: Vec<String>) -> McpFsConfig {
    McpFsConfig {
        enabled,
        roots,
        ..McpFsConfig::default()
    }
}

fn assert_disabled(cfg: &McpFsConfig, why: &str) {
    for command_type in FS_COMMANDS {
        let id = format!("cmd-{why}-{}", command_type as i32);
        let result = handle_command(cfg, &command(command_type, &id))
            .unwrap_or_else(|| panic!("{why}: {command_type:?} must be answered, never silent"));
        assert_eq!(
            result.command_id, id,
            "{why}: the answer carries the command id"
        );
        assert!(
            !result.success,
            "{why}: {command_type:?} answered with success"
        );
        assert_eq!(result.error, "mcp_fs_disabled", "{why}: {command_type:?}");
        assert!(
            result.output.is_empty(),
            "{why}: nothing but the error, got output"
        );
    }
}

/// With the default configuration (the config of every agent in the field) every file command is
/// answered with `mcp_fs_disabled`, at once. Planted failure: `is_active` that ignores `enabled`
/// (or answers `true`): the three "still answers" cases below go red.
#[test]
fn every_file_command_is_answered_disabled_by_default() {
    assert_disabled(&McpFsConfig::default(), "default");
}

#[test]
fn enabled_false_still_answers_disabled_even_with_roots() {
    assert_disabled(&cfg(false, vec![abs("srv/fixture")]), "enabled=false");
}

#[test]
fn enabled_without_a_root_answers_disabled() {
    assert_disabled(&cfg(true, Vec::new()), "no roots");
}

#[test]
fn an_invalid_root_answers_disabled_for_every_command() {
    assert_disabled(&cfg(true, vec!["relative".to_string()]), "relative root");
    assert_disabled(
        &cfg(true, vec![abs("srv/fixture"), String::new()]),
        "empty root",
    );
    #[cfg(unix)]
    assert_disabled(&cfg(true, vec!["/".to_string()]), "slash root");
}

#[test]
fn the_other_commands_are_not_this_modules_business() {
    for command_type in [
        CommandType::Unspecified,
        CommandType::TerminalStart,
        CommandType::DirWatchList,
        CommandType::ExecShell,
    ] {
        assert!(handle_command(&McpFsConfig::default(), &command(command_type, "x")).is_none());
    }
    // an enum value from a later contract decodes as Unspecified: not ours either
    let future = Command {
        command_id: "x".to_string(),
        command_type: 99,
        params: HashMap::new(),
    };
    assert!(handle_command(&McpFsConfig::default(), &future).is_none());
    assert!(is_mcp_command(CommandType::FsRead) && !is_mcp_command(CommandType::DirWatchList));
}

/// The numbers of the four commands are the wire contract (VEZHA-25 A1: 35..38, 39 and 40 stay free).
#[test]
fn the_command_numbers_are_the_contract() {
    assert_eq!(CommandType::FsList as i32, 35);
    assert_eq!(CommandType::FsStat as i32, 36);
    assert_eq!(CommandType::FsRead as i32, 37);
    assert_eq!(CommandType::McpProbe as i32, 38);
    assert!(CommandType::try_from(39).is_err());
    assert!(CommandType::try_from(40).is_err());
    assert_eq!(CommandType::DirWatchList as i32, 34);
}

/// A disabled agent advertises nothing; an active one advertises exactly `mcp_fs_v1`. Planted
/// failure: `capabilities` that returns the capability regardless: the disabled rows go red.
#[test]
fn the_capability_is_advertised_only_while_the_feature_is_active() {
    assert!(capabilities(&McpFsConfig::default()).is_empty());
    assert!(capabilities(&cfg(false, vec![abs("srv/fixture")])).is_empty());
    assert!(capabilities(&cfg(true, Vec::new())).is_empty());
    assert!(capabilities(&cfg(true, vec!["relative".to_string()])).is_empty());
    assert_eq!(CAPABILITY_FS_V1, "mcp_fs_v1");
    let active = capabilities(&cfg(true, vec![abs("srv/fixture")]));
    if cfg!(unix) {
        assert_eq!(active, vec!["mcp_fs_v1".to_string()]);
    } else {
        assert!(
            active.is_empty(),
            "no file access on this platform in wave A"
        );
    }
}

#[cfg(unix)]
#[test]
fn an_active_agent_answers_the_probe_and_says_not_implemented_for_the_rest() {
    use crate::grpc::proto::McpProbeResponse;
    let active = McpFsConfig {
        enabled: true,
        roots: vec!["/srv/fixture".to_string(), "/etc/fixture".to_string()],
        max_read_bytes: 4096,
        max_list_entries: 25,
    };
    for command_type in [
        CommandType::FsList,
        CommandType::FsStat,
        CommandType::FsRead,
    ] {
        let result = handle_command(&active, &with_request(command_type, "c1", "")).unwrap();
        assert!(!result.success);
        assert_eq!(result.error, "mcp_fs_not_implemented");
        assert_eq!(result.command_id, "c1");
    }
    let probe = handle_command(&active, &with_request(CommandType::McpProbe, "c2", "")).unwrap();
    assert!(probe.success && probe.error.is_empty());
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&probe.output)
        .expect("the output is base64");
    let response = McpProbeResponse::decode(bytes.as_slice()).expect("a McpProbeResponse");
    assert_eq!(response.error, FsErrorCode::Unspecified as i32);
    assert_eq!(response.root_count, 2);
    assert_eq!(response.max_read_bytes, 4096);
    assert_eq!(response.max_list_entries, 25);
    assert!(response.platform_supported);
    assert_eq!(response.capabilities, vec!["mcp_fs_v1".to_string()]);
    // counts only: neither root appears anywhere in the answer
    assert!(!probe.output.contains("fixture") && !bytes.windows(7).any(|w| w == b"fixture"));
}

/// A command carrying `req` as its request text.
#[cfg(unix)]
fn with_request(command_type: CommandType, id: &str, req: &str) -> Command {
    Command {
        command_id: id.to_string(),
        command_type: command_type as i32,
        params: HashMap::from([("req".to_string(), req.to_string())]),
    }
}

/// An active agent checks the envelope of every request: a missing, oversize, non-base64 or
/// non-protobuf request is refused with its own code, a well-formed one passes (the probe also
/// without a request). A disabled agent never looks (the first tests of this file).
#[cfg(unix)]
#[test]
fn an_active_agent_refuses_a_bad_request_envelope() {
    use crate::grpc::proto::{FsReadRequest, FsStatRequest};
    let active = cfg(true, vec!["/srv/fixture".to_string()]);
    let error_of = |command_type: CommandType, req: Option<&str>| {
        let mut command = command(command_type, "c");
        command.params.clear();
        if let Some(req) = req {
            command.params.insert("req".to_string(), req.to_string());
        }
        handle_command(&active, &command).unwrap().error
    };
    // the three file commands need a request
    assert_eq!(error_of(CommandType::FsRead, None), "mcp_fs_bad_request");
    assert_eq!(error_of(CommandType::FsList, None), "mcp_fs_bad_request");
    // not base64 / not a message (tag 0 is invalid protobuf: "AAAA" is three zero bytes)
    assert_eq!(
        error_of(CommandType::FsStat, Some("!!not base64!!")),
        "mcp_fs_bad_request"
    );
    assert_eq!(
        error_of(CommandType::FsStat, Some("AAAA")),
        "mcp_fs_bad_request"
    );
    assert_eq!(
        error_of(CommandType::McpProbe, Some("AAAA")),
        "mcp_fs_bad_request"
    );
    // over the cap
    let huge = "A".repeat(MAX_REQUEST_TEXT + 4);
    assert_eq!(
        error_of(CommandType::FsRead, Some(&huge)),
        "mcp_fs_too_large"
    );
    // a well-formed request passes the envelope (the engine is slice A2: "not implemented")
    let good = base64::engine::general_purpose::STANDARD.encode(
        FsReadRequest {
            path: "/srv/fixture/a".to_string(),
            ..Default::default()
        }
        .encode_to_vec(),
    );
    assert_eq!(
        error_of(CommandType::FsRead, Some(&good)),
        "mcp_fs_not_implemented"
    );
    let stat = base64::engine::general_purpose::STANDARD.encode(
        FsStatRequest {
            path: "/srv/fixture/a".to_string(),
            roots: Vec::new(),
        }
        .encode_to_vec(),
    );
    assert_eq!(
        error_of(CommandType::FsStat, Some(&stat)),
        "mcp_fs_not_implemented"
    );
    // the probe needs no request
    assert!(
        handle_command(&active, &with_request(CommandType::McpProbe, "p", ""))
            .unwrap()
            .success
    );
    let mut bare = command(CommandType::McpProbe, "p");
    bare.params.clear();
    assert!(handle_command(&active, &bare).unwrap().success);
}

/// The stable error texts of the typed codes (`mcp_fs_` + the lower-case name).
#[test]
fn the_error_texts_follow_the_code_names() {
    let table = [
        (FsErrorCode::Disabled, "mcp_fs_disabled"),
        (FsErrorCode::Denied, "mcp_fs_denied"),
        (FsErrorCode::NotFound, "mcp_fs_not_found"),
        (FsErrorCode::TooLarge, "mcp_fs_too_large"),
        (FsErrorCode::NotRegular, "mcp_fs_not_regular"),
        (FsErrorCode::Binary, "mcp_fs_binary"),
        (FsErrorCode::IoError, "mcp_fs_io_error"),
        (
            FsErrorCode::UnsupportedPlatform,
            "mcp_fs_unsupported_platform",
        ),
        (FsErrorCode::BadRequest, "mcp_fs_bad_request"),
    ];
    for (code, text) in table {
        assert_eq!(error_text(code), text);
    }
    assert_eq!(error_text(FsErrorCode::Disabled), ERROR_DISABLED);
}

/// The stream loop wires both hooks (the loop itself needs a server): the Hello carries the
/// capability list of the configuration and the file commands go to `handle_command`. A tripwire in
/// the style of the other wiring tests of this crate: it fails if either call is taken out.
#[test]
fn the_stream_is_wired_to_the_module() {
    let stream = include_str!("../grpc/stream.rs");
    assert!(
        stream.contains("capabilities: crate::mcp::capabilities(&config.mcp_fs)"),
        "Hello.capabilities is not filled from the configuration"
    );
    assert!(
        stream.contains("crate::mcp::handle_command(&mcp_fs, &cmd)"),
        "the file commands are not routed to the mcp module"
    );
    for arm in [
        "CommandType::FsList",
        "CommandType::FsStat",
        "CommandType::FsRead",
        "CommandType::McpProbe",
    ] {
        assert!(stream.contains(arm), "{arm} has no arm in the stream loop");
    }
}
