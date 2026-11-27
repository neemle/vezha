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
    #[cfg(target_os = "linux")]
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
    if cfg!(target_os = "linux") {
        assert_eq!(active, vec!["mcp_fs_v1".to_string()]);
    } else {
        assert!(
            active.is_empty(),
            "no file access on this platform in wave A"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_active_agent_answers_the_probe_and_denies_the_rest_without_roots() {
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
        assert_eq!(result.error, "mcp_fs_denied");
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
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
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
    // a well-formed request passes the envelope (the engine answers: no roots granted = denied)
    let good = base64::engine::general_purpose::STANDARD.encode(
        FsReadRequest {
            path: "/srv/fixture/a".to_string(),
            ..Default::default()
        }
        .encode_to_vec(),
    );
    assert_eq!(error_of(CommandType::FsRead, Some(&good)), "mcp_fs_denied");
    let stat = base64::engine::general_purpose::STANDARD.encode(
        FsStatRequest {
            path: "/srv/fixture/a".to_string(),
            roots: Vec::new(),
        }
        .encode_to_vec(),
    );
    assert_eq!(error_of(CommandType::FsStat, Some(&stat)), "mcp_fs_denied");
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
        (FsErrorCode::Busy, "mcp_fs_busy"),
        (FsErrorCode::Timeout, "mcp_fs_timeout"),
    ];
    for (code, text) in table {
        assert_eq!(error_text(code), text);
    }
    assert_eq!(error_text(FsErrorCode::Disabled), ERROR_DISABLED);
}

/// The stream wiring is tested by behaviour, not by reading the source: the file commands through
/// the real message loop (`grpc/stream/mcp_tests.rs`, every command answered) and the `Hello`
/// built by the real constructor `build_hello` (same file, both states of the configuration).
///
/// Windows (architect D4): an ENABLED agent with a valid root answers `mcp_fs_unsupported_platform`
/// to the three file commands without looking at the request, never advertises the capability, and
/// its probe says `platform_supported = false`. The platform is a parameter (`*_on(.., os)`),
/// so this runs on every host. Planted failure: `gate_on` that ignores `os` (an enabled
/// Windows agent answers a read): red.
#[test]
fn an_enabled_windows_agent_answers_unsupported_platform() {
    use crate::grpc::proto::McpProbeResponse;
    let enabled = cfg(true, vec![abs("srv/fixture")]);
    assert_eq!(enabled.gate_on("windows"), Gate::UnsupportedPlatform);
    for command_type in [
        CommandType::FsList,
        CommandType::FsStat,
        CommandType::FsRead,
    ] {
        // garbage request: nothing may look at it
        let id = format!("win-{}", command_type as i32);
        let result = handle_command_on(&enabled, &command(command_type, &id), "windows").unwrap();
        assert_eq!(result.command_id, id);
        assert!(!result.success, "{command_type:?}");
        assert_eq!(
            result.error, "mcp_fs_unsupported_platform",
            "{command_type:?}"
        );
        assert!(result.output.is_empty(), "{command_type:?}");
    }
    // the probe is answered: success, platform_supported = false, no capability, counts only
    let probe =
        handle_command_on(&enabled, &command(CommandType::McpProbe, "p"), "windows").unwrap();
    assert!(probe.success && probe.error.is_empty(), "{probe:?}");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&probe.output)
        .expect("base64");
    let response = McpProbeResponse::decode(bytes.as_slice()).expect("a McpProbeResponse");
    assert!(!response.platform_supported);
    assert!(response.capabilities.is_empty());
    assert_eq!(response.root_count, 1);
    assert!(!bytes.windows(7).any(|w| w == b"fixture"));
    // never advertised on Windows, whatever the table says
    assert!(capabilities_on(&enabled, "windows").is_empty());
    // the same configuration is active elsewhere (the platform is the only difference)
    assert_eq!(enabled.gate_on("linux"), Gate::Active);
    assert_eq!(
        capabilities_on(&enabled, "linux"),
        vec!["mcp_fs_v1".to_string()]
    );
    // (the probe of an ACTIVE agent looks at its request: none is fine for a probe)
    let no_request = Command {
        command_id: "p".to_string(),
        command_type: CommandType::McpProbe as i32,
        params: HashMap::new(),
    };
    let on_unix = handle_command_on(&enabled, &no_request, "linux").expect("answered");
    assert!(on_unix.success, "{on_unix:?}");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&on_unix.output)
        .expect("base64");
    assert!(
        McpProbeResponse::decode(bytes.as_slice())
            .unwrap()
            .platform_supported
    );
}

/// "Unsupported" is only for an operator who asked for the feature: not enabled, no root or an
/// invalid root is plain `mcp_fs_disabled` on Windows too, and the default config advertises nothing.
#[test]
fn a_windows_agent_that_is_not_enabled_answers_disabled() {
    for (why, config) in [
        ("default", McpFsConfig::default()),
        ("enabled=false", cfg(false, vec![abs("srv/fixture")])),
        ("no root", cfg(true, Vec::new())),
        ("bad root", cfg(true, vec!["relative".to_string()])),
    ] {
        for command_type in FS_COMMANDS {
            let result =
                handle_command_on(&config, &command(command_type, "w"), "windows").unwrap();
            assert_eq!(result.error, "mcp_fs_disabled", "{why}: {command_type:?}");
            assert!(!result.success && result.output.is_empty(), "{why}");
        }
        assert!(capabilities_on(&config, "windows").is_empty(), "{why}");
    }
}

// ── QA (slice A1 review): hostile requests against the envelope check ──────────────────────────
// A deterministic fuzz (no external seed): mutated, truncated, repeated and random requests reach
// `handle_command` of an active and of a disabled agent. The contract: always answered, the command
// id echoed, only the known error texts, a bounded answer, no root path in any answer. Planted
// failure: `.unwrap()` instead of `map_err` after the base64 decode (a panic), a removed
// `MAX_REQUEST_TEXT` (a 4 MiB text is decoded), a probe that lists the roots: red.

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const QA_SENTINEL_ROOT: &str = "/srv/qa-sentinel-root";

fn qa_seeds() -> Vec<(CommandType, Vec<u8>)> {
    use crate::grpc::proto::{FsListRequest, FsReadRequest, FsStatRequest, McpProbeRequest};
    let roots = vec![QA_SENTINEL_ROOT.to_string(); 64];
    vec![
        (
            CommandType::FsList,
            FsListRequest {
                path: format!("{QA_SENTINEL_ROOT}/a"),
                cursor: "c".repeat(1024),
                limit: u32::MAX,
                roots: roots.clone(),
            }
            .encode_to_vec(),
        ),
        (
            CommandType::FsStat,
            FsStatRequest {
                path: format!("{QA_SENTINEL_ROOT}/a"),
                roots: roots.clone(),
            }
            .encode_to_vec(),
        ),
        (
            CommandType::FsRead,
            FsReadRequest {
                path: format!("{QA_SENTINEL_ROOT}/a"),
                offset: u64::MAX,
                length: u32::MAX,
                allow_binary: true,
                roots,
            }
            .encode_to_vec(),
        ),
        (
            CommandType::McpProbe,
            McpProbeRequest {
                contract_minor: u32::MAX,
            }
            .encode_to_vec(),
        ),
    ]
}

fn qa_mutate(rng: &mut XorShift, seed: &[u8]) -> Vec<u8> {
    let mut b = seed.to_vec();
    match rng.below(8) {
        0 => {
            for _ in 0..1 + rng.below(8) {
                let i = rng.below(b.len());
                b[i] ^= 1 << rng.below(8);
            }
        }
        1 => b.truncate(rng.below(b.len() + 1)),
        2 => {
            let at = rng.below(b.len() + 1);
            let junk: Vec<u8> = (0..1 + rng.below(32)).map(|_| rng.next() as u8).collect();
            b.splice(at..at, junk);
        }
        3 => b.extend((0..rng.below(64)).map(|_| rng.next() as u8)),
        4 => {
            // the same message many times (repeated fields grow, a singular one keeps the last)
            let once = b.clone();
            for _ in 0..rng.below(40) {
                b.extend_from_slice(&once);
            }
        }
        5 => b = (0..rng.below(2048)).map(|_| rng.next() as u8).collect(),
        6 => {
            let from = rng.below(b.len() + 1);
            let to = (from + rng.below(16)).min(b.len());
            b.drain(from..to);
        }
        _ => {
            // a run of length-delimited tags in front: a nesting-looking prefix
            let mut deep = vec![0x0a; 1 + rng.below(512)];
            deep.extend_from_slice(&b);
            b = deep;
        }
    }
    b
}

fn qa_text(rng: &mut XorShift, bytes: &[u8]) -> String {
    let mut text = base64::engine::general_purpose::STANDARD.encode(bytes);
    match rng.below(6) {
        0 => {}
        1 => text = text.trim_end_matches('=').to_string(),
        2 if !text.is_empty() => {
            let i = rng.below(text.len());
            text.replace_range(i..i + 1, "!");
        }
        3 => text.push_str("\n "),
        // the text repeated 2 to 5 times: the larger ones go over the request text cap (384 KiB)
        4 => text = text.repeat(2 + rng.below(4)),
        _ => text = base64::engine::general_purpose::URL_SAFE.encode(bytes),
    }
    text
}

fn qa_check_answer(result: &CommandResult, id: &str, command_type: CommandType, what: &str) {
    assert_eq!(result.command_id, id, "{what}: the id is echoed");
    const KNOWN: [&str; 7] = [
        "",
        "mcp_fs_disabled",
        "mcp_fs_bad_request",
        "mcp_fs_too_large",
        "mcp_fs_denied",
        "mcp_fs_not_found",
        "mcp_fs_not_regular",
    ];
    assert!(
        KNOWN.contains(&result.error.as_str()),
        "{what}: {}",
        result.error
    );
    assert_eq!(
        result.success,
        result.error.is_empty(),
        "{what}: success iff no error"
    );
    if result.success {
        assert_eq!(
            command_type,
            CommandType::McpProbe,
            "{what}: only the probe succeeds"
        );
    }
    assert!(result.output.len() <= 256, "{what}: a bounded answer");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&result.output)
        .unwrap_or_default();
    assert!(
        !decoded.windows(11).any(|w| w == b"qa-sentinel")
            && !result.error.contains("qa-sentinel")
            && !result.output.contains("qa-sentinel"),
        "{what}: a root path in the answer"
    );
}

#[test]
fn qa_twenty_thousand_hostile_requests_are_always_answered_within_bounds() {
    let mut active = cfg(true, vec![QA_SENTINEL_ROOT.to_string()]);
    active.max_read_bytes = 4096;
    let disabled = McpFsConfig::default();
    let seeds = qa_seeds();
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    let started = std::time::Instant::now();
    let mut kinds = std::collections::BTreeMap::<String, u32>::new();
    for n in 0..20_000u32 {
        let (seed_type, seed) = &seeds[rng.below(seeds.len())];
        // the command type is sometimes not the one the seed was built for
        let command_type = if rng.below(4) == 0 {
            FS_COMMANDS[rng.below(4)]
        } else {
            *seed_type
        };
        let bytes = qa_mutate(&mut rng, seed);
        let mut params = HashMap::new();
        match rng.below(10) {
            0 => {}
            1 => {
                params.insert("REQ".to_string(), qa_text(&mut rng, &bytes));
            }
            _ => {
                params.insert("req".to_string(), qa_text(&mut rng, &bytes));
            }
        }
        for _ in 0..rng.below(3) {
            params.insert(format!("k{}", rng.next()), "v".repeat(rng.below(64)));
        }
        let id = format!("fz-{n}");
        let command = Command {
            command_id: id.clone(),
            command_type: command_type as i32,
            params,
        };
        let off = handle_command(&disabled, &command).expect("disabled: answered");
        assert_eq!(off.error, "mcp_fs_disabled");
        assert!(off.output.is_empty() && !off.success);
        qa_check_answer(&off, &id, command_type, "disabled");
        if cfg!(target_os = "linux") {
            let on = handle_command(&active, &command).expect("active: answered");
            qa_check_answer(&on, &id, command_type, "active");
            *kinds.entry(on.error.clone()).or_default() += 1;
        }
    }
    // the corpus reaches every refusal class and the success path, or it proves nothing
    if cfg!(target_os = "linux") {
        for class in [
            "",
            "mcp_fs_bad_request",
            "mcp_fs_too_large",
            "mcp_fs_denied",
        ] {
            assert!(
                kinds.get(class).copied().unwrap_or(0) > 0,
                "class {class:?} never reached: {kinds:?}"
            );
        }
    }
    // 20 000 requests that now do real file-system work: the bound is a hang detector, not a speed
    // test (TL review F6: 30 s was exceeded once at a host load of 65)
    assert!(
        started.elapsed() < std::time::Duration::from_secs(120),
        "20000 requests must be answered within 120 s, took {:?}",
        started.elapsed()
    );
    println!(
        "qa fuzz: 20000 requests in {:?}, classes {kinds:?}",
        started.elapsed()
    );
}

/// A 4 GiB length, an offset of 2^64-1 and 20000 empty roots in one request: the request is only
/// decoded, nothing is sized from it, the answer is immediate. The text cap bounds the decode.
#[cfg(target_os = "linux")]
#[test]
fn qa_a_huge_length_and_many_roots_allocate_nothing_and_answer_at_once() {
    use crate::grpc::proto::{FsListRequest, FsReadRequest};
    let active = cfg(true, vec![QA_SENTINEL_ROOT.to_string()]);
    let started = std::time::Instant::now();
    let read = FsReadRequest {
        path: "/srv/x".to_string(),
        offset: u64::MAX,
        length: u32::MAX,
        allow_binary: true,
        roots: Vec::new(),
    };
    let list = FsListRequest {
        path: "/srv/x".to_string(),
        cursor: String::new(),
        limit: u32::MAX,
        roots: vec![String::new(); 20_000],
    };
    for (command_type, bytes) in [
        (CommandType::FsRead, read.encode_to_vec()),
        (CommandType::FsList, list.encode_to_vec()),
    ] {
        let text = base64::engine::general_purpose::STANDARD.encode(&bytes);
        assert!(
            text.len() <= MAX_REQUEST_TEXT,
            "inside the text cap: {}",
            text.len()
        );
        let result = handle_command(&active, &with_request(command_type, "h", &text)).unwrap();
        // a read with no roots granted is denied; 20 000 roots are refused as too many (N7)
        let want = if command_type == CommandType::FsRead {
            "mcp_fs_denied"
        } else {
            "mcp_fs_too_large"
        };
        assert_eq!(result.error, want);
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "requests with 20000 empty roots must be refused at once, took {:?}",
        started.elapsed()
    );
}

/// The text cap is exact: MAX_REQUEST_TEXT bytes of text are looked at (garbage: bad_request),
/// one more is refused before any decoding; a 4 MiB text (the largest gRPC message tonic accepts by
/// default) is refused at once, and a disabled agent never looks at it.
#[cfg(target_os = "linux")]
#[test]
fn qa_the_text_cap_is_exact_and_a_4_mib_text_is_refused_before_decoding() {
    let active = cfg(true, vec![QA_SENTINEL_ROOT.to_string()]);
    let at_cap = "A".repeat(MAX_REQUEST_TEXT);
    let over = "A".repeat(MAX_REQUEST_TEXT + 1);
    let huge = "A".repeat(4 * 1024 * 1024);
    let err = |s: &str| {
        handle_command(&active, &with_request(CommandType::FsRead, "c", s))
            .unwrap()
            .error
    };
    assert_eq!(err(&at_cap), "mcp_fs_bad_request");
    assert_eq!(err(&over), "mcp_fs_too_large");
    let started = std::time::Instant::now();
    assert_eq!(err(&huge), "mcp_fs_too_large");
    // "at once", not "within 100 ms": the 4 MiB request is built and refused on a host that may be at a
    // load of 50 (one red run in 9 at that load, the bound of the same class as TL review F6)
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "a 4 MiB text must be refused at once, took {:?}",
        started.elapsed()
    );
    let off = handle_command(
        &McpFsConfig::default(),
        &with_request(CommandType::FsRead, "c", &huge),
    )
    .unwrap();
    assert_eq!(off.error, "mcp_fs_disabled");
}

/// A probe answer is counts and limits only: the same bytes whatever the roots are called (only
/// their number changes the answer).
#[cfg(target_os = "linux")]
#[test]
fn qa_the_probe_answer_depends_on_the_number_of_roots_not_on_their_names() {
    let a = cfg(
        true,
        vec!["/srv/aaaaaaaa".to_string(), "/srv/bbbbbbbb".to_string()],
    );
    let b = cfg(
        true,
        vec!["/opt/zz".to_string(), "/opt/yy/xx/ww".to_string()],
    );
    let one =
        |c: &McpFsConfig| handle_command(c, &with_request(CommandType::McpProbe, "p", "")).unwrap();
    assert_eq!(one(&a).output, one(&b).output);
    let three = cfg(
        true,
        vec!["/srv/a".into(), "/srv/b".into(), "/srv/c".into()],
    );
    assert_ne!(one(&a).output, one(&three).output);
}

/// Every file command refuses a request that is not ITS message (a field-1 varint where a string is
/// expected), not only the ones another test happens to pick. Planted failure: the `FsList` decode
/// replaced by `true` in `check_request`: red.
#[cfg(target_os = "linux")]
#[test]
fn qa_each_command_refuses_a_request_that_is_not_its_message() {
    let active = cfg(true, vec![QA_SENTINEL_ROOT.to_string()]);
    // tag 0x0a (field 1, length-delimited) claiming 100 bytes with none behind it
    let truncated = base64::engine::general_purpose::STANDARD.encode([0x0a, 0x64]);
    // the field-1 tag with the wrong wire type (varint) for a string field
    let wrong_wire = base64::engine::general_purpose::STANDARD.encode([0x08, 0x01]);
    for command_type in FS_COMMANDS {
        for req in [&truncated, &wrong_wire] {
            let result = handle_command(&active, &with_request(command_type, "g", req)).unwrap();
            // FsList/FsStat/FsRead have a string at field 1 (path); McpProbeRequest has a varint
            // there, so the wrong-wire text is a valid probe request and only the truncated one is not
            let valid_probe = command_type == CommandType::McpProbe && req == &wrong_wire;
            if valid_probe {
                assert!(result.success);
            } else {
                assert_eq!(result.error, "mcp_fs_bad_request", "{command_type:?} {req}");
                assert!(!result.success);
            }
        }
    }
}

/// The generated code reads an enum field of a response as a raw `i32`: a value from a LATER contract
/// (an `FsErrorCode` 99, an `FsEntryType` 9) decodes, but the generated accessor then answers the
/// DEFAULT (`Unspecified` = "no error"). A reader of these responses (the backend, a later slice)
/// must test the raw field (`error != 0`), never `response.error() == Unspecified`. Pinned here so the
/// trap is a test, not a discovery.
#[test]
fn qa_an_unknown_error_code_decodes_as_a_raw_number_and_the_accessor_hides_it() {
    use crate::grpc::proto::{FsEntry, FsReadResponse};
    let future = FsReadResponse {
        error: 99,
        ..Default::default()
    };
    let decoded = FsReadResponse::decode(future.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded.error, 99, "the raw field keeps the unknown code");
    assert!(FsErrorCode::try_from(99).is_err());
    assert_eq!(
        decoded.error(),
        FsErrorCode::Unspecified,
        "the accessor reports 'no error' for a code it does not know: read the raw field"
    );
    let entry = FsEntry {
        r#type: 9,
        ..Default::default()
    };
    let back = FsEntry::decode(entry.encode_to_vec().as_slice()).unwrap();
    assert_eq!(back.r#type, 9);
    assert!(crate::grpc::proto::FsEntryType::try_from(9).is_err());
}

/// TL review, finding F1 (fixed by P1): a request that sits exactly at every cap the proto states (a
/// path of 4096 bytes, a cursor of 1024, 64 roots of 4096 bytes each) is a LEGAL request; its base64
/// text is 356 616 characters and the agent's text cap (`MAX_REQUEST_TEXT`, 384 KiB) must admit it.
/// It was refused as `mcp_fs_too_large` while the cap was 64 KiB. Planted failure: the cap lowered
/// again (to 64 KiB): red.
#[cfg(target_os = "linux")]
#[test]
fn tl_a_request_at_every_cap_of_the_contract_is_not_refused_as_too_large() {
    use crate::grpc::proto::FsListRequest;
    let active = cfg(true, vec![QA_SENTINEL_ROOT.to_string()]);
    let request = FsListRequest {
        path: format!("/{}", "a".repeat(4095)),
        cursor: "c".repeat(1024),
        limit: 0,
        roots: (0..64)
            .map(|i| format!("/{i:02}{}", "r".repeat(4093)))
            .collect(),
    };
    assert!(request.roots.iter().all(|r| r.len() == 4096));
    assert_eq!(request.encode_to_vec().len(), 267_462);
    let text = base64::engine::general_purpose::STANDARD.encode(request.encode_to_vec());
    assert_eq!(text.len(), 356_616);
    assert!(text.len() <= MAX_REQUEST_TEXT, "{} chars", text.len());
    // the cap is the documented 384 KiB (proto comment: request text <= 393216 characters)
    assert_eq!(MAX_REQUEST_TEXT, 393_216);
    let answer = handle_command(&active, &with_request(CommandType::FsList, "c", &text)).unwrap();
    assert_ne!(answer.error, "mcp_fs_too_large", "a legal request refused");
    // it reaches the engine, which refuses the cursor: a cursor of 1024 characters is inside the
    // contract's size cap but is not one the agent ever issued (its cursors are at most 510)
    assert_eq!(answer.error, "mcp_fs_bad_request");
}

/// The 64 KiB class of the old cap is now inside the cap: a text of 65 537 characters is looked at
/// (it is not base64 of a request: `bad_request`), one byte over the NEW cap is refused as too
/// large before any decoding, and so is a 4 MiB text.
#[cfg(target_os = "linux")]
#[test]
fn the_old_64_kib_cap_is_gone_and_the_new_one_refuses_before_decoding() {
    let active = cfg(true, vec![QA_SENTINEL_ROOT.to_string()]);
    let err = |s: &str| {
        handle_command(&active, &with_request(CommandType::FsRead, "c", s))
            .unwrap()
            .error
    };
    assert_eq!(err(&"A".repeat(64 * 1024 + 1)), "mcp_fs_bad_request");
    assert_eq!(err(&"A".repeat(384 * 1024)), "mcp_fs_bad_request");
    assert_eq!(err(&"A".repeat(384 * 1024 + 1)), "mcp_fs_too_large");
    assert_eq!(err(&"A".repeat(4 * 1024 * 1024)), "mcp_fs_too_large");
}

/// TL review, finding F4: wave A is Linux only (the design of D4 is `openat2` and `/proc/self/fd`).
/// The platform is a parameter, so every OS name is tried on every host: only `"linux"` is
/// supported; macOS, the BSDs, Windows, Android, an unknown name and the empty string answer
/// `mcp_fs_unsupported_platform` to the three file commands, say `platform_supported = false` in the
/// probe and never advertise the capability. Planted failure: `platform_supported_on` widened to
/// `os != "windows"` (the old rule): red for macos, freebsd and the others.
#[test]
fn only_linux_offers_file_access_and_every_other_os_is_unsupported() {
    use crate::grpc::proto::McpProbeResponse;
    let enabled = cfg(true, vec![abs("srv/fixture")]);
    for os in [
        "linux",
        "macos",
        "windows",
        "freebsd",
        "openbsd",
        "netbsd",
        "dragonfly",
        "solaris",
        "android",
        "ios",
        "",
    ] {
        let supported = os == "linux";
        assert_eq!(config::platform_supported_on(os), supported, "{os:?}");
        let gate = enabled.gate_on(os);
        assert_eq!(
            gate,
            if supported {
                Gate::Active
            } else {
                Gate::UnsupportedPlatform
            },
            "{os:?}"
        );
        assert_eq!(
            capabilities_on(&enabled, os),
            if supported {
                vec!["mcp_fs_v1".to_string()]
            } else {
                Vec::new()
            },
            "{os:?}"
        );
        // not enabled stays plain disabled whatever the platform
        let off = McpFsConfig::default();
        assert_eq!(off.gate_on(os), Gate::Disabled, "{os:?}");
        let refused = handle_command_on(&off, &command(CommandType::FsRead, "d"), os).unwrap();
        assert_eq!(refused.error, "mcp_fs_disabled", "{os:?}");
        // the probe is answered everywhere and tells the truth
        // (a probe with no request: the envelope of an ACTIVE agent looks at a request that is there)
        let mut probe_command = command(CommandType::McpProbe, "p");
        probe_command.params.clear();
        let probe = handle_command_on(&enabled, &probe_command, os).unwrap();
        assert!(probe.success, "{os:?}: {probe:?}");
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&probe.output)
            .expect("base64");
        let response = McpProbeResponse::decode(bytes.as_slice()).expect("a McpProbeResponse");
        assert_eq!(response.platform_supported, supported, "{os:?}");
        assert_eq!(response.capabilities.is_empty(), !supported, "{os:?}");
        if !supported {
            for command_type in [
                CommandType::FsList,
                CommandType::FsStat,
                CommandType::FsRead,
            ] {
                let result = handle_command_on(&enabled, &command(command_type, "u"), os).unwrap();
                assert!(!result.success, "{os:?} {command_type:?}");
                assert_eq!(
                    result.error, "mcp_fs_unsupported_platform",
                    "{os:?} {command_type:?}"
                );
                assert!(result.output.is_empty(), "{os:?}");
            }
        }
    }
    // the report of the start-up says it once, on every platform but Linux
    let value: toml::Value = toml::from_str(&format!(
        "enabled = true\nroots = [{}]\n",
        toml::Value::String(abs("srv/fixture"))
    ))
    .unwrap();
    for os in ["macos", "freebsd", "windows"] {
        let out = config::assess_on(Some(&value), os);
        assert!(out.errors.is_empty(), "{os}: {out:?}");
        assert_eq!(out.warnings.len(), 1, "{os}: {out:?}");
    }
    let linux = config::assess_on(Some(&value), "linux");
    assert!(
        linux.errors.is_empty() && linux.warnings.is_empty(),
        "{linux:?}"
    );
}
