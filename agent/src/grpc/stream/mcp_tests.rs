//! The file commands through the real message loop (VEZHA-25 A1): `serve_messages` is fed
//! `ServerToAgent` commands and the results are read from the outbound channel, exactly what the
//! backend would see. A command the agent does not answer makes the backend wait 30 s, so every
//! command here must produce a result, and quickly.

use super::super::proto::Hello;
use super::super::proto::{
    agent_to_server, server_to_agent, AgentToServer, Command, CommandResult, CommandType,
    ServerToAgent,
};
use super::{build_hello, serve_messages, HelloFacts, StreamSession};
use crate::config::AgentConfig;
use crate::mcp::McpFsConfig;
use crate::metrics::CollectorManager;
use crate::terminal::TerminalManager;
use crate::vnc::VncManager;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI32, AtomicU32};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn command(command_type: i32, id: &str) -> Result<ServerToAgent, tonic::Status> {
    Ok(ServerToAgent {
        payload: Some(server_to_agent::Payload::Command(Command {
            command_id: id.to_string(),
            command_type,
            params: HashMap::from([("req".to_string(), String::new())]),
        })),
    })
}

/// Serves `items` with the given policy and returns every command result the loop sent.
async fn results_of(
    mcp_fs: McpFsConfig,
    items: Vec<Result<ServerToAgent, tonic::Status>>,
) -> Vec<CommandResult> {
    let expected = items
        .iter()
        .filter(|item| {
            matches!(
                item,
                Ok(ServerToAgent { payload: Some(server_to_agent::Payload::Command(c)) })
                    if (35..=38).contains(&c.command_type)
            )
        })
        .count();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<AgentToServer>(64);
    let session = StreamSession {
        tx: tx.clone(),
        terminal_mgr: TerminalManager::new(tx.clone()),
        vnc_mgr: VncManager::new(tx),
        shared_topn: Arc::new(AtomicU32::new(10)),
        shared_entry_limit: Arc::new(AtomicU32::new(200)),
        shared_ingest: Arc::new(AtomicI32::new(0)),
        shared_watches: Arc::new(Mutex::new(Vec::new())),
        shared_favorites: Arc::new(Mutex::new(Vec::new())),
        shared_active_features: Arc::new(Mutex::new(Vec::new())),
        collector_mgr: Arc::new(CollectorManager::new()),
        mcp_fs,
    };
    let mut stream = tokio_stream::iter(items);
    tokio::time::timeout(Duration::from_secs(1), serve_messages(&mut stream, session))
        .await
        .expect("the loop answered within a second")
        .expect("the loop ended cleanly");
    // The file commands are answered from tasks of their own (VEZHA-25 A2: no file work in the
    // loop), so a result may arrive after the loop ended. Exactly one result is expected per file
    // command (types 35 to 38; the channel itself never closes: the VNC manager keeps a sender).
    // The results come back in command-id order.
    let mut out = Vec::new();
    let collect = async {
        while out.len() < expected {
            let Some(message) = rx.recv().await else {
                break;
            };
            if let Some(agent_to_server::Payload::CommandResult(result)) = message.payload {
                out.push(result);
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), collect)
        .await
        .expect("every command was answered within 5 seconds");
    out.sort_by(|a, b| a.command_id.cmp(&b.command_id));
    out
}

const FS_TYPES: [CommandType; 4] = [
    CommandType::FsList,
    CommandType::FsStat,
    CommandType::FsRead,
    CommandType::McpProbe,
];

fn all_four() -> Vec<Result<ServerToAgent, tonic::Status>> {
    FS_TYPES
        .iter()
        .map(|t| command(*t as i32, &format!("c{}", *t as i32)))
        .collect()
}

/// A default configuration (the agent of every fielded config file): all four commands come back
/// as `mcp_fs_disabled` with their own command id, nothing is silent. Planted failure: remove the
/// arm from the loop (the commands fall into `_ => {}`): no results, red.
#[tokio::test]
async fn with_the_default_config_every_file_command_is_answered_disabled() {
    let results = results_of(McpFsConfig::default(), all_four()).await;
    assert_eq!(results.len(), 4, "every command is answered: {results:?}");
    for (result, t) in results.iter().zip(FS_TYPES) {
        assert_eq!(result.command_id, format!("c{}", t as i32));
        assert!(!result.success, "{t:?}");
        assert_eq!(result.error, "mcp_fs_disabled", "{t:?}");
        assert!(result.output.is_empty(), "{t:?}");
    }
}

/// `enabled = false` with roots, and `enabled = true` with none, are both disabled in the loop.
#[tokio::test]
async fn enabled_false_and_enabled_without_roots_are_answered_disabled() {
    let off_with_root = McpFsConfig {
        enabled: false,
        roots: vec!["/srv/fixture".to_string()],
        ..McpFsConfig::default()
    };
    let on_without_root = McpFsConfig {
        enabled: true,
        ..McpFsConfig::default()
    };
    for cfg in [off_with_root, on_without_root] {
        let results = results_of(cfg, all_four()).await;
        assert_eq!(results.len(), 4);
        assert!(results
            .iter()
            .all(|r| !r.success && r.error == "mcp_fs_disabled"));
    }
}

/// A command of a type this agent does not know is skipped like before, and the loop goes on.
#[tokio::test]
async fn an_unknown_command_type_is_still_skipped() {
    let results = results_of(
        McpFsConfig::default(),
        vec![command(99, "x"), command(CommandType::FsRead as i32, "y")],
    )
    .await;
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(results[0].command_id, "y");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_active_agent_answers_through_the_loop() {
    let active = McpFsConfig {
        enabled: true,
        roots: vec!["/srv/fixture".to_string()],
        ..McpFsConfig::default()
    };
    let results = results_of(active, all_four()).await;
    assert_eq!(results.len(), 4);
    for result in &results[..3] {
        assert_eq!(result.error, "mcp_fs_denied");
    }
    assert!(results[3].success && results[3].error.is_empty() && !results[3].output.is_empty());
}

// ── the Hello, built by the real constructor ────────────────────────────────────────────────────
// `Hello.capabilities` is what the backend reads to decide whether the file commands may be sent
// (an agent from before 1.1.0 answers nothing to them). The tests build the Hello with
// `build_hello`, the function `run_stream` sends, from a configuration in each state.

fn hello_for(mcp_fs: McpFsConfig) -> Hello {
    let mut config = AgentConfig::new_for_join("https://e.test");
    config.server_id = "srv-hello".to_string();
    config.mcp_fs = mcp_fs;
    build_hello(
        &config,
        "sess-hello",
        HelloFacts {
            local_ips: vec!["192.0.2.7".to_string()],
            has_gui: false,
            identity: ("hmac".to_string(), "nonce".to_string(), 1_800_000_000),
        },
    )
}

fn a_root() -> String {
    if cfg!(windows) {
        "C:\\srv\\fixture".to_string()
    } else {
        "/srv/fixture".to_string()
    }
}

/// An active configuration puts exactly `mcp_fs_v1` in the Hello (on a platform that offers the
/// files; Windows advertises nothing); every other state sends an empty list, the Hello of an agent
/// before contract 1.1.0. The rest of the Hello is what the call put in. Planted failure: a Hello
/// built with `capabilities: Vec::new()` (the wiring dropped) or with the capability always on:
/// red.
#[test]
fn the_hello_advertises_the_capability_only_while_the_feature_is_active() {
    let active = McpFsConfig {
        enabled: true,
        roots: vec![a_root()],
        ..McpFsConfig::default()
    };
    let hello = hello_for(active);
    if cfg!(target_os = "linux") {
        assert_eq!(hello.capabilities, vec!["mcp_fs_v1".to_string()]);
    } else {
        assert!(
            hello.capabilities.is_empty(),
            "no file access on this platform"
        );
    }
    for (why, state) in [
        ("default", McpFsConfig::default()),
        (
            "enabled=false",
            McpFsConfig {
                enabled: false,
                roots: vec![a_root()],
                ..McpFsConfig::default()
            },
        ),
        (
            "enabled, no root",
            McpFsConfig {
                enabled: true,
                ..McpFsConfig::default()
            },
        ),
        (
            "enabled, bad root",
            McpFsConfig {
                enabled: true,
                roots: vec!["relative".to_string()],
                ..McpFsConfig::default()
            },
        ),
    ] {
        assert!(hello_for(state).capabilities.is_empty(), "{why}");
    }
    // the other fields come from the call, so the constructor is not a stub
    assert_eq!(hello.server_id, "srv-hello");
    assert_eq!(hello.session_id, "sess-hello");
    assert_eq!(hello.local_ips, vec!["192.0.2.7".to_string()]);
    assert_eq!(
        (
            hello.identity_hmac_hex.as_str(),
            hello.identity_nonce_hex.as_str()
        ),
        ("hmac", "nonce")
    );
    assert_eq!(hello.identity_timestamp, 1_800_000_000);
    // the agent never sends a self-discovered public IP (TASK-040-D)
    assert!(hello.agent_public_ip.is_empty());
}

/// The whole path from the file: a table that does not validate is forced off at the load, so the
/// Hello built from the loaded configuration carries no capability and the agent started.
#[test]
fn a_hello_built_from_a_loaded_file_follows_the_fail_safe_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.toml");
    let head = "server_id = \"srv-1\"\nendpoint = \"https://e.test\"\n";
    for (body, expect_active) in [
        (
            format!(
                "[mcp_fs]\nenabled = true\nroots = [{}]\n",
                toml::Value::String(a_root())
            ),
            cfg!(target_os = "linux"),
        ),
        (
            "[mcp_fs]\nenabled = true\nroots = [\"relative\"]\n".to_string(),
            false,
        ),
        ("[mcp_fs]\nenabled = \"yes\"\n".to_string(), false),
        (String::new(), false),
    ] {
        std::fs::write(&path, format!("{head}{body}")).unwrap();
        let config = AgentConfig::load(path.to_str().unwrap()).expect("the agent starts");
        let hello = build_hello(
            &config,
            "s",
            HelloFacts {
                local_ips: Vec::new(),
                has_gui: false,
                identity: (String::new(), String::new(), 0),
            },
        );
        assert_eq!(!hello.capabilities.is_empty(), expect_active, "{body:?}");
    }
}
