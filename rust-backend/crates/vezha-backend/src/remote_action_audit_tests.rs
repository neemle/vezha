//! The route inventory of the audit rows of the remote actions (VEZHA-142): every handler of
//! `main.rs` that changes or opens something on a host through an agent (a command to the agent,
//! a terminal, VNC or docker exec session) either writes its audit row or is named below with the
//! reason it does not. A new handler that reaches an agent and is in neither table fails here, so
//! "the new remote action forgot its audit row" is a red build and not a gap found later.
//!
//! The table is also the route to audit-action map of `rust-backend/TESTING.md` (checked against
//! it below), and the behavioural proof of each row is in the database tier of
//! `http_characterization_streaming_tests.rs` (accepted call: one row; refused caller, unknown
//! server, agent refusal, agent failure: none; failing insert: the call is not failed).

/// How a handler leaves its row.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Writer {
    /// `audit_server_write` after `if result.0.success`: the agent ACCEPTED (`success: true`).
    AfterAccepted,
    /// `run_agent_json_command_audited`: accepted, no-op and unknown-outcome rules of VEZHA-211.
    AuditedSender,
    /// A session: `RemoteSessionAudit` around it, only when an agent can be reached (VEZHA-217).
    Session,
    /// The terminal's own rows, through `write_audit_log_on_pool` (VEZHA-138).
    Terminal,
}

/// (handler, how it writes, the audit actions it writes).
const AUDITED: &[(&str, Writer, &[&str])] = &[
    // service control (VEZHA-142)
    (
        "control_service",
        Writer::AfterAccepted,
        &["ServiceStart", "ServiceStop", "ServiceRestart"],
    ),
    // container control, image prune, container logs (VEZHA-217)
    (
        "control_container",
        Writer::AfterAccepted,
        &["ContainerStart", "ContainerStop", "ContainerRestart"],
    ),
    (
        "prune_docker_images",
        Writer::AfterAccepted,
        &["DockerImagesPrune"],
    ),
    (
        "get_container_logs",
        Writer::AfterAccepted,
        &["ContainerLogsRead"],
    ),
    // sessions
    ("ws_vnc", Writer::Session, &["VncOpen", "VncClose"]),
    (
        "ws_docker_exec",
        Writer::Session,
        &["DockerExecOpen", "DockerExecClose"],
    ),
    (
        "ws_terminal",
        Writer::Terminal,
        &["TerminalOpen", "TerminalClose"],
    ),
    // the nine integrity and forensic writes (VEZHA-104, VEZHA-211)
    (
        "forensic_start",
        Writer::AuditedSender,
        &["ForensicReportStart"],
    ),
    (
        "forensic_delete",
        Writer::AuditedSender,
        &["ForensicReportDelete"],
    ),
    (
        "integrity_watch_create",
        Writer::AuditedSender,
        &["IntegrityWatchCreate"],
    ),
    (
        "integrity_watch_update",
        Writer::AuditedSender,
        &["IntegrityWatchUpdate"],
    ),
    (
        "integrity_watch_delete",
        Writer::AuditedSender,
        &["IntegrityWatchDelete"],
    ),
    (
        "integrity_reset_baseline",
        Writer::AuditedSender,
        &["IntegrityBaselineReset"],
    ),
    (
        "integrity_snapshot_run_now",
        Writer::AuditedSender,
        &["IntegritySnapshotRun"],
    ),
    (
        "integrity_diff_start",
        Writer::AuditedSender,
        &["IntegrityDiffStart"],
    ),
    (
        "integrity_diff_delete",
        Writer::AuditedSender,
        &["IntegrityDiffDelete"],
    ),
];

/// Handlers that reach an agent and write no audit row, each with the reason. A change of a
/// reason is an owner decision (TESTING.md, VEZHA-142), not an edit of this table.
const ALLOWED_WITHOUT_ROW: &[(&str, &str)] = &[
    // reads: they change nothing on the host
    ("forensic_status", "read: report progress"),
    ("forensic_fetch", "read: a chunk of the finished report"),
    ("integrity_watch_list", "read: the watches"),
    ("integrity_watch_get", "read: one watch"),
    ("integrity_snapshot_list", "read: snapshot metadata"),
    ("integrity_diff_status", "read: diff progress"),
    ("integrity_diff_fetch", "read: a chunk of the diff"),
    (
        "upgrade_agent",
        "fire-and-forget (202): the agent never answers, so there is no accepted signal; \
         the agent replaces itself and reconnects (owner note of VEZHA-142: audit it \
         separately if the owner wants the attempt recorded)",
    ),
];

/// Functions of `main.rs` that are the senders and the audit machinery themselves.
fn is_infrastructure(name: &str) -> bool {
    name.starts_with("execute_agent_command")
        || name.starts_with("run_agent_json_command")
        || name.starts_with("run_terminal_")
        || name.starts_with("run_tunnel_")
        || name.starts_with("run_docker_exec_")
        || matches!(name, "audit_server_write" | "remote_session_has_agent")
}

/// The code of `main.rs` without the comments (a comment may name a sender or an action).
fn code_without_comments() -> String {
    let full = include_str!("main.rs").replace("\r\n", "\n");
    let source = &full[..full
        .rfind("\n#[cfg(test)]\nmod tests {")
        .expect("the tests module of main.rs")];
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The functions of the source, name and body (a top-level item ends at a closing brace in column
/// zero, the way `server_role_gate_tests` reads it).
fn functions(source: &str) -> Vec<(String, &str)> {
    let mut found = Vec::new();
    for item in source.split("\n}\n") {
        // the first function that starts in column zero (a method of an `impl` is indented, so
        // an `impl` block is no handler)
        let mut at = None;
        let mut offset = 0;
        for line in item.split_inclusive('\n') {
            if line.starts_with("fn ") || line.starts_with("async fn ") {
                at = Some(offset);
                break;
            }
            offset += line.len();
        }
        let Some(at) = at else {
            continue;
        };
        let signature = &item[at..];
        let name: String = signature
            .trim_start_matches("async ")
            .trim_start_matches("fn ")
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            continue;
        }
        found.push((name, signature));
    }
    found
}

/// What puts something on a host through an agent: a command, a fire-and-forget command or a
/// session.
const REACHES_AN_AGENT: [&str; 7] = [
    "execute_agent_command(",
    "run_agent_json_command(",
    "run_agent_json_command_audited(",
    ".fire_command(",
    "run_tunnel_session(",
    "run_docker_exec_session(",
    "run_terminal_session_with_audit(",
];

#[test]
fn every_remote_action_handler_writes_an_audit_row_or_is_on_the_allow_list() {
    let source = code_without_comments();
    let functions = functions(&source);
    let mut reaching = Vec::new();
    for (name, body) in &functions {
        if is_infrastructure(name) {
            continue;
        }
        if REACHES_AN_AGENT.iter().any(|marker| body.contains(marker)) {
            reaching.push(name.as_str());
        }
    }
    for name in &reaching {
        let audited = AUDITED.iter().any(|(handler, _, _)| handler == name);
        let allowed = ALLOWED_WITHOUT_ROW
            .iter()
            .any(|(handler, _)| handler == name);
        assert!(
            audited != allowed,
            "{name} reaches an agent and is {}: a remote action writes an audit row (add it to AUDITED and \
             write it through audit_server_write) or is a read or has a reason on ALLOWED_WITHOUT_ROW",
            if audited {
                "on both tables"
            } else {
                "on neither table"
            }
        );
    }
    // the tables name only handlers that still exist and still reach an agent (a rename or a
    // handler that moved out of main.rs must not silently leave the sweep)
    for (handler, _, _) in AUDITED {
        assert!(reaching.contains(handler), "{handler}: no such handler");
    }
    for (handler, reason) in ALLOWED_WITHOUT_ROW {
        assert!(reaching.contains(handler), "{handler}: no such handler");
        assert!(reason.len() > 8, "{handler}: say why");
    }
}

#[test]
fn every_audited_handler_writes_its_actions_and_only_after_the_agent_accepted() {
    let source = code_without_comments();
    let functions = functions(&source);
    for (handler, writer, actions) in AUDITED {
        let (_, body) = functions
            .iter()
            .find(|(name, _)| name == handler)
            .unwrap_or_else(|| panic!("{handler}: no such handler"));
        for action in *actions {
            assert!(
                body.contains(&format!("\"{action}\"")),
                "{handler} does not write {action}"
            );
        }
        match writer {
            Writer::AfterAccepted => {
                let write = body
                    .find("audit_server_write(")
                    .unwrap_or_else(|| panic!("{handler}: no audit_server_write"));
                let send = body.find("execute_agent_command(").expect("the send");
                // the row comes after the send, behind the agent's own `success`, and the send
                // is `?`-propagated (an error, a 502 or a 504, returns before the row)
                let guard = body.find("if result.0.success {").unwrap_or_else(|| {
                    panic!("{handler}: the row is not guarded by the agent's success")
                });
                assert!(send < guard && guard < write, "{handler}: order");
                assert!(
                    body[send..].starts_with("execute_agent_command(")
                        && body[send..guard].contains(".await?;"),
                    "{handler}: the send must return its error before the row"
                );
                assert_eq!(
                    body.matches("audit_server_write(").count(),
                    1,
                    "{handler}: exactly one row per call"
                );
                // the metadata is ids and names, never the reply
                assert!(
                    !body[write..].contains("result.0.output")
                        && !body[write..].contains("result.0.error"),
                    "{handler}: the row carries what the agent said"
                );
            }
            Writer::AuditedSender => assert!(
                body.contains("run_agent_json_command_audited("),
                "{handler}: sends without the audit"
            ),
            Writer::Session => assert!(
                body.contains("RemoteSessionAudit::new(")
                    && body.contains(".open(audited")
                    && body.contains(".close("),
                "{handler}: the open and close rows of a session"
            ),
            Writer::Terminal => assert!(
                body.contains("write_audit_log_on_pool("),
                "{handler}: the terminal rows"
            ),
        }
        // the gate and the sign-in come before anything is sent or written
        let first_write = [
            "audit_server_write(",
            "RemoteSessionAudit::new(",
            "write_audit_log_on_pool(",
            "run_agent_json_command_audited(",
        ]
        .iter()
        .filter_map(|m| body.find(m))
        .min()
        .unwrap();
        let gate = body
            .find("verify_server_")
            .unwrap_or_else(|| panic!("{handler}: no role gate"));
        assert!(gate < first_write, "{handler}: audits before its gate");
    }
}

/// The map of TESTING.md is this table: every action written here is in the document, and the
/// document names the allow-list.
#[test]
fn the_route_to_audit_action_map_of_testing_md_names_every_action_and_the_allow_list() {
    let testing = include_str!("../../../TESTING.md");
    for (handler, _, actions) in AUDITED {
        for action in *actions {
            assert!(
                testing.contains(&format!("`{action}`")),
                "TESTING.md does not name {action} ({handler})"
            );
        }
    }
    for (handler, _) in ALLOWED_WITHOUT_ROW {
        assert!(
            testing.contains(&format!("`{handler}`")),
            "TESTING.md does not name the allow-listed {handler}"
        );
    }
}

/// An action name is written by one handler only, so a row says which route made it.
#[test]
fn an_audit_action_belongs_to_one_handler() {
    let mut seen = std::collections::BTreeSet::new();
    for (handler, _, actions) in AUDITED {
        for action in *actions {
            assert!(
                seen.insert(*action),
                "{action} ({handler}) is written twice"
            );
        }
    }
}

/// A metadata cap helper for service names: the name of an audit row is at most 256 characters.
#[test]
fn the_service_name_of_an_audit_row_is_capped_at_256_characters() {
    use super::audit_service_name;
    assert_eq!(audit_service_name(&"a".repeat(600)).len(), 256);
    assert_eq!(audit_service_name("nginx.service"), "nginx.service");
    assert_eq!(audit_service_name(&"é".repeat(300)).chars().count(), 256);
}
