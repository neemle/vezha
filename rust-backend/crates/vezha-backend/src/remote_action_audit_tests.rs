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
pub(crate) enum Writer {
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
pub(crate) const AUDITED: &[(&str, Writer, &[&str])] = &[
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
pub(crate) const ALLOWED_WITHOUT_ROW: &[(&str, &str)] = &[
    // reads: they change nothing on the host
    ("forensic_status", "read: report progress"),
    ("forensic_fetch", "read: a chunk of the finished report"),
    ("integrity_watch_list", "read: the watches"),
    ("integrity_watch_get", "read: one watch"),
    ("integrity_snapshot_list", "read: snapshot metadata"),
    ("integrity_diff_status", "read: diff progress"),
    ("integrity_diff_fetch", "read: a chunk of the diff"),
    (
        "probe_server_mcp",
        "read (VEZHA-25 A4): the agent's own statement of its MCP limits (counts, never a path), nothing is changed on the host",
    ),
    (
        "upgrade_agent",
        "fire-and-forget (202): the route sends with fire_command and does not wait for the \
         agent's CommandResult, so there is no accepted signal at request time; the agent \
         replaces itself and reconnects (owner note of VEZHA-142: audit the dispatch \
         separately if the owner wants the attempt recorded)",
    ),
];

/// Functions of `main.rs` that are the senders and the audit machinery themselves, by EXACT name
/// (VEZHA-142 QA: a name PREFIX such as `run_terminal_` exempted every future function that merely
/// began with it, so a new handler called `run_terminal_restart` was never looked at).
const INFRASTRUCTURE: &[&str] = &[
    "execute_agent_command",
    "execute_command_via_nats",
    "run_agent_json_command",
    "run_agent_json_command_audited",
    // VEZHA-36 O5c: the six `run_*_local` / `run_*_nats` / `run_tunnel_via_nats` functions are ONE loop over the gateway's tunnel
    "run_browser_session",
    "run_terminal_session_with_audit",
    "run_tunnel_session",
    "run_docker_exec_session",
    "audit_server_write",
    // (VEZHA-36 O6: `remote_session_has_agent` is gone, its question is `AgentGateway::reachable`, asked inline by the two upgrade routes)
    // VEZHA-25 A5: the sender of the MCP file tools. Not a handler: it is reached only through
    // `mcp::tools::performed`, which writes the ONE `McpCall` row (fail closed) BEFORE it sends and finishes it
    // after, under `mcp::authz::authorize` (the token's grant, the minting user's role, the mode, the licence)
    "ask_mcp_agent",
];

fn is_infrastructure(name: &str) -> bool {
    INFRASTRUCTURE.contains(&name)
}

/// The code of `main.rs` without the comments (a comment may name a sender or an action).
fn code_without_comments() -> String {
    let full = crate::source_corpus::MAIN.replace("\r\n", "\n");
    let source = &full[..full
        .rfind("\n#[cfg(test)]\nmod tests {")
        .expect("the tests module of main.rs")];
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The name of a function whose header starts this line (column zero, `pub`, `pub(crate)` and
/// `async` allowed: VEZHA-142 QA, a `pub(crate) async fn` handler was invisible to the sweep).
fn fn_name(line: &str) -> Option<String> {
    let mut rest = line;
    for visibility in ["pub(crate) ", "pub(super) ", "pub "] {
        if let Some(after) = rest.strip_prefix(visibility) {
            rest = after;
            break;
        }
    }
    let rest = rest.strip_prefix("async ").unwrap_or(rest);
    let rest = rest.strip_prefix("fn ")?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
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
            if let Some(name) = fn_name(line) {
                at = Some((offset, name));
                break;
            }
            offset += line.len();
        }
        let Some((at, name)) = at else {
            continue;
        };
        found.push((name, &item[at..]));
    }
    found
}

/// What puts something on a host through an agent: a command (over the local stream, the NATS
/// relay or a tunnel), a fire-and-forget command or a session.
const REACHES_AN_AGENT: [&str; 11] = [
    "execute_agent_command(",
    "execute_command_via_nats(",
    "run_agent_json_command(",
    "run_agent_json_command_audited(",
    ".fire_command(",
    ".fire_command_on_tunnel(",
    ".send_command(",
    "run_tunnel_session(",
    "run_docker_exec_session(",
    "run_terminal_session_with_audit(",
    "run_browser_session(",
];

/// VEZHA-36 O5c QA, F-5: a handler that opens a tunnel on the gateway ITSELF reaches an agent too (the one that does is `run_browser_session`, an
/// infrastructure function). Read by the sweep of the handlers of `main.rs` only: the gateway's adapters (`agent_relay`, `grpc_modes`) and their
/// tests name `.open_tunnel(` by design, so the scan of the other production modules does not read it.
const OPENS_A_TUNNEL: [&str; 1] = [".open_tunnel("];

/// The `impl` blocks that send an agent a command in a column-zero-invisible place. VEZHA-36 O5c: none any more. The drop guard that told the
/// agent to stop a session (`AgentStopOnDrop`) is the sending half of the gateway's tunnel now (`grpc_modes::local_tunnel`,
/// `agent_relay::tunnel`: production modules outside the sweep, which the next test keeps from naming the hub's agent calls).
const BLOCKS_THAT_STOP_A_SESSION: &[&str] = &[];

/// The handlers of `source` that reach an agent (the infrastructure functions are not handlers).
fn reaching_handlers(source: &str) -> Vec<String> {
    functions(source)
        .into_iter()
        .filter(|(name, body)| {
            !is_infrastructure(name)
                && REACHES_AN_AGENT
                    .iter()
                    .chain(OPENS_A_TUNNEL.iter())
                    .any(|marker| body.contains(marker))
        })
        .map(|(name, _)| name)
        .collect()
}

/// Everything wrong with the sweep of `source`: a reaching handler on neither table (or on both),
/// and a way to reach an agent from where the sweep does not look (inside an `impl` or a `mod`).
fn sweep_findings(source: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for name in reaching_handlers(source) {
        let audited = AUDITED.iter().any(|(handler, _, _)| *handler == name);
        let allowed = ALLOWED_WITHOUT_ROW
            .iter()
            .any(|(handler, _)| *handler == name);
        if audited == allowed {
            findings.push(format!(
                "{name} reaches an agent and is {}: a remote action writes an audit row (add it to AUDITED and \
                 write it through audit_server_write) or is a read or has a reason on ALLOWED_WITHOUT_ROW",
                if audited {
                    "on both tables"
                } else {
                    "on neither table"
                }
            ));
        }
    }
    // a marker inside an `impl` or a `mod` block is in no column-zero function: the sweep above
    // cannot see it, so it is a finding of its own
    let mut block: Option<&str> = None;
    for line in source.lines() {
        if line.starts_with("impl") || line.starts_with("mod ") || line.starts_with("pub mod ") {
            block = Some(line);
        } else if fn_name(line).is_some() {
            block = None;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if let (true, Some(header)) = (indented, block)
            && !BLOCKS_THAT_STOP_A_SESSION.contains(&header)
            && REACHES_AN_AGENT
                .iter()
                .chain(OPENS_A_TUNNEL.iter())
                .any(|marker| line.contains(marker))
        {
            findings.push(format!(
                "a way to reach an agent inside `{header}` (the sweep reads column-zero functions only): {}",
                line.trim()
            ));
        }
    }
    findings
}

#[test]
fn every_remote_action_handler_writes_an_audit_row_or_is_on_the_allow_list() {
    let source = code_without_comments();
    let findings = sweep_findings(&source);
    assert!(findings.is_empty(), "{}", findings.join("\n"));
    let reaching = reaching_handlers(&source);
    let reaching: Vec<&str> = reaching.iter().map(String::as_str).collect();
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

/// A planted handler as a column-zero function of a planted source.
fn planted(header: &str, body: &str) -> String {
    format!("{header}(State(state): State<Arc<AppState>>) -> Result<(), ApiError> {{\n{body}\n}}\n")
}

/// The sweep is a source reader, so it is proven on planted source text, not on the one it ships
/// with: each of these is a new remote action that forgot its audit row and used to slip through
/// (VEZHA-142 QA), each must be a finding, and the controls must not be.
#[test]
fn the_sweep_finds_a_new_handler_however_it_reaches_the_agent() {
    let hub = "    let r = state.agent_hub.send_command(server_id, 5, params).await;\n    drop(r);";
    let tunnel = "    let r = hub.fire_command_on_tunnel(&guard, 8, params).await;\n    drop(r);";
    let relay =
        "    let r = execute_command_via_nats(nats, server_id, 5, params).await;\n    drop(r);";
    let sender =
        "    let r = execute_agent_command(&state, server_id, 5, params).await?;\n    drop(r);";
    let plants = [
        // straight to the hub, past every sender the sweep used to know
        planted("async fn reboot_server", hub),
        planted("async fn kill_process", tunnel),
        planted("async fn restart_via_relay", relay),
        // a visibility the sweep did not parse
        planted("pub(crate) async fn wipe_disk", sender),
        planted("pub async fn wipe_disk_too", sender),
        // a name that began like a sender: the old prefix exemption skipped it
        planted("async fn run_terminal_restart", sender),
        planted("async fn execute_agent_command_batch", sender),
        planted("async fn run_agent_json_command_unaudited", sender),
        // VEZHA-36 O5c QA, F-5: a tunnel opened on the gateway by the handler itself (the browser sessions open theirs in `run_browser_session`)
        planted(
            "async fn open_a_shell_for_a_script",
            "    let t = state.ports.agents.open_tunnel(server_id, session, kind, start).await;\n    drop(t);",
        ),
    ];
    for plant in &plants {
        assert!(
            !sweep_findings(plant).is_empty(),
            "the sweep missed a new handler:\n{plant}"
        );
    }
    // a plant in a place the column-zero reader cannot see is a finding of its own
    let hidden = format!("impl Remote {{\n    async fn reboot(&self) {{\n{hub}\n    }}\n}}\n");
    assert!(
        sweep_findings(&hidden)
            .iter()
            .any(|finding| finding.contains("inside `impl Remote")),
        "{hidden}"
    );
    // controls: an audited handler and an allow-listed read are not findings, nor is a function
    // that reaches no agent
    assert!(sweep_findings(&planted("async fn control_service", sender)).is_empty());
    assert!(sweep_findings(&planted("async fn integrity_watch_list", sender)).is_empty());
    let none = planted(
        "async fn list_servers",
        "    let _ = state.business_db.get().await;",
    );
    assert!(sweep_findings(&none).is_empty());
}

/// The sweep reads `main.rs` only. A handler in another PRODUCTION module would never be seen, so
/// the only production modules allowed to touch the agent hub are `main.rs` and the hub itself
/// (`grpc_modes`); the modules `main.rs` declares under `#[cfg(test)]` are test support.
#[test]
fn only_main_rs_and_the_hub_module_touch_the_agent_hub() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let main = std::fs::read_to_string(src.join("main.rs")).expect("main.rs");
    let main = main.replace("\r\n", "\n");
    let mut test_modules = std::collections::BTreeSet::new();
    let lines: Vec<&str> = main.lines().collect();
    for pair in lines.windows(2) {
        if pair[0] == "#[cfg(test)]"
            && let Some(name) = pair[1]
                .strip_prefix("mod ")
                .and_then(|module| module.strip_suffix(';'))
        {
            test_modules.insert(name.to_string());
        }
    }
    assert!(
        test_modules.contains("remote_action_audit_tests"),
        "the reader of main.rs found no test modules"
    );
    let mut offenders = Vec::new();
    let mut scanned = 0;
    let mut stack = vec![src.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read src") {
            let path = entry.expect("entry").path();
            let relative = path.strip_prefix(&src).expect("inside src");
            // the module this file belongs to: `x.rs` or anything under `x/`
            let module = relative
                .components()
                .next()
                .expect("a component")
                .as_os_str()
                .to_string_lossy()
                .trim_end_matches(".rs")
                .to_string();
            // VEZHA-37: the modules the main.rs split moves code into are part of the source corpus
            // (`crate::source_corpus::MAIN`, main.rs last) that the sweep reads: they are swept with main.rs
            if module == "main"
                || [
                    "app_state",
                    "bootstrap",
                    "compat",
                    "http",
                    "integration",
                    "mcp",
                ]
                .contains(&module.as_str())
                || module == "grpc_modes"
                || test_modules.contains(&module)
                || module.ends_with("_tests")
            {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                scanned += 1;
                let text = std::fs::read_to_string(&path).expect("read module");
                if text.contains("agent_hub")
                    || REACHES_AN_AGENT.iter().any(|marker| text.contains(marker))
                {
                    offenders.push(relative.display().to_string());
                }
            }
        }
    }
    assert!(scanned > 10, "the scan found {scanned} production files");
    assert!(
        offenders.is_empty(),
        "production modules that reach the agent hub outside the sweep of main.rs: {offenders:?}"
    );
}
