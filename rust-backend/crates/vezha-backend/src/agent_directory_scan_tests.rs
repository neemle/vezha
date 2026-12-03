//! VEZHA-36 O6: the source scans that keep the handlers off the agent hub (plain tier, no database, no sockets, like the other source scans
//! of the crate).
//!
//! Before O6 four handlers read the hub itself (`state.agent_hub`: `connected_count`, `latest_telemetry`, `increment_viewers`,
//! `decrement_viewers`, `ip_mismatch_ignored_of`) and two upgrade routes asked `remote_session_has_agent`. Now they hold the ports
//! (`Ports::agent_directory`, `Ports::telemetry_viewers`, `AgentGateway::reachable`). The rule, in three places that do not depend on each
//! other: this scan over the source (the main family: `http/`, `mcp/`, `integration/`, `compat.rs`, `main.rs`; the composition, `app_state.rs`
//! and `bootstrap/`, is where the hub is named on purpose), the `#[cfg(test)]` on the hub field of `AppState` (a production build has none:
//! a handler that reads it does not compile), and the arch gate's layer map (`ci/arch/architecture.toml`).

use std::path::Path;

/// The files of the main family, below `src/`, that are NOT the composition of the process: the handlers and everything beside them.
fn handler_files() -> Vec<&'static str> {
    crate::source_corpus::FILES
        .lines()
        .filter(|path| *path != "app_state.rs" && !path.starts_with("bootstrap/"))
        .collect()
}

fn read(path: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(path);
    std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("read {}: {e}", full.display()))
        .replace("\r\n", "\n")
}

/// The production code of a file as a scan reads it: cut at the first test module, line comments dropped.
fn code(text: &str) -> String {
    let end = crate::source_corpus::production_end(text);
    text[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(|line| match line.find("//") {
            // (a trailing comment; a `//` inside a string literal is not met in the files this scans, and if it were the cost is a
            // missed token on that line, which the plants below would show for the planted shapes)
            Some(at) if !line[..at].contains('"') => &line[..at],
            _ => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether `code` names the hub: the type (`AgentHub`, as a word) or the field (`agent_hub`).
fn names_the_hub(code: &str) -> bool {
    let word = |needle: &str| {
        code.match_indices(needle).any(|(at, _)| {
            let before = code[..at].chars().next_back();
            let after = code[at + needle.len()..].chars().next();
            let part_of_a_name =
                |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
            !part_of_a_name(before) && !part_of_a_name(after)
        })
    };
    word("AgentHub") || word("agent_hub")
}

#[test]
fn no_handler_names_the_agent_hub() {
    let files = handler_files();
    let mut naming = Vec::new();
    for path in &files {
        if names_the_hub(&code(&read(path))) {
            naming.push(*path);
        }
    }
    assert!(
        naming.is_empty(),
        "these production files of the handler family name the agent hub; they read the agents through `Ports` (the gateway, \
         `agent_directory`, `telemetry_viewers`), the hub is the composition root's and the gRPC ingress's: {naming:?}"
    );
}

#[test]
fn the_scan_sees_the_handlers_it_guards() {
    let files = handler_files();
    assert!(files.len() >= 30, "the walk found {} files", files.len());
    for must in [
        "http/ws.rs",
        "http/telemetry_live.rs",
        "http/server_ops.rs",
        "http/health_docs.rs",
        "http/platform_admin_lists.rs",
        "http/ws_terminal.rs",
        "http/servers.rs",
        "main.rs",
    ] {
        assert!(files.contains(&must), "{must} is not scanned: {files:?}");
    }
    assert!(
        files.iter().any(|path| path.starts_with("mcp/")),
        "no mcp file is scanned"
    );
    // the composition is where the hub is named on purpose, and is not in the scan
    assert!(!files.contains(&"app_state.rs"));
    assert!(!files.iter().any(|path| path.starts_with("bootstrap/")));
    assert!(
        names_the_hub(&code(&read("app_state.rs")))
            && names_the_hub(&code(&read("bootstrap/config.rs"))),
        "the composition files do name the hub (the scan would have nothing to tell them from)"
    );
}

/// The scan itself, on planted text: each way a handler could name the hub is found, and what is not naming it is left alone.
#[test]
fn the_scan_finds_every_way_to_name_the_hub_and_only_those() {
    for planted in [
        "use crate::grpc_modes::AgentHub;",
        "state.agent_hub.connected_count().await",
        "hub: &grpc_modes::AgentHub,",
        "let hub: Arc<AgentHub> = x;",
        "state . agent_hub",
        "fn f(agent_hub: u8) {}",
        "x(AgentHub)",
    ] {
        assert!(names_the_hub(&code(planted)), "missed: {planted}");
    }
    for control in [
        "// state.agent_hub is not read here",
        "    // AgentHub",
        "let x = 1; // the AgentHub is the composition's",
        "let agent_hubs = 1;",
        "struct MyAgentHub2;",
        "let AgentHubLike = 1;",
        "ports.agent_directory.connected_count().await",
        "let hub_error = 1;",
    ] {
        assert!(!names_the_hub(&code(control)), "false alarm: {control}");
    }
    // code after the first test module is not production code
    assert!(!names_the_hub(&code(
        "fn a() {}\n#[cfg(test)]\nmod tests { fn t(h: AgentHub) {} }\n"
    )));
}

/// The production code of a file with every blank removed: a scan for a call reads the same whatever rustfmt does with the line.
fn flat(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn the_four_call_sites_read_the_agents_through_the_ports() {
    let has = |file: &str, needle: &str| flat(&code(&read(file))).contains(&flat(needle));

    assert!(has(
        "http/health_docs.rs",
        "state.ports.agent_directory.connected_count()"
    ));
    assert!(
        has(
            "http/server_ops.rs",
            "read_telemetry_sample(&*state.ports.agent_directory, &state.ports.cache, server_id)"
        ),
        "get_telemetry_sample reads the agent directory and then the cache"
    );
    for needle in [
        "state.ports.agent_directory.clone()",
        "state.ports.telemetry_viewers.clone()",
        "self.viewers.viewer_joined(self.server_id, feature)",
        "open_telemetry_stream(",
        "viewers.viewer_left(server_id, f)",
        "directory.latest_telemetry(server_id)",
    ] {
        assert!(has("http/telemetry_live.rs", needle), "{needle}");
    }
    assert!(has(
        "http/platform_admin_lists.rs",
        "directory.ip_mismatch_ignored(server_id)"
    ));
    assert!(has(
        "http/platform_admin_lists.rs",
        "&*state.ports.agent_directory,"
    ));

    // the two upgrade routes ask the gateway; the function of before is gone
    let ws = flat(&code(&read("http/ws.rs")));
    assert_eq!(
        ws.matches(&flat("gateway.reachable(server_id).await"))
            .count(),
        2,
        "the VNC and the docker-exec upgrade each ask `AgentGateway::reachable`"
    );
    assert!(
        !ws.contains("remote_session_has_agent"),
        "the function of before is back"
    );
    assert!(
        !ws.contains("has_bus"),
        "the second term of the old check is back in a handler"
    );
}

#[test]
fn a_production_build_has_no_hub_in_the_state() {
    let state = read("app_state.rs");
    let at = state
        .find("pub(crate) agent_hub: Arc<grpc_modes::AgentHub>,\n    pub(crate) geoip_reader")
        .expect("the hub field of AppState");
    let before = &state[..at];
    assert!(
        before.trim_end().ends_with("#[cfg(test)]"),
        "the hub field of AppState is not `#[cfg(test)]`: a handler could read it in a production build"
    );
    // and the one place that builds the state hands it over only in a test build
    let config = read("bootstrap/config.rs");
    assert!(
        config.contains("        #[cfg(test)]\n        agent_hub,\n        geoip_reader,"),
        "the composition gives the state a hub in a production build"
    );
}

#[test]
fn the_composition_builds_one_directory_for_both_ports_over_the_hub_of_the_gateway() {
    let state = code(&read("app_state.rs"));
    assert_eq!(
        state
            .matches("grpc_modes::LocalAgentDirectory::new(agent_hub.clone())")
            .count(),
        1,
        "one local directory, over the hub of the process"
    );
    assert!(state.contains("agent_directory: directory.clone(),"));
    assert!(state.contains("telemetry_viewers: directory,"));
    // (the directory is built BEFORE the gateway takes the hub by value)
    let directory_at = state.find("LocalAgentDirectory::new").unwrap();
    let gateway_at = state
        .find("let agents = agent_gateway(agent_hub, &bus);")
        .unwrap();
    assert!(directory_at < gateway_at);
}
