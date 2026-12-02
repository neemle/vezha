//! VEZHA-37 G1c QA: the glob re-export of the root.
//!
//! G1c moved the enrolment and identity cluster into `grpc_modes/enrolment.rs` and gave the root ONE line,
//! `pub(crate) use enrolment::*;`. A glob import has the lowest precedence in name resolution: an item or a named
//! import of the same name in the root (or in a child that reads the root by `use super::*`) wins WITHOUT a word from
//! the compiler (a second glob with the same name is an error only where the name is used). Before the move a second
//! definition of one of the cluster's names in the root was a compile error (E0428); now it is not, and the root's own
//! item would silently replace the cluster's function for every caller in the tree. Nothing in the tree defines or
//! imports such a name today (checked by script on the G1c tip and by `cargo check` probes); this guard keeps it so,
//! for every production child that the root re-exports by a glob (the next cuts will add more).
//!
//! VEZHA-37 F1a: the root's `pub(crate)` globs became explicit lists (`pub(crate) use child::{A, B};`) next to plain
//! `use child::*;` lines for the root's own children. A local item or a named import of a LISTED name in a file that reads
//! the root by `use super::*;` shadows the import just as silently, so the guard covers the children the root takes names
//! from by a glob (every name of the child) AND those it takes by an explicit list with a visibility word (the listed
//! names): `root_takes`. The comments of the per-child checks below keep the names of the cuts that added them (the
//! "glob of the root" they speak of is a plain `use child::*;` or an explicit list since F1a).

use super::*;

/// The names the top-level items of `source` define: `fn`, `struct`, `enum`, `const`, `static`, `type`, `trait`,
/// `union` and `mod` items, read from the head line of each item (visibility, `async`, `unsafe`, `mut` skipped). An
/// item with no name of its own (an `impl`, a `use`, a macro call) defines none this reader can see.
fn defined_names(source: &str) -> Vec<String> {
    let mut names = Vec::new();
    for item in top_level_items(source) {
        let mut rest = item.head.trim();
        if let Some(after) = rest.strip_prefix("pub") {
            let after = after.trim_start();
            rest = match after.strip_prefix('(') {
                Some(inner) => inner
                    .split_once(')')
                    .map_or(after, |(_, tail)| tail.trim_start()),
                None => after,
            };
        }
        // the qualifiers of a function, in any order and number (VEZHA-37 G1d QA, F-G1: `extern "C" fn name` and
        // `const unsafe fn name` were read as no name / the name `unsafe`, so a same-named function of that form shadowed
        // a glob without a word from this guard). A literal is blanked by now, so an ABI reads `extern " " fn`.
        loop {
            if let Some(tail) = ["async ", "unsafe ", "default ", "safe "]
                .iter()
                .find_map(|word| rest.strip_prefix(word))
            {
                rest = tail.trim_start();
                continue;
            }
            if let Some(tail) = rest.strip_prefix("extern ") {
                let tail = tail.trim_start();
                rest = match tail.strip_prefix('"') {
                    Some(inner) => inner
                        .split_once('"')
                        .map_or(tail, |(_, after)| after.trim_start()),
                    None => tail,
                };
                continue;
            }
            // `const` qualifies a function when `fn` or another qualifier follows; `const NAME: T` is a constant
            if let Some(tail) = rest.strip_prefix("const ") {
                let tail = tail.trim_start();
                if ["fn ", "unsafe ", "async ", "extern "]
                    .iter()
                    .any(|word| tail.starts_with(word))
                {
                    rest = tail;
                    continue;
                }
            }
            break;
        }
        if let Some(tail) = rest.strip_prefix("const ") {
            rest = tail;
        } else if let Some(tail) = rest.strip_prefix("static mut ") {
            rest = tail;
        } else if let Some(tail) = [
            "static ", "fn ", "struct ", "enum ", "type ", "trait ", "union ", "mod ",
        ]
        .iter()
        .find_map(|word| rest.strip_prefix(word))
        {
            rest = tail;
        } else {
            continue;
        }
        let name: String = rest
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() && name != "_" {
            names.push(name);
        }
    }
    names
}

/// The bodies of the `use` statements that start a line of a blanked text (any visibility), up to the `;`.
fn use_statements(blanked: &str) -> Vec<String> {
    use_statements_with_visibility(blanked)
        .into_iter()
        .map(|(_, body)| body)
        .collect()
}

/// [`use_statements`] with a flag: `true` when the statement has a visibility word (`pub`, `pub(crate)`, `pub(super)`,
/// `pub(in ..)`), `false` for a plain `use`.
fn use_statements_with_visibility(blanked: &str) -> Vec<(bool, String)> {
    let mut found = Vec::new();
    let mut rest = blanked;
    while let Some(at) = rest.find("use ") {
        let line_start = rest[..at].rfind('\n').map_or(0, |n| n + 1);
        let mut before = rest[line_start..at].trim();
        // VEZHA-37 G1h QA (F-G1H-1): attributes on the same line (`#[cfg(test)] use other::Name;`) are not text before
        // the statement: the named import of a glob name written that way was no statement for this reader
        while before.starts_with("#[") {
            match before.find(']') {
                Some(end) => before = before[end + 1..].trim_start(),
                None => break,
            }
        }
        let is_statement = before.is_empty()
            || before == "pub"
            || (before.starts_with("pub(") && before.ends_with(')'));
        let tail = &rest[at + 4..];
        let end = tail.find(';').unwrap_or(tail.len());
        if is_statement {
            found.push((!before.is_empty(), tail[..end].trim().to_string()));
        }
        rest = &tail[end..];
    }
    found
}

/// The words of a `use` body: identifiers and the four punctuation marks that matter (`{`, `}`, `,`, `*`).
fn use_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_alphanumeric() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            out.push(chars[start..i].iter().collect());
        } else {
            if matches!(c, '{' | '}' | ',' | '*') {
                out.push(c.to_string());
            }
            i += 1;
        }
    }
    out
}

/// One use tree starting at `at`: pushes the names it brings in (`parent` is the segment before a `{`, for `self`).
fn use_tree(tokens: &[String], at: &mut usize, parent: &str, out: &mut Vec<String>) {
    let mut last = String::new();
    while let Some(token) = tokens.get(*at).map(String::as_str) {
        match token {
            "}" | "," => break,
            "*" => {
                out.push("*".to_string());
                *at += 1;
                return;
            }
            "{" => {
                *at += 1;
                loop {
                    use_tree(tokens, at, &last, out);
                    if tokens.get(*at).map(String::as_str) == Some(",") {
                        *at += 1;
                        continue;
                    }
                    break;
                }
                if tokens.get(*at).map(String::as_str) == Some("}") {
                    *at += 1;
                }
                return;
            }
            "as" => {
                *at += 1;
                if let Some(alias) = tokens.get(*at) {
                    if alias != "_" {
                        out.push(alias.clone());
                    }
                    *at += 1;
                }
                return;
            }
            word => {
                last = if word == "self" { parent } else { word }.to_string();
                *at += 1;
                // a path goes on into `{` or `*` (the `::` was dropped by the tokenizer); `as` renames this leaf; a
                // segment followed by a segment is the middle of a path
                let next = tokens.get(*at).map(String::as_str);
                let is_leaf = matches!(next, None | Some("}") | Some(",") | Some("as"));
                if is_leaf && next != Some("as") {
                    out.push(last.clone());
                    return;
                }
            }
        }
    }
}

/// The names a `use` statement body brings in: the last segment of each path, the alias of an `as` (and not the
/// aliased name), `*` for a glob; `self` stands for its parent; `_` is dropped. `a::{b, c::d as e, f::*}` gives `b`,
/// `e`, `*`.
fn use_leaves(body: &str) -> Vec<String> {
    let tokens = use_tokens(body);
    let mut out = Vec::new();
    let mut at = 0;
    use_tree(&tokens, &mut at, "", &mut out);
    out
}

/// What the root takes from one production child (VEZHA-37 F1a).
struct RootTake {
    /// The child, as a path of the corpus.
    path: String,
    /// A glob (`use child::*;`, every name of the child) is among the statements.
    glob: bool,
    /// The names of the explicit lists that carry a visibility word (`pub(crate) use child::{A, B};`).
    listed: Vec<String>,
}

impl RootTake {
    /// Every name of the child when it is globbed, else the listed ones: the names a local item or a named import in
    /// another file would shadow silently.
    fn guarded(&self, defined: &[String]) -> Vec<String> {
        defined
            .iter()
            .filter(|name| self.glob || self.listed.contains(name))
            .cloned()
            .collect()
    }
}

/// What the root takes from each production child: by a glob (`use child::*;`, every name of the child) and by the
/// explicit lists of the re-exports that carry a visibility word (`pub(crate) use child::{A, B};`, the form of VEZHA-37
/// F1a: those names reach the children of the root, which read it by `use super::*;`, exactly as a glob's names do, and
/// a local item of the same name in one of them shadows the import silently too). A plain named import (`use
/// policy::run_policy_loop;`) is not read: it is a name the root itself uses, never one of its surface. In the order of
/// the root's statements.
fn root_takes(files: &[(&str, &str)]) -> Vec<RootTake> {
    let (_, root_text) = files[0];
    let blanked_root = blank_comments_and_literals(root_text);
    let mut takes: Vec<RootTake> = Vec::new();
    for (has_visibility, statement) in use_statements_with_visibility(&blanked_root) {
        let glob = statement.strip_suffix("::*").map(str::trim);
        if glob.is_none() && !has_visibility {
            continue;
        }
        // the module may be named by its path from the root (VEZHA-37 G1e QA: `use self::kid::*;` and `use
        // crate::grpc_modes::kid::*;` are the same glob as `use kid::*;`; they were skipped, so a child written
        // that way fell out of the check with no word, the explicit assertions for the first four children
        // being the only thing that would have noticed)
        let path_text = glob.unwrap_or(statement.as_str());
        let path_text = path_text
            .strip_prefix("self::")
            .or_else(|| path_text.strip_prefix("crate::grpc_modes::"))
            .unwrap_or(path_text);
        let child = if glob.is_some() {
            path_text.trim()
        } else {
            path_text.split("::").next().unwrap_or("").trim()
        };
        let path = format!("grpc_modes/{child}.rs");
        if !(child.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && files.iter().any(|(candidate, _)| *candidate == path))
        {
            continue;
        }
        let listed = if glob.is_some() {
            Vec::new()
        } else {
            use_leaves(path_text)
        };
        match takes.iter_mut().find(|take| take.path == path) {
            None => takes.push(RootTake {
                path,
                glob: glob.is_some(),
                listed,
            }),
            Some(take) => {
                take.glob |= glob.is_some();
                take.listed.extend(listed);
            }
        }
    }
    takes
}

/// The production children the root re-exports by a glob (`pub(crate) use child::*;`) or by an explicit list with a
/// visibility word (`pub(crate) use child::{A, B};`), as paths of the corpus, in the order of the root's statements.
/// `Err` when there is none (so a check would pass for want of anything).
fn glob_exported_children(files: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let children: Vec<String> = root_takes(files)
        .into_iter()
        .map(|take| take.path)
        .collect();
    if children.is_empty() {
        return Err(format!(
            "{} re-exports no production child by a glob or a list",
            files[0].0
        ));
    }
    Ok(children)
}

/// The names of the children the root re-exports by a glob (all of them) or by an explicit list (the listed ones) that
/// are found elsewhere in the production tree: an item of that name in ANOTHER file (a local item shadows a glob
/// silently, in that file, and an item of the same name in a SIBLING glob child is another file too) or a `use` of that
/// name (`use x::name;`, an alias: a named import shadows a glob silently, in the importing file). Returns `file: name
/// (how)`; `Err` when the root re-exports no production child (so the check would pass for want of anything).
fn glob_names_met_elsewhere(files: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let children = glob_exported_children(files)?;
    let takes = root_takes(files);
    let mut found = Vec::new();
    for child in &children {
        let child_text = files
            .iter()
            .find(|(path, _)| path == child)
            .expect("listed")
            .1;
        let take = takes
            .iter()
            .find(|take| take.path == *child)
            .expect("listed");
        let names = take.guarded(&defined_names(child_text));
        for (path, text) in files {
            if path == child {
                continue;
            }
            let own = defined_names(text);
            // VEZHA-37 G1h: a direct child of the root that says `use super::NAME;` imports what the ROOT calls NAME:
            // the glob's item itself (the old `use super::CommandWaiter;` of `command_waiter_guard.rs` reads the alias
            // type that moved to `hub_types.rs` that way), never another item; an item of that name in the root, which
            // would make it another one, is the root's own check in this loop. Only that exact one-name form is
            // exempt (`use super::{NAME, ..}`, `use other::NAME;` and an alias are still reported), and not in the root.
            let direct_child = path.matches('/').count() == 1;
            let mut imported: Vec<String> = Vec::new();
            for statement in use_statements(&blank_comments_and_literals(text)) {
                let through_the_root = statement.strip_prefix("super::").is_some_and(|name| {
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                });
                if direct_child && through_the_root {
                    continue;
                }
                imported.extend(use_leaves(&statement));
            }
            // VEZHA-37 F1a: the root's own explicit list IS the import of the child's name (`pub(crate) use child::{A};`),
            // not a second one (a second import of the same name in the root is the compiler's E0252, an item of that
            // name its E0255: both loud)
            if *path == files[0].0 {
                imported.retain(|name| !take.listed.contains(name));
            }
            for name in &names {
                if own.contains(name) {
                    found.push(format!("{path}: {name} (an item, as one of {child})"));
                }
                if imported.contains(name) {
                    found.push(format!(
                        "{path}: {name} (a named import, as one of {child})"
                    ));
                }
            }
        }
    }
    Ok(found)
}

/// No name the root takes from a child by a glob is defined or imported by name anywhere else in the production tree.
#[test]
fn qa_no_name_the_root_takes_from_a_child_by_a_glob_is_defined_or_imported_elsewhere_in_the_tree() {
    let files = grpc_modes_production_files();
    assert!(files.len() >= 6, "the check saw {} files", files.len());
    let found = glob_names_met_elsewhere(&files).expect("the root has a glob re-export");
    assert_eq!(
        found,
        Vec::<String>::new(),
        "a name of a glob-exported child is defined or imported elsewhere: it shadows the glob silently"
    );
    // the check is not passing for want of anything to see: the child has dozens of names
    let child = files
        .iter()
        .find(|(path, _)| *path == "grpc_modes/enrolment.rs")
        .expect("the enrolment child");
    let names = defined_names(child.1);
    for name in [
        "owner_gate",
        "JoinRedeem",
        "identity_refusal",
        "IDENTITY_REFUSAL_TEXT",
    ] {
        assert!(
            names.iter().any(|n| n == name),
            "{name} is not read as defined"
        );
    }
    assert!(names.len() >= 45, "only {} names read", names.len());
    // VEZHA-37 G1d: the NATS and Redis dispatch child is one of the glob-exported children the check covers (found
    // from the root's text, so a later cut that adds a glob line is covered with no edit), and its fourteen names
    // are read, among them the ones a root-level `fn` of the same name would silently replace
    let children = glob_exported_children(&files).expect("the root has glob re-exports");
    for child in ["grpc_modes/enrolment.rs", "grpc_modes/nats_dispatch.rs"] {
        assert!(
            children.iter().any(|found| found == child),
            "{child} is not a glob-exported child the check covers: {children:?}"
        );
    }
    let dispatch = files
        .iter()
        .find(|(path, _)| *path == "grpc_modes/nats_dispatch.rs")
        .expect("the NATS dispatch child");
    let names = defined_names(dispatch.1);
    for name in [
        "publish_telemetry_to_redis",
        "publish_telemetry_to_nats",
        "run_nats_command_listener",
        "handle_nats_command",
        "command_reply_json",
        "handle_nats_tunnel",
        "dispatch_tunnel_action",
        "dispatch_tunnel_command",
    ] {
        assert!(
            names.iter().any(|n| n == name),
            "{name} is not read as defined"
        );
    }
    assert!(
        names.len() >= 14,
        "only {} names read: {names:?}",
        names.len()
    );
    // VEZHA-37 G1e (cut b): the utility child is reached by a PLAIN `use util::*;` (every name `pub(super)`: a
    // `pub(crate) use` of it would re-export nothing and warn), and the check reads that form as a glob too; its twelve
    // names are read, among them the ones a root-level `fn` of the same name would silently replace
    assert!(
        children.iter().any(|found| found == "grpc_modes/util.rs"),
        "grpc_modes/util.rs is not a glob-exported child the check covers: {children:?}"
    );
    let util = files
        .iter()
        .find(|(path, _)| *path == "grpc_modes/util.rs")
        .expect("the utility child");
    let names = defined_names(util.1);
    for name in [
        "parse_uuid",
        "to_prost_timestamp",
        "non_empty_or",
        "parse_env_i32",
        "db_status",
        "LostConnection",
        "is_lost_connection",
        "is_connection_loss_sqlstate",
        "caused_by_reset_connection",
        "is_transient_closed",
        "retry_once_if_closed",
        "is_undefined_column",
    ] {
        assert!(
            names.iter().any(|n| n == name),
            "{name} is not read as defined"
        );
    }
    assert!(
        names.len() >= 12,
        "only {} names read: {names:?}",
        names.len()
    );
    // VEZHA-37 G1e (cut a): the agent stream child is reached by `pub(crate) use agent_stream::*;` (one name, the
    // `pub(crate)` `republish_input_modes`, keeps its crate path), a fourth glob of the root: found from the root's
    // text like the others, its seventeen names read (eleven `pub(super)`, one `pub(crate)`, the static, the const and
    // the three private helpers), among them the ones a root-level `fn` of the same name would silently replace
    assert!(
        children
            .iter()
            .any(|found| found == "grpc_modes/agent_stream.rs"),
        "grpc_modes/agent_stream.rs is not a glob-exported child the check covers: {children:?}"
    );
    assert!(
        children.len() >= 4,
        "the root has {} glob-exported children: {children:?}",
        children.len()
    );
    let stream = files
        .iter()
        .find(|(path, _)| *path == "grpc_modes/agent_stream.rs")
        .expect("the agent stream child");
    let names = defined_names(stream.1);
    for name in [
        "TUNNEL_FRAME_REFUSED_WARN",
        "TUNNEL_FRAME_REFUSED_WARN_WINDOW",
        "check_tunnel_frame_size",
        "extract_hello",
        "read_first_message",
        "effective_ip_for_record",
        "resolve_admission",
        "send_welcome",
        "wrap_stream",
        "close_rejected_stream",
        "run_agent_loop",
        "screen_telemetry",
        "handle_agent_message",
        "relay_agent_tunnel_frame",
        "note_terminal_input_mode",
        "republish_input_modes",
        "run_mode_republisher",
    ] {
        assert!(
            names.iter().any(|n| n == name),
            "{name} is not read as defined"
        );
    }
    assert!(
        names.len() >= 17,
        "only {} names read: {names:?}",
        names.len()
    );
    // VEZHA-37 G1f (cut c): the services child is reached by `pub(crate) use services::*;` (the two server runners and
    // the five size constants keep their crate paths), a fifth glob of the root: found from the root's text like the
    // others, its fourteen names read (the six size constants, the two runners, the status scrub and its wrapper, the
    // two services, the stream response type and the unreadable-request text), among them the ones a root-level item of
    // the same name would silently replace
    assert!(
        children
            .iter()
            .any(|found| found == "grpc_modes/services.rs"),
        "grpc_modes/services.rs is not a glob-exported child the check covers: {children:?}"
    );
    assert!(
        children.len() >= 5,
        "the root has {} glob-exported children: {children:?}",
        children.len()
    );
    let services = files
        .iter()
        .find(|(path, _)| *path == "grpc_modes/services.rs")
        .expect("the services child");
    let names = defined_names(services.1);
    for name in [
        "AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE",
        "AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE",
        "TUNNEL_FRAME_MAX_BYTES",
        "TUNNEL_FRAME_ENVELOPE_BYTES",
        "ENROLLMENT_MAX_DECODING_MESSAGE_SIZE",
        "ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE",
        "run_enrollment_server",
        "UNREADABLE_REQUEST_TEXT",
        "scrub_decode_status",
        "ScrubDecodeStatus",
        "run_ingress_server",
        "EnrollmentGrpcService",
        "AgentControlGrpcService",
        "AgentStreamResponse",
    ] {
        assert!(
            names.iter().any(|n| n == name),
            "{name} is not read as defined"
        );
    }
    assert!(
        names.len() >= 14,
        "only {} names read: {names:?}",
        names.len()
    );
    // VEZHA-37 G1h (step d1 of the AgentHub cut): three more globs of the root, `pub(crate) use hub_types::*;`, a plain
    // `use eviction::*;` and `pub(crate) use tunnel_guard::*;`: found from the root's text like the others, their names
    // read (49, 5 and 3: every type, constant and function of the files, the `impl` blocks have none), among them the
    // ones a root-level item of the same name would silently replace
    for (child, expected) in [
        (
            "grpc_modes/hub_types.rs",
            vec![
                "AgentTx",
                "ViewerCounts",
                "StreamGeneration",
                "StreamRegistration",
                "EVICTION_FLAP_MAX",
                "AGENT_STUCK_ERROR",
                "HubErrorKind",
                "CommandWaiter",
                "TunnelEntry",
                "TunnelKind",
                "LiveSessionCounts",
                "RemoteSession",
                "RemoteSessionGuard",
                "NatsSession",
                "NatsSessionRecord",
                "TunnelFrameRoute",
                "RefusalLogGate",
                "TunnelRelayCounters",
                "PublishPause",
                "PublishGate",
                "TunnelRelayStats",
                "tunnel_out_requires_owner_from_env",
                "StallSignal",
                "ClosedTunnel",
                "SweptTunnels",
                "TunnelOutVerdict",
                "ClosedBatchInFlight",
                // VEZHA-37 G1j (step d1-rest): the four items that waited for the O1b merge
                "Registration",
                "tunnel_out_requires_owner_from",
                "log_session_id",
                "publish_closed_batch",
            ],
        ),
        // VEZHA-37 G1j (step d1-rest): the fourth glob of the hub's types, `pub(crate) use cleanup::*;`
        (
            "grpc_modes/cleanup.rs",
            vec!["StreamCleanup", "CleanupParts"],
        ),
        (
            "grpc_modes/eviction.rs",
            vec![
                "EvictionLog",
                "RefusedStream",
                "FlapVerdict",
                "session_evicted_message",
                "stop_message",
            ],
        ),
        (
            "grpc_modes/tunnel_guard.rs",
            vec!["TunnelHandle", "TunnelGuard", "remove_own_entry"],
        ),
        // VEZHA-37 G1k (step d8): the sixth glob of the hub's types, `pub(crate) use agent_hub::*;`: the struct of the hub, the
        // test-only step enum and gate, and the on-demand settings (a root item of one of these names would replace it)
        (
            "grpc_modes/agent_hub.rs",
            vec!["AgentHub", "TunnelStep", "TunnelGate", "RemoteOnDemand"],
        ),
        // VEZHA-37 G1k (step d8): the seventh glob, `pub(crate) use runtime_state::*;`: the runtime state, the bounded
        // database helper and the bootstrap-token block (11 names: the struct, the two `ENROLMENT_DB_CALL_TIMEOUT` (one
        // name twice, cfg-split), `within_db_bound_on`, `BootstrapSession`, the TTL constant, the three token functions,
        // `TakenToken`, `TokenFate`)
        (
            "grpc_modes/runtime_state.rs",
            vec![
                "GrpcRuntimeState",
                "ENROLMENT_DB_CALL_TIMEOUT",
                "within_db_bound_on",
                "BootstrapSession",
                "BOOTSTRAP_TOKEN_TTL_MINUTES",
                "unissued_bootstrap_token",
                "bootstrap_token_hash",
                "bootstrap_token_server",
                "TakenToken",
                "TokenFate",
            ],
        ),
    ] {
        assert!(
            children.iter().any(|found| found == child),
            "{child} is not a glob-exported child the check covers: {children:?}"
        );
        let text = files
            .iter()
            .find(|(path, _)| *path == child)
            .unwrap_or_else(|| panic!("the corpus holds {child}"))
            .1;
        let names = defined_names(text);
        for name in &expected {
            assert!(
                names.iter().any(|n| n == name),
                "{name} of {child} is not read as defined"
            );
        }
        let count = match child {
            "grpc_modes/hub_types.rs" => 53,
            "grpc_modes/cleanup.rs" => 2,
            "grpc_modes/eviction.rs" => 5,
            "grpc_modes/agent_hub.rs" => 4,
            "grpc_modes/runtime_state.rs" => 11,
            _ => 3,
        };
        assert_eq!(names.len(), count, "the names read from {child}: {names:?}");
    }
    assert!(
        children.len() >= 8,
        "the root has {} glob-exported children: {children:?}",
        children.len()
    );
}

/// The checker on planted text: a local item, a named import, a name in a group and an alias, in the root and in a
/// sibling; and the legal cases (another name, the aliased-away name, another glob, `use super::*`).
#[test]
fn qa_the_glob_shadow_check_sees_an_item_a_named_import_an_alias_and_a_group() {
    let child = "use super::*;\n\npub(super) fn shared_name() {}\npub(crate) struct Kept;\nconst LIMIT: u8 = 1;\nstatic mut FLAG: u8 = 0;\nasync fn quiet() {}\n";
    let run = |root_extra: &str, sibling: &str| {
        let root = format!(
            "mod kid;\npub(crate) use kid::*;\nuse std::fmt;\n{root_extra}\nfn other() {{}}\n"
        );
        let view: Vec<(&str, &str)> = vec![
            ("grpc_modes.rs", root.as_str()),
            ("grpc_modes/kid.rs", child),
            ("grpc_modes/sib.rs", sibling),
        ];
        glob_names_met_elsewhere(&view).expect("a glob is there")
    };
    assert_eq!(
        run("", "use super::*;\nfn mine() {}\n"),
        Vec::<String>::new()
    );
    assert_eq!(run("fn shared_name() {}", "").len(), 1, "a local fn");
    assert_eq!(run("const LIMIT: u8 = 2;", "").len(), 1, "a local const");
    assert_eq!(run("use a::b::Kept;", "").len(), 1, "a named import");
    assert_eq!(run("use a::b::{c, d::quiet};", "").len(), 1, "in a group");
    assert_eq!(run("use a::b::other as FLAG;", "").len(), 1, "an alias");
    assert_eq!(
        run("use a::b::Kept as Fresh;", "").len(),
        0,
        "the aliased-away name is not imported"
    );
    assert_eq!(run("", "fn shared_name() {}\n").len(), 1, "a sibling's fn");
    assert_eq!(
        run("", "use crate::x::{self as quiet};\n").len(),
        1,
        "`self as` renames the parent: the alias is the name imported"
    );
    assert_eq!(run("use a::b::*;", "").len(), 0, "another glob is no name");
    // VEZHA-37 G1h: `use super::NAME;` of a direct child is the glob's own item through the root (exempt); the group
    // form, another path, an alias, the root itself and a root item of that name are still reported
    assert_eq!(
        run("", "use super::Kept;\nfn mine() {}\n").len(),
        0,
        "`use super::NAME;` in a sibling is the glob's item"
    );
    assert_eq!(
        run("", "use super::{Kept, other};\n").len(),
        1,
        "the group form is not exempt"
    );
    assert_eq!(
        run("", "use other_module::Kept;\n").len(),
        1,
        "another path is not exempt"
    );
    assert_eq!(
        run("", "use super::other as Kept;\n").len(),
        1,
        "an alias is not exempt"
    );
    assert_eq!(
        run("use super::Kept;", "").len(),
        1,
        "the root's own import is not exempt"
    );
    assert_eq!(
        run("struct Kept;", "use super::Kept;\n").len(),
        1,
        "a root item of the glob's name is found by the item check, `use super::Kept;` or not"
    );
    // VEZHA-37 G1d: two glob-exported children (enrolment and nats_dispatch in the real tree): a name defined in
    // BOTH is met from each side (a compile error only where it is used, not where it is declared), and two children
    // with distinct names are clean
    let two = |second: &str| {
        let root = "mod kid;\nmod kid2;\npub(crate) use kid::*;\npub(crate) use kid2::*;\n";
        let view: Vec<(&str, &str)> = vec![
            ("grpc_modes.rs", root),
            ("grpc_modes/kid.rs", child),
            ("grpc_modes/kid2.rs", second),
        ];
        (
            glob_names_met_elsewhere(&view).expect("globs are there"),
            glob_exported_children(&view).expect("globs are there"),
        )
    };
    let (found, children) = two("use super::*;\npub(super) fn another() {}\n");
    assert_eq!(found, Vec::<String>::new(), "distinct names are clean");
    assert_eq!(children, ["grpc_modes/kid.rs", "grpc_modes/kid2.rs"]);
    assert_eq!(
        two("pub(super) fn shared_name() {}\n").0.len(),
        2,
        "one name in both globs is met from each side"
    );
    // VEZHA-37 G1e: a child reached by a PLAIN `use kid2::*;` is a glob-exported child like a `pub(crate) use` one, and a
    // name defined in two children, one of each form, is met from each side
    let mixed = |second: &str| {
        let root = "mod kid;\nmod kid2;\npub(crate) use kid::*;\nuse kid2::*;\n";
        let view: Vec<(&str, &str)> = vec![
            ("grpc_modes.rs", root),
            ("grpc_modes/kid.rs", child),
            ("grpc_modes/kid2.rs", second),
        ];
        (
            glob_names_met_elsewhere(&view).expect("globs are there"),
            glob_exported_children(&view).expect("globs are there"),
        )
    };
    let (found, children) = mixed("pub(super) fn another() {}\n");
    assert_eq!(found, Vec::<String>::new(), "distinct names are clean");
    assert_eq!(children, ["grpc_modes/kid.rs", "grpc_modes/kid2.rs"]);
    assert_eq!(
        mixed("pub(super) async fn shared_name() {}\n").0.len(),
        2,
        "one name in a pub(crate) glob and a plain glob is met from each side"
    );
    // VEZHA-37 F1a: a child the root takes names from by an EXPLICIT list (`pub(crate) use kid::{Kept};`) is covered for
    // the LISTED names only (the others do not reach the root's children), the root's own list is not a finding, and a
    // child that has a glob as well as a list is covered for every name
    let by_list = |root_use: &str, sibling: &str| {
        let root = format!("mod kid;\n{root_use}\n");
        let view: Vec<(&str, &str)> = vec![
            ("grpc_modes.rs", root.as_str()),
            ("grpc_modes/kid.rs", child),
            ("grpc_modes/sib.rs", sibling),
        ];
        (
            glob_names_met_elsewhere(&view),
            glob_exported_children(&view),
        )
    };
    let (found, children) = by_list("pub(crate) use kid::{Kept};", "fn shared_name() {}\n");
    assert_eq!(
        found,
        Ok(Vec::<String>::new()),
        "an unlisted name, and the root's own list"
    );
    assert_eq!(children, Ok(vec!["grpc_modes/kid.rs".to_string()]));
    assert_eq!(
        by_list("pub(crate) use kid::Kept;", "fn Kept() {}\n")
            .0
            .map(|found| found.len()),
        Ok(1),
        "a sibling's fn of the listed name"
    );
    assert_eq!(
        by_list(
            "#[cfg(test)]\npub(crate) use kid::{Kept, shared_name};",
            "use a::b::shared_name;\n"
        )
        .0
        .map(|found| found.len()),
        Ok(1),
        "a named import of a listed name in a sibling"
    );
    assert_eq!(
        by_list(
            "pub(crate) use kid::Kept;\nuse kid::*;",
            "fn shared_name() {}\n"
        )
        .0
        .map(|found| found.len()),
        Ok(1),
        "a list and a glob: every name of the child is covered"
    );
    assert!(
        by_list("use kid::Kept;", "").1.is_err(),
        "a plain named import is no surface and takes no child"
    );
    // VEZHA-37 G1e QA: every spelling a root may use for the same glob is read as a glob of the child (the path forms
    // `self::kid` and `crate::grpc_modes::kid` were skipped, so a child written that way fell out of the check silently)
    for form in [
        "pub(crate) use kid::*;",
        "use kid::*;",
        "pub(super) use kid::*;",
        "pub(in crate::grpc_modes) use kid::*;",
        "#[allow(unused_imports)]\npub(crate) use kid::*;",
        "use self::kid::*;",
        "pub(crate) use crate::grpc_modes::kid::*;",
    ] {
        let root = format!("mod kid;\n{form}\n");
        let view: Vec<(&str, &str)> = vec![
            ("grpc_modes.rs", root.as_str()),
            ("grpc_modes/kid.rs", child),
        ];
        assert_eq!(
            glob_exported_children(&view),
            Ok(vec!["grpc_modes/kid.rs".to_string()]),
            "not read as a glob of the child: {form}"
        );
    }
    // a named import is not a glob (the check has nothing to guard there: a named import cannot be shadowed silently)
    let root = "mod kid;\nuse kid::{a, b};\nuse self::kid::c;\n";
    let view: Vec<(&str, &str)> = vec![("grpc_modes.rs", root), ("grpc_modes/kid.rs", child)];
    assert!(
        glob_exported_children(&view).is_err(),
        "a named import is read as a glob"
    );
    assert!(
        glob_names_met_elsewhere(&[
            ("grpc_modes.rs", "mod kid;\nuse kid::Kept;\n"),
            ("grpc_modes/kid.rs", child)
        ])
        .is_err(),
        "a root with no glob re-export is reported, not passed"
    );
    // the readers on their own
    assert_eq!(
        use_leaves("a::{b, c::d as e, f::*, g::{self, h}}"),
        ["b", "e", "*", "g", "h"]
    );
    assert_eq!(use_leaves("super::*"), ["*"]);
    assert_eq!(
        use_leaves("std::time::Duration as StdDuration"),
        ["StdDuration"]
    );
    assert_eq!(
        defined_names(
            "pub(crate) async fn a() {}\nconst fn b() {}\npub(super) static X: u8 = 1;\nimpl A {}\nmod m;\n"
        ),
        ["a", "b", "X", "m"]
    );
    // VEZHA-37 G1d QA (F-G1): the qualifiers of a function in any order. A same-named `extern "Rust" fn` or `const
    // unsafe fn` shadows a glob as silently as a plain `fn` (the first was read as no name, the second as `unsafe`)
    assert_eq!(
        defined_names(
            "pub(crate) extern \"Rust\" fn c() {}\nconst unsafe fn d() {}\npub unsafe extern \"C\" fn e() {}\npub(crate) const extern \"C\" fn f() {}\nextern crate g;\nconst LIMIT: u8 = 1;\nunsafe impl Send for A {}\n"
        ),
        ["c", "d", "e", "f", "LIMIT"]
    );
    assert_eq!(
        run("pub(crate) extern \"Rust\" fn shared_name() {}", "").len(),
        1,
        "an extern fn of a glob's name"
    );
    assert_eq!(
        run("", "const unsafe fn shared_name() {}\n").len(),
        1,
        "a const unsafe fn of a glob's name in a sibling"
    );
}

/// The events of a moved child, by another door than the dev's pin: the dev's test counts `warn!(`, `info!(` and
/// `debug!(` and bans `target:` and `tracing::`; an event made through `event!(Level::WARN, ..)` (after a `use
/// tracing::event`), a `log::warn!`, a spaced or braced macro call (`warn! {..}`, `info!{..}`, `debug![..]`), or an
/// output macro writes a line that no one of those bans sees. Whole comment lines are not looked at. The count of
/// calls here also requires that no identifier ends in the macro name. `path` is the file, `warn`, `info` and `debug`
/// the number of calls the release note lists (a level with 0 listed is banned in every form; VEZHA-37 G1e: the
/// `error` level takes a count too, the utility child holds the `grpc database operation failed` event).
fn assert_no_event_but_the_listed_calls(
    path: &str,
    error: usize,
    warn: usize,
    info: usize,
    debug: usize,
) {
    let production: String = grpc_modes_production_files()
        .into_iter()
        .find(|(candidate, _)| *candidate == path)
        .unwrap_or_else(|| panic!("the corpus holds {path}"))
        .1
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut forbidden: Vec<&str> = vec![
        "event!",
        "Level::",
        "log::",
        "println!",
        "eprintln!",
        "dbg!",
        "trace!",
        "error!{",
        "warn!{",
        "info!{",
        "debug!{",
        "error! ",
        "warn! ",
        "info! ",
        "debug! ",
        "error![",
        "warn![",
        "info![",
        "debug![",
    ];
    if error == 0 {
        forbidden.push("error!");
    }
    if debug == 0 {
        forbidden.push("debug!");
    }
    for forbidden in forbidden {
        assert_eq!(
            production.matches(forbidden).count(),
            0,
            "`{forbidden}` in {path}: an event the release note does not list"
        );
    }
    let calls = |name: &str| {
        production
            .match_indices(name)
            .filter(|(at, _)| {
                !production[..*at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            })
            .count()
    };
    assert_eq!(calls("error!("), error, "error! calls in {path}");
    assert_eq!(calls("warn!("), warn, "warn! calls in {path}");
    assert_eq!(calls("info!("), info, "info! calls in {path}");
    assert_eq!(calls("debug!("), debug, "debug! calls in {path}");
}

/// Whether a text (comments and literals blanked first) defines a declarative macro.
fn defines_a_macro(text: &str) -> bool {
    blank_comments_and_literals(text).contains("macro_rules!")
}

/// VEZHA-37 G1d QA (F-G2): an item made by a macro expansion in the root shadows a glob-exported name as silently as a
/// written item (probe `macro`: `macro_rules! planted_gen { () => { pub(crate) fn command_reply_json(..) {..} } }
/// planted_gen!();` in the root compiled with no word), and `defined_names` cannot see it, because it reads item heads,
/// not expansions. No production file of the tree defines a macro today; this keeps it so (a macro that is wanted
/// is a decision: it goes into the shadow guard's reading in the same commit).
#[test]
fn qa_no_production_file_of_the_grpc_modes_tree_defines_a_macro_the_shadow_guard_cannot_see() {
    let files = grpc_modes_production_files();
    assert!(files.len() >= 6, "the check saw {} files", files.len());
    let defining: Vec<&str> = files
        .iter()
        .filter(|(_, text)| defines_a_macro(text))
        .map(|(path, _)| *path)
        .collect();
    assert_eq!(
        defining,
        Vec::<&str>::new(),
        "a production file defines a macro: the glob shadow guard does not read expansions"
    );
    // the detector sees a macro, and not one in a comment or a string
    assert!(defines_a_macro("macro_rules! m { () => {} }\nm!();\n"));
    assert!(!defines_a_macro(
        "// macro_rules! m\nfn a() { let s = \"macro_rules! m\"; }\n"
    ));
}

/// The events of the enrolment child: the seven calls of the G1c release note.
#[test]
fn qa_the_enrolment_file_makes_no_event_but_the_seven_calls_of_the_release_note() {
    assert_no_event_but_the_listed_calls("grpc_modes/enrolment.rs", 0, 5, 2, 0);
}

/// The events of the NATS and Redis dispatch child (VEZHA-37 G1d): the fourteen calls of the G1d release note,
/// `warn!` six, `info!` seven, `debug!` one (`received NATS cmd message`), in no other form.
#[test]
fn qa_the_nats_dispatch_file_makes_no_event_but_the_fourteen_calls_of_the_release_note() {
    assert_no_event_but_the_listed_calls("grpc_modes/nats_dispatch.rs", 0, 6, 7, 1);
}

/// The events of the root utility child (VEZHA-37 G1e, cut b): the two calls of the G1e release note, `error!` one
/// (`grpc database operation failed`, `db_status`) and `warn!` one (`database connection was closed, retrying this step
/// once`, `retry_once_if_closed`), in no other form.
#[test]
fn qa_the_util_file_makes_no_event_but_the_two_calls_of_the_release_note() {
    assert_no_event_but_the_listed_calls("grpc_modes/util.rs", 1, 1, 0, 0);
}

/// The events of the agent stream child (VEZHA-37 G1e, cut a): the five calls of the G1e release note, `warn!` three
/// (the refused tunnel frame, the unreadable first message, the telemetry dropped at ingress) and `info!` two (the
/// stream cancelled in each of the two `select!` arms of the read loop), in no other form.
#[test]
fn qa_the_agent_stream_file_makes_no_event_but_the_five_calls_of_the_release_note() {
    assert_no_event_but_the_listed_calls("grpc_modes/agent_stream.rs", 0, 3, 2, 0);
}

/// The events of the services child (VEZHA-37 G1f, cut c): the five calls of the G1f release note, `info!` two (the
/// start of the enrollment server and of the ingress server), `warn!` one (the unreadable request the status scrub
/// replaces the text of) and `error!` two (the failed certificate mint and the failed persist of an identity secret), in
/// no other form.
#[test]
fn qa_the_services_file_makes_no_event_but_the_five_calls_of_the_release_note() {
    assert_no_event_but_the_listed_calls("grpc_modes/services.rs", 2, 1, 2, 0);
}

/// The method files of the AgentHub cut (VEZHA-37 G1h): the `impl AgentHub` blocks of a group, no free item. The
/// root re-exports none of them by a glob (there is no name to export): `mod hub_x;` and nothing else.
const HUB_METHOD_FILES: [&str; 6] = [
    "grpc_modes/hub_publish.rs",
    "grpc_modes/hub_ingest.rs",
    "grpc_modes/hub_commands.rs",
    "grpc_modes/hub_tunnels.rs",
    "grpc_modes/hub_config.rs",
    "grpc_modes/hub_registration.rs",
];

/// The glob shadow guard above works from the names a glob-exported child defines. A method file defines NONE: its
/// production text is `use super::*;` and `impl AgentHub` blocks, so a free `fn`, `const`, `struct` or `enum` in it
/// (`fn parse_uuid() {}` replaces the `util` function of that name for the whole file, silently: a local item beats a glob
/// import) is not a name any guard reads. This one refuses every top-level item that is not the glob import or an
/// `impl AgentHub` block, and a root that re-exports the file by a glob.
#[test]
fn qa_the_hub_method_files_define_no_name_and_the_root_does_not_glob_them() {
    let files = grpc_modes_production_files();
    let globbed = glob_exported_children(&files).expect("the root has glob re-exports");
    for path in HUB_METHOD_FILES {
        let text = files
            .iter()
            .find(|(candidate, _)| *candidate == path)
            .unwrap_or_else(|| panic!("the corpus holds {path}"))
            .1;
        let heads: Vec<String> = top_level_items(text)
            .into_iter()
            .filter(|item| {
                !(item.head == "use super::*;" || item.head.starts_with("impl AgentHub {"))
            })
            .map(|item| format!("line {}: {}", item.line, item.head))
            .collect();
        assert_eq!(
            heads,
            Vec::<String>::new(),
            "{path} holds an item that is neither `use super::*;` nor an `impl AgentHub` block"
        );
        assert_eq!(defined_names(text), Vec::<String>::new(), "{path}");
        assert!(
            text.starts_with("use super::*;\n"),
            "{path} opens with the glob import of the root"
        );
        assert!(
            !globbed.iter().any(|child| child == path),
            "the root re-exports {path} by a glob: it has no name to export"
        );
    }
}

/// The events of the method files of the hub cut. `hub_publish.rs`: none (the four methods are the bounds of the NATS
/// and Redis publishes; the `warn!` of the bound's expiry is in `PublishGate::run`, which stays with the types).
#[test]
fn qa_the_hub_publish_file_makes_no_event() {
    assert_no_event_but_the_listed_calls("grpc_modes/hub_publish.rs", 0, 0, 0, 0);
}

/// `hub_ingest.rs` (step d3): the store, the reads and the ingest gates make no event either (the drops are COUNTED,
/// `ingest_mode_drops`), so this step adds nothing to the tracing release note.
#[test]
fn qa_the_hub_ingest_file_makes_no_event() {
    assert_no_event_but_the_listed_calls("grpc_modes/hub_ingest.rs", 0, 0, 0, 0);
}

/// The type files of step d1 (VEZHA-37 G1h): `hub_types.rs` holds ONE event, the `warn!` of `PublishGate::run` (`a publish
/// held the agent stream for the whole bound`), `tunnel_guard.rs` ONE, the `warn!` of the `Drop` of `TunnelGuard`
/// (`TunnelGuard dropped outside a tokio runtime; entry not removed`), `eviction.rs` none, in no other form. Since G1j
/// (step d1-rest) `hub_types.rs` holds THREE: the two `warn!` of `publish_closed_batch` (the closed messages of an ended
/// agent stream failed, or took too long) came with it, and the new `cleanup.rs` ONE, the `warn!` of the `Drop` of
/// `StreamCleanup` (`agent stream task ended without its cleanup`). (The name is the one of G1h: a renamed test is a
/// removed and an added one in the sorted list.)
#[test]
fn qa_the_type_files_make_no_event_but_the_two_warnings_of_the_release_note() {
    assert_no_event_but_the_listed_calls("grpc_modes/hub_types.rs", 0, 3, 0, 0);
    assert_no_event_but_the_listed_calls("grpc_modes/tunnel_guard.rs", 0, 1, 0, 0);
    assert_no_event_but_the_listed_calls("grpc_modes/eviction.rs", 0, 0, 0, 0);
    assert_no_event_but_the_listed_calls("grpc_modes/cleanup.rs", 0, 1, 0, 0);
    // VEZHA-37 G1k (step d8): the struct of the hub and its three companions make no event, and the runtime state file holds
    // the seven of the last cut: `error!` x5 (the bounded statement out of time, the failed revocation lookup, the failed CA
    // initialisation, the two forms of `business database unavailable`), `warn!` x1 (a bootstrap token that could not be
    // given back) and `debug!` x1 (the bounded step out of time on a connection already condemned), in no other form
    assert_no_event_but_the_listed_calls("grpc_modes/agent_hub.rs", 0, 0, 0, 0);
    assert_no_event_but_the_listed_calls("grpc_modes/runtime_state.rs", 5, 1, 0, 1);
}

/// VEZHA-37 G1k (step d8): the seven events of `grpc_modes/runtime_state.rs`, whose target is now
/// `vezha_backend::grpc_modes::runtime_state` (it was the root's), keep their WHOLE call in the form of the tables above: the
/// fields in their order and the message to the last character (the skeleton of the call and the evaluated message are
/// compared apart). The one runtime pin of a target is `policy/qa_g1b_target_tests.rs` (the failure log of `db()`); the other
/// six stand on this table and on the corpus event counts. A rewording is a decision with an edit here and a line in the
/// release note.
#[test]
fn qa_the_moved_runtime_state_events_keep_their_whole_call() {
    assert_events_keep_their_whole_call(
        "grpc_modes/runtime_state.rs",
        &[
            (
                "error!",
                "error!( bound = ?limit, \"..\" )",
                "grpc: the database did not answer a bounded statement (an enrolment call or a policy refresh) within its bound; the connection is replaced",
            ),
            (
                "debug!",
                "debug!( bound = ?limit, \"..\" )",
                "grpc: bounded database step out of time (connection already condemned or none handed out)",
            ),
            (
                "error!",
                "error!(%server_id, error = %crate::error_chain(&err), \"..\")",
                "client certificate: revocation lookup failed",
            ),
            (
                "error!",
                "error!(error = %crate::error_chain(e.as_ref()), \"..\")",
                "ensure_ca_credentials failed",
            ),
            (
                "error!",
                "error!(?err, \"..\")",
                "grpc: business database unavailable",
            ),
            (
                "error!",
                "error!(?err, held_back, \"..\")",
                "grpc: business database unavailable",
            ),
            (
                "warn!",
                "warn!( server_id = %session.server_id, code = ?err.code(), \"..\", )",
                "grpc: a bootstrap token could not be given back (database failure); it stays spent",
            ),
        ],
    );
}

/// `hub_commands.rs` (step d4): the two `warn!` calls of the release note, no other event in any form: `agent stream
/// dropped: a send to it found its channel full for the whole bound` (`evict_stuck_stream`) and `command_result from wrong
/// server_id; dropping` (`deliver_command_result`).
#[test]
fn qa_the_hub_commands_file_makes_no_event_but_the_two_warnings_of_the_release_note() {
    assert_no_event_but_the_listed_calls("grpc_modes/hub_commands.rs", 0, 2, 0, 0);
}

/// `hub_tunnels.rs` (step d6a of the AgentHub cut, VEZHA-37 G1i, and d6b, G1j): the whole tunnels group holds twelve events,
/// eleven `warn!` (the stalled close of d6a, the tunnel registered with no stream, the two refusals of an agent's tunnel
/// frame, the five refusals of a `tunnel-out` message, the two drops of a `tunnel_data` frame) and one `debug!` (the
/// frame that names no session of the agent), in no other form: the list is the release note of G1i and G1j. (The name
/// is the one of G1i, kept: a renamed test is a removed and an added one in the sorted list.)
#[test]
fn qa_the_hub_tunnels_file_makes_no_event_but_the_one_warning_of_the_release_note() {
    assert_no_event_but_the_listed_calls("grpc_modes/hub_tunnels.rs", 0, 11, 0, 1);
}

/// `hub_registration.rs` (step d7 of the AgentHub cut, VEZHA-37 G1j): the registration group holds seven events, two
/// `warn!` (the flap breaker's refusal to evict a stream that replaced a live one again within the window, in
/// `register_relaying`, and the drop of the messages queued for a replaced stream whose channel stayed full, in
/// `notify_replaced_stream`) and five `info!` (the registration with and without a replaced stream, the end of the stream that
/// owned the server, the deregistration, the end of a replaced stream), in no other form. The two warnings have a runtime
/// pin of their target (`qa_g1j_registration_target_tests`); the five `info!` are below the level of the process-wide
/// warning capture and stand on the whole-call table below.
#[test]
fn qa_the_hub_registration_file_makes_no_event_but_the_seven_calls_of_the_release_note() {
    assert_no_event_but_the_listed_calls("grpc_modes/hub_registration.rs", 0, 2, 5, 0);
    assert_events_keep_their_whole_call(
        "grpc_modes/hub_registration.rs",
        &[
            (
                "warn!",
                "warn!( %server_id, generation, evictions_in_window = *evictions, window_secs = EVICTION_FLAP_WINDOW.as_secs(), \"..\", )",
                "agent stream replaced a live one again within the flap window: NOT evicting it (two live processes with one server id?); the newer registration owns the server, the older stream stays open and its telemetry is refused",
            ),
            (
                "info!",
                "info!( %server_id, generation, replaced_generation = old, closed_tunnels, evicted = matches!(verdict, FlapVerdict::Evict), \"..\", )",
                "agent registered in hub, replacing an older stream",
            ),
            (
                "info!",
                "info!(%server_id, generation, closed_tunnels, \"..\")",
                "agent registered in hub",
            ),
            (
                "warn!",
                "warn!( %server_id, generation, timeout_secs = EVICTION_SEND_TIMEOUT.as_secs(), \"..\", )",
                "the stream's channel stayed full: the messages queued for it (the stops of its sessions, the eviction notice) were dropped",
            ),
            (
                "info!",
                "info!( %server_id, generation, streams = orphans.len(), \"..\", )",
                "the stream that owned the server ended: telling the streams the flap breaker refused to evict to reconnect",
            ),
            (
                "info!",
                "info!(%server_id, generation, closed_tunnels, \"..\")",
                "agent deregistered from hub",
            ),
            (
                "info!",
                "info!( %server_id, generation, closed_tunnels, \"..\", )",
                "agent stream ended after a newer stream replaced it (or after it was removed); the hub keeps the current registration",
            ),
        ],
    );
}

/// VEZHA-37 G1j (step d1-rest): the three events that came with the items that waited for the O1b merge keep their WHOLE
/// call, in the form of the tables above: the two `warn!` of `publish_closed_batch` (now in `hub_types.rs`) and the `warn!`
/// of the `Drop` of `StreamCleanup` (now in `cleanup.rs`). The target of the cleanup's warning is pinned at runtime by
/// `qa_g1j_cleanup_target_tests` (a guard dropped before its stream ended); the two closed-batch warnings need a NATS
/// client that fails or stalls and stand on this table and on the file text test of `qa_g1h_types_target_tests`.
#[test]
fn qa_the_events_of_the_d1_rest_items_keep_their_whole_call() {
    assert_events_keep_their_whole_call(
        "grpc_modes/hub_types.rs",
        &[
            (
                "warn!",
                "warn!( %server_id, sessions = sessions.len(), \"..\", )",
                "publishing the closed messages of an ended agent stream failed (NATS connection closed); the browser nodes of the rest give up on their own",
            ),
            (
                "warn!",
                "warn!( %server_id, sessions = sessions.len(), bound_secs = TUNNEL_CLOSED_PUBLISH_BOUND.as_secs(), \"..\", )",
                "publishing the closed messages of an ended agent stream took too long; the browser nodes of the rest give up on their own",
            ),
        ],
    );
    assert_events_keep_their_whole_call(
        "grpc_modes/cleanup.rs",
        &[(
            "warn!",
            "warn!( %server_id, generation, \"..\", )",
            "agent stream task ended without its cleanup (a panic, or the task was dropped): the drop guard runs it",
        )],
    );
}

/// `hub_config.rs` (step d5 of the AgentHub cut, VEZHA-37 G1j): the config group holds ONE event, the `info!` of
/// `stop_nats_relay` (`NATS relay fully removed`), in no other form. It is below the level of the process-wide warning
/// capture, so its target is pinned by the whole-call table of this file (a `target:` override changes the skeleton of the
/// call) and not by a runtime pin.
#[test]
fn qa_the_hub_config_file_makes_no_event_but_the_one_info_of_the_release_note() {
    assert_no_event_but_the_listed_calls("grpc_modes/hub_config.rs", 0, 0, 1, 0);
    assert_events_keep_their_whole_call(
        "grpc_modes/hub_config.rs",
        &[(
            "info!",
            "info!(%server_id, \"..\")",
            "NATS relay fully removed",
        )],
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// VEZHA-37 G1h QA: the exemption of `use super::NAME;` and the position guard, attacked on planted text
// ---------------------------------------------------------------------------------------------------------------------

/// The exemption of the shadow guard (a direct child of the root that says exactly `use super::NAME;` imports what the
/// root calls NAME, the glob's own item) is as narrow as it was stated, and the `use` reader sees a statement whose line
/// starts with an attribute. Every form below is a planted sibling of a glob-exported child `kid`:
///
/// * exempt: the one-name form, spaced, re-exported, under an attribute on its own line or on the same line;
/// * reported: one level down (`grpc_modes/sib/deep.rs`: there `super` is the sibling, a module of its own), in the
///   root, the group form, the spaced path `super :: NAME`, an absolute path, another module's name, and a local item
///   of the glob's name next to the exempt import (the item check is not turned off by the import);
/// * the attribute on the same line (`#[cfg(test)] use other::NAME;`) is a named import like any other (before this
///   QA the reader did not see it as a statement at all).
#[test]
fn qa_the_one_name_use_super_exemption_is_the_direct_child_form_and_nothing_else() {
    let kid = "use super::*;\n\npub(crate) struct Kept;\npub(super) fn shared_name() {}\n";
    let run = |path: &str, text: &str| {
        let root = "mod kid;\npub(crate) use kid::*;\nfn other() {}\n";
        let view: Vec<(&str, &str)> = vec![
            ("grpc_modes.rs", root),
            ("grpc_modes/kid.rs", kid),
            (path, text),
        ];
        glob_names_met_elsewhere(&view).expect("a glob is there")
    };
    for text in [
        "use super::Kept;\n",
        "use  super::Kept ;\n",
        "pub(crate) use super::Kept;\n",
        "#[cfg(test)]\nuse super::Kept;\n",
        "#[cfg(test)] use super::Kept;\n",
        "use super::Kept;\nuse super::shared_name;\n",
    ] {
        assert_eq!(
            run("grpc_modes/sib.rs", text),
            Vec::<String>::new(),
            "the exempt form of a direct child: {text:?}"
        );
    }
    for (path, text, why) in [
        (
            "grpc_modes/sib/deep.rs",
            "use super::Kept;\n",
            "a grandchild (its `super` is `sib`)",
        ),
        (
            "grpc_modes.rs",
            "use super::Kept;\n",
            "the root (its `super` is the crate root)",
        ),
        (
            "grpc_modes/sib.rs",
            "use super::{Kept};\n",
            "the group form",
        ),
        (
            "grpc_modes/sib.rs",
            "use super :: Kept;\n",
            "a spaced path (only the exact form is exempt)",
        ),
        (
            "grpc_modes/sib.rs",
            "use crate::grpc_modes::Kept;\n",
            "an absolute path",
        ),
        (
            "grpc_modes/sib.rs",
            "use other::Kept;\n",
            "another module's name",
        ),
        (
            "grpc_modes/sib.rs",
            "#[cfg(test)] use other::Kept;\n",
            "a named import under an attribute on the same line",
        ),
        (
            "grpc_modes/sib.rs",
            "#[cfg(test)]\nuse other::Kept;\n",
            "a named import under an attribute on the line above",
        ),
        (
            "grpc_modes/sib.rs",
            "use super::Kept;\nstruct Kept;\n",
            "a local item of the name next to the exempt import",
        ),
        (
            "grpc_modes/sib.rs",
            "use super::shared_name;\nfn shared_name() {}\n",
            "a local fn of the name next to the exempt import",
        ),
    ] {
        assert_eq!(
            run(path, text).len(),
            1,
            "{why}: {path} with {text:?} must be reported exactly once"
        );
    }
}

/// The position guard on planted text (VEZHA-37 G1h lowered its floor from three items to two): a method file of the
/// hub cut with ONE `impl` and an early test module, in the spellings of a test module, is found; and the same file
/// without it is clean, so the guard is not red for want of a floor.
#[test]
fn qa_the_position_guard_sees_an_early_test_module_in_a_two_item_method_file() {
    let clean = "use super::*;\n\nimpl AgentHub {\n    pub(super) fn one(&self) {}\n}\n";
    assert_eq!(top_level_items(clean).len(), 2, "the floor case: two items");
    assert_eq!(
        production_code_after_a_test_module(clean),
        Vec::<String>::new()
    );
    for early in [
        "use super::*;\n\n#[cfg(test)]\nmod early {}\n\nimpl AgentHub {\n    pub(super) fn one(&self) {}\n}\n",
        "use super::*;\n\n#[cfg(test)]\nmod early;\n\nimpl AgentHub {\n    pub(super) fn one(&self) {}\n}\n",
        "use super::*;\n\n#[cfg(test)] mod early {}\nimpl AgentHub {\n    pub(super) fn one(&self) {}\n}\n",
        "#[cfg(test)]\nmod early {}\nimpl AgentHub {\n    pub(super) fn one(&self) {}\n}\n",
    ] {
        let after = production_code_after_a_test_module(early);
        assert_eq!(
            after.len(),
            1,
            "the impl below an early test module must be found: {early:?} gave {after:?}"
        );
        assert!(after[0].contains("impl AgentHub"), "{after:?}");
    }
}

/// VEZHA-37 G1h QA (G1H-Q4): the four warnings that changed target keep their WHOLE call: the fields in their order,
/// and the message to the last character. The runtime pins of the dev check the new target and only a PREFIX of the
/// stuck-stream and the publish-bound messages, so a change of the rest of the text, which an operator's alert on the
/// stuck-stream drop may match, survived every test (plants E01 and E03 of this QA). A first form of this test squeezed
/// the whitespace of the whole call and was blind to E03 (one more space BEFORE the backslash of a continued literal:
/// that space is part of the message): so the skeleton of a call (its literals replaced by `".."`, whitespace squeezed)
/// and the EVALUATED message (a backslash at the end of a line takes the line break and the indentation after it away,
/// nothing else) are compared apart. A rewording is a decision with an edit here and a line in the release note.
#[test]
fn qa_the_four_moved_warnings_keep_their_whole_call() {
    let files = grpc_modes_production_files();
    for (path, skeleton, message) in [
        (
            "grpc_modes/hub_commands.rs",
            "warn!( %server_id, generation, timeout_ms = self.agent_send_timeout_ms.load(Ordering::Relaxed), \"..\", )",
            "agent stream dropped: a send to it found its channel full for the whole bound (the agent answers the transport's pings and has stopped reading its stream)",
        ),
        (
            "grpc_modes/hub_commands.rs",
            "warn!( %command_id, %from_server_id, expected = %expected, suppressed, \"..\", )",
            "command_result from wrong server_id; dropping",
        ),
        (
            "grpc_modes/hub_types.rs",
            "warn!( what, total, bound_ms = bound.as_millis() as u64, pause_ms = pause_for.as_millis() as u64, \"..\", )",
            "a publish held the agent stream for the whole bound (the server is wedged or down); it is dropped and these publishes of the agent streams pause",
        ),
        (
            "grpc_modes/tunnel_guard.rs",
            "warn!( session_id = %session_id, \"..\", )",
            "TunnelGuard dropped outside a tokio runtime; entry not removed",
        ),
    ] {
        let text = files
            .iter()
            .find(|(candidate, _)| *candidate == path)
            .unwrap_or_else(|| panic!("the corpus holds {path}"))
            .1;
        let calls = warn_calls(text);
        let found = calls
            .iter()
            .filter(|(call_skeleton, call_message)| {
                call_skeleton == skeleton && call_message == message
            })
            .count();
        assert_eq!(
            found, 1,
            "{path} does not hold exactly one `{skeleton}` with the message {message:?}; its warn! calls: {calls:#?}"
        );
    }
    // the reader on planted text: a continued literal keeps the space before its backslash and loses the break and the
    // indentation after it; an escaped quote does not end the literal; the skeleton squeezes the code around it
    let planted = "warn!(\n        a,\n        b = %c,\n        \"one \\\n         two \\\"three\\\"  four\",\n    );\nwarn!(x, \"y\");\n";
    assert_eq!(
        warn_calls(planted),
        vec![
            (
                "warn!( a, b = %c, \"..\", )".to_string(),
                "one two \\\"three\\\"  four".to_string()
            ),
            ("warn!(x, \"..\")".to_string(), "y".to_string()),
        ]
    );
}

/// VEZHA-37 G1i: the warning of `close_stalled_tunnel`, which moved to `hub_tunnels.rs` (step d6a), keeps its WHOLE call in
/// the form of the four above: the fields in their order, the message to the last character (the skeleton of the call and
/// the evaluated message are compared apart, `warn_calls`). A rewording is a decision with an edit here and a line in the
/// release note; the runtime pin of its target is `qa_g1i_tunnels_target_tests`.
#[test]
fn qa_the_moved_tunnel_warning_keeps_its_whole_call() {
    let files = grpc_modes_production_files();
    let path = "grpc_modes/hub_tunnels.rs";
    let skeleton = "warn!( %server_id, session_id = %stalled.session_id, generation = stalled.generation, total, timeout_ms = self.tunnel_send_timeout_ms.load(Ordering::Relaxed), \"..\", )";
    let message =
        "tunnel closed: its consumer did not read for the whole bound while its channel was full";
    let text = files
        .iter()
        .find(|(candidate, _)| *candidate == path)
        .unwrap_or_else(|| panic!("the corpus holds {path}"))
        .1;
    let calls = warn_calls(text);
    let found = calls
        .iter()
        .filter(|(call_skeleton, call_message)| {
            call_skeleton == skeleton && call_message == message
        })
        .count();
    assert_eq!(
        found, 1,
        "{path} does not hold exactly one `{skeleton}` with the message {message:?}; its warn! calls: {calls:#?}"
    );
}

/// The events of `path` named in `events` (macro, skeleton, message), each found EXACTLY ONCE with its whole call: the
/// fields in their order and the message to the last character (the skeleton and the evaluated message of `event_calls`
/// are compared apart). One helper for every cut of the hub that moves events: a table is the release note of a cut.
fn assert_events_keep_their_whole_call(path: &str, events: &[(&str, &str, &str)]) {
    let files = grpc_modes_production_files();
    let text = files
        .iter()
        .find(|(candidate, _)| *candidate == path)
        .unwrap_or_else(|| panic!("the corpus holds {path}"))
        .1;
    // every row is read before the verdict (VEZHA-37 G1k: the first failing row of a loop hid the rest, so a plant that
    // changed two events of one table could only be attributed to the first; the G1j QA's ambient scan has the same form)
    let mut missing = Vec::new();
    for (mac, skeleton, message) in events {
        let calls = event_calls(text, &format!("{mac}("));
        let found = calls
            .iter()
            .filter(|(call_skeleton, call_message)| {
                call_skeleton == skeleton && call_message == message
            })
            .count();
        if found != 1 {
            missing.push(format!(
                "{path} holds {found} (not exactly one) `{skeleton}` with the message {message:?}; its {mac} calls: {calls:?}"
            ));
        }
    }
    assert!(
        missing.is_empty(),
        "events of {path} that do not keep their whole call: {missing:#?}"
    );
}

/// VEZHA-37 G1j (step d6b): the eleven events of the tunnels blocks that were appended to `hub_tunnels.rs` (the tunnel
/// registered with no stream, the two refusals and the one `debug!` of an agent's tunnel frame, the five refusals of a
/// `tunnel-out` message, the two drops of a `tunnel_data` frame) keep their WHOLE call, in the form of the five above. The
/// runtime pin of their target is `qa_g1j_tunnels_target_tests`; the `debug!` has none (the process-wide capture is at
/// WARN) and stands on this test and on the file text test of the pin file.
#[test]
fn qa_the_moved_tunnel_events_of_the_rest_of_the_group_keep_their_whole_call() {
    assert_events_keep_their_whole_call(
        "grpc_modes/hub_tunnels.rs",
        &[
            (
                "warn!",
                "warn!( %server_id, %session_id, \"..\", )",
                "tunnel registered while no agent stream is registered for the server; not recorded",
            ),
            (
                "warn!",
                "warn!( %from_server_id, from_generation, session_generation = generation, kind, payload_len, suppressed, session_id = ?log_session_id(session_id), \"..\", )",
                "tunnel frame from a stream that does not own the session; not published on NATS",
            ),
            (
                "warn!",
                "warn!( %from_server_id, owner = %owner, kind, payload_len, total, suppressed, session_id = ?log_session_id(session_id), \"..\", )",
                "tunnel frame names a session of another server; not published on NATS",
            ),
            (
                "debug!",
                "debug!( %from_server_id, kind, payload_len, total, session_id = ?log_session_id(session_id), \"..\", )",
                "tunnel frame names no session opened for this agent; not published on NATS",
            ),
            (
                "warn!",
                "warn!( %expected_server, payload_len, total, suppressed, \"..\", )",
                "tunnel-out message with a malformed subject; not relayed to the browser",
            ),
            (
                "warn!",
                "warn!( %expected_server, payload_len, total, suppressed, \"..\", )",
                "tunnel-out message names no owner and owners are required; not relayed to the browser",
            ),
            (
                "warn!",
                "warn!( %expected_server, claimed_owner = %owner_id, payload_len, total, suppressed, \"..\", )",
                "tunnel-out message names another server than the session's; not relayed to the browser",
            ),
            (
                "warn!",
                "warn!( %expected_server, payload_len, total, suppressed, \"..\", )",
                "tunnel-out message names an owner that is not a server id; not relayed to the browser",
            ),
            (
                "warn!",
                "warn!( %expected_server, payload_len, total, suppressed, \"..\", )",
                "tunnel-out closed message names no owner; ignored (closing needs the owner)",
            ),
            (
                "warn!",
                "warn!( %session_id, %from_server_id, from_generation, session_generation = tunnel.generation, suppressed, \"..\", )",
                "tunnel_data from a stream that does not own the session; dropping",
            ),
            (
                "warn!",
                "warn!( %session_id, %from_server_id, expected = %tunnel.server_id, suppressed, \"..\", )",
                "tunnel_data from wrong server_id; dropping",
            ),
        ],
    );
}

/// Every `warn!(..)` call of `text` as (its code with the string literals replaced by `".."` and the whitespace squeezed
/// to one space, the evaluated text of its LAST string literal): the literals are read with their escapes left as
/// written (only the continuation of a line is evaluated), the parentheses are matched outside literals.
fn warn_calls(text: &str) -> Vec<(String, String)> {
    event_calls(text, "warn!(")
}

/// [`warn_calls`] for any event macro (`opener` is the macro name, its `!` and the opening parenthesis: `debug!(`).
fn event_calls(text: &str, opener: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = text.chars().collect();
    let mut calls = Vec::new();
    let mut at = 0;
    while let Some(found) = text[char_offset(&chars, at)..].find(opener) {
        let start = at + text[char_offset(&chars, at)..][..found].chars().count();
        let mut i = start + opener.chars().count();
        let mut depth = 1;
        let mut code = String::from(opener);
        let mut message = String::new();
        while depth > 0 && i < chars.len() {
            let c = chars[i];
            if c == '"' {
                let mut literal = String::new();
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && chars.get(i + 1) == Some(&'\n') {
                        i += 2;
                        while i < chars.len() && chars[i].is_whitespace() {
                            i += 1;
                        }
                        continue;
                    }
                    if chars[i] == '\\' {
                        literal.push('\\');
                        i += 1;
                    }
                    if i < chars.len() {
                        literal.push(chars[i]);
                        i += 1;
                    }
                }
                i += 1;
                code.push_str("\"..\"");
                message = literal;
                continue;
            }
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
            }
            code.push(c);
            i += 1;
        }
        calls.push((
            code.split_whitespace().collect::<Vec<_>>().join(" "),
            message,
        ));
        at = i;
    }
    calls
}

/// The byte offset of the `n`th char of `chars` in the text they came from.
fn char_offset(chars: &[char], n: usize) -> usize {
    chars[..n].iter().map(|c| c.len_utf8()).sum()
}
