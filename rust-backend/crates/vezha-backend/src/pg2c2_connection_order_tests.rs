//! VEZHA-35 PG2c-2 (PG2c-1b QA F-1): NO HANDLER HOLDS A CONNECTION OF THE IN-TREE POOL WHILE IT ASKS A GATE OR A PERSISTENCE PORT.
//!
//! A gate and the persistence ports (`state.ports.cluster_access`, `.clusters`, `.favorites`) wait for a pool of their own: the
//! directory pool (8 connections, a 2 s acquire bound and a 2 s lock bound), the favourites' pool. A handler that takes a connection of
//! the in-tree pool FIRST and then asks a gate holds that connection for as long as the gate waits, so a stalled directory pool (a lock
//! on the member rows, a crowd) holds the in-tree pool (10 in production) through the handlers that wait for it and slows every route
//! that needs it, `/api/auth/me` (the sign-in read) among them: measured 0.21 s -> 4.03 s with 12 `GET server` waiting (PG2c-1b QA).
//! Thirty-eight handlers did; this scan keeps the next one from (plain tier: it reads the sources).
//!
//! The rule, per function of `src/http/**` and `src/mcp/**` outside the tests: between a connection's checkout
//! (`let guard = <pool>.get().await?;`) and its release (`drop(guard)` at the same depth, or the end of the block it was taken in),
//! the function calls none of [`GATES`] and names no persistence port ([`PERSISTENCE_PORTS`]); and a function that is GIVEN a
//! connection (a parameter of the driver's client or transaction type) calls none of them either. The fix is the ORDER (the gate, then
//! the connection) or a read in a block of its own whose connection goes back before the gate; [`STILL_HOLDING`] lists the handlers that
//! are not fixed yet, each with its reason, and may only shrink.

use std::path::{Path, PathBuf};

/// The gates and the readers behind them that wait for the directory pool (or ask the access port): a call to any is a wait that must
/// not be made with an in-tree connection in hand.
const GATES: &[&str] = &[
    "verify_server_access",
    "verify_server_role",
    "verify_server_admin_access",
    "verify_server_container_logs_access",
    "verify_server_manager_access",
    "verify_server_forensics_write_access",
    "verify_server_forensics_read_access",
    "verify_server_integrity_admin_access",
    "server_role_allows",
    "server_role_rank",
    "has_cluster_membership",
    "has_cluster_access_db",
    "get_member_role_db",
    "get_caller_cluster_role_db",
    "cluster_hidden_from_caller_db",
    "require_server_cluster_admin_db",
    "require_may_modify_cluster_object_db",
    "require_server_in_path_cluster",
    "require_license_of_cluster_owner_db",
    "require_total_license",
    "require_total_license_or_refuse",
    "require_integrity_license",
    "require_remote_session_allowed",
    "lookup_server_cluster",
    "get_server_cluster_id",
    "cluster_owner_for_route",
    "cluster_owner_for_membership_change",
    "licence_level_through_port",
    "customer_of_server",
    "admin_gate",
    // VEZHA-35 PG2c-3: the account standing of every authenticated request (the first read of a request) and the platform admin's
    // reads of a target user wait for the directory pool too
    "read_account_standing",
    "reject_by_standing",
    "reject_if_blocked_or_deleted",
    "reject_if_blocked_deleted_or_paused",
    "require_user",
    "require_user_from_token",
    "require_user_with",
    "require_user_allowing_paused",
    "require_admin",
    "account_standing_of",
    "customer_is_actionable",
    "target_is_platform_admin",
    "refuse_if_target_is_platform_admin",
];

/// The fields of `Ports` that are persistence: a call on one of them is a wait on a pool.
const PERSISTENCE_PORTS: &[&str] = &["cluster_access", "clusters", "favorites"];

/// Handlers that still hold a connection while they ask (file, function, reason). Empty: PG2c-2 fixed the 38 the PG2c-1b QA found.
/// An entry here is a debt with a name; the test fails when an entry is no longer needed (it may only shrink).
const STILL_HOLDING: &[(&str, &str, &str)] = &[];

#[derive(Debug, PartialEq, Eq)]
struct Hit {
    file: String,
    function: String,
    what: String,
}

/// `src` with every comment, string literal and character literal blanked out (replaced by spaces; newlines kept), so that a name in
/// a comment or a SQL text is no call.
fn blank(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let keep = |c: char| if c == '\n' { '\n' } else { ' ' };
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(keep(chars[i]));
                    i += 1;
                }
            }
        } else if c == 'r' && matches!(next, Some('"') | Some('#')) && {
            // a raw string: r"..", r#".."#
            let mut j = i + 1;
            while chars.get(j) == Some(&'#') {
                j += 1;
            }
            chars.get(j) == Some(&'"')
                && !chars[..i]
                    .last()
                    .is_some_and(|p| p.is_alphanumeric() || *p == '_')
        } {
            let mut hashes = 0;
            let mut j = i + 1;
            while chars[j] == '#' {
                hashes += 1;
                j += 1;
            }
            // j is at the opening quote
            out.extend(std::iter::repeat_n(' ', j - i + 1));
            i = j + 1;
            while i < chars.len() {
                if chars[i] == '"' && (0..hashes).all(|k| chars.get(i + 1 + k) == Some(&'#')) {
                    out.extend(std::iter::repeat_n(' ', hashes + 1));
                    i += hashes + 1;
                    break;
                }
                out.push(keep(chars[i]));
                i += 1;
            }
        } else if c == '"' {
            out.push(' ');
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' {
                    out.push(' ');
                    if let Some(&escaped) = chars.get(i + 1) {
                        out.push(keep(escaped));
                    }
                    i += 2;
                } else if chars[i] == '"' {
                    out.push(' ');
                    i += 1;
                    break;
                } else {
                    out.push(keep(chars[i]));
                    i += 1;
                }
            }
        } else if c == '\'' {
            // a character literal ('x', '\n', '\'') or a lifetime ('a)
            let is_literal = matches!(
                (next, chars.get(i + 2).copied()),
                (Some('\\'), _) | (Some(_), Some('\''))
            );
            if is_literal {
                out.push(' ');
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\\' {
                        out.push_str("  ");
                        i += 2;
                    } else if chars[i] == '\'' {
                        out.push(' ');
                        i += 1;
                        break;
                    } else {
                        out.push(' ');
                        i += 1;
                    }
                }
            } else {
                out.push(c);
                i += 1;
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// The production part of a file: up to its first `#[cfg(test)]`.
fn production(text: &str) -> &str {
    match text.find("#[cfg(test)]") {
        Some(at) => &text[..at],
        None => text,
    }
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Positions of the calls of `name` (`name(` at an identifier boundary, a path or a method receiver before it is fine).
fn call_sites(code: &str, name: &str) -> Vec<usize> {
    code.match_indices(name)
        .filter(|(at, _)| {
            let before = code[..*at].chars().next_back();
            let after = code[*at + name.len()..]
                .chars()
                .find(|c| !c.is_whitespace());
            !before.is_some_and(is_ident) && after == Some('(')
        })
        .map(|(at, _)| at)
        .collect()
}

/// Positions of a use of a persistence port: `.ports` then `.cluster_access` / `.clusters` / `.favorites`.
fn port_sites(code: &str) -> Vec<(usize, &'static str)> {
    let squeezed: Vec<(usize, char)> = code
        .char_indices()
        .filter(|(_, c)| !c.is_whitespace())
        .collect();
    let flat: String = squeezed.iter().map(|(_, c)| *c).collect();
    let mut found = Vec::new();
    for port in PERSISTENCE_PORTS {
        let needle = format!(".ports.{port}");
        for (at, _) in flat.match_indices(&needle) {
            let after = flat[at + needle.len()..].chars().next();
            if !after.is_some_and(is_ident) {
                found.push((squeezed[at].0, *port));
            }
        }
    }
    found
}

/// `(name, signature, body range)` of every `fn` with a body in `code`.
fn functions(code: &str) -> Vec<(String, String, std::ops::Range<usize>)> {
    let bytes: Vec<char> = code.chars().collect();
    let byte_at: Vec<usize> = code.char_indices().map(|(i, _)| i).collect();
    let mut out = Vec::new();
    for (at, _) in code.match_indices("fn ") {
        let before = code[..at].chars().next_back();
        if before.is_some_and(is_ident) {
            continue;
        }
        let rest = &code[at + 3..];
        let name: String = rest.chars().take_while(|c| is_ident(*c)).collect();
        if name.is_empty() {
            continue;
        }
        // the parameter list: the first `(` after the name (a generic list `<..>` has none), then its matching `)`
        let name_end = at + 3 + name.len();
        let Some(open) = code[name_end..].find('(').map(|p| p + name_end) else {
            continue;
        };
        let mut depth = 0i32;
        let mut close = None;
        for (i, c) in code[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else { continue };
        // the body: the first `{` or `;` after the parameter list (a `;` is a declaration without a body)
        let Some(rel) = code[close..].find(['{', ';']) else {
            continue;
        };
        let start = close + rel;
        if code[start..].starts_with(';') {
            continue;
        }
        let mut depth = 0i32;
        let mut end = None;
        for (i, c) in code[start..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(start + i + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else { continue };
        let _ = (&bytes, &byte_at);
        out.push((name, code[open..=close].to_string(), start..end));
    }
    out
}

/// The brace depth of every byte of `body` relative to its first byte.
fn depth_at(body: &str, position: usize) -> i32 {
    let mut depth = 0;
    for (i, c) in body.char_indices() {
        if i >= position {
            break;
        }
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// Every checkout of a connection that is BOUND (`let [mut] guard = ..get().await?;`) in `body`:
/// `(guard, where the statement ends, where the guard is released)`.
fn held_ranges(body: &str) -> Vec<(String, usize, usize)> {
    let mut found = Vec::new();
    for (at, _) in body.match_indices(".get()") {
        let after = body[at + 6..].trim_start();
        if !after.starts_with(".await") {
            continue;
        }
        // the statement this call is in: back to the previous `;`, `{` or `}`
        let statement_start = body[..at].rfind([';', '{', '}']).map_or(0, |p| p + 1);
        let statement = body[statement_start..at].trim_start();
        let Some(binding) = statement.strip_prefix("let ") else {
            continue;
        };
        let binding = binding.trim_start();
        let binding = binding.strip_prefix("mut ").unwrap_or(binding).trim_start();
        let name: String = binding.chars().take_while(|c| is_ident(*c)).collect();
        if name.is_empty() || !binding[name.len()..].trim_start().starts_with('=') {
            continue;
        }
        let Some(statement_end) = body[at..].find(';').map(|p| p + at + 1) else {
            continue;
        };
        // the guard is the whole value of the statement (`let g = pool.get().await?;`): `let n = pool.get().await?.query(..)` binds a
        // result, and the connection is a temporary that goes back at the end of that statement
        let tail: String = body[at..statement_end].split_whitespace().collect();
        if tail != ".get().await?;" {
            continue;
        }
        // the release: `drop(name)` at the same depth, or the first `}` that closes the block it was taken in
        let depth = depth_at(body, at);
        let mut release = body.len();
        let mut level = depth;
        for (i, c) in body[statement_end..].char_indices() {
            match c {
                '{' => level += 1,
                '}' => {
                    level -= 1;
                    if level < depth {
                        release = statement_end + i;
                        break;
                    }
                }
                _ => {}
            }
            if c == 'd'
                && level == depth
                && body[statement_end + i..].starts_with("drop(")
                && body[statement_end + i + 5..]
                    .trim_start()
                    .starts_with(name.as_str())
            {
                release = statement_end + i;
                break;
            }
        }
        found.push((name, statement_end, release));
    }
    found
}

/// The hits of one file's source.
fn scan(file: &str, text: &str) -> Vec<Hit> {
    let code = blank(production(text));
    let mut hits = Vec::new();
    for (name, signature, range) in functions(&code) {
        let body = &code[range.clone()];
        let mut gate_calls: Vec<(usize, String)> = Vec::new();
        for gate in GATES {
            // the gate's own definition is no call (`fn gate(`): its name is preceded by `fn ` and sits in the signature, outside
            // the body, so only bodies are searched here
            for at in call_sites(body, gate) {
                gate_calls.push((at, (*gate).to_string()));
            }
        }
        for (at, port) in port_sites(body) {
            gate_calls.push((at, format!(".ports.{port}")));
        }
        // a connection that is GIVEN to the function (a parameter of the driver's client or transaction type)
        let given = [
            "tokio_postgres::Client",
            "GenericClient",
            "pg_pool::Tx",
            "Tx<",
        ]
        .iter()
        .any(|t| signature.contains(t));
        if given && let Some((_, what)) = gate_calls.first() {
            hits.push(Hit {
                file: file.to_string(),
                function: name.clone(),
                what: format!("is given a connection and calls `{what}`"),
            });
        }
        for (guard, from, to) in held_ranges(body) {
            if let Some((_, what)) = gate_calls
                .iter()
                .filter(|(at, _)| *at >= from && *at < to)
                .min_by_key(|(at, _)| *at)
            {
                hits.push(Hit {
                    file: file.to_string(),
                    function: name.clone(),
                    what: format!(
                        "holds `{guard}` (a connection of the pool) while it calls `{what}`"
                    ),
                });
            }
        }
    }
    hits
}

/// The source files the rule covers: everything under `src/http` and `src/mcp` that is not a test.
fn covered_files() -> Vec<(String, PathBuf)> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if path.is_dir() {
                if name.ends_with("_tests") || name == "tests" {
                    continue;
                }
                walk(&path, base, out);
            } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, path));
            }
        }
    }
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    for dir in ["http", "mcp"] {
        walk(&base.join(dir), &base, &mut out);
    }
    out
}

#[test]
fn no_handler_holds_a_connection_of_the_in_tree_pool_while_it_asks_a_gate_or_a_port() {
    let files = covered_files();
    assert!(
        files.len() >= 30,
        "{} files scanned: the rule covers every file of http/ and mcp/",
        files.len()
    );
    let mut hits = Vec::new();
    let mut functions_scanned = 0;
    let mut checkouts = 0;
    for (rel, path) in &files {
        let text = std::fs::read_to_string(path).expect("read a source");
        let code = blank(production(&text));
        for (_, _, range) in functions(&code) {
            functions_scanned += 1;
            checkouts += held_ranges(&code[range]).len();
        }
        hits.extend(scan(rel, &text));
    }
    // the scan is not an empty one: the handlers still take their connections (after the gates), and there are hundreds of functions
    assert!(
        functions_scanned > 400,
        "{functions_scanned} functions scanned"
    );
    assert!(
        checkouts > 60,
        "{checkouts} bound checkouts seen: the scan lost the connections"
    );
    let allowed: Vec<_> = STILL_HOLDING
        .iter()
        .map(|(file, function, _)| (file.to_string(), function.to_string()))
        .collect();
    let unexpected: Vec<_> = hits
        .iter()
        .filter(|h| !allowed.contains(&(h.file.clone(), h.function.clone())))
        .collect();
    assert!(
        unexpected.is_empty(),
        "handlers that hold a connection of the in-tree pool while they wait for the directory pool (PG2c-1b QA F-1): take the gate read BEFORE the connection, or read in a block of its own whose connection goes back first:\n{unexpected:#?}"
    );
    for (file, function, reason) in STILL_HOLDING {
        assert!(
            hits.iter()
                .any(|h| h.file == *file && h.function == *function),
            "{file}::{function} is listed as still holding ({reason}) but the scan finds nothing: remove the entry"
        );
    }
}

// -- the scan itself is red on what it must find, and quiet on what it must not -----------------------------------------------------

fn hits_of(source: &str) -> Vec<String> {
    scan("probe.rs", source)
        .into_iter()
        .map(|h| format!("{}: {}", h.function, h.what))
        .collect()
}

#[test]
fn the_scan_finds_a_gate_asked_while_a_connection_is_held() {
    let found = hits_of(
        "async fn bad(state: &AppState) { let pool = &state.business_db; let _g = pool.get().await?; \
         let client = &*_g; require_server_cluster_admin_db(&state, None, id, &auth).await?; client.query(a).await; }",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("holds `_g`") && found[0].contains("require_server_cluster_admin_db")
    );
    // a port method, by its field
    let found = hits_of(
        "async fn bad(state: &AppState) { let mut conn = state.business_db.get().await?; \
         let owner = state.ports.clusters.owner(id).await?; conn.begin().await; }",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains(".ports.clusters"));
    // the ports are named across a line break and spaces, as rustfmt writes them
    let found = hits_of(
        "async fn bad(state: &AppState) { let g = pool.get().await?; let o = state\n    .ports\n    .cluster_access\n    .owner(c)\n    .await?; g.query(a).await; }",
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn the_scan_is_quiet_when_the_gate_comes_first_or_the_connection_goes_back_before_it() {
    // the gate, then the connection
    assert!(hits_of(
        "async fn ok(state: &AppState) { has_cluster_access_db(&state, c, o, &auth).await?; let g = pool.get().await?; g.query(a).await; }"
    )
    .is_empty());
    // a read in a block of its own: the connection goes back at the closing brace
    assert!(hits_of(
        "async fn ok(state: &AppState) { let row = { let g = pool.get().await?; g.query_opt(a).await? }; \
         get_member_role_db(&state, c, o, &auth).await?; let h = pool.get().await?; h.execute(b).await; }"
    )
    .is_empty());
    // an explicit drop at the same depth
    assert!(
        hits_of(
            "async fn ok(state: &AppState) { let g = pool.get().await?; g.query(a).await; drop(g); \
         get_caller_cluster_role_db(&state, c, &auth).await?; }"
        )
        .is_empty()
    );
    // a name in a comment or a string is no call
    assert!(hits_of(
        "async fn ok(state: &AppState) { let g = pool.get().await?; // has_cluster_access_db(\n let sql = \"get_member_role_db(\"; g.query(sql).await; }"
    )
    .is_empty());
    // a temporary connection (not bound) is not held across the next statement
    assert!(hits_of(
        "async fn ok(state: &AppState) { let n = state.business_db.get().await?.query_one(a).await?; get_member_role_db(&state, c, o, &auth).await?; }"
    )
    .is_empty());
}

#[test]
fn the_scan_finds_a_function_that_is_given_a_connection_and_asks_a_gate() {
    let found = hits_of(
        "async fn helper(client: &tokio_postgres::Client, state: &AppState) { has_cluster_access_db(state, c, o, auth).await?; client.query(a).await; }",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("is given a connection"));
    // a drop of ANOTHER guard of the same name later does not release this one early
    let found = hits_of(
        "async fn bad(state: &AppState) { let g = pool.get().await?; if x { drop(g); } get_member_role_db(&state, c, o, &auth).await?; g.query(a).await; }",
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn the_still_holding_list_is_empty_and_may_only_shrink() {
    assert!(
        STILL_HOLDING.is_empty(),
        "PG2c-2 fixed every handler the QA found; an entry is a new debt and needs the owner's eye: {STILL_HOLDING:?}"
    );
}
