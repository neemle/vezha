//! VEZHA-35 PG2b QA: the ATOMICITY of check and action, made a property of the source (plain tier, reads the handlers' text).
//!
//! No handler that asks an access helper runs the check and its write in ONE transaction: the helper is called before `begin()` in every
//! one of them, so a membership removed between the check and the write is let through, on the old code (the check ran on the same
//! connection, as its own autocommit statement) and on the new (the check runs on a connection of the repositories' pool). The
//! database tier shows it (`qa_pg2b_diff::qa_a_membership_removed_between_the_check_and_the_write_is_let_through_alike`, six routes,
//! the same answers on both trees). This test keeps it from changing UNNOTICED: a helper called after a `begin()` of its handler would
//! read the facts on a connection of the repositories' pool while the write is in an open transaction of the in-tree pool (two
//! sessions, two snapshots: the check could not see the transaction's own earlier writes, which the old same-connection check did), and
//! that is a change that wants a decision, not a refactor.

use std::path::Path;

/// The helpers whose call is "the check".
const HELPERS: [&str; 7] = [
    "get_caller_cluster_role_db(",
    "has_cluster_access_db(",
    "get_member_role_db(",
    "cluster_hidden_from_caller_db(",
    "require_may_modify_cluster_object_db(",
    "require_server_cluster_admin_db(",
    "server_role_rank_with(",
];

/// The files whose handlers call them.
const FILES: [&str; 9] = [
    "http/alerts.rs",
    "http/clusters.rs",
    "http/servers.rs",
    "http/licences.rs",
    "http/metrics_routes.rs",
    "http/server_ops.rs",
    "http/favorites.rs",
    "http/audit.rs",
    "mcp/admin.rs",
];

/// What opens a transaction of the in-tree pool.
const BEGINS: [&str; 3] = [".begin()", ".begin_with(", ".transaction()"];

fn source(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(file);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .replace("\r\n", "\n")
}

/// `(name, lines)` of the functions of a file: a function starts at column 0 (`fn`, `async fn`, `pub(crate) [async] fn`) and ends at the
/// next one. Comment lines are dropped.
fn functions(text: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.lines() {
        let head = line.strip_prefix("pub(crate) ").unwrap_or(line);
        let head = head.strip_prefix("async ").unwrap_or(head);
        if let Some(rest) = head.strip_prefix("fn ") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            out.push((name, Vec::new()));
            continue;
        }
        if line.trim_start().starts_with("//") {
            continue;
        }
        if let Some((_, lines)) = out.last_mut() {
            lines.push(line.to_string());
        }
    }
    out
}

#[test]
fn qa_no_handler_asks_an_access_helper_inside_an_open_transaction() {
    let mut calls = 0;
    let mut after_a_begin = Vec::new();
    for file in FILES {
        for (name, lines) in functions(&source(file)) {
            let first_begin = lines
                .iter()
                .position(|l| BEGINS.iter().any(|b| l.contains(b)));
            for (n, line) in lines.iter().enumerate() {
                if HELPERS.iter().any(|h| line.contains(h)) {
                    calls += 1;
                    if first_begin.is_some_and(|b| n > b) {
                        after_a_begin.push(format!("{file}: {name} (line {n} of the function)"));
                    }
                }
            }
        }
    }
    assert!(
        after_a_begin.is_empty(),
        "an access helper is called after a transaction was opened in: {after_a_begin:?}"
    );
    // the scan sees the handlers (the 47-odd call sites of the slice): a scan that finds none is a scan that broke
    assert!(
        calls >= 40,
        "the scan found only {calls} calls of the helpers"
    );
}

/// The scan really sees a call after a `begin()`: the same functions, on a text that has one.
#[test]
fn qa_the_scan_sees_a_helper_called_after_a_begin() {
    let text = "pub(crate) async fn handler() {\n    let mut tx = conn.begin().await;\n    let rank = get_caller_cluster_role_db(&state, id, &auth).await;\n}\n";
    let functions = functions(text);
    assert_eq!(functions.len(), 1);
    let lines = &functions[0].1;
    let begin = lines
        .iter()
        .position(|l| BEGINS.iter().any(|b| l.contains(b)))
        .expect("a begin");
    let helper = lines
        .iter()
        .position(|l| HELPERS.iter().any(|h| l.contains(h)))
        .expect("a helper");
    assert!(helper > begin);
}
