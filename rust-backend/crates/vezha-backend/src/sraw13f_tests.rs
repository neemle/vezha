//! VEZHA-29 S-RAW-13f, plain tier: the two registers the merge of the audit chain with batch 18 needed (QE-F2, QE-F3 of the S-RAW-13e QA).
//! Nothing here reads a clock.
//!
//! - QE-F2: **every pool a standalone container opens is a line of `STANDALONE_POOL_CLASSES`**, and every line is a pool a start opens. A
//!   source scan of the production code finds every call of the openers of such a pool (`open_mcp_store`, `open_agent_runtime`,
//!   `open_personal_channels`, `PgPool::incident_reads`, `PgPool::agent_runtime`) and compares the calls with the registry both ways, so a
//!   pool opened by a mode without a line, a line for a pool nobody opens, and a second site that opens one are each red. The budget of
//!   connections (`sraw13d_tests::connection_budget`) is the sum of the lines.
//! - QE-F3: the audit read is documented in `swagger.json` at the path the router serves it at, found in the route inventory by the
//!   handler's name, not typed.

use std::collections::BTreeMap;
use std::path::Path;

use crate::ServiceMode::{AlertEvaluator, Enrollment, Ingress, Notifications};
use crate::bootstrap::config::STANDALONE_POOL_CLASSES;

/// The calls of a standalone container's pool opener in the production code: the file, the call, the modes the call serves and the class of
/// pool it opens (a line of the registry for each of its modes). `build_grpc_runtime_state` is the one start both gRPC modes go through
/// (`run_enrollment_mode` and `run_ingress_mode` are its only callers: asserted below), and `spawn_aux_workers` starts the evaluator and the
/// notification worker in an arm each.
const OPENERS: [(&str, &str, &[crate::ServiceMode], &str); 5] = [
    (
        "bootstrap/enrolment_ingress.rs",
        "open_mcp_store(",
        &[Ingress, Enrollment],
        "favourites (the MCP store)",
    ),
    (
        "bootstrap/enrolment_ingress.rs",
        "open_agent_runtime(",
        &[Ingress, Enrollment],
        "agent",
    ),
    (
        "bootstrap/modes.rs",
        ".incident_reads()",
        &[AlertEvaluator],
        "incident reads",
    ),
    (
        "bootstrap/modes.rs",
        ".agent_runtime()",
        &[AlertEvaluator],
        "agent",
    ),
    (
        "bootstrap/modes.rs",
        "open_personal_channels(",
        &[Notifications],
        "favourites (the personal channels)",
    ),
];

/// Calls that READ the handle a start already built (the evaluator's loop asks `PgPool::incident_reads` and `PgPool::agent_runtime` for the
/// handle the start made: a `OnceLock` per pool, so the call opens nothing new). Listed so that a new reader is a decision.
const READERS: [(&str, &str, usize); 2] = [
    ("alert_eval.rs", ".incident_reads()", 2),
    ("alert_eval.rs", ".agent_runtime()", 1),
];

fn production_files() -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("a source directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&root, &mut files);
    let mut production = Vec::new();
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        // the same exclusions as `qa_pg2c8_every_production_start_of_an_in_tree_pool_is_known_and_says_whether_it_warns`
        if relative.contains("test")
            || relative.contains("harness")
            || relative.contains("characterization")
            || relative.contains("fixture")
            || relative.starts_with("fake_")
            || name == "alert_pipeline.rs"
            || name == "oidc_stub.rs"
        {
            continue;
        }
        let text = std::fs::read_to_string(&file)
            .expect("source")
            .replace("\r\n", "\n");
        let end = crate::source_corpus::production_end(&text);
        // comment lines are not calls (a doc that names an opener is not one)
        let code: String = text[..end]
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        production.push((relative, code));
    }
    production
}

/// The number of calls of `needle` in `code`, the definition of a function of that name (`fn name(`) not counted, and not the accessor of
/// the same name on the gRPC runtime's state (`self.state.agent_runtime()` hands out the handle the start gave the state: it opens
/// nothing; the pools are the in-tree `PgPool`'s methods of that name).
fn calls(code: &str, needle: &str) -> usize {
    code.match_indices(needle)
        .filter(|(at, _)| !code[..*at].ends_with("fn "))
        .filter(|(at, _)| !code[..*at].ends_with("state"))
        .count()
}

/// QE-F2: the pools the standalone containers open are the registry's, both ways.
#[test]
fn every_pool_a_standalone_container_opens_is_a_line_of_the_registry_and_every_line_is_opened() {
    let files = production_files();
    // 1. the calls of the openers in the production code are exactly the sites and the readers listed here
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (file, code) in &files {
        for needle in [
            "open_mcp_store(",
            "open_agent_runtime(",
            "open_personal_channels(",
            ".incident_reads()",
            ".agent_runtime()",
        ] {
            let n = calls(code, needle);
            if n > 0 {
                found.insert((file.clone(), needle.to_string()), n);
            }
        }
    }
    let mut expected: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (file, needle, _, _) in OPENERS {
        *expected
            .entry((file.to_string(), needle.to_string()))
            .or_default() += 1;
    }
    for (file, needle, n) in READERS {
        *expected
            .entry((file.to_string(), needle.to_string()))
            .or_default() += n;
    }
    assert_eq!(
        found, expected,
        "a pool of a standalone container is opened (or read) in a place this list does not know: the mode that opens it needs a line in \
         STANDALONE_POOL_CLASSES (config.rs), and the call a line in OPENERS (here)"
    );
    // 2. the two gRPC modes are the only callers of the start that opens their pools
    let (_, enrolment) = files
        .iter()
        .find(|(file, _)| file == "bootstrap/enrolment_ingress.rs")
        .expect("the file of the gRPC modes");
    assert_eq!(calls(enrolment, "build_grpc_runtime_state("), 2);
    assert_eq!(
        files
            .iter()
            .filter(|(file, _)| file != "bootstrap/enrolment_ingress.rs")
            .map(|(_, code)| calls(code, "build_grpc_runtime_state("))
            .sum::<usize>(),
        0,
        "a third caller of the gRPC runtime's start opens the MCP store and the agent pool in a mode this registry does not know"
    );
    assert!(
        enrolment.contains("let state = build_grpc_runtime_state(Some(guard), None).await?;")
            && enrolment
                .contains("let state = build_grpc_runtime_state(None, Some(guard)).await?;"),
        "the two callers are the enrolment start and the ingress start"
    );
    // 3. every call has a line for each mode it serves, and every line is served by a call
    let lines: Vec<(crate::ServiceMode, &str)> = STANDALONE_POOL_CLASSES
        .iter()
        .map(|(mode, class, _)| (*mode, *class))
        .collect();
    let mut unique = lines.clone();
    unique.sort_by_key(|(mode, class)| (format!("{mode:?}"), *class));
    unique.dedup();
    assert_eq!(
        unique.len(),
        lines.len(),
        "a line of the registry is typed twice"
    );
    let mut served: Vec<(crate::ServiceMode, &str)> = Vec::new();
    for (file, needle, modes, class) in OPENERS {
        for mode in modes {
            assert!(
                lines.contains(&(*mode, class)),
                "{file} calls `{needle}` for {mode:?}: STANDALONE_POOL_CLASSES has no `{class}` line for it"
            );
            served.push((*mode, class));
        }
    }
    for line in &lines {
        assert!(
            served.contains(line),
            "STANDALONE_POOL_CLASSES has a line {line:?} that no start opens"
        );
    }
}

/// QE-F3: the audit read is documented where it is routed. The route inventory (the oracle for the path: it is the router's own text) names
/// the handler `get_audit_by_cluster` once; `swagger.json` documents that path and no other for the audit read, and every path of the
/// `Audit` tag is a routed path. (The entry used to sit under `/api/audit/cluster/{cluster_id}`, which no router serves, with every
/// response it documents; the frontend never called it.)
#[test]
fn the_audit_read_is_documented_at_the_path_the_router_serves_it_at() {
    let routed = routed_audit_read_path();
    assert_eq!(routed, "/api/clusters/{cluster_id}/audit");
    let spec: serde_json::Value =
        serde_json::from_str(include_str!("swagger.json")).expect("swagger json");
    let paths = spec["paths"].as_object().expect("paths");
    let entry = &paths[&routed];
    assert!(
        entry["get"].is_object(),
        "the audit read is documented at the routed path"
    );
    assert!(
        !paths.contains_key("/api/audit/cluster/{cluster_id}"),
        "the unrouted path is gone"
    );
    // every path of the Audit tag is routed (the inventory is the whole route table)
    let inventory = include_str!("route_inventory.snap").replace("\r\n", "\n");
    let routed_paths: Vec<&str> = inventory
        .lines()
        .filter_map(|line| line.strip_prefix("route "))
        .filter_map(|rest| rest.split(" => ").next())
        .collect();
    for (path, item) in paths {
        let tagged_audit = item
            .as_object()
            .into_iter()
            .flat_map(|methods| methods.values())
            .any(|operation| {
                operation["tags"]
                    .as_array()
                    .is_some_and(|tags| tags.iter().any(|tag| tag == "Audit"))
            });
        if tagged_audit {
            assert!(
                routed_paths.contains(&path.as_str()),
                "the Audit tag documents {path}, which no router serves"
            );
        }
    }
}

/// The path the router serves the audit read at: the one `route` line of the inventory whose handler is `get_audit_by_cluster`.
pub(crate) fn routed_audit_read_path() -> String {
    let inventory = include_str!("route_inventory.snap").replace("\r\n", "\n");
    let at: Vec<&str> = inventory
        .lines()
        .filter(|line| line.starts_with("route ") && line.contains("get:get_audit_by_cluster"))
        .collect();
    assert_eq!(
        at.len(),
        1,
        "the audit read is routed once, by `get_audit_by_cluster`: {at:?}"
    );
    at[0]
        .strip_prefix("route ")
        .and_then(|rest| rest.split(" => ").next())
        .expect("a route line")
        .to_string()
}
