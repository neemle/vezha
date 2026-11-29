//! VEZHA-36 O2, plain tier: the census of the backend's CURRENT Redis usage, read from its source, and the key names, commands and
//! bounds the adapter reproduces pinned against it. These tests read `rust-backend/crates/vezha-backend/src` (a sibling crate: nothing
//! is linked, only text is read) and are the reason the adapter's key builders, arguments and bounds cannot drift from the code
//! they replace. O2b moves the call sites onto the port; each test says what happens to it then (`O2b:`).
//!
//! The reading is of the text with ALL whitespace removed (`squash`), so a rustfmt re-wrap does not matter, and of the production part
//! of a file (before an inline `#[cfg(test)] mod`). A file is taken as test code by its name (`tests`, `_tests`, `stub`, `harness`,
//! `fake_agent`, `legacy`: the oracle of the retired Redis window), which is the convention of the backend.
//!
//! F6 (the Requirements of `## VEZHA-36 O0 QA-fix batch and merge`): of the eight `MODE`s only `business-api` builds an `AppState`, so
//! `AppState.ports` reaches only that mode; `enrollment` and `ingress` build a `GrpcRuntimeState` that holds the Redis connection
//! itself. `the_modes_that_hold_a_redis_connection_are_exactly_these` is the census a `ports_for_mode(..)` has to cover.

use std::fs;
use std::path::{Path, PathBuf};

use uuid::Uuid;
use vezha_adapter_redis::{DEFAULT_COMMAND_TIMEOUT, keys};

fn backend_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../vezha-backend/src")
}

fn read(rel: &str) -> String {
    let path = backend_src().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The production part of a file: up to an inline test MODULE (`#[cfg(test)]` on the line before `mod`), if it has one. A
/// `#[cfg(test)]` on a single item is not the end of the production code.
fn production(rel: &str) -> String {
    let text = read(rel);
    match text.find("#[cfg(test)]\nmod ") {
        Some(at) => text[..at].to_string(),
        None => text,
    }
}

fn squash(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

fn is_test_code(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.split('/').any(|part| {
        part.starts_with("tests")
            || part.contains("_tests")
            || part.contains("stub")
            || part.contains("harness")
            || part.contains("fake_agent")
            || part.contains("legacy")
            || part.contains("characterization")
    })
}

fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("read a backend directory") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            walk(&path, base, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

/// Every production file of the backend (by the naming convention above), with its production text squashed.
fn production_files() -> Vec<(String, String)> {
    let base = backend_src();
    let mut all = Vec::new();
    walk(&base, &base, &mut all);
    all.sort();
    all.into_iter()
        .filter(|rel| !is_test_code(rel))
        .map(|rel| {
            let text = squash(&production(&rel));
            (rel, text)
        })
        .collect()
}

fn files_containing(needle: &str) -> Vec<String> {
    let needle = squash(needle);
    production_files()
        .into_iter()
        .filter(|(_, text)| text.contains(&needle))
        .map(|(rel, _)| rel)
        .collect()
}

/// The number written after `anchor`, then `opener` (`from_secs(`), in the squashed text of a file.
fn number_after(rel: &str, anchor: &str, opener: &str) -> u64 {
    let text = squash(&production(rel));
    let at = text
        .find(&squash(anchor))
        .unwrap_or_else(|| panic!("{rel}: no {anchor}"));
    let rest = &text[at..];
    let from = rest
        .find(opener)
        .unwrap_or_else(|| panic!("{rel}: no {opener} after {anchor}"))
        + opener.len();
    let digits: String = rest[from..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits
        .parse()
        .unwrap_or_else(|_| panic!("{rel}: no number after {anchor} {opener}"))
}

const SERVER: Uuid = Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);

// ---------------------------------------------------------------------------------------------------- the commands

#[test]
fn the_backend_issues_exactly_three_redis_commands_in_production() {
    let mut commands: Vec<(String, String)> = Vec::new();
    for (rel, text) in production_files() {
        let mut rest = text.as_str();
        while let Some(at) = rest.find("redis::cmd(\"") {
            let after = &rest[at + "redis::cmd(\"".len()..];
            let name: String = after.chars().take_while(|c| *c != '"').collect();
            commands.push((rel.clone(), name));
            rest = after;
        }
    }
    assert_eq!(
        commands,
        vec![
            ("grpc_modes/nats_dispatch.rs".to_string(), "SET".to_string()),
            ("http/telemetry_live.rs".to_string(), "GET".to_string()),
            ("nonce_cache.rs".to_string(), "SET".to_string()),
        ],
        "a new Redis command in production is a new port operation: decide it in vezha-application first (O2 port set)"
    );
}

#[test]
fn the_telemetry_write_is_set_key_value_ex_30() {
    // O2b: replaced by `put_latest_telemetry(server, bytes, Duration::from_secs(30))`; this test goes with the literal.
    let text = squash(&production("grpc_modes/nats_dispatch.rs"));
    assert!(
        text.contains(&squash(
            r#"redis::cmd("SET").arg(&key).arg(&bytes).arg("EX").arg(30_u32).query_async(&mut conn)"#
        )),
        "the command of publish_telemetry_to_redis changed"
    );
    assert!(text.contains(&squash(
        r#"let key = format!("vezha:telemetry:{server_id}");"#
    )));
}

#[test]
fn the_telemetry_read_is_get_key_read_as_a_vec_of_bytes() {
    let text = squash(&production("http/telemetry_live.rs"));
    assert!(text.contains(&squash(
        r#"let bytes: Vec<u8> = tokio::time::timeout(TELEMETRY_REDIS_TIMEOUT, redis::cmd("GET").arg(&key).query_async(&mut conn),).await.ok()?.ok()?;"#
    )), "the read of read_telemetry_from_redis changed: it reads a `Vec<u8>`, so a nil reply is an EMPTY sample today (F5)");
    assert!(text.contains(&squash(
        r#"let key = format!("vezha:telemetry:{server_id}");"#
    )));
}

#[test]
fn the_nonce_claim_is_set_key_1_nx_ex_seconds() {
    let text = squash(&production("nonce_cache.rs"));
    assert!(
        text.contains(&squash(
            r#"redis::cmd("SET").arg(&key).arg(1u8).arg("NX").arg("EX").arg(seconds).query_async(&mut conn).await"#
        )),
        "the command of ReplayGuard::admit_inner changed"
    );
    assert!(text.contains(&squash(
        r#"let key = format!("vezha:hello-nonce:{server}:{}", hex::encode(nonce_key(nonce)));"#
    )));
    // the digest the caller will hand over is the first 16 bytes of the SHA-256 of the nonce
    assert!(text.contains(&squash("key.copy_from_slice(&digest[..16]);")));
    assert!(text.contains(&squash("let digest = Sha256::digest(nonce.as_bytes());")));
    // the reply is `Option<String>`: a value is set, nil is a replay
    assert!(text.contains(&squash(
        "let reply: Result<Option<String>, redis::RedisError>"
    )));
}

// --------------------------------------------------------------------------------------------------------- keys

#[test]
fn the_telemetry_key_the_adapter_builds_is_the_one_the_backend_formats() {
    let template = "vezha:telemetry:{server_id}";
    for rel in ["grpc_modes/nats_dispatch.rs", "http/telemetry_live.rs"] {
        assert!(
            squash(&production(rel)).contains(&squash(&format!("format!(\"{template}\")"))),
            "{rel}"
        );
    }
    let backend = template.replace("{server_id}", &SERVER.to_string());
    assert_eq!(keys::telemetry_key(SERVER), backend);
    assert_eq!(
        files_containing("\"vezha:telemetry:"),
        vec![
            "grpc_modes/nats_dispatch.rs".to_string(),
            "http/telemetry_live.rs".to_string()
        ],
        "O2b: the two literals go; the key is the adapter's alone"
    );
}

#[test]
fn the_nonce_key_the_adapter_builds_is_the_one_the_backend_formats() {
    let digest: Vec<u8> = (0u8..16).collect();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let backend = "vezha:hello-nonce:{server}:{}"
        .replace("{server}", &SERVER.to_string())
        .replace("{}", &hex);
    assert_eq!(keys::hello_nonce_key(SERVER, &digest), backend);
    assert_eq!(
        files_containing("\"vezha:hello-nonce:"),
        vec!["nonce_cache.rs".to_string()],
        "O2b: the literal goes"
    );
}

#[test]
fn no_other_key_family_is_written_under_the_vezha_colon_prefix() {
    // every string literal that starts `vezha:` in production code is one of the two families (the NATS subjects use `vezha.`)
    let mut seen = Vec::new();
    for (rel, text) in production_files() {
        let mut rest = text.as_str();
        while let Some(at) = rest.find("\"vezha:") {
            let after = &rest[at + 1..];
            let literal: String = after.chars().take_while(|c| *c != '"').collect();
            seen.push((rel.clone(), literal));
            rest = after;
        }
    }
    for (rel, literal) in &seen {
        assert!(
            literal.starts_with(keys::TELEMETRY_PREFIX)
                || literal.starts_with(keys::HELLO_NONCE_PREFIX),
            "{rel}: a Redis-looking literal {literal} that the port set does not know"
        );
    }
    assert_eq!(
        seen.len(),
        3,
        "the three formats: two telemetry, one nonce: {seen:?}"
    );
}

// --------------------------------------------------------------------------------------------------------- bounds

#[test]
fn the_callers_bounds_are_two_seconds_two_seconds_and_half_a_second() {
    assert_eq!(
        number_after(
            "http/telemetry_live.rs",
            "TELEMETRY_REDIS_TIMEOUT:",
            "from_secs("
        ),
        2
    );
    assert_eq!(
        number_after("grpc_modes.rs", "REDIS_PUBLISH_BOUND:", "from_secs("),
        2
    );
    assert_eq!(
        number_after("nonce_cache.rs", "REDIS_BOUND:", "from_millis("),
        500
    );
    // the adapter's backstop is the longest of them: it never fires before a caller's own bound
    assert_eq!(DEFAULT_COMMAND_TIMEOUT.as_millis(), 2000);
}

// ------------------------------------------------------------------------------------------------------ connection

#[test]
fn the_connect_of_the_backend_is_the_one_the_adapter_reproduces() {
    let text = squash(&production("bootstrap/config.rs"));
    // the address forms
    assert!(text.contains(&squash(
        r#"let url = if addr.starts_with("redis://") { addr.clone() } else { format!("redis://{addr}") };"#
    )));
    // a ConnectionManager, four attempts with these pauses, a pause after every failure
    assert!(text.contains(&squash("for backoff_secs in [1_u64, 2, 5, 10] {")));
    assert!(text.contains(&squash(
        "redis::aio::ConnectionManager::new(client.clone()).await"
    )));
    assert!(text.contains(&squash(
        "tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;"
    )));
    // an address that does not parse is None at once
    assert!(text.contains(&squash("let client = redis::Client::open(url).ok()?;")));
    assert_eq!(vezha_adapter_redis::CONNECT_BACKOFF_SECS, [1, 2, 5, 10]);
    assert_eq!(
        vezha_adapter_redis::redis_url("redis:6379"),
        "redis://redis:6379"
    );
}

#[test]
fn the_variable_is_redis_connection_and_unset_means_no_cache() {
    let text = squash(&production("bootstrap/config.rs"));
    assert!(text.contains(&squash(r#"env::var("REDIS_CONNECTION").ok()?"#)));
    assert!(text.contains(&squash(r#"redis_addr: lookup("REDIS_CONNECTION"),"#)));
    assert!(text.contains(&squash(
        "let redis_conn = match redis_addr { Some(addr) => connect_redis_at(addr).await,"
    )));
}

// ------------------------------------------------------------------------------------------------------- F6: modes

#[test]
fn the_service_modes_are_the_eight_the_requirements_name() {
    let text = production("bootstrap/modes.rs");
    let start = text.find("enum ServiceMode {").expect("the enum");
    let body = &text[start..];
    let body = &body[..body.find('}').unwrap()];
    let mut variants: Vec<&str> = body
        .lines()
        .skip(1)
        .map(|l| l.trim().trim_end_matches(','))
        .filter(|l| !l.is_empty())
        .collect();
    variants.sort_unstable();
    assert_eq!(
        variants,
        vec![
            "AlertEvaluator",
            "AuditExport",
            "BusinessApi",
            "DbMigrator",
            "Enrollment",
            "Ingress",
            "LiveView",
            "Notifications"
        ]
    );
}

#[test]
fn only_the_business_api_builds_an_app_state() {
    // F6: `AppState.ports` reaches that mode only
    let builders = files_containing("build_app_state(");
    assert!(
        builders.contains(&"bootstrap/business_api.rs".to_string()),
        "{builders:?}"
    );
    for rel in [
        "bootstrap/enrolment_ingress.rs",
        "bootstrap/modes.rs",
        "bootstrap/utility.rs",
    ] {
        let text = squash(&production(rel));
        assert!(
            !text.contains("build_app_state("),
            "{rel} builds an AppState: the F6 census changed"
        );
        assert!(
            !text.contains("AppState{"),
            "{rel} builds an AppState: the F6 census changed"
        );
    }
    assert_eq!(
        files_containing("Arc::new(AppState {"),
        vec!["bootstrap/config.rs".to_string()],
        "the one AppState literal"
    );
}

#[test]
fn the_modes_that_hold_a_redis_connection_are_exactly_these() {
    // the connection is made in two places: `build_app_state_from` (business-api, through `connect_redis_at`) and
    // `build_grpc_runtime_state` (enrollment and ingress, through `connect_redis`)
    let connects = files_containing("connect_redis(");
    assert_eq!(
        connects,
        vec![
            "bootstrap/config.rs".to_string(),
            "bootstrap/enrolment_ingress.rs".to_string()
        ]
    );
    let config = squash(&production("bootstrap/config.rs"));
    assert!(config.contains("Some(addr)=>connect_redis_at(addr).await"));
    let enrol = squash(&production("bootstrap/enrolment_ingress.rs"));
    assert!(enrol.contains("letredis_conn=connect_redis().await;"));
    // enrollment and ingress both go through that builder, with different guards
    assert!(
        enrol.contains("build_grpc_runtime_state(Some(guard),None)"),
        "enrollment"
    );
    assert!(
        enrol.contains("build_grpc_runtime_state(None,Some(guard))"),
        "ingress"
    );
    // the embedded ingress of the business API shares the AppState's connection
    assert!(
        enrol.contains("state.redis_conn.clone()"),
        "the embedded gRPC runtime"
    );
    // the other four modes (live-view, alert-evaluator, notifications, audit-export) hold none: the evaluator's windows left Redis
    // in VEZHA-21, live-view only REQUIRES the variable to be set (an environment check), and nothing in modes.rs connects
    let modes = squash(&production("bootstrap/modes.rs"));
    assert!(
        !modes.contains("connect_redis"),
        "a worker mode now connects to Redis: thread the port into it (F6)"
    );
    assert!(!modes.contains("ConnectionManager"));
    // and the only structs that store a connection are the three that are listed
    let holders = files_containing("redis::aio::ConnectionManager");
    assert_eq!(
        holders,
        vec![
            "app_state.rs".to_string(),
            "bootstrap/config.rs".to_string(),
            "bootstrap/enrolment_ingress.rs".to_string(),
            "grpc_modes.rs".to_string(),
            "grpc_modes/agent_stream.rs".to_string(),
            "grpc_modes/nats_dispatch.rs".to_string(),
            "http/telemetry_live.rs".to_string(),
            "nonce_cache.rs".to_string(),
        ],
        "O2b threads the port through exactly these"
    );
}

#[test]
fn live_view_requires_the_variable_and_connects_to_nothing() {
    let text = squash(&production("bootstrap/modes.rs"));
    assert!(text.contains(&squash(
        r#"ServiceMode::LiveView => AuxModeProfile { description: "Live-view stream aggregator", requires_business_db: true, requires_metrics_db: false, required_env: &["REDIS_CONNECTION"], },"#
    )));
}
