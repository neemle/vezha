//! VEZHA-36 O2 (reworked in O2b), plain tier: the census of the backend's Redis usage, read from its source. These tests read
//! `rust-backend/crates/vezha-backend/src` (a sibling crate: nothing is linked, only text is read).
//!
//! In O2 they pinned the key names, the commands and the bounds the adapter reproduced against the code it was going to replace (the
//! telemetry write, the telemetry read, the hello nonce claim, `connect_redis_at`). O2b moved the call sites onto the port and **deleted
//! those tests together with the literals they read** (B6 of the acceptance list), each only after an equivalent pin existed elsewhere:
//!
//! | deleted census test | what it pinned | where the pin is now |
//! |---|---|---|
//! | `the_backend_issues_exactly_three_redis_commands_in_production` | three `redis::cmd` in the backend | `the_backends_production_code_names_no_redis_client_no_command_and_no_key` (below: NONE) and `check-adapter-redis-deps.sh` (SET and GET only, in `cache.rs`) |
//! | `the_telemetry_write_is_set_key_value_ex_30` | `SET key bytes EX 30` | `model_redis.rs` (the bytes the adapter sends), `real_redis.rs` (key, value and TTL read back), and the backend's golden `grpc_modes/redis_golden_tests.rs` (`golden_the_telemetry_write_is_one_set_with_the_key_the_protobuf_bytes_and_ex_30`) and its real-Redis twin |
//! | `the_telemetry_read_is_get_key_read_as_a_vec_of_bytes` | `GET key`, a miss reads as an EMPTY sample (F5) | `real_redis.rs` `f5_*` (the adapter reads `Option<Vec<u8>>`), the golden (`golden_a_miss_reads_as_no_sample_f5`, `golden_the_live_stream_for_a_server_with_no_sample_anywhere_is_the_no_data_comment`) |
//! | `the_nonce_claim_is_set_key_1_nx_ex_seconds` | `SET key 1 NX EX n`, the digest (first 16 bytes of the SHA-256) | `qa_o2.rs` (20 independent vectors, plain and real), the golden's 20 vectors (`golden_the_nonce_claim_is_one_set_nx_ex_with_the_key_of_the_vector_table`), `keys_tests.rs` |
//! | `the_telemetry_key_the_adapter_builds_is_the_one_the_backend_formats`, `the_nonce_key_..._formats` | the adapter's key builders equal the backend's `format!` | `keys_tests.rs` (golden strings written by hand), the golden of the backend through the port (the keys the stub received) |
//! | `no_other_key_family_is_written_under_the_vezha_colon_prefix` | three `"vezha:` literals, none else | `the_backends_production_code_names_no_redis_client_no_command_and_no_key` (ZERO), the arch gate (`infra-literal-redis` rows of the backend: 0) |
//! | `the_connect_of_the_backend_is_the_one_the_adapter_reproduces` | the loop of four attempts and the pauses | `connect_tests.rs`, `model_redis.rs`, `startup_o2b.rs` (the start-up bound), `real_redis_startup.rs` (the reconnect); the old loop is gone: F1 and F2 |
//! | `the_variable_is_redis_connection_and_unset_means_no_cache` | `env::var("REDIS_CONNECTION")`, `connect_redis_at(addr)` | `the_variable_is_redis_connection_and_unset_means_a_disabled_cache` (below, repointed) |
//!
//! What stays and what was repointed (F6 of `## VEZHA-36 O0 QA-fix batch and merge`): of the eight `MODE`s only `business-api` builds an
//! `AppState`, so `AppState.ports` reaches only that mode; `enrollment` and `ingress` build a `GrpcRuntimeState` that holds the cache
//! port itself. `the_modes_that_hold_the_cache_are_exactly_these` is the census a `ports_for_mode(..)` has to cover.
//!
//! The reading is of the text with ALL whitespace removed (`squash`), so a rustfmt re-wrap does not matter, and of the production part
//! of a file (before an inline `#[cfg(test)] mod`). A file is taken as test code by its name (`tests`, `_tests`, `stub`, `harness`,
//! `fake_agent`, `legacy`: the oracle of the retired Redis window), which is the convention of the backend.

use std::fs;
use std::path::{Path, PathBuf};

use vezha_adapter_redis::DEFAULT_COMMAND_TIMEOUT;

fn backend_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../vezha-backend/src")
}

fn read(rel: &str) -> String {
    let path = backend_src().join(rel);
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .replace("\r\n", "\n")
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

// ----------------------------------------------------------------------------------------------------- B6: nothing left

/// B6 of the acceptance list: no `redis` client, no Redis command and no key literal in the backend's PRODUCTION code. The client is a
/// `[dev-dependencies]` entry of the backend (so production code that names it does not compile; `check-adapter-redis-deps.sh` refuses
/// it anywhere else), the key families are the adapter's (`keys.rs`), the commands too (`cache.rs`): this reads the text, and the arch
/// gate's `infra-literal-redis` rows (0 for the backend) count the same thing from the other side.
#[test]
fn the_backends_production_code_names_no_redis_client_no_command_and_no_key() {
    // `redis::` as a PATH of the client: not the tail of `vezha_adapter_redis::`
    fn names_client_path(text: &str) -> bool {
        text.match_indices("redis::").any(|(at, _)| {
            !text[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        })
    }
    let mut found = Vec::new();
    for (rel, text) in production_files() {
        if names_client_path(&text) {
            found.push((rel.clone(), "redis::"));
        }
        for needle in [
            "externcrateredis",
            "useredis",
            "\"vezha:",
            "connect_redis",
            "ConnectionManager",
        ] {
            if text.contains(needle) {
                found.push((rel.clone(), needle));
            }
        }
    }
    assert_eq!(
        found,
        Vec::<(String, &str)>::new(),
        "the backend's production code must go through the cache port: the client, the commands and the keys are the adapter's"
    );
}

// --------------------------------------------------------------------------------------------------------- bounds

#[test]
fn the_callers_bounds_are_two_seconds_a_second_and_a_half_and_half_a_second() {
    assert_eq!(
        number_after(
            "http/telemetry_live.rs",
            "TELEMETRY_REDIS_TIMEOUT:",
            "from_secs("
        ),
        2
    );
    // VEZHA-36 O2b QA, F-A: the telemetry write's bound is 1.5 s, STRICTLY shorter than the adapter's 2 s (the manager's response and
    // connection timeouts and the backstop). At 2 s and 2 s the adapter's error won the tie inside the PublishGate's `timeout`, the gate
    // saw a failed publish and never paused: a Redis that answers nothing held the agent loop 2 s for EVERY sample (before O2b: one bound,
    // then the pause)
    // (the constant stands in `grpc_modes/hub_types.rs` since VEZHA-37 G1h, step d1)
    let publish_ms = number_after(
        "grpc_modes/hub_types.rs",
        "REDIS_PUBLISH_BOUND:",
        "from_millis(",
    );
    assert_eq!(publish_ms, 1500);
    assert_eq!(
        number_after("nonce_cache.rs", "REDIS_BOUND:", "from_millis("),
        500
    );
    // the adapter's backstop is the longest of them: it never fires before a caller's own bound (the read's bound ties with it, which is
    // harmless: a read has no pause machinery, an error and a timeout are both "no sample")
    assert_eq!(DEFAULT_COMMAND_TIMEOUT.as_millis(), 2000);
    assert!(
        u128::from(publish_ms) < DEFAULT_COMMAND_TIMEOUT.as_millis(),
        "the gate's bound must be shorter than the adapter's, or the gate never sees a timeout"
    );
}

// ------------------------------------------------------------------------------------------------------ connection

#[test]
fn the_variable_is_redis_connection_and_unset_means_a_disabled_cache() {
    let text = squash(&production("bootstrap/config.rs"));
    // the variable is read in the two places that read it (the business API's configuration and the enrollment / ingress modes)
    assert!(text.contains(&squash(r#"env::var("REDIS_CONNECTION").ok()"#)));
    assert!(text.contains(&squash(r#"redis_addr: lookup("REDIS_CONNECTION"),"#)));
    // the composition: no address (or one the client cannot parse) is a DisabledCache, an address is a RedisCache over ONE bounded attempt
    assert!(text.contains(&squash(
        "pub(crate) async fn cache_from_addr(addr: Option<String>) -> SharedCache {"
    )));
    assert!(text.contains(&squash(
        "let Some(addr) = addr else { return Arc::new(vezha_adapter_redis::DisabledCache); };"
    )));
    assert!(text.contains(&squash(
        "match vezha_adapter_redis::RedisCache::connect(&addr).await { Some(cache) => Arc::new(cache), None => Arc::new(vezha_adapter_redis::DisabledCache), }"
    )));
    // and the old connect (the loop of four attempts, the client called by hand) is gone
    for gone in [
        "for backoff_secs in",
        "ConnectionManager::new",
        "connect_redis_at",
    ] {
        assert!(!text.contains(&squash(gone)), "{gone}");
    }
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
fn the_modes_that_hold_the_cache_are_exactly_these() {
    // the cache is built in two places, once each: `assemble_app_state_with` (business-api: through `cache_from_addr`, into
    // `BusinessAdapters` and so `AppState::ports`) and `build_grpc_runtime_state` (enrollment and ingress: `cache_from_env`, into
    // their `GrpcRuntimeState`)
    let mut builds = files_containing("cache_from_addr(redis_addr).await");
    builds.extend(files_containing("cache_from_env().await"));
    builds.sort();
    assert_eq!(
        builds,
        vec![
            "bootstrap/config.rs".to_string(),
            "bootstrap/enrolment_ingress.rs".to_string()
        ],
        "a call that builds a cache anywhere else is a second cache in the process"
    );
    let config = squash(&production("bootstrap/config.rs"));
    assert_eq!(
        config.matches("cache_from_addr(redis_addr).await").count(),
        1,
        "the business API builds ONE cache"
    );
    // (VEZHA-36 O1b added the `bus` field: the NATS bus composed once beside the cache; VEZHA-35 PG2b added `cluster_access`, the third Postgres repository; VEZHA-36 O5b added `agent_hub`, the hub the agent gateway's local link is built over; VEZHA-29 S-RAW-3 added `mcp_store`, the MCP store of the favourites pool, after `cluster_access`; VEZHA-29 S-RAW-12 added `personal_channels` and `mail_guard`, the two stores of the legacy channel path, on the same pool, after `mcp_store`; VEZHA-29 S-RAW-7 added `server_registry` and `agent_runtime`, the server registry and the agent runtime, after `mail_guard`; VEZHA-29 S-RAW-13 added `audit_log` and `audit_retention`, the audit ports, after `agent_runtime`; VEZHA-29 S-RAW-9 added `platform_admin_read`, the platform administrator's reads, after `audit_retention`; VEZHA-29 S-RAW-11 added `accounts` and `licences`, the account and licence ports, after `platform_admin_read`)
    assert!(config.contains(&squash("let ports = crate::app_state::business_ports(crate::app_state::BusinessAdapters { favorites, clusters, cluster_access, mcp_store, personal_channels, mail_guard, server_registry, agent_runtime, audit_log, audit_retention, platform_admin_read, accounts, licences, identity, cache, mailer, bus: composed_bus.bus.clone(), agent_hub: agent_hub.clone(), });")));
    // The integration batch (VEZHA-36 O2b and O4b): the two texts above are the SPELLING of the two calls. A second cache built with another
    // spelling of the same call (`cache_from_addr(redis_addr.clone()).await`, a binding in between) matched neither and the census stayed
    // green (a plant of the integration's mutant list survived). So every use of the two builders in the production code is counted whatever
    // its arguments are: `cache_from_addr(` is its definition, the business API's one call and the one inside `cache_from_env`; `cache_from_env(`
    // is its definition and the one call of enrollment and ingress.
    let all = production_files();
    let uses = |needle: &str| -> usize {
        let needle = squash(needle);
        all.iter()
            .map(|(_, text)| text.matches(&needle).count())
            .sum()
    };
    assert_eq!(
        uses("cache_from_addr("),
        3,
        "cache_from_addr is called in a place other than the business API's assembly and cache_from_env: a second cache in the process"
    );
    assert_eq!(
        uses("cache_from_env("),
        2,
        "cache_from_env is called in a place other than the one build of enrollment and ingress: a second cache in the process"
    );
    let enrol = squash(&production("bootstrap/enrolment_ingress.rs"));
    assert_eq!(
        enrol.matches("cache_from_env().await").count(),
        1,
        "enrollment and ingress build ONE cache between them (one builder, two guards)"
    );
    // enrollment and ingress both go through that builder, with different guards
    assert!(
        enrol.contains("build_grpc_runtime_state(Some(guard),None)"),
        "enrollment"
    );
    assert!(
        enrol.contains("build_grpc_runtime_state(None,Some(guard))"),
        "ingress"
    );
    // the embedded ingress of the business API shares the cache of `AppState::ports`: it builds none of its own
    assert!(
        enrol.contains("state.ports.cache.clone()"),
        "the embedded gRPC runtime"
    );
    // the other four modes (live-view, alert-evaluator, notifications, audit-export) hold none: the evaluator's windows left Redis
    // in VEZHA-21, live-view only REQUIRES the variable to be set (an environment check), and nothing in modes.rs builds a cache
    let modes = squash(&production("bootstrap/modes.rs"));
    assert!(
        !modes.contains("cache_from_") && !modes.contains("DisabledCache"),
        "a worker mode now builds a cache: thread the port into it (F6)"
    );
    assert!(!modes.contains("RedisCache") && !modes.contains("ConnectionManager"));
    // and the only places that STORE the cache are the three that are listed (the port's type, `SharedCache`)
    let holders = files_containing("SharedCache");
    assert_eq!(
        holders,
        vec![
            "app_state.rs".to_string(),
            "bootstrap/config.rs".to_string(),
            "bootstrap/enrolment_ingress.rs".to_string(),
            "grpc_modes/agent_stream.rs".to_string(),
            "grpc_modes/nats_dispatch.rs".to_string(),
            "grpc_modes/runtime_state.rs".to_string(),
            "http/telemetry_live.rs".to_string(),
        ],
        "O2b threaded the port through exactly these"
    );
    // the replay guard (mapped to the application layer: it may not name the crate root's alias) holds the port by its own type
    assert_eq!(
        files_containing("Arc<dyn vezha_application::CacheStore>"),
        vec!["app_state.rs".to_string(), "nonce_cache.rs".to_string()]
    );
}

#[test]
fn live_view_requires_the_variable_and_connects_to_nothing() {
    let text = squash(&production("bootstrap/modes.rs"));
    assert!(text.contains(&squash(
        r#"ServiceMode::LiveView => AuxModeProfile { description: "Live-view stream aggregator", requires_business_db: true, requires_metrics_db: false, required_env: &["REDIS_CONNECTION"], },"#
    )));
}
