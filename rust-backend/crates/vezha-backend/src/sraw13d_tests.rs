//! VEZHA-29 S-RAW-13d, plain tier: the budget of connections derived from ONE list (QC-F4 of the S-RAW-13c QA) and the busy answer of the
//! audit read (QC-F5). Nothing here reads a clock.
//!
//! VEZHA-29 S-RAW-13f (QE-F2 of the S-RAW-13e QA): the list has two registries, `ADAPTER_POOL_CLASSES` (the business API's six classes, the
//! agent runtime's the sixth) and `STANDALONE_POOL_CLASSES` (every pool the other modes open: the ingress, the enrolment, the alert
//! evaluator, the notification worker), and the figures below are the sums of both with the in-tree defaults. The source scan that makes a
//! pool opened without a line red is `sraw13f_tests`.

use crate::ServiceMode::{
    AlertEvaluator, AuditExport, BusinessApi, DbMigrator, Enrollment, Ingress, LiveView,
    Notifications,
};
use crate::bootstrap::config::{ADAPTER_POOL_CLASSES, STANDALONE_POOL_CLASSES};

/// THE adapter classes a business-api replica opens beside its in-tree pool, with their sizes, **read from the composition root** (VEZHA-29
/// S-RAW-13e, QD-F6 of the S-RAW-13d QA: this was a list typed in this file, so a class added to the composition root without a line here
/// left the budget pin green). The names come from `ADAPTER_POOL_CLASSES`, the registry `open_pg_adapters_warning_to` builds the
/// production configurations from (its destructuring has as many names as the registry has lines), and each size is the `max_size` of the
/// configuration the class's OWN builder gives for a business pool larger than any class, so a size changed in a constant, a class made
/// from another constant or a class added to the registry is seen here without a line typed. The figures of the budget doc, of
/// `the_doc_of_the_pool_budget_states_the_budget_the_constants_make` and of the QA's
/// `qac_the_connection_budget_is_derived_from_the_modes_and_the_constants` all come from this list and from the enum of the modes.
pub(crate) fn business_api_adapter_classes() -> Vec<(&'static str, usize)> {
    ADAPTER_POOL_CLASSES
        .iter()
        .map(|(name, build)| {
            let config = build("postgres://u@127.0.0.1:1/db", usize::MAX)
                .unwrap_or_else(|e| panic!("the {name} class has no configuration: {e}"));
            (*name, config.max_size)
        })
        .collect()
}

/// Every pool a standalone container opens, with its size, **read from `STANDALONE_POOL_CLASSES`** (S-RAW-13f): the size of a line is the
/// `max_size` its builder gives for the in-tree pool of ITS mode, which is what the start hands the builder as `business_pool_size`
/// (`pool.stats().max_size`, or `self.shared.max_size` in `PgPool::agent_runtime` and `PgPool::incident_reads`).
pub(crate) fn standalone_pool_classes() -> Vec<(crate::ServiceMode, &'static str, usize)> {
    STANDALONE_POOL_CLASSES
        .iter()
        .map(|(mode, name, build)| {
            let in_tree = crate::pg_pool::PoolConfig::default_max_size(*mode);
            let config = build("postgres://u@127.0.0.1:1/db", in_tree).unwrap_or_else(|e| {
                panic!("the {name} pool of {mode:?} has no configuration: {e}")
            });
            (*mode, *name, config.max_size)
        })
        .collect()
}

/// What the pools of the standalone containers of ONE mode add to its in-tree pool (0 for a mode with no line).
pub(crate) fn standalone_pools_of(mode: crate::ServiceMode) -> usize {
    standalone_pool_classes()
        .into_iter()
        .filter(|(m, _, _)| *m == mode)
        .map(|(_, _, size)| size)
        .sum()
}

/// Every mode. The `match` has no wildcard: a new mode is a compile error here.
pub(crate) fn modes() -> [crate::ServiceMode; 8] {
    let modes = [
        BusinessApi,
        Enrollment,
        Ingress,
        LiveView,
        AlertEvaluator,
        Notifications,
        AuditExport,
        DbMigrator,
    ];
    for mode in modes {
        match mode {
            BusinessApi | Enrollment | Ingress | LiveView | AlertEvaluator | Notifications
            | AuditExport | DbMigrator => {}
        }
    }
    modes
}

/// The figures of the budget, derived.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Budget {
    /// The in-tree defaults of the eight modes (one container of each).
    pub in_tree_all_modes: usize,
    /// The business API's adapter classes.
    pub business_api_adapter_pools: usize,
    /// The pools of the standalone containers (`STANDALONE_POOL_CLASSES`).
    pub standalone_pools: usize,
    /// One business-api replica: its in-tree pool and its adapter classes.
    pub replica: usize,
    /// One container of every mode.
    pub one_per_mode: usize,
}

pub(crate) fn connection_budget() -> Budget {
    let in_tree = |mode| crate::pg_pool::PoolConfig::default_max_size(mode);
    let in_tree_all_modes: usize = modes().into_iter().map(in_tree).sum();
    let business_api_adapter_pools: usize =
        business_api_adapter_classes().iter().map(|c| c.1).sum();
    let standalone_pools: usize = standalone_pool_classes().iter().map(|c| c.2).sum();
    Budget {
        in_tree_all_modes,
        business_api_adapter_pools,
        standalone_pools,
        replica: in_tree(BusinessApi) + business_api_adapter_pools,
        one_per_mode: in_tree_all_modes + business_api_adapter_pools + standalone_pools,
    }
}

/// **THE typed pin of the budget, the ONE place the figures the owner was told are written as numbers** (VEZHA-29 S-RAW-13f: the S-RAW-13d
/// and S-RAW-7b trees each typed their own, 55 and 75, and the merge of the two had two answers). A class, a mode or a size that moves a
/// figure makes `the_connection_budget_is_what_the_owner_was_told` red, and the owner reads the new number there; the doc of
/// `REPOSITORY_POOL_MAX_SIZE` and every other pin are checked against the DERIVED budget, never against a number of their own.
pub(crate) const PINNED_BUDGET: Budget = Budget {
    in_tree_all_modes: 31,
    // (VEZHA-29 S-RAW-11b: 32, was 26: the account class is 8, was 2 (S-RAW-11: 4); 31 + 32 + 20 = 83 and 10 + 32 = 42, were 77 and 36)
    business_api_adapter_pools: 32,
    standalone_pools: 20,
    replica: 42,
    one_per_mode: 83,
};

/// What a default server carries: `max_connections` 100 and 3 kept for superusers.
pub(crate) const DEFAULT_SERVER_USABLE: usize = 100 - 3;

/// The budget the constants and the registries make IS the one pinned above (31 + 32 + 20 = 83 per container of every mode, 42 per
/// business-api replica), and what it means for a default server.
#[test]
fn the_connection_budget_is_what_the_owner_was_told() {
    let b = connection_budget();
    assert_eq!(
        b, PINNED_BUDGET,
        "the connection budget moved: this is the owner's decision (the doc of REPOSITORY_POOL_MAX_SIZE and TESTING.md say the new figure)"
    );
    assert_eq!(
        b.one_per_mode,
        b.in_tree_all_modes + b.business_api_adapter_pools + b.standalone_pools
    );
    assert_eq!(b.replica, 10 + b.business_api_adapter_pools);
    // 97 usable on a default server: ONE container of every mode with every pool full, and no extra business-api replica
    assert_eq!(
        (DEFAULT_SERVER_USABLE - b.one_per_mode) / b.replica,
        0,
        "a default server carries the stack ONCE with every pool full"
    );
    // the pools of the standalone containers of each mode, as the doc names them
    assert_eq!(standalone_pools_of(Ingress), 8);
    assert_eq!(standalone_pools_of(Enrollment), 6);
    assert_eq!(standalone_pools_of(AlertEvaluator), 4);
    assert_eq!(standalone_pools_of(Notifications), 2);
    for mode in [BusinessApi, LiveView, AuditExport, DbMigrator] {
        assert_eq!(
            standalone_pools_of(mode),
            0,
            "{mode:?} opens no pool of a standalone class"
        );
    }
}

/// The doc of `REPOSITORY_POOL_MAX_SIZE` states the budget the constants make, every figure DERIVED (QC-F4 of the S-RAW-13c QA: the pin
/// typed `31 + 20`, so a mode whose in-tree default grew, or a class that was added, left it green and the doc wrong; it also said 51 where
/// the standalone containers' MCP stores make 55, and 77 with every standalone pool in a registry, S-RAW-13f). The two stale sentences of
/// the docs ("70 or below", "the accounting of 22 per replica is unchanged") are gone. Run by
/// `sraw13c_tests::the_doc_of_the_pool_budget_states_the_budget_the_constants_make`.
pub(crate) fn the_budget_doc_states_what_the_constants_make() {
    let b = connection_budget();
    let config = include_str!("bootstrap/config.rs").replace("\r\n", "\n");
    let doc_start = config
        .find("pub(crate) const REPOSITORY_POOL_MAX_SIZE")
        .expect("the constant");
    let doc = &config[..doc_start];
    let doc = &doc[doc
        .rfind("/// The most connections the DIRECTORY pool")
        .unwrap()..];
    let flat = doc.replace("\n/// ", " ");
    let fit = (DEFAULT_SERVER_USABLE - b.one_per_mode) / b.replica;
    assert_eq!(
        fit, 0,
        "no EXTRA business-api replica fits a default server (the doc says the stack fits ONCE)"
    );
    let two = b.one_per_mode + b.replica;
    let three = b.one_per_mode + 2 * b.replica;
    for expected in [
        format!("= **{}** connections", b.replica),
        format!(
            "holds, every pool full, at most {} (the in-tree defaults of the eight modes) + {} (the business API's adapter pools) + {} (the pools of the standalone containers",
            b.in_tree_all_modes, b.business_api_adapter_pools, b.standalone_pools
        ),
        format!("the ingress {} (", standalone_pools_of(Ingress)),
        format!("the enrolment {} (", standalone_pools_of(Enrollment)),
        format!(
            "the alert evaluator {} (",
            standalone_pools_of(AlertEvaluator)
        ),
        format!(
            "the notification worker {} (",
            standalone_pools_of(Notifications)
        ),
        format!("= **{}**", b.one_per_mode),
        format!(
            "the stack fits ONCE with every pool full and a second business-api replica comes to {two}"
        ),
        format!("two replicas need {two} + 3 = {} and headroom", two + 3),
        format!("three {three} + 3"),
        "max_connections".to_string(),
        "The owner checks the real replica count".to_string(),
    ] {
        assert!(flat.contains(&expected), "the doc must say `{expected}`");
    }
    // the stale sentences are gone, from every place that carried them
    let pool = include_str!("pg_pool.rs").replace("\r\n", "\n");
    for (name, text) in [
        ("bootstrap/config.rs", config.as_str()),
        ("pg_pool.rs", pool.as_str()),
    ] {
        for stale in [
            "70 or below",
            "the accounting of 22 per replica is unchanged",
            "= 22 connections",
        ] {
            assert!(!text.contains(stale), "{name} still says `{stale}`");
        }
    }
}

/// QD-F6: the registry the budget is derived from IS what the composition root opens. Walks the constructors of the composition root's pool
/// configurations (every `*_pool_config` function of `bootstrap/config.rs` that is not the seam of a test) and the parameters of the
/// function that builds the adapters: a class built there without a line in `ADAPTER_POOL_CLASSES` (or a line without a class) is red,
/// beside the compile error of the destructuring in `open_pg_adapters_warning_to`.
#[test]
fn the_registry_of_the_adapter_pool_classes_is_what_the_composition_root_opens() {
    let text = include_str!("bootstrap/config.rs").replace("\r\n", "\n");
    // (the whole file: the builder of the adapters sits after the first `#[cfg(test)]` seam; only functions at column 0 are read)
    let production = text.as_str();
    // 1. every constructor of a pool configuration of the file
    let constructors: Vec<&str> = production
        .lines()
        .filter_map(|line| line.strip_prefix("pub(crate) fn "))
        .filter_map(|rest| rest.split('(').next())
        .filter(|name| name.ends_with("_pool_config"))
        .collect();
    // the pools of other processes and databases are not classes of the business API's adapters (the evaluator's incident reads, the
    // metrics database's read pool): the budget names them as outside its figures
    let not_a_class_of_the_business_api = [
        "incident_reads_pool_config",
        "metrics_read_pool_config",
        "lab_pool_config",
    ];
    let mut classes: Vec<&str> = constructors
        .iter()
        .copied()
        .filter(|name| !not_a_class_of_the_business_api.contains(name))
        .collect();
    classes.sort_unstable();
    let mut registered: Vec<&str> = {
        let start = production
            .find("pub(crate) const ADAPTER_POOL_CLASSES")
            .expect("the registry");
        let block = &production[start..start + production[start..].find("];").expect("its end")];
        block
            .lines()
            .filter_map(|line| line.trim().strip_prefix('('))
            .filter_map(|line| line.split(", ").nth(1))
            .map(|name| name.trim_end_matches("),"))
            .collect()
    };
    registered.sort_unstable();
    assert_eq!(
        classes, registered,
        "every pool configuration of the composition root is a line of ADAPTER_POOL_CLASSES, and every line is one"
    );
    assert_eq!(registered.len(), ADAPTER_POOL_CLASSES.len());
    // 2. the function that builds the adapters takes one configuration per class and the retention's
    let on = production
        .find("fn open_pg_adapters_on(")
        .expect("the builder of the adapters");
    let signature = &production[on..on
        + production[on..]
            .find("-> Result<PgPorts>")
            .expect("its end")];
    assert_eq!(
        signature
            .matches(": vezha_adapter_postgres::PgConfig")
            .count(),
        ADAPTER_POOL_CLASSES.len() + 1,
        "open_pg_adapters_on takes a configuration for each class of the registry and the audit retention's"
    );
    // 3. the production start builds its configurations FROM the registry, not from a list of its own
    let start = production
        .find("pub(crate) fn open_pg_adapters_warning_to(")
        .expect("the production start");
    let body = &production[start..start + production[start..].find("\n}\n").expect("its end")];
    assert!(
        body.contains("adapter_pool_configs(connection, business_pool_size)?"),
        "{body}"
    );
    for name in &registered {
        assert!(
            !body.contains(&format!("{name}(connection")),
            "{name} is built by name in the production start: it must come from the registry"
        );
    }
}

/// The standalone MCP store is built in ONE production place, the start of the standalone ingress and enrolment containers (the doc's "+ 4"
/// is two containers of two connections): a third caller would make the figure wrong, and this test red.
#[test]
fn the_mcp_store_of_the_standalone_containers_is_built_in_one_place() {
    let sites: Vec<&str> = [
        (
            "bootstrap/enrolment_ingress.rs",
            include_str!("bootstrap/enrolment_ingress.rs"),
        ),
        (
            "bootstrap/notify_channels.rs",
            include_str!("bootstrap/notify_channels.rs"),
        ),
        ("main.rs", include_str!("main.rs")),
        ("app_state.rs", include_str!("app_state.rs")),
    ]
    .into_iter()
    .filter(|(_, text)| text.contains("open_mcp_store("))
    .map(|(name, _)| name)
    .collect();
    assert_eq!(sites, ["bootstrap/enrolment_ingress.rs"]);
    // (the modes that hold the store are the lines of the registry that name it: S-RAW-13f, the registry replaced the typed list)
    let mut standalone: Vec<_> = standalone_pool_classes()
        .into_iter()
        .filter(|(_, name, _)| name.contains("the MCP store"))
        .map(|(mode, _, _)| mode)
        .collect();
    standalone.sort_by_key(|mode| format!("{mode:?}"));
    assert_eq!(standalone, [Enrollment, Ingress]);
    assert!(
        include_str!("bootstrap/enrolment_ingress.rs")
            .contains("pub(crate) async fn run_enrollment_mode()")
            && include_str!("bootstrap/enrolment_ingress.rs")
                .contains("pub(crate) async fn run_ingress_mode()"),
        "the two modes are started from that file"
    );
}

/// The 503 of a busy audit read (QC-F5): the status and the `Retry-After` of the pool's refusal, a code and a message of its own, and
/// nothing of the gate, the pool, SQL or a table in it.
#[test]
fn the_busy_answer_of_the_audit_read_is_its_own_503_and_leaks_nothing() {
    use crate::http::api_error::{ERR_AUDIT_READ_BUSY, ERR_POOL_UNAVAILABLE};
    let busy = crate::http::api_error::ApiError::audit_read_busy();
    assert_eq!(busy.status.as_u16(), 503);
    assert_eq!(busy.code, ERR_AUDIT_READ_BUSY);
    assert_ne!(
        busy.code, ERR_POOL_UNAVAILABLE,
        "not the database's outage code"
    );
    assert_eq!(busy.message, "audit log busy, retry");
    assert_eq!(
        busy.retry_after_secs(),
        Some(crate::http::api_error::SERVICE_UNAVAILABLE_RETRY_AFTER_SECS),
        "a retryable 503 with the platform's hint"
    );
    let text = format!("{busy:?} {}", busy.message).to_lowercase();
    for word in [
        "place",
        "gate",
        "pool",
        "connection",
        "audit_log",
        "sql",
        "select",
        "semaphore",
    ] {
        assert!(!text.contains(word), "the answer names `{word}`: {text}");
    }
}

/// QD-F3 of the S-RAW-13d QA (the record said the OpenAPI documents the audit route's 503 through the shared `ServiceUnavailable` response:
/// the route lists no 503 at all, and the shared response does not name `0x00090002`): the audit read's entry of `swagger.json` documents a
/// 503 with the `Retry-After` header, the `Error` body, and BOTH codes the route answers it with, spelled as the code constants print them.
#[test]
fn the_audit_route_documents_its_503_with_the_retry_hint_and_both_codes() {
    use crate::http::api_error::{ERR_AUDIT_READ_BUSY, ERR_POOL_UNAVAILABLE};
    let spec: serde_json::Value =
        serde_json::from_str(include_str!("swagger.json")).expect("swagger json");
    // VEZHA-29 S-RAW-13f (QE-F3 of the S-RAW-13e QA): the path is the one the ROUTER serves (found in the route inventory by the handler's
    // name), not a string typed here: this test used to read `/api/audit/cluster/{cluster_id}`, which no router serves, and so pinned the
    // wrong path for every response of the entry
    let routed = crate::sraw13f_tests::routed_audit_read_path();
    let get = &spec["paths"][routed.as_str()]["get"];
    assert!(
        get.is_object(),
        "the audit read is documented at {routed}, where it is routed"
    );
    let response = &get["responses"]["503"];
    assert!(
        response.is_object() && response["$ref"].is_null(),
        "the audit route has a 503 of its own (the shared response does not name the busy code): {response}"
    );
    let description = response["description"].as_str().expect("a description");
    for code in [ERR_AUDIT_READ_BUSY, ERR_POOL_UNAVAILABLE] {
        assert!(
            description.contains(&format!("0x{code:08X}")),
            "the 503 names 0x{code:08X}: {description}"
        );
    }
    assert!(
        description.contains("Retry-After"),
        "and says where the retry hint is: {description}"
    );
    assert_eq!(
        response["headers"]["Retry-After"]["schema"]["type"], "integer",
        "the Retry-After header is documented"
    );
    assert_eq!(
        response["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/Error"
    );
    // the other statuses of the entry are as they were: 200 only beside it
    let statuses: Vec<&str> = get["responses"]
        .as_object()
        .expect("responses")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(statuses, ["200", "503"]);
    // the shared response is untouched: it still names the codes of the database outage, not the busy code of this route
    let shared = spec["components"]["responses"]["ServiceUnavailable"]["description"]
        .as_str()
        .expect("the shared 503");
    assert!(!shared.contains(&format!("0x{ERR_AUDIT_READ_BUSY:08X}")));
}

/// QC-F3: the write bound of the audit port is a PINNED number with its derivation: above 3 times the slowest healthy call the lab saw
/// (0.92 s, `sraw13d_lab_the_audit_write_tail_beside_retention_pages_and_checkpoints`, in `## VEZHA-29 S-RAW-13d`), far below the
/// repositories' statement timeout it replaces as the bound of the WRITE, and what the composition root's policy gives the port over the
/// audit class's own pool; never above the pool's statement bound.
#[test]
fn the_write_bound_of_the_audit_port_is_pinned_derived_and_what_the_policy_gives_the_port() {
    use crate::bootstrap::config::{
        AUDIT_WRITE_BOUND, REPOSITORY_STATEMENT_TIMEOUT, audit_log_policy, audit_pool_config,
    };
    use std::time::Duration;
    assert_eq!(
        AUDIT_WRITE_BOUND,
        Duration::from_secs(3),
        "a change of the number is a decision: re-measure the tail (the lab) and say why"
    );
    let slowest_healthy_call_of_the_lab = Duration::from_millis(920);
    assert!(
        AUDIT_WRITE_BOUND >= 3 * slowest_healthy_call_of_the_lab,
        "the bound keeps three times the slowest healthy call"
    );
    assert!(
        AUDIT_WRITE_BOUND * 4 <= REPOSITORY_STATEMENT_TIMEOUT,
        "far below the 15 s it replaces"
    );
    let pool = vezha_adapter_postgres::PgPool::build(
        &audit_pool_config("postgres://u@127.0.0.1:1/db", 10).expect("the audit class"),
    )
    .expect("a lazy pool dials nothing");
    let port = audit_log_policy(vezha_adapter_postgres::PgAuditLog::new(pool.clone()));
    assert_eq!(
        port.write_bound(),
        AUDIT_WRITE_BOUND,
        "the composition root's port is held to the write bound"
    );
    assert!(port.write_bound() < pool.statement_bound());
    // the page gate comes through the same policy
    assert_eq!(
        crate::bootstrap::config::AUDIT_PAGE_CONCURRENCY,
        vezha_adapter_postgres::DEFAULT_PAGE_CONCURRENCY
    );
}
