//! VEZHA-29 S-RAW-13d, plain tier: the budget of connections derived from ONE list (QC-F4 of the S-RAW-13c QA) and the busy answer of the
//! audit read (QC-F5). Nothing here reads a clock.

use crate::ServiceMode::{
    AlertEvaluator, AuditExport, BusinessApi, DbMigrator, Enrollment, Ingress, LiveView,
    Notifications,
};
use crate::bootstrap::config::{
    ACCOUNT_POOL_MAX_SIZE, AUDIT_POOL_MAX_SIZE, FAVORITES_POOL_MAX_SIZE, REPOSITORY_POOL_MAX_SIZE,
};

/// THE list of the adapter classes a business-api replica opens beside its in-tree pool, with their sizes. **A new class is ONE line here**
/// (the S-RAW-7 agent class of four connections will be): the figures of the budget doc, of `the_doc_of_the_pool_budget_states_the_budget_the_constants_make`
/// and of the QA's `qac_the_connection_budget_is_derived_from_the_modes_and_the_constants` all come from this list and from the enum of the modes.
pub(crate) const BUSINESS_API_ADAPTER_CLASSES: &[(&str, usize)] = &[
    ("directory", REPOSITORY_POOL_MAX_SIZE),
    ("account", ACCOUNT_POOL_MAX_SIZE),
    ("favourites", FAVORITES_POOL_MAX_SIZE),
    (
        "notification",
        vezha_adapter_postgres::NOTIFICATION_POOL_MAX_SIZE,
    ),
    ("audit", AUDIT_POOL_MAX_SIZE),
];

/// The adapter classes a standalone container of a mode opens WITHOUT being the business API: the MCP store, on the favourites class
/// (`open_mcp_store`: the Hello admission of the standalone ingress and enrolment records the capabilities of an agent through it).
pub(crate) const STANDALONE_STORE_CLASS: (&str, usize) =
    ("favourites (the MCP store)", FAVORITES_POOL_MAX_SIZE);

/// Every mode, and which of them hold the standalone MCP store. The `match` has no wildcard: a new mode is a compile error here.
pub(crate) fn modes() -> [(crate::ServiceMode, bool); 8] {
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
    modes.map(|mode| {
        let standalone_store = match mode {
            Ingress | Enrollment => true,
            BusinessApi | LiveView | AlertEvaluator | Notifications | AuditExport | DbMigrator => {
                false
            }
        };
        (mode, standalone_store)
    })
}

/// The figures of the budget, derived.
pub(crate) struct Budget {
    /// The in-tree defaults of the eight modes (one container of each).
    pub in_tree_all_modes: usize,
    /// The business API's adapter classes.
    pub business_api_adapter_pools: usize,
    /// The MCP stores of the standalone containers.
    pub standalone_stores: usize,
    /// One business-api replica: its in-tree pool and its adapter classes.
    pub replica: usize,
    /// One container of every mode.
    pub one_per_mode: usize,
}

pub(crate) fn connection_budget() -> Budget {
    let in_tree = |mode| crate::pg_pool::PoolConfig::default_max_size(mode);
    let in_tree_all_modes: usize = modes().into_iter().map(|(mode, _)| in_tree(mode)).sum();
    let business_api_adapter_pools: usize = BUSINESS_API_ADAPTER_CLASSES.iter().map(|c| c.1).sum();
    let standalone_stores = modes().into_iter().filter(|m| m.1).count() * STANDALONE_STORE_CLASS.1;
    Budget {
        in_tree_all_modes,
        business_api_adapter_pools,
        standalone_stores,
        replica: in_tree(BusinessApi) + business_api_adapter_pools,
        one_per_mode: in_tree_all_modes + business_api_adapter_pools + standalone_stores,
    }
}

/// What a default server carries: `max_connections` 100 and 3 kept for superusers.
pub(crate) const DEFAULT_SERVER_USABLE: usize = 100 - 3;

/// The doc of `REPOSITORY_POOL_MAX_SIZE` states the budget the constants make, every figure DERIVED (QC-F4 of the S-RAW-13c QA: the pin
/// typed `31 + 20`, so a mode whose in-tree default grew, or a class that was added, left it green and the doc wrong; it also said 51 where
/// the standalone containers' MCP stores make 55). The two stale sentences of the docs ("70 or below", "the accounting of 22 per replica
/// is unchanged") are gone. Run by `sraw13c_tests::the_doc_of_the_pool_budget_states_the_budget_the_constants_make`.
pub(crate) fn the_budget_doc_states_what_the_constants_make() {
    let b = connection_budget();
    let config = include_str!("bootstrap/config.rs");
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
        fit, 1,
        "one EXTRA business-api replica fits a default server"
    );
    let three = b.one_per_mode + 2 * b.replica;
    for expected in [
        format!("= **{}** connections", b.replica),
        format!(
            "holds at most {} (the in-tree defaults of the eight modes) + {} (the business API's adapter pools) + {} (the standalone ingress and enrolment containers",
            b.in_tree_all_modes, b.business_api_adapter_pools, b.standalone_stores
        ),
        format!("= **{}**", b.one_per_mode),
        format!(
            "TWO business-api replicas fit ({} + {} = {})",
            b.one_per_mode,
            b.replica,
            b.one_per_mode + b.replica
        ),
        format!("THREE come to {three}"),
        format!("three replicas need {} and headroom", three + 3),
        "max_connections".to_string(),
        "The owner checks the real replica count".to_string(),
    ] {
        assert!(flat.contains(&expected), "the doc must say `{expected}`");
    }
    // the stale sentences are gone, from every place that carried them
    for (name, text) in [
        ("bootstrap/config.rs", config),
        ("pg_pool.rs", include_str!("pg_pool.rs")),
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
    let standalone: Vec<_> = modes().into_iter().filter(|m| m.1).map(|m| m.0).collect();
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
