//! VEZHA-29 S-RAW-7 / S-RAW-7b: the connection budget of a business-api replica with the AGENT pool, pinned (the budget is the owner's
//! `max_connections` arithmetic: a pool that is added without saying so turns a deployment that fits into one that does not). The sizes are the
//! constants the composition root builds the pools from; the figure is the one the doc of `REPOSITORY_POOL_MAX_SIZE` states, and a pool that is
//! added or grown makes this test red until the doc and the figure say the new number.
//!
//! S-RAW-7b re-sized the pool (`AGENT_POOL_MAX_SIZE`, measured in `rust-backend/TESTING.md` `## VEZHA-29 S-RAW-7b`), gave it a lock bound
//! (`AGENT_LOCK_TIMEOUT`, QF-1 of the S-RAW-7 QA) and counted the agent pools of the OTHER processes that build one (QF-7 of the S-RAW-7 QA:
//! the standalone ingress and enrolment processes and the alert evaluator, which reads the licence of every server through a lazy agent pool
//! of its own).

use crate::bootstrap::config::{
    ACCOUNT_POOL_MAX_SIZE, AGENT_LOCK_TIMEOUT, AUDIT_POOL_MAX_SIZE, FAVORITES_POOL_MAX_SIZE,
    REPOSITORY_POOL_MAX_SIZE, REPOSITORY_STATEMENT_TIMEOUT, agent_pool_config,
    repository_pool_config,
};

/// The in-tree pool's size in business-api (`PoolConfig::default_max_size` of the mode).
const IN_TREE_POOL: usize = 10;

/// The size of the agent pool (`AGENT_POOL_MAX_SIZE`) as the owner reads it.
const AGENT: usize = 6;

/// (VEZHA-29 S-RAW-11b, 701.1: this test was `a_business_api_replica_holds_at_most_36_connections_with_the_agent_pool` and typed 36, `30 +
/// agent` and "= **36**" in its own lines; the merge of the account class's growth (2 -> 4) was merged SILENTLY here, with no conflict
/// marker, and was wrong (38 against 36). It reads the typed pin of the budget, `PINNED_BUDGET`, the one place the figure is written, and
/// the doc is looked up by the derived figure.)
#[test]
fn a_business_api_replica_holds_at_most_the_pinned_connections_with_the_agent_pool() {
    let agent = vezha_adapter_postgres::AGENT_POOL_MAX_SIZE;
    assert_eq!(
        agent, AGENT,
        "the agent pool's size changed: say so in the doc of REPOSITORY_POOL_MAX_SIZE, in this test and in TESTING.md (`## VEZHA-29 S-RAW-7b`)"
    );
    let total = IN_TREE_POOL
        + REPOSITORY_POOL_MAX_SIZE
        + ACCOUNT_POOL_MAX_SIZE
        + FAVORITES_POOL_MAX_SIZE
        + vezha_adapter_postgres::NOTIFICATION_POOL_MAX_SIZE
        + AUDIT_POOL_MAX_SIZE
        + agent;
    let pinned = crate::sraw13d_tests::PINNED_BUDGET.replica;
    assert_eq!(
        total, pinned,
        "the per-replica budget changed: say so in the doc of REPOSITORY_POOL_MAX_SIZE and in TESTING.md"
    );
    assert_eq!(
        total,
        crate::sraw13d_tests::connection_budget().replica,
        "the classes summed here are the classes of ADAPTER_POOL_CLASSES"
    );
    let doc = include_str!("bootstrap/config.rs");
    assert!(
        doc.contains(&format!("= **{pinned}** connections")),
        "the doc of the pool budget must say {pinned} connections"
    );
}

/// The budget of the whole stack on one PostgreSQL: one container of every mode, every pool full, and what one more business-api replica adds.
/// The processes other than business-api that build an agent pool (the sizes are `min(the mode's in-tree pool, AGENT_POOL_MAX_SIZE)`):
/// the standalone ingress (in-tree 6) and enrolment (in-tree 4) processes, which also hold the MCP store's favourites pool (2), and the alert
/// evaluator (in-tree 2), which also holds the incident reads' pool (2).
#[test]
fn the_agent_pools_of_every_process_that_builds_one_are_in_the_stack_budget() {
    use crate::ServiceMode::{AlertEvaluator, BusinessApi, Enrollment, Ingress};
    let in_tree = |m| crate::pg_pool::PoolConfig::default_max_size(m);
    let agent = |m| in_tree(m).min(vezha_adapter_postgres::AGENT_POOL_MAX_SIZE);
    assert_eq!(agent(BusinessApi), 6);
    assert_eq!(agent(Ingress), 6);
    assert_eq!(agent(Enrollment), 4);
    assert_eq!(
        agent(AlertEvaluator),
        2,
        "a lazy pool of the evaluator's own: PgPool::agent_runtime"
    );
    // what each of them holds besides its in-tree pool
    let ingress = FAVORITES_POOL_MAX_SIZE + agent(Ingress);
    let enrolment = FAVORITES_POOL_MAX_SIZE + agent(Enrollment);
    let evaluator = crate::bootstrap::config::INCIDENT_READS_POOL_MAX_SIZE + agent(AlertEvaluator);
    assert_eq!((ingress, enrolment, evaluator), (8, 6, 4));
    // (the pools of the three processes were not in the budget before S-RAW-7b; the favourites pool of the MCP store in ingress and
    // enrolment, and the incident reads of the evaluator, were uncounted since S-RAW-3 and E-INC-8: the pin of
    // `qab_the_replicas_a_default_postgres_carries_are_pinned` counts all of them now)
    assert_eq!(ingress + enrolment + evaluator, 18);
    // VEZHA-29 S-RAW-13f: the same three figures are what `STANDALONE_POOL_CLASSES` makes for those modes (the registry the budget sums),
    // and the fourth standalone container that holds a pool, the notification worker (the personal channels of S-RAW-12, on the
    // favourites class), adds its 2 to the 18 there: 20 in all
    use crate::sraw13d_tests::standalone_pools_of;
    assert_eq!(standalone_pools_of(Ingress), ingress);
    assert_eq!(standalone_pools_of(Enrollment), enrolment);
    assert_eq!(standalone_pools_of(AlertEvaluator), evaluator);
    assert_eq!(
        standalone_pools_of(crate::ServiceMode::Notifications),
        FAVORITES_POOL_MAX_SIZE
    );
}

#[test]
fn the_agent_pool_is_its_own_class_with_a_lock_bound_and_never_larger_than_the_in_tree_pool() {
    let url = "postgres://postgres@localhost:5432/vezha";
    let agent = agent_pool_config(url, IN_TREE_POOL).expect("the agent pool's configuration");
    assert_eq!(agent.max_size, vezha_adapter_postgres::AGENT_POOL_MAX_SIZE);
    let directory =
        repository_pool_config(url, IN_TREE_POOL).expect("the directory pool's configuration");
    // QF-1 of the S-RAW-7 QA: the agent class HAS a lock bound, its own (1 s), below the statement bound so that it is the one that answers
    assert_eq!(AGENT_LOCK_TIMEOUT, std::time::Duration::from_secs(1));
    assert_eq!(agent.lock_timeout, Some(AGENT_LOCK_TIMEOUT));
    assert!(AGENT_LOCK_TIMEOUT < REPOSITORY_STATEMENT_TIMEOUT);
    assert_eq!(agent.statement_timeout, Some(REPOSITORY_STATEMENT_TIMEOUT));
    // QF-2: a call waits for a connection up to 9 s, below the hello's deadline (10 s) so that a queued hello is cut by its own deadline and
    // never by the pool before it, and above the 5 s of the other classes
    assert_eq!(
        crate::bootstrap::config::AGENT_ACQUIRE_TIMEOUT,
        std::time::Duration::from_secs(9)
    );
    assert_eq!(
        agent.acquire_timeout,
        crate::bootstrap::config::AGENT_ACQUIRE_TIMEOUT
    );
    assert!(agent.acquire_timeout < crate::ingress_guard::HELLO_TIMEOUT);
    assert!(agent.acquire_timeout > std::time::Duration::from_secs(5));
    // the directory pool keeps its own, longer one
    assert_eq!(
        directory.lock_timeout,
        Some(crate::bootstrap::config::DIRECTORY_LOCK_TIMEOUT)
    );
    // a deployment with a small DB_POOL_MAX_SIZE caps every class, the agent pool included
    assert_eq!(agent_pool_config(url, 2).expect("small").max_size, 2);
}

/// PG2c-8 / PG2c-9 semantics for the new bound: an operator's string that sets `options` itself keeps its own and loses ours; the pool still
/// starts, with the string as it is, and the bounds that are gone are the ones the ONE start-up WARN names (the lock bound among them).
#[test]
fn the_agent_pool_has_the_lock_bound_and_a_string_with_its_own_options_loses_it_with_the_warning() {
    let url = "postgres://postgres@localhost:5432/vezha?options=-c%20search_path%3Dpublic";
    let agent =
        agent_pool_config(url, IN_TREE_POOL).expect("a string with options still builds the pool");
    assert_eq!(
        agent.lock_timeout, None,
        "the string's own options win: no lock bound of ours"
    );
    assert_eq!(agent.statement_timeout, None);
    // the reason: the agent class's own bounds cannot be put on a string that sets `options` (the adapter refuses two of them)
    let with_ours = vezha_adapter_postgres::PgConfig::new(url, 1)
        .expect("a config")
        .with_statement_timeout(REPOSITORY_STATEMENT_TIMEOUT)
        .with_lock_timeout(AGENT_LOCK_TIMEOUT);
    assert!(with_ours.dial_string().is_err());
    let said: Vec<&str> = crate::bootstrap::config::repositories_disabled_bounds(url)
        .into_iter()
        .map(|b| b.name)
        .collect();
    assert!(said.contains(&"lock_timeout"), "{said:?}");
}

/// QF-7 of the S-RAW-7 QA: the alert evaluator's start fails on a string the adapter cannot configure for the agent runtime too (it used to
/// make the licence metric -1 for every server, silently), as it does for the incident reads.
#[test]
fn the_alert_evaluator_start_checks_the_agent_runtime_like_the_incident_reads() {
    let modes = include_str!("bootstrap/modes.rs").replace("\r\n", "\n");
    let evaluator = &modes[modes
        .find("ServiceMode::AlertEvaluator =>")
        .expect("the mode")..];
    let evaluator = &evaluator[..evaluator
        .find("ServiceMode::Notifications =>")
        .expect("the next mode")];
    let incident = evaluator
        .find("business_db.incident_reads().context(")
        .expect("the incident reads check");
    let agent = evaluator
        .find("business_db.agent_runtime().context(")
        .expect("the agent runtime check");
    let spawn = evaluator
        .find("tokio::spawn(alert_eval::run(")
        .expect("the spawn");
    assert!(
        incident < agent && agent < spawn,
        "both checks end the start before the worker is spawned"
    );
}
