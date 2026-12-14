//! VEZHA-29 S-RAW-7: the connection budget of a business-api replica with the AGENT pool, pinned (the budget is the owner's `max_connections`
//! arithmetic: a pool that is added without saying so turns a deployment that fits into one that does not). The sizes are the constants the
//! composition root builds the pools from; the figure is the one the doc of `REPOSITORY_POOL_MAX_SIZE` states, and a pool that is added or
//! grown makes this test red until the doc and the figure say the new number.

use crate::bootstrap::config::{
    ACCOUNT_POOL_MAX_SIZE, FAVORITES_POOL_MAX_SIZE, REPOSITORY_POOL_MAX_SIZE, agent_pool_config,
    repository_pool_config,
};

/// The in-tree pool's size in business-api (`PoolConfig::default_max_size` of the mode).
const IN_TREE_POOL: usize = 10;

#[test]
fn a_business_api_replica_holds_at_most_26_connections_with_the_agent_pool() {
    let agent = vezha_adapter_postgres::AGENT_POOL_MAX_SIZE;
    let total = IN_TREE_POOL
        + REPOSITORY_POOL_MAX_SIZE
        + ACCOUNT_POOL_MAX_SIZE
        + FAVORITES_POOL_MAX_SIZE
        + vezha_adapter_postgres::NOTIFICATION_POOL_MAX_SIZE
        + agent;
    assert_eq!(
        total, 26,
        "the per-replica budget changed: say so in the doc of REPOSITORY_POOL_MAX_SIZE and in TESTING.md"
    );
    let doc = include_str!("bootstrap/config.rs");
    assert!(
        doc.contains("= **26** connections"),
        "the doc of the pool budget says 26 connections"
    );
    assert_eq!(
        agent, 4,
        "the agent pool is four connections (measured in TESTING.md `## VEZHA-29 S-RAW-7`)"
    );
}

#[test]
fn the_agent_pool_is_its_own_class_and_never_larger_than_the_in_tree_pool() {
    let url = "postgres://postgres@localhost:5432/vezha";
    let agent = agent_pool_config(url, IN_TREE_POOL).expect("the agent pool's configuration");
    assert_eq!(agent.max_size, vezha_adapter_postgres::AGENT_POOL_MAX_SIZE);
    let directory =
        repository_pool_config(url, IN_TREE_POOL).expect("the directory pool's configuration");
    // the agent class has no lock bound of its own (the directory pool alone has one: its reads never write)
    assert!(agent.lock_timeout.is_none() && directory.lock_timeout.is_some());
    // a deployment with a small DB_POOL_MAX_SIZE caps every class, the agent pool included
    assert_eq!(agent_pool_config(url, 2).expect("small").max_size, 2);
}
