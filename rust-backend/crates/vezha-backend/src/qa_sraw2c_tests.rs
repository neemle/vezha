//! VEZHA-29 S-RAW-2c QA (plain tier): what the developer's tests compare with a constant is pinned here as a NUMBER, so that a change of the
//! constant itself is red (plants Q1 and Q2 of the QA: the window set to zero, and to an hour, were not seen by any test of the slice that
//! reads the constant back and compares it with itself).

use std::time::Duration;

use crate::bootstrap::config::{
    account_pool_config, favorites_pool_config, notification_pool_config, repository_pool_config,
};

const URL: &str = "postgres://app:pw@db.sraw2c.invalid:5432/vezha?sslmode=disable";

/// The window of the verifying check is five seconds: the number of the in-tree pool (`VERIFY_IDLE_AFTER`), which the S-RAW-2c record and the
/// operator notes name, for every class of the adapter's pools. A window of zero verifies every checkout again (the round trip the slice
/// removed); a long one never verifies a connection that has been quiet for minutes.
#[test]
fn qa_sraw2c_the_window_is_five_seconds_for_every_class_and_the_in_tree_pools_own() {
    assert_eq!(
        vezha_adapter_postgres::config::DEFAULT_VERIFY_IDLE_AFTER,
        Duration::from_secs(5)
    );
    assert_eq!(
        vezha_adapter_postgres::config::DEFAULT_VERIFY_IDLE_AFTER,
        crate::pg_pool::VERIFY_IDLE_AFTER,
        "the adapter pools verify a quiet connection after the same time as the in-tree pool"
    );
    for (class, config) in [
        ("directory", repository_pool_config(URL, 10).unwrap()),
        ("account", account_pool_config(URL, 10).unwrap()),
        ("favourites", favorites_pool_config(URL, 10).unwrap()),
        ("notification", notification_pool_config(URL, 10).unwrap()),
    ] {
        assert_eq!(config.verify_idle_after, Duration::from_secs(5), "{class}");
    }
}
