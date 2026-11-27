//! VEZHA-33 wave A, slice D2, independent QA (plain tier): source pins. (The two socket tests that
//! drove the remote-session gate and the admin server writes with no business database were removed
//! in F1: without a user store every authenticated route answers the pool's 503 `0x00090001`
//! before it reaches the gate, which `over_a_pool_that_cannot_connect_a_token_gets_the_pools_503...` in
//! `auth_db_outage_tests` pins; the gate itself is pinned on the database tier.)

/// Source pin (VEZHA-33 S1 step (f), kept by D2): `delete_cluster` gives the pooled connection back
/// BEFORE it publishes the rule-cache announcement to NATS; a publish that waits must not hold a place of
/// the pool. (A planted failure that removed the `drop` survived the dev's suite and the whole tier.)
#[test]
fn delete_cluster_gives_the_connection_back_before_the_nats_publish() {
    let source = crate::source_corpus::MAIN;
    let start = source
        .find("async fn delete_cluster(")
        .expect("the handler is in main.rs");
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").expect("the end of the handler")];
    let dropped = body
        .find("drop(_pool_guard)")
        .expect("the guard is dropped");
    let published = body
        .find("announce_rules_changed")
        .expect("the announcement is published");
    assert!(
        dropped < published,
        "the connection goes back before the publish"
    );
}
