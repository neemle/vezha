//! VEZHA-35 PG2c-5 (plain tier, a fake endpoint, no database): what the PLAIN stall tests can and cannot see of the pool.
//!
//! The driver's connect runs two setup statements (`SET TIME ZONE`, `SET CLIENT_ENCODING`) and waits for their answers. An endpoint that
//! "connects and swallows every statement" (`FaultyPostgres::never_answering_a_query`, the fake of `pg2c3_tick_stall` and of the backend's
//! tick tests) therefore NEVER completes a connect: no connection is ever handed out, the callers wait inside the pool's connect, and the
//! `accepted` count those tests assert is the number of connect ATTEMPTS, not of connections that carried a stalled statement. So no plain
//! test can notice a pool that REUSES a connection a dropped call left stalled (the PG2c-5 plants `reuse`, `fast`, `no_condemn` all survive
//! the whole plain tier): the property rests on the real-server tests (`pool.rs::stalled_connection_is_not_reused`,
//! `qa_pg2a::qa_a_dropped_call_leaves_no_connection_in_a_transaction_...`, `call.rs::checkout_condemns_until_finish_...`, the backend's
//! `db_a_cancelled_tick_then_the_heal_...` and `db_a_blackhole_...`; `rust-backend/TESTING.md`, `## VEZHA-35 PG2c-5`). This test pins the
//! premise, so that the day the driver's connect no longer waits for its setup (and the plain tests start to see handed-out connections)
//! the record is revised on purpose.
mod common;

use std::time::Duration;

use common::config;
use common::fault::FaultyPostgres;
use vezha_adapter_postgres::PgPool;

#[tokio::test]
async fn a_silent_endpoint_never_completes_a_connect_so_the_plain_stall_tests_count_attempts_not_connections()
 {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = PgPool::build(&config(fake.url(), 2)).expect("the pool");
    let outcome = tokio::time::timeout(Duration::from_millis(1500), pool.get()).await;
    match outcome {
        Err(_still_connecting) => {}
        Ok(answer) => assert!(
            answer.is_err(),
            "a connection was handed out by an endpoint that answers nothing: the plain stall tests now see handed-out connections"
        ),
    }
    assert!(fake.accepted() >= 1, "the pool dialled the endpoint");
    assert!(
        fake.swallowed() >= 1,
        "the driver's setup statements reached the dead end: that is what the connect waits for"
    );
    assert_eq!(pool.stats().idle, 0, "nothing was ever handed back");
}
