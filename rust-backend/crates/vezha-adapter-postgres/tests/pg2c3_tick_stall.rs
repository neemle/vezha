//! VEZHA-35 PG2c-3 (plain tier: a fake endpoint, no database): what the adapter does with the connection of a CALL THAT IS DROPPED when its
//! bound runs out, the case of the session watchdog's tick.
//!
//! Since PG2c-3 every read of a tick, the account's included, is a call of the access port, and the tick drops its future when
//! `SESSION_TICK_TIMEOUT` runs out (VEZHA-218: a database that drops packets never answers a statement). The in-tree pool had a machinery
//! for that (`mark_stalled` of the connection the tick asked); the adapter's equivalent is the one rule of `checkout`: a connection is
//! CONDEMNED until its call ends, so a call that is dropped half way closes it instead of returning it. These tests pin what the backend's
//! tick tests rely on: the next call opens a NEW connection (never a statement queued behind the unanswered one), and a crowd of dropped
//! calls leaves no stalled connection in the pool.

mod common;

use std::time::Duration;

use common::fault::FaultyPostgres;
use uuid::Uuid;
use vezha_adapter_postgres::{PgClusterAccess, PgPool};
use vezha_application::ClusterAccess;

fn access_on(fake: &FaultyPostgres, size: usize) -> std::sync::Arc<PgClusterAccess> {
    std::sync::Arc::new(PgClusterAccess::new(
        PgPool::build(&common::config(fake.url(), size)).expect("the pool"),
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_dropped_at_its_bound_closes_its_connection_and_the_next_call_opens_a_new_one() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let access = access_on(&fake, 8);
    let user = Uuid::new_v4();
    for round in 1..=4usize {
        let answer =
            tokio::time::timeout(Duration::from_millis(300), access.account_standing(user)).await;
        assert!(
            answer.is_err(),
            "round {round}: the statement is never answered, the call is dropped at its bound"
        );
        assert_eq!(
            fake.accepted(),
            round,
            "round {round}: every call made a NEW connect attempt (this endpoint never completes a connect, `pg2c5_silent_connect`: no connection is handed out, so this counts attempts; that a stalled connection is closed and not handed out again is `qa_pg2c5_reuse`'s)"
        );
        assert!(
            fake.swallowed() >= round,
            "round {round}: the statement reached the silent end"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crowd_of_dropped_calls_leaves_no_stalled_connection_behind() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let access = access_on(&fake, 24);
    let mut seen = Vec::new();
    for round in 0..2 {
        let mut calls = Vec::new();
        for _ in 0..24 {
            let access = access.clone();
            calls.push(tokio::spawn(async move {
                tokio::time::timeout(
                    Duration::from_millis(600),
                    access.account_standing(Uuid::new_v4()),
                )
                .await
                .is_err()
            }));
        }
        for call in calls {
            assert!(
                call.await.unwrap(),
                "round {round}: every call was dropped at its bound"
            );
        }
        seen.push(fake.accepted());
        eprintln!(
            "pg2c3 tick stall | round {round}: 24 calls dropped at their bound: {} connections accepted in all, {} statements swallowed",
            fake.accepted(),
            fake.swallowed()
        );
    }
    assert!(seen[0] >= 1, "the first round opened connections: {seen:?}");
    assert!(
        seen[1] > seen[0],
        "the second round could not reuse a stalled connection: {seen:?}"
    );
}
