//! VEZHA-35 PG2c-3 QA (independent), database tier: the black hole of `streaming_tests::db_a_blackhole_cannot_hold_the_real_sessions_of_removed_users_
//! past_the_first_tick_that_can_ask`, in REAL time and with the repositories' pools at their PRODUCTION bounds (the access port's directory pool: acquire
//! 3 s, connect 10 s, hold-off 3 s). The author's fault-injection apps give those pools 60 s bounds and no hold-off (`http_harness::repositories_without_hold_off`,
//! "so that the bound under test is the tick's"), and the same test with the production bounds restored (the review's plant `p01`) FAILS at its first
//! assertion (the removed admin's terminal does not end at the first tick that can ask). This test asks the same two questions of the product's configuration,
//! without the paused clock:
//!
//! 1. the first tick after the network is back ends the session of a removed cluster Admin (a revoked session must not outlive the outage);
//! 2. what the black hole left behind: whether the in-tree pool's connections that existed before it were retired (`PgPool::mark_generation_stalled`, which
//!    only a tick that RAN OUT OF ITS BOUND calls) and whether the first ordinary request after the heal is answered.
//!
//! The numbers are printed; the assertions are the two properties above.
//!
//! **NOT REGISTERED in `http_characterization_alerts_tests.rs` ON PURPOSE: it is RED on the tip (finding F-1 of the review, TESTING.md
//! `## VEZHA-35 PG2c-3 QA and TL review`)**: the tick in the hole is refused by the directory pool's 3 s acquire bound (`stalled mark 0`: the in-tree pool is
//! never told, `mark_generation_stalled` only runs for a tick that ran out of its 10 s), the next tick ends the removed Admin, and the first ordinary request
//! after the heal gets NO ANSWER in 15 s (it took a connection of the in-tree pool that the hole swallowed). On `c6db15e4` (the tick's account read on the
//! in-tree pool) the same file is green. Register it (`mod qa_pg2c3qa_blackhole;`) when the finding is fixed.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{Env, SUITE, TestDirs, Who, assert_clean_environment, call};
use crate::http::auth_support::AuthContext;
use crate::http::ws_session::{SessionRecheck, SessionVerdict, session_tick_outcome_within};

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c3qa_a_black_hole_with_the_production_bounds_of_the_repositories() {
    assert_clean_environment();
    let (mut built, endpoint) = crate::characterization::build_database_app_behind_faults(
        &SUITE,
        Env::Plain,
        &TestDirs::create(),
    )
    .await;
    // the repositories' pools as the product builds them (production bounds, the 3 s hold-off), over the fault endpoint
    let size = built.app.state.business_db.stats().max_size;
    let directory = crate::bootstrap::config::repository_pool_config(endpoint.url(), size)
        .expect("the directory pool's configuration");
    let favorites = crate::bootstrap::config::favorites_pool_config(endpoint.url(), size)
        .expect("the favourites pool's configuration");
    eprintln!(
        "qa blackhole | directory pool: acquire {:?} connect {:?} hold-off {:?}",
        directory.acquire_timeout, directory.connect_timeout, directory.reconnect_backoff
    );
    let repositories = vezha_adapter_postgres::PgRepositories::lazy(&directory, &favorites)
        .expect("the repositories");
    let mut state = (*built.app.state).clone();
    state.ports = Arc::new(vezha_application::Ports {
        favorites: Arc::new(repositories.favorites),
        clusters: Arc::new(repositories.clusters),
        cluster_access: Arc::new(repositories.access),
        ..(*state.ports).clone()
    });
    let state = Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state.clone();
    let built = Arc::new(built);

    let fixture = built.fixture.as_ref().expect("a fixture");
    let (admin, server) = (fixture.id("admin_user_id"), fixture.id("server_id"));
    let recheck = SessionRecheck::RemoteControl {
        server_id: server,
        auth: AuthContext {
            user_id: admin,
            is_admin: false,
        },
    };
    // warm: every pool has its connections open, through the endpoint
    for _ in 0..3 {
        for who in [Who::Viewer, Who::Owner] {
            let r = call(&built, Some(who), "GET", "/api/clusters", None).await;
            assert!(r.status.is_success(), "{}", r.text());
        }
    }
    let healthy = session_tick_outcome_within(&state, admin, &recheck, Duration::from_secs(10)).await;
    eprintln!("qa blackhole | healthy tick of the Admin: {healthy:?}");
    assert_eq!(healthy.verdict, SessionVerdict::Keep);
    let generation_before = state.business_db.generation();

    // the Admin is removed; then the network drops every packet to the database
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-blackhole-revoke",
    )
    .await
    .expect("a probe");
    probe
        .execute("DELETE FROM cluster_members WHERE user_id = $1", &[&admin])
        .await
        .expect("remove the Admin");
    endpoint.blackhole();

    // tick 1, in the hole: how long does it take, is it answered, does it report the in-tree pool?
    let started = Instant::now();
    let tick1 = session_tick_outcome_within(&state, admin, &recheck, Duration::from_secs(10)).await;
    eprintln!(
        "qa blackhole | tick 1 in the hole: {tick1:?} after {:?}; in-tree pool: stalled mark {}, generation {} (before {generation_before}), idle {}",
        started.elapsed(),
        state.business_db.health.stalled.load(std::sync::atomic::Ordering::SeqCst),
        state.business_db.generation(),
        state.business_db.stats().idle,
    );
    assert_eq!(tick1.verdict, SessionVerdict::Keep, "a tick nobody answers keeps the session");

    // the network is back; the hold-off of the failed attempts passes; the next tick
    endpoint.restore();
    tokio::time::sleep(Duration::from_secs(4)).await;
    let started = Instant::now();
    let tick2 = session_tick_outcome_within(&state, admin, &recheck, Duration::from_secs(10)).await;
    eprintln!("qa blackhole | tick 2 after the heal: {tick2:?} after {:?}", started.elapsed());
    assert_eq!(
        (tick2.verdict, tick2.answered),
        (SessionVerdict::End, true),
        "the first tick that can ask ends the session of the removed Admin"
    );

    // the first ordinary requests after the heal: on the in-tree pool's connections of before the hole?
    for round in 0..3 {
        let started = Instant::now();
        let answer = tokio::time::timeout(
            Duration::from_secs(15),
            call(&built, Some(Who::Owner), "GET", "/api/notifications/channels", None),
        )
        .await;
        match &answer {
            Ok(r) => eprintln!(
                "qa blackhole | ordinary request {round} after the heal: {} after {:?}",
                r.status,
                started.elapsed()
            ),
            Err(_) => eprintln!(
                "qa blackhole | ordinary request {round} after the heal: NO ANSWER in 15 s (a connection of the in-tree pool that never answers)"
            ),
        }
        assert!(
            answer.is_ok(),
            "an ordinary request after the heal is answered (round {round}): the in-tree pool must not hand out a connection the black hole swallowed"
        );
    }
}
