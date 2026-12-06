//! VEZHA-35 PG2c-2 (PG2c-1b QA F-1), database tier: a STALLED DIRECTORY POOL HOLDS NO CONNECTION OF THE IN-TREE POOL.
//!
//! The directory pool (gates, owner reads) is made to stall the way the QA stalled it: it has ONE connection and the test holds it, so
//! every gate read of a request waits (the repositories' acquire bound is 15 s here, longer than the test). For each family of routes,
//! a crowd of `3 x` the in-tree pool's size requests of that family is started against the stall; then the in-tree pool is looked at
//! (`PoolStats`: what a caller holds, who waits), and `/api/auth/me` (the sign-in read, which needs the in-tree pool) is timed.
//!
//! * **Before PG2c-2** (`6be09e6d`): the handler took its in-tree connection FIRST and then asked the gate, so the crowd held the whole
//!   in-tree pool for as long as the gate waited: `in_use` = the pool's size, `/api/auth/me` queued behind them (0.21 s healthy ->
//!   4.03 s stalled in the QA's run of the one family it measured).
//! * **Now**: the gate is asked before the connection is taken (or in a block whose connection went back), so the in-tree pool is idle
//!   while the directory pool is stalled and `/api/auth/me` is as fast as ever.
//!
//! The assertion is on the pool's own state (`in_use == 0` after the crowd has had time to reach its gate), which does not depend on the
//! load of the host; the latency is printed beside it. The same file ran on the tree before the move: `PG2C2_STALL_REPORT_ONLY=1`
//! prints the numbers without asserting (the numbers of TESTING.md `## VEZHA-35 PG2c-2`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::pg2c1b_gate_failures::rewire_production_with_acquire;
use super::qa_pg2c1_bulk::SERIAL;
use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};

/// `(label, method, path, body, caller)`: one route per family of handlers that used to hold an in-tree connection across a gate.
const FAMILIES: &[(&str, &str, &str, Option<&str>, Who)] = &[
    (
        "get server",
        "GET",
        "/api/clusters/{cluster_id}/servers/{server_id}",
        None,
        Who::Viewer,
    ),
    (
        "list servers",
        "GET",
        "/api/clusters/{cluster_id}/servers",
        None,
        Who::Viewer,
    ),
    (
        "update server",
        "PUT",
        "/api/clusters/{cluster_id}/servers/{server_id}",
        Some(r#"{"name":"stall"}"#),
        Who::ClusterAdmin,
    ),
    (
        "pause server",
        "PUT",
        "/api/clusters/{cluster_id}/servers/{server_id}/pause",
        Some(r#"{"platformPaused":false}"#),
        Who::ClusterAdmin,
    ),
    (
        "upgrade agent",
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/upgrade",
        None,
        Who::ClusterAdmin,
    ),
    (
        "licence assignments",
        "GET",
        "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
        None,
        Who::ClusterAdmin,
    ),
    (
        "licence attach",
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
        Some(r#"{"licenseId":"{spare_license_id}"}"#),
        Who::ClusterAdmin,
    ),
    (
        "licence log",
        "GET",
        "/api/clusters/{cluster_id}/servers/{server_id}/license-log",
        None,
        Who::ClusterAdmin,
    ),
    (
        "metrics range",
        "GET",
        "/api/clusters/{cluster_id}/servers/{server_id}/metrics-range",
        None,
        Who::ClusterAdmin,
    ),
    (
        "historical metrics",
        "GET",
        "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics",
        None,
        Who::ClusterAdmin,
    ),
    (
        "cluster members",
        "GET",
        "/api/clusters/{cluster_id}/members",
        None,
        Who::Viewer,
    ),
    (
        "cluster stats",
        "GET",
        "/api/clusters/{cluster_id}/stats",
        None,
        Who::Viewer,
    ),
    (
        "cluster audit",
        "GET",
        "/api/clusters/{cluster_id}/audit",
        None,
        Who::ClusterAdmin,
    ),
    (
        "cluster update",
        "PUT",
        "/api/clusters/{cluster_id}",
        Some(r#"{"name":"fixture-cluster"}"#),
        Who::Owner,
    ),
    (
        "invitations",
        "GET",
        "/api/clusters/{cluster_id}/invitations",
        None,
        Who::ClusterAdmin,
    ),
    (
        "join otp",
        "POST",
        "/api/clusters/{cluster_id}/servers/generate-otp",
        None,
        Who::ClusterAdmin,
    ),
    (
        "reconnect otp",
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp",
        None,
        Who::ClusterAdmin,
    ),
    (
        "alert rules",
        "GET",
        "/api/clusters/{cluster_id}/alert-rules",
        None,
        Who::Viewer,
    ),
    (
        "alert rule create",
        "POST",
        "/api/clusters/{cluster_id}/alert-rules",
        Some(
            r#"{"clusterId":"{cluster_id}","metricKey":"load.1m","comparator":"Above","warnEnabled":true,"warnThreshold":0,"critEnabled":false}"#,
        ),
        Who::Manager,
    ),
    (
        "alert groups",
        "GET",
        "/api/clusters/{cluster_id}/alert-rule-groups",
        None,
        Who::Viewer,
    ),
    (
        "alert group create",
        "POST",
        "/api/clusters/{cluster_id}/alert-rule-groups",
        Some(r#"{"clusterId":"{cluster_id}","name":"stall","cooldownSeconds":120}"#),
        Who::Manager,
    ),
    (
        "incidents",
        "GET",
        "/api/clusters/{cluster_id}/incidents",
        None,
        Who::Viewer,
    ),
    (
        "incident",
        "GET",
        "/api/clusters/{cluster_id}/incidents/{cluster_incident_id}",
        None,
        Who::Viewer,
    ),
    (
        "incident events",
        "GET",
        "/api/clusters/{cluster_id}/incidents/{cluster_incident_id}/events",
        None,
        Who::Viewer,
    ),
    (
        "incident metrics",
        "GET",
        "/api/clusters/{cluster_id}/incidents/{incident_id}/metrics",
        None,
        Who::ClusterAdmin,
    ),
    (
        "incident acknowledge",
        "POST",
        "/api/clusters/{cluster_id}/incidents/{cluster_incident_id}/acknowledge",
        None,
        Who::ClusterAdmin,
    ),
    (
        "forensic report (licence gate)",
        "GET",
        "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/rep1",
        None,
        Who::ClusterAdmin,
    ),
    (
        "integrity watches (licence gate)",
        "GET",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
        None,
        Who::ClusterAdmin,
    ),
];

/// The access port of `built` with the ACCOUNT read served by a pool of its own (four connections, the production bounds) and every other
/// read by what the port is now: the gates' pool, which a test stalls.
struct AccountApart {
    account: vezha_adapter_postgres::PgClusterAccess,
    rest: Arc<dyn vezha_application::ClusterAccess>,
}

#[tonic::async_trait]
impl vezha_application::ClusterAccess for AccountApart {
    async fn owner(
        &self,
        cluster: uuid::Uuid,
    ) -> Result<Option<vezha_application::ClusterOwner>, vezha_application::RepoError> {
        self.rest.owner(cluster).await
    }
    async fn member_role(
        &self,
        cluster: uuid::Uuid,
        user: uuid::Uuid,
    ) -> Result<Option<String>, vezha_application::RepoError> {
        self.rest.member_role(cluster, user).await
    }
    async fn holds_grant(
        &self,
        cluster: uuid::Uuid,
        user: uuid::Uuid,
    ) -> Result<bool, vezha_application::RepoError> {
        self.rest.holds_grant(cluster, user).await
    }
    async fn server_cluster(
        &self,
        server: uuid::Uuid,
    ) -> Result<Option<uuid::Uuid>, vezha_application::RepoError> {
        self.rest.server_cluster(server).await
    }
    async fn server_paused(
        &self,
        server: uuid::Uuid,
    ) -> Result<Option<bool>, vezha_application::RepoError> {
        self.rest.server_paused(server).await
    }
    async fn server_licences(
        &self,
        server: uuid::Uuid,
    ) -> Result<Option<vezha_domain::policy::LicenceFacts>, vezha_application::RepoError> {
        self.rest.server_licences(server).await
    }
    async fn licence_of_server_owner(
        &self,
        server: uuid::Uuid,
        licence: uuid::Uuid,
    ) -> Result<Option<bool>, vezha_application::RepoError> {
        self.rest.licence_of_server_owner(server, licence).await
    }
    async fn account_standing(
        &self,
        user: uuid::Uuid,
    ) -> Result<Option<vezha_domain::access::OwnerStanding>, vezha_application::RepoError> {
        self.account.account_standing(user).await
    }
}

/// Rewires the router of `built` so that the account standing is read on a pool of its own.
fn account_apart(built: &mut Built) {
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let config =
        crate::bootstrap::config::repository_pool_config_with(&url, 4, Duration::from_secs(15))
            .expect("the account pool's configuration");
    let pool = vezha_adapter_postgres::PgPool::build(&config).expect("the account pool");
    let mut state = (*built.app.state).clone();
    state.ports = Arc::new(vezha_application::Ports {
        cluster_access: Arc::new(AccountApart {
            account: vezha_adapter_postgres::PgClusterAccess::new(pool),
            rest: state.ports.cluster_access.clone(),
        }),
        ..(*state.ports).clone()
    });
    let state = Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
}

/// VEZHA-35 PG2c-3, PG2c-4, database tier: a stalled DIRECTORY pool refuses what needs a gate read with the pool's 503 `0x00090001`
/// within about its acquire bound, holds NO connection of the in-tree pool while it waits (the gate is read before the in-tree connection
/// is taken), leaves the routes that need no account alone (`/api/health` answers), and everything is served again once the pool is free.
/// PG2c-3 put the ACCOUNT read of every authenticated request on that pool too, so the sign-in of a crowd was refused with the family's
/// 503 `0x00010028` (`Retry-After: 5`) as well; PG2c-4 (the F-4 of the PG2c-3 QA) gave the account standing a pool of its own, so the
/// sign-in (`/api/auth/me`) and the routes that read nothing else (`/api/clusters`) are ANSWERED while the directory pool is held, and
/// only the route with a gate read (the servers of a cluster) is refused. The directory pool has ONE connection and the test holds it; the
/// acquire bound is the production one (`DIRECTORY_ACQUIRE_TIMEOUT`, 3 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stalled_directory_pool_refuses_the_gate_routes_serves_the_sign_in_and_holds_no_in_tree_connection()
 {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let repositories = rewire_production_with_acquire(&mut built, 1, Duration::from_secs(15), None);
    let built = Arc::new(built);
    let in_tree_size = built.app.state.business_db.stats().max_size;
    // healthy: warm the sign-in of the caller (the first request provisions the user through the in-tree pool)
    let r = call(&built, Some(Who::Viewer), "GET", "/api/auth/me", None).await;
    assert_eq!(r.status, StatusCode::OK);
    let held = repositories
        .pool()
        .get()
        .await
        .expect("the only connection of the directory pool");
    let started = Instant::now();
    let mut crowd = Vec::new();
    for i in 0..(in_tree_size * 3) {
        let built = built.clone();
        let (who, path) = [
            (Who::Viewer, "/api/auth/me"),
            (Who::Viewer, "/api/clusters"),
            (Who::Owner, "/api/clusters/{cluster_id}/servers"),
        ][i % 3];
        crowd.push(tokio::spawn(async move {
            let asked = Instant::now();
            let r = call(&built, Some(who), "GET", path, None).await;
            (
                path,
                r.status,
                r.text(),
                r.header("retry-after").map(str::to_string),
                asked.elapsed(),
            )
        }));
    }
    // while the crowd waits for the pool the in-tree pool is idle (each request gave its connection back before it asked). QA (VEZHA-35
    // PG2c-3 review): the author sampled the pool once after a fixed 500 ms, which assumes that all 12 requests have passed their in-tree
    // lookup (a pool of 4, so three waves) by then; on a starved CPU they have not (1 run in 6 at one CPU, and the one full db run of the
    // review: `in_use: 2, waiters: 3`). The pool is polled until nobody WAITS for a connection of it any more (every request is then in
    // the directory pool's queue, which the test holds) and must then hold none; a request that kept its in-tree connection while it
    // waited for the directory pool would keep the pool busy (held or waited for) until the first refusal at the acquire bound (3 s), which is past the
    // 2.8 s of the polling.
    let polling_until = Instant::now() + Duration::from_millis(2800);
    let waiting = loop {
        let stats = built.app.state.business_db.stats();
        if (stats.waiters == 0 && stats.in_use == 0) || Instant::now() >= polling_until {
            break stats;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        (waiting.waiters, waiting.in_use),
        (0, 0),
        "no connection of the in-tree pool is held while a request waits for the directory pool: {waiting:?}"
    );
    // a route that reads no account is not affected by the stall
    let health = call(&built, None, "GET", "/api/health", None).await;
    assert!(
        health.status.is_success() || health.status == StatusCode::SERVICE_UNAVAILABLE,
        "the unauthenticated health route answers while the pool is held: {}",
        health.status
    );
    let mut slowest = Duration::ZERO;
    let (mut answered, mut refused) = (0, 0);
    for task in crowd {
        let (path, status, body, retry_after, took) = task.await.expect("a request");
        if path == "/api/clusters/{cluster_id}/servers" {
            // the gate read waits for the held directory pool and is refused at its acquire bound, with the POOL's 503
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
            assert!(body.contains("0x00090001"), "the pool's code: {body}");
            assert_eq!(retry_after.as_deref(), Some("5"));
            let acquire = crate::bootstrap::config::DIRECTORY_ACQUIRE_TIMEOUT;
            assert!(
                took >= acquire - Duration::from_millis(500),
                "refused at the acquire bound ({acquire:?}), not before: {took:?}"
            );
            slowest = slowest.max(took);
            refused += 1;
        } else {
            // PG2c-4: the account standing is on a pool of its own, which nothing holds: the sign-in and the route that reads only
            // the account are answered, with no wait for the directory pool
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            answered += 1;
        }
    }
    eprintln!(
        "pg2c4 stall | a crowd of {} at a held directory pool: {answered} answered (the sign-in and the list), {refused} refused 503 0x00090001 Retry-After 5, the slowest refusal {slowest:?} after {:?}",
        in_tree_size * 3,
        started.elapsed()
    );
    assert!(
        answered >= 1 && refused >= 1,
        "both kinds were in the crowd"
    );
    assert!(
        slowest < crate::bootstrap::config::DIRECTORY_ACQUIRE_TIMEOUT + Duration::from_secs(6),
        "every refusal comes within the acquire bound plus the request's own work: {slowest:?}"
    );
    drop(held);
    // free again: served
    for (who, path) in [
        (Who::Viewer, "/api/auth/me"),
        (Who::Viewer, "/api/clusters"),
        (Who::Owner, "/api/clusters/{cluster_id}/servers"),
    ] {
        let r = call(&built, Some(who), "GET", path, None).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{path} after the pool is free: {}",
            r.text()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stalled_directory_pool_holds_no_connection_of_the_in_tree_pool_for_any_family_of_routes()
{
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let report_only = std::env::var("PG2C2_STALL_REPORT_ONLY").is_ok_and(|v| v == "1");
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    // QA: the directory pool's ACQUIRE bound is 30 s here, longer than the whole measurement. With the production bound of 2 s (what
    // `rewire_production` gives) the handlers of the code BEFORE the move gave up their in-tree connections as their gate calls were
    // refused, the pool drained inside the 8 s of the polling below and this test PASSED on `6be09e6d` (0 of 4 held in all 28 families):
    // it could not see the regression it exists for.
    let repositories = rewire_production_with_acquire(
        &mut built,
        1,
        Duration::from_secs(15),
        Some(Duration::from_secs(30)),
    );
    // PG2c-3: the account standing, the first read of every authenticated request, is on the directory pool too now, so a crowd at a
    // stalled pool would wait at THAT read and never reach the gate this test is about. The account is therefore read through a pool of
    // its own here (`account_apart`): the gates stall, the sign-in does not. The stall of the account read itself is the next test.
    account_apart(&mut built);
    let built = Arc::new(built);
    let in_tree_size = built.app.state.business_db.stats().max_size;
    // warm the sign-in of every caller before the stall (the first request provisions the user through the in-tree pool)
    for who in [Who::Viewer, Who::Manager, Who::ClusterAdmin, Who::Owner] {
        call(&built, Some(who), "GET", "/api/auth/me", None).await;
    }
    let me = |built: Arc<Built>| async move {
        let asked = Instant::now();
        let r = call(&built, Some(Who::Viewer), "GET", "/api/auth/me", None).await;
        (r.status, asked.elapsed())
    };
    let (status, healthy) = me(built.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let mut holding: Vec<String> = Vec::new();
    let mut rows = Vec::new();
    for &(label, method, path, body, who) in FAMILIES {
        let held = repositories
            .pool()
            .get()
            .await
            .expect("the only connection of the directory pool");
        let mut waiting = Vec::new();
        for _ in 0..(in_tree_size * 3) {
            let built = built.clone();
            waiting.push(tokio::spawn(async move {
                let asked = Instant::now();
                let r = call(&built, Some(who), method, path, body).await;
                (r.status, asked.elapsed())
            }));
        }
        // the crowd reaches its gate (or, before the move, its connection and then its gate). The in-tree pool is read until it is
        // idle, for at most 8 s: the sign-in reads of the crowd take an in-tree connection for a moment each (on a slow host the
        // last of them may still be running at 700 ms), and what the test pins is that the pool is idle WHILE the stall lasts; the
        // code before the move never gets there (its handlers hold their connections until the stall ends), so the loop is
        // bounded and the last reading is the verdict. (The numbers of TESTING.md for the code before the move were taken with a
        // fixed wait of 700 ms and the same reading.)
        tokio::time::sleep(Duration::from_millis(700)).await;
        let mut stats = built.app.state.business_db.stats();
        let polled = Instant::now();
        while stats.in_use != 0 && polled.elapsed() < Duration::from_secs(8) {
            tokio::time::sleep(Duration::from_millis(50)).await;
            stats = built.app.state.business_db.stats();
        }
        let (status, stalled) = me(built.clone()).await;
        let mut statuses = std::collections::BTreeMap::<u16, usize>::new();
        drop(held);
        for task in waiting {
            let (s, _took) = task.await.expect("a request");
            *statuses.entry(s.as_u16()).or_default() += 1;
        }
        eprintln!(
            "pg2c2 stall | {label:<32} | in-tree pool {} of {} held, {} waiting | /api/auth/me healthy {healthy:?}, stalled {stalled:?} ({status}) | the crowd: {statuses:?}",
            stats.in_use, stats.max_size, stats.waiters
        );
        rows.push((label, stats.in_use, stalled));
        if stats.in_use != 0 {
            holding.push(format!(
                "{label}: {} of {} held",
                stats.in_use, stats.max_size
            ));
        }
        // let the repositories' pool settle between families
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!(
        "pg2c2 stall | {} families, in-tree pool {in_tree_size}; families that still hold an in-tree connection while the directory pool is stalled: {}",
        rows.len(),
        holding.len()
    );
    if !report_only {
        assert!(
            holding.is_empty(),
            "handlers that hold a connection of the in-tree pool while they wait for the directory pool (PG2c-1b QA F-1): {holding:#?}"
        );
    }
}
