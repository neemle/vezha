//! VEZHA-35 PG2c-1b: the failures of the gate reads on the directory pool, on a real database (the QA findings F-1 and F-2 of PG2c-1).
//!
//! * **F-1**: a gate read that fails (the pool refuses a checkout, a lock on a read table cannot be taken, a statement fails) is the
//!   failure of the REQUEST (the pool's 503 `0x00090001` with its `Retry-After`, or the fixed 500), never "no access": a legitimate
//!   member must not be told he has no access because a pool is busy or a table is locked. The plain tier pins the classes over a
//!   scripted port (`pg2b_access_port_tests`); here the real adapters and the real server make the failures.
//! * **F-2**: the directory pool's connections carry a `lock_timeout` (2 s), so a read that waits behind a lock on its table ends in
//!   seconds with the pool's 503 instead of after the 15 s statement bound with a 500, and a call that is DROPPED leaves no backend
//!   waiting for the lock for longer than that.
//! * **one checkout per gate call**: the repositories never hold a directory connection while they ask for another, so a pool of ONE
//!   connection serves every gate (a nested checkout would deadlock it).
//!
//! The first three tests were written FIRST and are red on the tree before the fix (`b769d566`): the member gets a 403 where the lock
//! or the pool owes him a 503, and the backends of dropped calls outlive the lock bound.
//!
//! The repositories' two pools are built here through the composition root's OWN configuration functions (`repository_pool_config_with`,
//! `favorites_pool_config_with`: the sizes, the acquire bound, the `lock_timeout` and the `statement_timeout` are what production has,
//! except the statement bound a test names), and name their sessions on the server so that the test can count them.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::qa_pg2c1_bulk::{SERIAL, holder, ws_terminal};
use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};
use crate::http::access::{has_cluster_membership, verify_server_access};
use crate::http::auth_support::AuthContext;

/// The directory pool's sessions on the server that are doing something (a statement waiting for a lock is `active`): the backends of
/// dropped calls that outlive their call.
const BUSY_SESSIONS: &str = "SELECT count(*)::bigint FROM pg_stat_activity \
     WHERE datname = current_database() AND backend_type = 'client backend' AND application_name = 'pg2c1b-dir' AND state <> 'idle'";

/// Every session of the directory pool, idle or not.
const ALL_SESSIONS: &str = "SELECT count(*)::bigint FROM pg_stat_activity \
     WHERE datname = current_database() AND backend_type = 'client backend' AND application_name = 'pg2c1b-dir'";

/// The state's repositories on two pools built by the composition root's own configuration functions, for an in-tree pool of
/// `business_pool_size` (the directory pool is at most that big) and the statement bound `statement`; the sessions are named
/// `pg2c1b-dir` and `pg2c1b-fav`; the router is rebuilt over them.
pub(super) fn rewire_production(
    built: &mut Built,
    business_pool_size: usize,
    statement: Duration,
) -> vezha_adapter_postgres::PgRepositories {
    rewire_production_with_acquire(built, business_pool_size, statement, None)
}

/// [`rewire_production`] with the DIRECTORY pool's acquire bound set to `acquire` when it is given (VEZHA-35 PG2c-2 QA: the stall test
/// holds the directory pool's only connection for longer than the production bound of 2 s, and a request that gives up at the bound
/// lets go of its in-tree connection, which is what a stall measurement must not wait for).
pub(super) fn rewire_production_with_acquire(
    built: &mut Built,
    business_pool_size: usize,
    statement: Duration,
    acquire: Option<Duration>,
) -> vezha_adapter_postgres::PgRepositories {
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let separator = if url.contains('?') { '&' } else { '?' };
    let mut directory = crate::bootstrap::config::repository_pool_config_with(
        &format!("{url}{separator}application_name=pg2c1b-dir"),
        business_pool_size,
        statement,
    )
    .expect("the directory pool's configuration");
    if let Some(acquire) = acquire {
        directory.acquire_timeout = acquire;
        // VEZHA-35 PG2c-4 (F-8 of the PG2c-3 QA): a caller's deadline is `min(acquire_timeout, connect_timeout)` (`GateLimits::limit_for`),
        // so an acquire bound raised ALONE is no longer than the connect bound (10 s): a "30 s" bound was 10 s and the stall test's margin
        // over its 8 s of polling was 2 s, not 22. A test that raises the acquire bound for its measurement raises the connect bound with it.
        directory.connect_timeout = directory.connect_timeout.max(acquire);
    }
    let favorites = crate::bootstrap::config::favorites_pool_config_with(
        &format!("{url}{separator}application_name=pg2c1b-fav"),
        business_pool_size,
        statement,
    )
    .expect("the favourites pool's configuration");
    let account = crate::bootstrap::config::account_pool_config_with(
        &format!("{url}{separator}application_name=pg2c1b-acct"),
        business_pool_size,
        statement,
    )
    .expect("the account pool's configuration");
    let repositories =
        vezha_adapter_postgres::PgRepositories::lazy(&directory, &favorites, &account)
            .expect("the repositories");
    let mut state = (*built.app.state).clone();
    state.ports = Arc::new(vezha_application::Ports {
        favorites: Arc::new(repositories.favorites.clone()),
        clusters: Arc::new(repositories.clusters.clone()),
        cluster_access: Arc::new(repositories.access.clone()),
        ..(*state.ports).clone()
    });
    let state = Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
    repositories
}

/// A call of the lock tests, bounded: a directory pool WITHOUT a `lock_timeout` (or a read that waits for ever for another reason) would
/// hang the test with the lock held, and a regression must be a failure with a name, not a tier that never ends (the plant that removed
/// the lock bound from the pool's configuration hung the first run of this file for 20 minutes).
async fn bounded<T>(what: &str, call: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(45), call)
        .await
        .unwrap_or_else(|_| {
            panic!("{what}: no answer within 45 s: a read of the directory pool waits for the lock with no bound of its own")
        })
}

fn auth(user_id: uuid::Uuid) -> AuthContext {
    AuthContext {
        user_id,
        is_admin: false,
    }
}

async fn count(probe: &tokio_postgres::Client, sql: &str) -> i64 {
    probe.query_one(sql, &[]).await.expect("a count").get(0)
}

/// F-1, the pool's refusal: both connections of a directory pool of two are taken, so every read of a gate waits for a place and is
/// refused at the acquire bound. A MEMBER and an outsider get the same answer, the pool's 503 with `Retry-After: 5`, from the membership
/// helper and from the gate that stands on it: not `Ok(false)` ("no access"), not an admission. Once the connections are given back the
/// member is let in again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_member_is_not_told_he_has_no_access_when_the_directory_pool_refuses_a_checkout() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let repositories = rewire_production(&mut built, 2, Duration::from_secs(15));
    let fixture = built.fixture.as_ref().expect("a fixture");
    let (cluster, server) = (fixture.id("cluster_id"), fixture.id("server_id"));
    let (viewer, outsider) = (fixture.id("user_id"), fixture.id("outsider_user_id"));
    let state = built.app.state.clone();
    // warm: the member is let in while the pool serves
    assert!(
        has_cluster_membership(&state, cluster, &auth(viewer))
            .await
            .expect("the pool serves")
    );
    let held = vec![
        repositories.pool().get().await.expect("a connection"),
        repositories.pool().get().await.expect("a connection"),
    ];
    for (label, user) in [("a member", viewer), ("an outsider", outsider)] {
        let asked = Instant::now();
        let membership = has_cluster_membership(&state, cluster, &auth(user)).await;
        let took = asked.elapsed();
        let refusal = membership.expect_err(&format!(
            "{label}: a refused checkout is no verdict on the caller (Ok(_) here is a gate that answers without a read)"
        ));
        assert_eq!(
            (refusal.status, refusal.code, refusal.retry_after_secs()),
            (StatusCode::SERVICE_UNAVAILABLE, 0x0009_0001, Some(5)),
            "{label}: {refusal:?}"
        );
        // (the bound is the pool's own, 2 s since PG2c-1b, derived here: the refusal waited for a place for that long and the ceiling is
        // three times it; with the in-tree 5 s bound it would be over)
        let acquire = crate::bootstrap::config::DIRECTORY_ACQUIRE_TIMEOUT;
        assert!(
            took >= acquire - Duration::from_millis(100) && took < acquire * 3,
            "{label}: the refusal took {took:?}: the directory pool's acquire bound is {acquire:?}"
        );
        // the gate of the server routes: the lookup of the server's cluster is the first read and is refused too
        let gate = verify_server_access(&state, server, &auth(user)).await;
        let refusal = gate.expect_err(&format!("{label}: the gate"));
        assert_eq!(
            (refusal.status, refusal.code),
            (StatusCode::SERVICE_UNAVAILABLE, 0x0009_0001),
            "{label}: {refusal:?}"
        );
    }
    drop(held);
    assert!(
        has_cluster_membership(&state, cluster, &auth(viewer))
            .await
            .expect("the pool serves again"),
        "the member is let in again once the connections are back"
    );
    assert!(
        !has_cluster_membership(&state, cluster, &auth(outsider))
            .await
            .expect("the pool serves again"),
        "an outsider is still refused"
    );
}

/// F-1 and F-2 together, the lock: the member rows are locked (a migration's `ACCESS EXCLUSIVE`) and a MEMBER asks for the cluster. The
/// owner read answers, the member read waits for the lock, and the directory pool's `lock_timeout` (2 s) ends it: the pool's 503 with
/// `Retry-After: 5` from the helper, from the members list route and from the upgrade of a tunnel, NOT the 403 "No access to this
/// server" of an outsider (the helper folded the failure into it) and not a 500 after the statement bound. The statement bound of this
/// test is 5 s: the lock class can only come from the `lock_timeout` and an answer after the bound is the wrong class.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_lock_on_the_member_rows_is_a_503_for_a_member_never_no_access() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire_production(&mut built, 10, Duration::from_secs(5));
    let fixture = built.fixture.as_ref().expect("a fixture");
    let (cluster, viewer, outsider) = (
        fixture.id("cluster_id"),
        fixture.id("user_id"),
        fixture.id("outsider_user_id"),
    );
    let state = built.app.state.clone();
    for path in [
        "/api/clusters/{cluster_id}/members",
        "/api/clusters/{cluster_id}/servers/{server_id}",
    ] {
        let warm = call(&built, Some(Who::Viewer), "GET", path, None).await;
        assert!(warm.status.is_success(), "{path}: {}", warm.text());
    }
    let lock = holder(&built, "cluster_members IN ACCESS EXCLUSIVE MODE").await;
    let bound = Duration::from_secs(5);
    // the helper, for a member and for an outsider
    for (label, user) in [("a member", viewer), ("an outsider", outsider)] {
        let asked = Instant::now();
        let membership = bounded(label, has_cluster_membership(&state, cluster, &auth(user))).await;
        let took = asked.elapsed();
        let refusal = membership.expect_err(&format!(
            "{label}: a read that waits behind a lock is no verdict on the caller"
        ));
        assert_eq!(
            (refusal.status, refusal.code, refusal.retry_after_secs()),
            (StatusCode::SERVICE_UNAVAILABLE, 0x0009_0001, Some(5)),
            "{label}: the lock class (503, Retry-After 5), {refusal:?} after {took:?}"
        );
        assert!(
            took < bound,
            "{label}: {took:?}: the lock_timeout must end the wait before the statement bound"
        );
    }
    // the routes
    for (label, who, path) in [
        (
            "members list (Viewer)",
            Who::Viewer,
            "/api/clusters/{cluster_id}/members",
        ),
        (
            "GET server (Viewer)",
            Who::Viewer,
            "/api/clusters/{cluster_id}/servers/{server_id}",
        ),
    ] {
        let asked = Instant::now();
        let response = bounded(label, call(&built, Some(who), "GET", path, None)).await;
        let took = asked.elapsed();
        assert_eq!(
            (response.status, response.header("retry-after")),
            (StatusCode::SERVICE_UNAVAILABLE, Some("5")),
            "{label}: {} after {took:?}",
            response.text()
        );
        assert!(took < bound, "{label}: {took:?}");
    }
    // the upgrade of a tunnel (the cluster Admin is a member, not the owner)
    let (status, took) = ws_terminal(&built, Who::ClusterAdmin).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the terminal's upgrade: the member's 403 'No access to this server' would be the folded failure (after {took:?})"
    );
    assert!(took < bound, "{took:?}");
    // the favourites (a Viewer: the owner is decided by the owner read alone and never reads the member rows): the ROUTE needs the access
    // check of the directory pool, so it is the 503 within the same bound (F-7 of the QA: it
    // waited 9.4 s, until the lock bound did not exist), while the favourites REPOSITORY, on its own pool, answers at once: the
    // isolation is the repository's and the route is as slow as every other route that reads the member rows, by design
    let asked = Instant::now();
    let listed = bounded(
        "the favourites route",
        call(
            &built,
            Some(Who::Viewer),
            "GET",
            "/api/clusters/{cluster_id}/process-favorites",
            None,
        ),
    )
    .await;
    let took = asked.elapsed();
    assert_eq!(
        (listed.status, listed.header("retry-after")),
        (StatusCode::SERVICE_UNAVAILABLE, Some("5")),
        "the favourites route (its access check reads the member rows): {} after {took:?}",
        listed.text()
    );
    assert!(took < bound, "{took:?}");
    let asked = Instant::now();
    bounded("the favourites repository", state.ports.favorites.list(cluster))
        .await
        .expect("the favourites repository is on a pool of its own: the lock on the member rows is not its lock");
    assert!(
        asked.elapsed() < Duration::from_secs(1),
        "the favourites repository answered after {:?}",
        asked.elapsed()
    );
    lock.batch_execute("ROLLBACK").await.expect("release");
    assert!(
        has_cluster_membership(&state, cluster, &auth(viewer))
            .await
            .expect("served once the lock is gone"),
        "the member is let in once the lock is gone"
    );
}

/// F-2, the orphans: calls DROPPED while their statement waits for a lock (a client that went away, a proxy that gave up) close their
/// connection on the client's side and the backend keeps waiting for the lock. With the `lock_timeout` of the directory pool it ends
/// by itself: 3.5 s after twelve dropped calls (a lock bound of 2 s and a margin) no session of the pool is busy, the lock still held,
/// and the pool's sessions never exceed its size. The statement bound of this test is 5 s: without a `lock_timeout` the twelve
/// backends wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn dropped_calls_behind_a_lock_leave_no_backend_waiting_past_the_lock_bound() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let repositories = rewire_production(&mut built, 10, Duration::from_secs(5));
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let probe = crate::connect_postgres(&url, "pg2c1b-probe")
        .await
        .expect("a probe");
    let fixture = built.fixture.as_ref().expect("a fixture");
    let (cluster, viewer) = (fixture.id("cluster_id"), fixture.id("user_id"));
    let state = built.app.state.clone();
    state
        .ports
        .cluster_access
        .member_role(cluster, viewer)
        .await
        .expect("the pool serves");
    let lock = holder(&built, "cluster_members IN ACCESS EXCLUSIVE MODE").await;
    let size = repositories.pool().stats().max_size;
    let mut peak = 0;
    for round in 0..12 {
        let dropped = tokio::time::timeout(
            Duration::from_millis(250),
            state.ports.cluster_access.member_role(cluster, viewer),
        )
        .await;
        assert!(
            dropped.is_err(),
            "round {round}: the call should still be waiting for the lock"
        );
        peak = peak.max(count(&probe, ALL_SESSIONS).await);
    }
    let busy_at_the_end_of_the_drops = count(&probe, BUSY_SESSIONS).await;
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let busy_later = count(&probe, BUSY_SESSIONS).await;
    let all_later = count(&probe, ALL_SESSIONS).await;
    eprintln!(
        "pg2c1b dropped calls: pool size {size}; sessions peak {peak}; busy right after the drops {busy_at_the_end_of_the_drops}, 3.5 s later {busy_later} (all sessions {all_later})"
    );
    lock.batch_execute("ROLLBACK").await.expect("release");
    assert_eq!(
        busy_later, 0,
        "{busy_later} backends of dropped calls were still waiting for the lock 3.5 s after the drops (the lock bound is 2 s)"
    );
    assert!(
        peak as usize <= size + 1,
        "{peak} sessions of a pool of {size} at the peak (a dropped call's backend that is still waiting counts against the server)"
    );
    assert!(
        state
            .ports
            .cluster_access
            .member_role(cluster, viewer)
            .await
            .expect("the next call is served")
            .is_some()
    );
}

/// One checkout per gate call: with the directory pool cut to ONE connection (`DB_POOL_MAX_SIZE=1` caps it) every gate of the platform
/// is served, for every kind of caller, one request after the other. A repository that held its connection while it asked for another
/// (a nested checkout) would wait for itself until the acquire bound and answer the pool's 503; the helpers' 403 for a member (the old
/// fold of such a refusal) is counted too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_directory_pool_of_one_connection_serves_every_gate_so_no_gate_nests_a_checkout() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let repositories = rewire_production(&mut built, 1, Duration::from_secs(15));
    assert_eq!(repositories.pool().stats().max_size, 1);
    let base = "/api/clusters/{cluster_id}/servers/{server_id}";
    let routes: Vec<(&str, String)> = vec![
        ("GET", "/api/clusters/{cluster_id}".to_string()),
        ("GET", "/api/clusters/{cluster_id}/members".to_string()),
        ("GET", "/api/clusters/{cluster_id}/my-role".to_string()),
        ("GET", "/api/clusters/{cluster_id}/servers".to_string()),
        ("GET", "/api/clusters/{cluster_id}/stats".to_string()),
        ("GET", "/api/clusters/{cluster_id}/audit".to_string()),
        (
            "GET",
            "/api/clusters/{cluster_id}/process-favorites".to_string(),
        ),
        ("GET", base.to_string()),
        ("GET", format!("{base}/services")),
        ("GET", format!("{base}/docker/containers")),
        ("GET", format!("{base}/docker/containers/abc/logs")),
        ("POST", format!("{base}/docker/containers/abc/exec")),
        ("GET", format!("{base}/integrity/watches")),
        ("GET", format!("{base}/metrics-range")),
        ("PUT", format!("{base}/pause")),
    ];
    let mut nested = Vec::new();
    for (who, label, outsider) in [
        (Who::Owner, "owner", false),
        (Who::ClusterAdmin, "cluster Admin", false),
        (Who::Manager, "Manager", false),
        (Who::Viewer, "Viewer", false),
        (Who::Outsider, "outsider", true),
    ] {
        for (method, path) in &routes {
            let body = (*method != "GET").then_some("{}");
            let asked = Instant::now();
            let response = call(&built, Some(who), method, path, body).await;
            let text = response.text();
            // a member refused by the gate of a server route: the old fold of the pool's refusal; the pool's own code: the refusal itself
            if text.contains("0x00090001") || (!outsider && text.contains("0x00030022")) {
                nested.push(format!(
                    "{label} {method} {path}: {} {text} after {:?}",
                    response.status,
                    asked.elapsed()
                ));
            }
        }
    }
    assert!(
        nested.is_empty(),
        "gates that needed a second directory connection while holding the only one:\n{}",
        nested.join("\n")
    );
}
