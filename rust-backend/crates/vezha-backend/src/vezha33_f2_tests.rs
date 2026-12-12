//! VEZHA-33 wave C, slice F2: the in-memory `Store` is gone (`clusters`, `cluster_members` and
//! `servers` were the last three maps), `AppState.business_db` is a pool and not an `Option`, the
//! start refuses to run without a business database string, and `/api/health` answers from the
//! database and from nothing else.
//!
//! * plain tier: the start without the string (one clear message, no value in it); the health
//!   probe over a pool that cannot connect is a 503;
//! * database tier: what the stale-map class (D3 QA F5, F1) could break, now with no map left to go
//!   stale: a membership, a role, a server or a cluster changed out of band in SQL is seen by the
//!   VERY NEXT request of the gates (the three helpers that used to have a no-database tail); a
//!   crowd of 2000 gate calls on a pool of 4 is answered, every one, with the right answer.

use super::http_harness::TestRequest;
use super::oidc_stub::*;
use super::*;
use futures_util::future::join_all;

// VEZHA-33 F2 QA: the side-by-side dump (runs on main and on the branch; a no-op without
// `QA_F2_DUMP`) and the QA tests (`qa_f2`).
mod qa_f2;
mod qa_side;
// Backend integration 9: the warm-up of the business pool at start.
mod warm;

fn lookup() -> impl Fn(&str) -> Option<String> {
    |key: &str| match key {
        "OIDC_ISSUER_URL" => Some("http://idp.test/realms/vz/".to_string()),
        "OIDC_CLIENT_ID" => Some("vezha".to_string()),
        "KEYCLOAK_ADMIN" => Some("admin".to_string()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

/// A start without a business database connection string (absent or blank) is refused before
/// anything else is done, with one message that names both variables and carries no value.
#[tokio::test]
async fn a_start_without_the_business_database_string_is_refused_with_a_clear_message() {
    for (label, value) in [
        ("absent", None),
        ("empty", Some(String::new())),
        ("blank", Some("  \t ".to_string())),
    ] {
        let mut config = AppConfig::from_lookup(&lookup()).unwrap();
        config.business_db_url = value;
        let refusal =
            match build_app_state_from(config, PathBuf::from("."), grpc_modes::AgentHub::new())
                .await
            {
                Ok(_) => panic!("{label}: the start must be refused"),
                Err(refusal) => format!("{refusal:#}"),
            };
        assert!(
            refusal.contains("ConnectionStrings__BusinessDb")
                && refusal.contains("BUSINESS_DB_CONNECTION"),
            "{label}: the message names the variables: {refusal}"
        );
    }
}

/// The helper behind it: a value is returned trimmed, nothing of a value is ever in the refusal.
#[test]
fn the_business_connection_is_required_trimmed_and_never_printed() {
    assert_eq!(
        require_business_connection(Some("  host=db user=u  ".into())).unwrap(),
        "host=db user=u"
    );
    for absent in [None, Some(String::new()), Some("   ".into())] {
        let shown = format!("{:#}", require_business_connection(absent).unwrap_err());
        assert_eq!(shown, MISSING_BUSINESS_DB_MESSAGE);
    }
}

/// `/api/health` over a pool that cannot connect is the 503 `db_unavailable` (it answered 200
/// `ok_in_memory` when the state had no pool), and `/healthz` stays the process-alive probe.
#[tokio::test]
async fn health_over_a_pool_that_cannot_connect_is_unavailable_and_never_ok_in_memory() {
    let app = TestApp::unconnected().await;
    let health = app
        .fetch(TestRequest::new("GET", "/api/health").client_ip(&http_harness::next_client_ip()))
        .await;
    assert_eq!(
        (health.status, health.text().as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "db_unavailable")
    );
    let alive = app.fetch(TestRequest::new("GET", "/healthz")).await;
    assert_eq!(
        (alive.status, alive.text().as_str()),
        (StatusCode::OK, "ok")
    );
    assert!(
        !crate::source_corpus::MAIN.contains("ok_in_memory"),
        "the old answer is not in main.rs any more"
    );
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

struct World {
    app: TestApp,
    fixture: AuthFixture,
    server: Uuid,
    sql: tokio_postgres::Client,
}

impl World {
    /// The VEZHA-43 cast (owner, cluster Admin / Manager / Viewer members, an outsider, a
    /// platform admin), one cluster and one server of it.
    async fn new() -> World {
        let db = super::pg_test_harness::TestDb::create()
            .await
            .expect("create the test database");
        let fixture = AuthFixture::seed(&db).await;
        let sql = connect_postgres(db.url(), "f2-probe").await.unwrap();
        let server = Uuid::new_v4();
        sql.execute(
            "INSERT INTO servers (id, cluster_id, name) VALUES ($1, $2, 'web-01')",
            &[&server, &fixture.cluster_id],
        )
        .await
        .unwrap();
        World {
            app: TestApp::with_database(db).await,
            fixture,
            server,
            sql,
        }
    }

    async fn run(&self, statement: &str) {
        self.sql.batch_execute(statement).await.unwrap();
    }

    fn state(&self) -> &AppState {
        &self.app.state
    }
}

fn caller(user_id: Uuid) -> AuthContext {
    AuthContext {
        user_id,
        is_admin: false,
    }
}

/// A member removed in SQL is refused by the next request of a server route (the membership
/// gate), and the same member put back is let in again: nothing in the process remembers the
/// answer of the request before.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_membership_changed_in_sql_is_seen_by_the_very_next_request() {
    let world = World::new().await;
    let manager = &world.fixture.manager;
    let token = world.app.stub.mint(&manager.token_spec());
    let route = format!(
        "/api/clusters/{}/servers/{}/services",
        world.fixture.cluster_id, world.server
    );
    let status = |token: String, route: String| {
        let app = &world.app;
        async move {
            app.fetch(TestRequest::new("GET", &route).bearer(&token))
                .await
                .status
        }
    };
    assert_eq!(status(token.clone(), route.clone()).await, StatusCode::OK);
    for round in 0..3 {
        world
            .run(&format!(
                "DELETE FROM cluster_members WHERE cluster_id = '{}' AND user_id = '{}'",
                world.fixture.cluster_id, manager.id
            ))
            .await;
        assert_eq!(
            status(token.clone(), route.clone()).await,
            StatusCode::FORBIDDEN,
            "round {round}: removed in SQL, refused at once"
        );
        world
            .run(&format!(
                "INSERT INTO cluster_members (cluster_id, user_id, role) \
                 VALUES ('{}', '{}', 'Manager')",
                world.fixture.cluster_id, manager.id
            ))
            .await;
        assert_eq!(
            status(token.clone(), route.clone()).await,
            StatusCode::OK,
            "round {round}: put back in SQL, let in at once"
        );
    }
}

/// The role rank, the server's cluster and the owner are read from the rows on every call: a
/// role lowered, a server moved to a cluster the caller is not in, a server deleted and a
/// cluster handed to another owner are each seen by the very next call of the gate helpers.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_role_server_and_owner_changes_in_sql_are_seen_by_the_very_next_gate_call() {
    let world = World::new().await;
    let state = world.state();
    let (cluster, server) = (world.fixture.cluster_id, world.server);
    let manager = caller(world.fixture.manager.id);
    let forensics_read = |who: AuthContext| async move {
        verify_server_forensics_read_access(state, server, &who).await
    };

    // a Manager reads; lowered to Viewer in SQL, the next call refuses with the gate's own code
    assert_eq!(forensics_read(manager.clone()).await.unwrap(), cluster);
    world
        .run(&format!(
            "UPDATE cluster_members SET role = 'Viewer' WHERE cluster_id = '{cluster}' AND user_id = '{}'",
            manager.user_id
        ))
        .await;
    let denied = forensics_read(manager.clone()).await.unwrap_err();
    assert_eq!(
        (denied.status, denied.code),
        (StatusCode::FORBIDDEN, 0x000B000D)
    );
    world
        .run(&format!(
            "UPDATE cluster_members SET role = 'Manager' WHERE cluster_id = '{cluster}' AND user_id = '{}'",
            manager.user_id
        ))
        .await;
    assert_eq!(forensics_read(manager.clone()).await.unwrap(), cluster);

    // the server moved to another cluster: its cluster is the new one, at once; the old path
    // cluster no longer owns it (the VEZHA-145 refusal)
    let other = Uuid::new_v4();
    world
        .run(&format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{other}', '{}', 'other', 300); \
             UPDATE servers SET cluster_id = '{other}' WHERE id = '{server}'",
            world.fixture.owner.id
        ))
        .await;
    assert_eq!(
        lookup_server_cluster(state, server, None).await.unwrap(),
        other
    );
    let refused = lookup_server_cluster(state, server, Some(&cluster.to_string()))
        .await
        .unwrap_err();
    assert_eq!(
        (refused.status, refused.code),
        (StatusCode::NOT_FOUND, codes::ERR_SERVER_NOT_FOUND)
    );
    // the manager is not a member of the other cluster: the gate refuses as to an outsider
    let outsider = forensics_read(manager.clone()).await.unwrap_err();
    assert_eq!(
        (outsider.status, outsider.code),
        (StatusCode::FORBIDDEN, 0x00030022)
    );
    // handed to the other owner: the former owner is no member any more
    world
        .run(&format!(
            "UPDATE clusters SET owner_id = '{}' WHERE id = '{other}'",
            world.fixture.viewer.id
        ))
        .await;
    assert!(
        !has_cluster_membership(state, other, &caller(world.fixture.owner.id))
            .await
            .unwrap()
    );
    assert!(
        has_cluster_membership(state, other, &caller(world.fixture.viewer.id))
            .await
            .unwrap()
    );
    // the server deleted: the lookup is the unknown-server 404
    world
        .run(&format!("DELETE FROM servers WHERE id = '{server}'"))
        .await;
    let gone = lookup_server_cluster(state, server, None)
        .await
        .unwrap_err();
    assert_eq!(
        (gone.status, gone.code),
        (StatusCode::NOT_FOUND, codes::ERR_SERVER_NOT_FOUND)
    );
}

/// The state of `world` with its repositories on pools built by the composition root's own configuration (`repository_pool_config_with`,
/// the production lock bound and statement bound), for an in-tree pool of `business_pool_size`, and the DIRECTORY pool's acquire bound
/// set to `acquire`. The production bound is 2 s (VEZHA-35 PG2c-1b); the crowd test below is about the ANSWERS of a crowd, so it asks
/// for a bound that covers the crowd, and the refusals at the production bound are the business of `db_a_crowd_at_the_production_bounds_..`.
fn state_with_directory_acquire(
    world: &World,
    business_pool_size: usize,
    acquire: StdDuration,
) -> Arc<AppState> {
    let url = world.app.db.as_ref().expect("a database").url();
    let mut directory = crate::bootstrap::config::repository_pool_config_with(
        url,
        business_pool_size,
        crate::bootstrap::config::REPOSITORY_STATEMENT_TIMEOUT,
    )
    .expect("the directory pool's configuration");
    directory.acquire_timeout = acquire;
    // (PG2c-4, F-8 of the PG2c-3 QA: a caller's deadline is `min(acquire_timeout, connect_timeout)`, so the bound is raised with its twin)
    directory.connect_timeout = directory.connect_timeout.max(acquire);
    let favorites = crate::bootstrap::config::favorites_pool_config(url, business_pool_size)
        .expect("the favourites pool's configuration");
    // (PG2c-4: the account standing's pool of its own; the crowd test is about the answers of a crowd, so its bounds cover the crowd too)
    let mut account = crate::bootstrap::config::account_pool_config_with(
        url,
        business_pool_size,
        crate::bootstrap::config::REPOSITORY_STATEMENT_TIMEOUT,
    )
    .expect("the account pool's configuration");
    account.acquire_timeout = acquire;
    account.connect_timeout = account.connect_timeout.max(acquire);
    let repositories =
        vezha_adapter_postgres::PgRepositories::lazy(&directory, &favorites, &account)
            .expect("the repositories");
    let mut state = (*world.app.state).clone();
    state.ports = Arc::new(vezha_application::Ports {
        favorites: Arc::new(repositories.favorites.clone()),
        clusters: Arc::new(repositories.clusters.clone()),
        cluster_access: Arc::new(repositories.access.clone()),
        ..(*state.ports).clone()
    });
    Arc::new(state)
}

/// 2000 gate calls at once on a directory pool of four connections: every one is answered, with the answer of its caller, none is
/// refused for the pool (the acquire bound of this pool is the crowd's, 300 s: with the production bound of 2 s a crowd this size at a
/// host load refuses a part of itself with the pool's 503, which `db_a_crowd_at_the_production_bounds_...` pins) and none is slow enough
/// to be starved; a connection is held for one small lookup only.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_two_thousand_gate_calls_on_a_pool_of_four_are_all_answered_correctly() {
    let world = World::new().await;
    assert_eq!(
        world.state().business_db.stats().max_size,
        4,
        "the pool of a test"
    );
    let state_arc = state_with_directory_acquire(&world, 4, StdDuration::from_secs(300));
    let state = &*state_arc;
    let (cluster, server) = (world.fixture.cluster_id, world.server);
    let f = &world.fixture;
    let started = Instant::now();
    let answers = tokio::time::timeout(
        StdDuration::from_secs(300),
        join_all((0..2000usize).map(|n| async move {
            match n % 5 {
                0 => lookup_server_cluster(state, server, None)
                    .await
                    .map(|c| c == cluster),
                1 => server_role_rank(state, server, &caller(f.manager.id))
                    .await
                    .map(|(c, rank)| c == cluster && rank == cluster_role_rank("Manager")),
                2 => has_cluster_membership(state, cluster, &caller(f.outsider.id))
                    .await
                    .map(|member| !member),
                3 => has_cluster_membership(state, cluster, &caller(f.viewer.id)).await,
                _ => server_role_rank(state, server, &caller(f.owner.id))
                    .await
                    .map(|(c, rank)| c == cluster && rank == cluster_role_rank("Owner")),
            }
        })),
    )
    .await
    .expect("the crowd was never starved: every call answered within the bound");
    let wrong = answers
        .iter()
        .filter(|answer| !matches!(answer, Ok(true)))
        .count();
    assert_eq!(
        wrong,
        0,
        "wrong or refused answers of 2000 ({:?})",
        started.elapsed()
    );
    let stats = state.business_db.stats();
    assert_eq!(
        stats.in_use, 0,
        "every connection was given back: {stats:?}"
    );
}

/// VEZHA-35 PG2c-1b (PG2c-1 QA F-1 / F-8): the same crowd at the PRODUCTION acquire bound of the directory pool (2 s), on pools of 4 and
/// of 8. How many calls a crowd of 2000 refuses depends on the host's load and is not asserted (it is MEASURED: `qa_pg2c1_bulk`,
/// `## VEZHA-35 PG2c-1b`); what is asserted holds at any load: **no answer is wrong, and every refusal is the pool's 503 `0x00090001`**. A
/// member is never denied (the refusal of a checkout used to be "no access" for the membership helper: F-1), an outsider is never
/// admitted, a lookup is the right cluster or the 503, and a refusal is the whole of the failure: the 2000 calls all end.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_crowd_at_the_production_bounds_is_answered_correctly_or_refused_with_a_503_never_wrong()
 {
    let world = World::new().await;
    let (cluster, server) = (world.fixture.cluster_id, world.server);
    let f = &world.fixture;
    for size in [4usize, 8] {
        let state_arc = state_with_directory_acquire(
            &world,
            size,
            crate::bootstrap::config::DIRECTORY_ACQUIRE_TIMEOUT,
        );
        let state = &*state_arc;
        let started = Instant::now();
        let answers = tokio::time::timeout(
            StdDuration::from_secs(300),
            join_all((0..2000usize).map(|n| async move {
                // (what it was, the answer: Ok(true) = the right one, Ok(false) = a wrong one, Err = the failure)
                match n % 4 {
                    0 => (
                        "lookup",
                        lookup_server_cluster(state, server, None)
                            .await
                            .map(|c| c == cluster),
                    ),
                    1 => (
                        "member",
                        has_cluster_membership(state, cluster, &caller(f.viewer.id)).await,
                    ),
                    2 => (
                        "outsider",
                        has_cluster_membership(state, cluster, &caller(f.outsider.id))
                            .await
                            .map(|admitted| !admitted),
                    ),
                    _ => (
                        "manager ladder",
                        server_role_rank(state, server, &caller(f.manager.id))
                            .await
                            .map(|(c, rank)| c == cluster && rank == cluster_role_rank("Manager")),
                    ),
                }
            })),
        )
        .await
        .expect("every call of the crowd ends");
        let mut right = 0;
        let mut refused = 0;
        for (what, answer) in &answers {
            match answer {
                Ok(true) => right += 1,
                Ok(false) => panic!("pool {size}: a WRONG answer to a {what} call"),
                Err(error) => {
                    assert_eq!(
                        (error.status, error.code),
                        (StatusCode::SERVICE_UNAVAILABLE, 0x0009_0001),
                        "pool {size}: a {what} call failed with something other than the pool's refusal"
                    );
                    refused += 1;
                }
            }
        }
        eprintln!(
            "pg2c1b crowd of 2000 at the production acquire bound, directory pool {size}: {right} right, {refused} refused with the 503, in {:?}",
            started.elapsed()
        );
        assert_eq!(right + refused, 2000);
        assert!(right > 0, "pool {size}: not one call was served");
    }
}
