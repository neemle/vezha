//! VEZHA-35 PG2b: the contract suite of the cluster access port (`vezha_application::testing::port_contract_cluster_access`), the same
//! text that runs against the in-memory double in the application crate, run against the REAL adapter on a database of its own (the
//! baseline schema, `common::favorites_db`; the legacy grants table is made and dropped by the fixture, because the baseline has none).
//! A double and an adapter that disagree on one line of it are a bug in one of them. Database tier (`#[ignore]`d: it needs
//! `VEZHA_TEST_DATABASE_URL`), except the tests that need no server.
//!
//! Then what the port does not express: a database that cannot be reached is `Unavailable` (the handler's 503), a deployment WITHOUT
//! the legacy grants table is answered (nobody holds a grant), a table created later is seen by the very next call on the same
//! connection, and the access port and the cluster directory share the DIRECTORY pool while the favourites have a pool of their own (PG2c-1).
mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use uuid::Uuid;
use vezha_adapter_postgres::{PgClusterAccess, PgPool, PgRepositories};
use vezha_application::testing::{AccessFixture, ClusterFixture, port_contract_cluster_access};
use vezha_application::{ClusterAccess, ClusterDirectory, ProcessFavorites};
use vezha_domain::access::OwnerState;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_cluster_access_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    // room for the crowd (thirty-two callers at once)
    let access = db.access(16);
    port_contract_cluster_access(access.as_ref(), &fixture).await;
}

/// The same contract on the repository a process really has: the one that shares the directory pool with the cluster directory, on a pool
/// SMALLER than the crowd (the callers queue for a connection instead of each taking one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_access_repository_of_the_shared_pool_passes_the_contract_on_a_pool_of_four() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let repositories = PgRepositories::lazy(&db.config(4), &db.config(2), &db.config(2)).unwrap();
    port_contract_cluster_access(&repositories.access, &fixture).await;
    // the other repositories answer over their pools, and no pool grew past its size
    let user = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, user).await;
    assert_eq!(
        repositories.clusters.owner(cluster).await.unwrap(),
        Some(user)
    );
    assert!(
        repositories
            .favorites
            .list(cluster)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(repositories.pool().stats().size <= 4);
    assert!(repositories.favorites_pool().stats().size <= 2);
}

/// A deployment that never had the legacy grants table: the answer is "nobody holds a grant" for every call, on the same connection
/// before and after the table is made (a statement that failed to prepare is not cached: the table made later is seen at once), and
/// after it is dropped again (the cached plan of a dropped table fails the same way). The pool has ONE connection, so it is the same
/// session throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_grants_table_may_come_and_go_under_one_connection() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(1);
    let owner = ClusterFixture::user(&fixture).await;
    let holder = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    for round in 0..3 {
        fixture.grants_table(false).await;
        assert_eq!(
            access.holds_grant(cluster, holder).await,
            Ok(false),
            "round {round}: no table"
        );
        fixture.grants_table(true).await;
        assert_eq!(
            access.holds_grant(cluster, holder).await,
            Ok(false),
            "round {round}: an empty table"
        );
        fixture.grant(cluster, holder).await;
        assert_eq!(
            access.holds_grant(cluster, holder).await,
            Ok(true),
            "round {round}: a grant"
        );
        fixture.grants_table(false).await;
        assert_eq!(
            access.holds_grant(cluster, holder).await,
            Ok(false),
            "round {round}: the table dropped under a connection that planned the statement"
        );
    }
    // the failed statements left the one connection usable: the other two questions are answered on it
    assert!(access.owner(cluster).await.unwrap().is_some());
    assert_eq!(access.member_role(cluster, holder).await, Ok(None));
}

/// The owner row is one statement: the account marks are the owner's of the CLUSTER, and a cluster whose owner is deleted is read as
/// such (the rule `Deleted` before `Blocked` is the domain's, here both marks are set at once).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_marks_of_the_owners_account_are_classified_by_the_domain_rule() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(2);
    let owner = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    let mut admin = db.connection().await;
    use diesel_async::SimpleAsyncConnection;
    admin
        .batch_execute(&format!(
            "UPDATE app_users SET deleted_at = NOW(), blocked_at = NOW(), platform_paused = TRUE, is_admin = TRUE WHERE id = '{owner}'"
        ))
        .await
        .unwrap();
    let found = access.owner(cluster).await.unwrap().unwrap();
    assert_eq!(found.id, owner);
    assert_eq!(found.state, OwnerState::Deleted);
    // (PG2c-1, PG2b QA F-8: the port no longer carries the maker's stored platform-admin flag, which nothing consumed. The flag is
    // still set on this row, and the last step below shows it is no mark of the state: a live account that is an admin is `Active`)
    admin
        .batch_execute(&format!(
            "UPDATE app_users SET deleted_at = NULL WHERE id = '{owner}'"
        ))
        .await
        .unwrap();
    assert_eq!(
        access.owner(cluster).await.unwrap().unwrap().state,
        OwnerState::Blocked
    );
    admin
        .batch_execute(&format!(
            "UPDATE app_users SET blocked_at = NULL WHERE id = '{owner}'"
        ))
        .await
        .unwrap();
    assert_eq!(
        access.owner(cluster).await.unwrap().unwrap().state,
        OwnerState::PlatformPaused
    );
    admin
        .batch_execute(&format!(
            "UPDATE app_users SET platform_paused = FALSE WHERE id = '{owner}'"
        ))
        .await
        .unwrap();
    // every mark is off and the stored platform-admin flag is still TRUE: the owner is a live account, not a different kind of one
    assert_eq!(
        access.owner(cluster).await.unwrap().unwrap(),
        vezha_application::ClusterOwner {
            id: owner,
            state: OwnerState::Active
        }
    );
}

#[derive(diesel::QueryableByName)]
struct ServerColumn {
    #[diesel(sql_type = diesel::sql_types::Text)]
    column_name: String,
    #[diesel(sql_type = diesel::sql_types::Text)]
    data_type: String,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    required: bool,
}

/// PG2c-1: the access repository declares `servers` PRIVATELY with the two columns it reads (`schema.rs` declares whole tables only and
/// compares them with the baseline). What keeps that declaration honest is this test: in the baseline the first two columns of
/// `servers` are `id` and `cluster_id`, both `uuid NOT NULL`, and `cluster_id` references `clusters` (so a server always has a cluster
/// row: the `JOIN clusters` that `require_server_cluster_admin_db` used to run is not needed).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_servers_columns_the_access_repository_declares_are_in_the_baseline_with_those_types() {
    use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let columns: Vec<ServerColumn> = diesel::sql_query(
        "SELECT column_name::text AS column_name, data_type::text AS data_type, (is_nullable = 'NO') AS required \
         FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'servers' ORDER BY ordinal_position",
    )
    .load(&mut conn)
    .await
    .unwrap();
    let find = |name: &str| columns.iter().find(|c| c.column_name == name);
    for name in ["id", "cluster_id"] {
        let column = find(name).unwrap_or_else(|| panic!("the baseline `servers` has no `{name}`"));
        assert_eq!(column.data_type, "uuid", "{name}");
        assert!(column.required, "{name} is NOT NULL");
    }
    // (PG2c-2: the pause flag the tunnels' gate reads)
    let paused = find("platform_paused").expect("the baseline `servers` has no `platform_paused`");
    assert_eq!(paused.data_type, "boolean", "platform_paused");
    assert!(paused.required, "platform_paused is NOT NULL");
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        n: i64,
    }
    let references: Count = diesel::sql_query(
        "SELECT count(*)::bigint AS n FROM information_schema.table_constraints c \
         JOIN information_schema.key_column_usage k ON k.constraint_name = c.constraint_name AND k.table_schema = c.table_schema \
         WHERE c.table_name = 'servers' AND c.constraint_type = 'FOREIGN KEY' AND k.column_name = 'cluster_id'",
    )
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(references.n, 1, "servers.cluster_id is a foreign key");
    // and the server a cluster's row names cannot outlive it: the row goes with the cluster (ON DELETE CASCADE)
    let owner = ClusterFixture::user(&db.access_fixture().await).await;
    let fixture = db.access_fixture().await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    let server = AccessFixture::server(&fixture, cluster).await;
    let access = db.access(1);
    assert_eq!(access.server_cluster(server).await, Ok(Some(cluster)));
    conn.batch_execute(&format!("DELETE FROM clusters WHERE id = '{cluster}'"))
        .await
        .unwrap();
    assert_eq!(access.server_cluster(server).await, Ok(None));
}

/// PG2c-2: the licence tables the licence reads declare PRIVATELY (`licences_read` of `access.rs`), with the columns they read. What
/// keeps those declarations honest is this test: every declared column is in the baseline with the declared type and nullability, and
/// the two foreign keys the joins rely on (an assignment names its server and its licence; the rows go with either) are there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_columns_the_access_repository_declares_are_in_the_baseline_with_those_types() {
    use diesel_async::RunQueryDsl;
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let expected: [(&str, &str, &str, bool); 14] = [
        ("licenses", "id", "uuid", true),
        ("licenses", "customer_id", "uuid", true),
        ("licenses", "level", "text", true),
        ("licenses", "start_date", "date", true),
        ("licenses", "end_date", "date", true),
        ("licenses", "paused_at", "timestamp with time zone", false),
        ("licenses", "is_active", "boolean", true),
        ("licenses", "deleted_at", "timestamp with time zone", false),
        ("server_license_assignments", "id", "uuid", true),
        ("server_license_assignments", "server_id", "uuid", true),
        ("server_license_assignments", "license_id", "uuid", true),
        ("server_license_assignments", "activates_at", "date", true),
        (
            "server_license_assignments",
            "deactivated_at",
            "date",
            false,
        ),
        (
            "server_license_assignments",
            "created_at",
            "timestamp with time zone",
            true,
        ),
    ];
    for (table, name, data_type, required) in expected {
        let columns: Vec<ServerColumn> = diesel::sql_query(format!(
            "SELECT column_name::text AS column_name, data_type::text AS data_type, (is_nullable = 'NO') AS required \
             FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = '{table}' AND column_name = '{name}'"
        ))
        .load(&mut conn)
        .await
        .unwrap();
        let column = columns
            .first()
            .unwrap_or_else(|| panic!("the baseline `{table}` has no `{name}`"));
        assert_eq!(column.data_type, data_type, "{table}.{name}");
        assert_eq!(column.required, required, "{table}.{name} NOT NULL");
    }
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        n: i64,
    }
    for (child, column) in [
        ("server_license_assignments", "server_id"),
        ("server_license_assignments", "license_id"),
    ] {
        let references: Count = diesel::sql_query(format!(
            "SELECT count(*)::bigint AS n FROM information_schema.table_constraints c \
             JOIN information_schema.key_column_usage k ON k.constraint_name = c.constraint_name AND k.table_schema = c.table_schema \
             WHERE c.table_name = '{child}' AND c.constraint_type = 'FOREIGN KEY' AND k.column_name = '{column}'"
        ))
        .get_result(&mut conn)
        .await
        .unwrap();
        assert_eq!(references.n, 1, "{child}.{column} is a foreign key");
    }
}

/// VEZHA-35 PG2c-1b, ONE CHECKOUT PER CALL: a pool of ONE connection serves every call of the port, one after the other and thirty-two
/// at once. A port call that held its connection while it asked for another (a nested checkout) would wait for itself until the
/// acquire bound and fail as `Unavailable`: no call of this port does, so a gate (which makes up to four calls one after the other)
/// never holds more than one directory connection at a time and a crowd of gates cannot deadlock the pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pool_of_one_connection_serves_every_call_of_the_port_so_no_call_nests_a_checkout() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let owner = ClusterFixture::user(&fixture).await;
    let member = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    let server = AccessFixture::server(&fixture, cluster).await;
    // (PG2c-2: the three new reads and the directory's `server_owner`, each on the ONE connection, with a licence to read)
    let (start, end) = (
        vezha_domain::datetime::parse_day("2020-01-01").unwrap(),
        vezha_domain::datetime::parse_day("2099-12-31").unwrap(),
    );
    let licence = fixture
        .licence(
            owner,
            &vezha_application::testing::LicenceSpec::new("Total", start, end),
        )
        .await;
    fixture.assign(server, licence, start).await;
    let mut config = db.config(1);
    config.acquire_timeout = Duration::from_secs(2);
    let pool = PgPool::build(&config).unwrap();
    let directory = std::sync::Arc::new(vezha_adapter_postgres::PgClusterDirectory::new(
        pool.clone(),
    ));
    let access = std::sync::Arc::new(PgClusterAccess::new(pool));
    for round in 0..3 {
        assert_eq!(
            access.server_paused(server).await,
            Ok(Some(false)),
            "round {round}"
        );
        assert!(
            access.server_licences(server).await.unwrap().is_some(),
            "round {round}"
        );
        assert_eq!(
            access.licence_of_server_owner(server, licence).await,
            Ok(Some(true)),
            "round {round}"
        );
        assert_eq!(
            directory
                .server_owner(server)
                .await
                .map(|found| found.map(|s| s.owner)),
            Ok(Some(owner)),
            "round {round}"
        );
        assert!(
            access.owner(cluster).await.unwrap().is_some(),
            "round {round}"
        );
        assert_eq!(
            access.member_role(cluster, member).await,
            Ok(None),
            "round {round}"
        );
        assert_eq!(
            access.holds_grant(cluster, member).await,
            Ok(false),
            "round {round}"
        );
        assert_eq!(
            access.server_cluster(server).await,
            Ok(Some(cluster)),
            "round {round}"
        );
        // (PG2c-3: the account read, the first read of every authenticated request, on the same ONE connection)
        assert_eq!(
            access
                .account_standing(member)
                .await
                .map(|a| a.map(|a| a.state)),
            Ok(Some(OwnerState::Active)),
            "round {round}"
        );
        assert_eq!(
            access.account_standing(Uuid::new_v4()).await,
            Ok(None),
            "round {round}"
        );
    }
    let mut crowd = Vec::new();
    for n in 0..63 {
        let access = access.clone();
        let directory = directory.clone();
        crowd.push(tokio::spawn(async move {
            match n % 9 {
                8 => access
                    .account_standing(member)
                    .await
                    .map(|a| a.is_some_and(|a| a.state == OwnerState::Active && !a.is_admin)),
                0 => access.owner(cluster).await.map(|found| found.is_some()),
                1 => access
                    .member_role(cluster, member)
                    .await
                    .map(|r| r.is_none()),
                2 => access.holds_grant(cluster, member).await.map(|held| !held),
                3 => access
                    .server_paused(server)
                    .await
                    .map(|paused| paused == Some(false)),
                4 => access
                    .server_licences(server)
                    .await
                    .map(|facts| facts.is_some_and(|f| f.assignments.len() == 1)),
                5 => access
                    .licence_of_server_owner(server, licence)
                    .await
                    .map(|owned| owned == Some(true)),
                6 => directory
                    .server_owner(server)
                    .await
                    .map(|found| found.is_some_and(|s| s.owner == owner)),
                _ => access
                    .server_cluster(server)
                    .await
                    .map(|found| found == Some(cluster)),
            }
        }));
    }
    for (n, call) in crowd.into_iter().enumerate() {
        assert_eq!(call.await.unwrap(), Ok(true), "call {n} of the crowd");
    }
}

/// VEZHA-35 PG2c-1b (PG2c-1 QA F-2): a read behind a table lock ends at the pool's `lock_timeout`, as the port's `LockNotAvailable` (the
/// handler's 503 to retry), not at the statement bound as a `Timeout` (a 500): the pool of this test has a statement bound of 20 s and a
/// lock bound of 0.5 s, and the read of the member rows answers in about the second; the same pool without a `lock_timeout` is the
/// witness that the lock holds for longer (its read is still waiting after 2 s, and is dropped: no backend is left behind it). The
/// lock released, both pools serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_read_behind_a_table_lock_ends_at_the_lock_timeout_as_lock_not_available() {
    use diesel_async::SimpleAsyncConnection;
    use vezha_application::RepoError as PortError;
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let owner = ClusterFixture::user(&fixture).await;
    let member = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    let bounded = PgClusterAccess::new(
        PgPool::build(
            &db.config(2)
                .with_statement_timeout(Duration::from_secs(20))
                .with_lock_timeout(Duration::from_millis(500)),
        )
        .unwrap(),
    );
    let unbounded = PgClusterAccess::new(
        PgPool::build(&db.config(2).with_statement_timeout(Duration::from_secs(20))).unwrap(),
    );
    // warm both pools: the connections exist before the lock
    assert_eq!(bounded.member_role(cluster, member).await, Ok(None));
    assert_eq!(unbounded.member_role(cluster, member).await, Ok(None));
    let mut locker = db.connection().await;
    locker
        .batch_execute("BEGIN; LOCK TABLE cluster_members IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let asked = std::time::Instant::now();
    let answer = bounded.member_role(cluster, member).await;
    let took = asked.elapsed();
    assert_eq!(
        answer,
        Err(PortError::LockNotAvailable),
        "the lock class (a 503 to retry), after {took:?}"
    );
    assert!(
        took >= Duration::from_millis(400) && took < Duration::from_secs(5),
        "the lock bound is 0.5 s: {took:?}"
    );
    // the other reads of the port do not touch the locked table
    assert!(bounded.owner(cluster).await.unwrap().is_some());
    assert_eq!(bounded.holds_grant(cluster, member).await, Ok(false));
    // the witness: with no lock bound the read is still waiting after 2 s (the statement bound is 20 s)
    let still_waiting = tokio::time::timeout(
        Duration::from_secs(2),
        unbounded.member_role(cluster, member),
    )
    .await;
    assert!(
        still_waiting.is_err(),
        "a pool without a lock_timeout waits for the lock: {still_waiting:?}"
    );
    locker.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(bounded.member_role(cluster, member).await, Ok(None));
    assert_eq!(unbounded.member_role(cluster, member).await, Ok(None));
}

/// A server nobody listens on: the three calls are `Unavailable` (nothing ran), never an `Internal` that a handler would answer with a
/// 500. Needs no server.
#[tokio::test]
async fn an_access_repository_whose_database_cannot_be_reached_is_unavailable() {
    let config = common::config("postgres://nobody@127.0.0.1:1/none", 1);
    let access = PgClusterAccess::new(PgPool::build(&config).unwrap());
    let (cluster, user) = (Uuid::new_v4(), Uuid::new_v4());
    for error in [
        tokio::time::timeout(Duration::from_secs(20), access.owner(cluster))
            .await
            .expect("the bounds of the pool end the call")
            .unwrap_err(),
        tokio::time::timeout(Duration::from_secs(20), access.member_role(cluster, user))
            .await
            .expect("the bounds of the pool end the call")
            .unwrap_err(),
        tokio::time::timeout(Duration::from_secs(20), access.holds_grant(cluster, user))
            .await
            .expect("the bounds of the pool end the call")
            .unwrap_err(),
        tokio::time::timeout(Duration::from_secs(20), access.server_cluster(cluster))
            .await
            .expect("the bounds of the pool end the call")
            .unwrap_err(),
        // (PG2c-2)
        tokio::time::timeout(Duration::from_secs(20), access.server_paused(cluster))
            .await
            .expect("the bounds of the pool end the call")
            .unwrap_err(),
        tokio::time::timeout(Duration::from_secs(20), access.server_licences(cluster))
            .await
            .expect("the bounds of the pool end the call")
            .unwrap_err(),
        tokio::time::timeout(
            Duration::from_secs(20),
            access.licence_of_server_owner(cluster, user),
        )
        .await
        .expect("the bounds of the pool end the call")
        .unwrap_err(),
        // (PG2c-3)
        tokio::time::timeout(Duration::from_secs(20), access.account_standing(user))
            .await
            .expect("the bounds of the pool end the call")
            .unwrap_err(),
    ] {
        assert!(error.is_unavailable(), "{error:?}");
        assert!(!format!("{error}").contains("nobody"), "{error}");
    }
}
