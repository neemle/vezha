//! VEZHA-35 PG2b QA: what the access repository (`PgClusterAccess`) does that its contract suite does not say, read off a real server.
//!
//! * the SQL it really runs (read back from `pg_stat_activity`, the text of the last statement of the pool's one connection) against the
//!   three statements of the helpers it replaced: the `LEFT JOIN`, the primary-key reads, the legacy table;
//! * the role text comes back byte for byte: padding, a newline, another case, a homoglyph, a zero-width character, NBSP, an empty text, a
//!   very long one, quotes and backslashes (the old code read the column with `get::<_, String>`; a diesel `Text` is the same bytes);
//! * the owner whose account row is not there (the foreign key cannot make it in the product; a database that lost it) is `Missing`, which
//!   hides nothing, as the old `LEFT JOIN` read it;
//! * a mark of the owner's account the domain's instant cannot hold (`infinity`, a year past the range) is an ERROR of the port (a handler
//!   answers its fixed 500), where the old helper's `Row::get` PANICKED.

mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_application::testing::{AccessFixture, ClusterFixture};
use vezha_application::{ClusterAccess, ClusterDirectory, RepoError};
use vezha_domain::access::{OwnerState, cluster_role_rank};

#[derive(diesel::QueryableByName)]
struct Statement {
    #[diesel(sql_type = Text)]
    query: String,
}

/// The text of the statement the most recently used connection of the database ran, other than this probe's own.
async fn last_statement(probe: &mut AsyncPgConnection) -> String {
    diesel::sql_query(
        "SELECT query FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() \
         AND state = 'idle' AND query <> '' ORDER BY query_start DESC LIMIT 1",
    )
    .get_result::<Statement>(probe)
    .await
    .expect("the last statement")
    .query
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_statements_the_access_repository_runs() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(1);
    let owner = ClusterFixture::user(&fixture).await;
    let member = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    fixture.set_member(cluster, member, "Viewer").await;
    let mut probe = db.connection().await;

    access.owner(cluster).await.unwrap();
    let owner_sql = last_statement(&mut probe).await;
    access.member_role(cluster, member).await.unwrap();
    let role_sql = last_statement(&mut probe).await;
    fixture.grants_table(true).await;
    access.holds_grant(cluster, member).await.unwrap();
    let grant_sql = last_statement(&mut probe).await;
    eprintln!("QA SQL owner:       {owner_sql}");
    eprintln!("QA SQL member_role: {role_sql}");
    eprintln!("QA SQL holds_grant: {grant_sql}");

    // owner: ONE statement, a LEFT JOIN of the account (an owner with no account row is read, not lost), the cluster by its id
    // (not by its owner), the owner's id first
    assert!(
        owner_sql.contains("LEFT OUTER JOIN \"app_users\"")
            || owner_sql.contains("LEFT JOIN \"app_users\""),
        "{owner_sql}"
    );
    assert!(
        owner_sql.contains("\"app_users\".\"id\" = \"clusters\".\"owner_id\""),
        "{owner_sql}"
    );
    assert!(
        owner_sql.contains("\"clusters\".\"id\" = $1"),
        "{owner_sql}"
    );
    for column in ["deleted_at", "blocked_at", "platform_paused"] {
        assert!(
            owner_sql.contains(&format!("\"app_users\".\"{column}\"")),
            "{column}: {owner_sql}"
        );
    }
    // PG2c-1 (PG2b QA F-8): the maker's stored platform-admin flag is not read: nothing consumed it
    assert!(
        !owner_sql.contains("is_admin"),
        "the owner read asks for the maker's admin flag nobody uses: {owner_sql}"
    );
    // member_role: the pair, both halves, the role column and nothing else
    assert!(
        role_sql.contains("\"cluster_members\".\"cluster_id\" = $1"),
        "{role_sql}"
    );
    assert!(
        role_sql.contains("\"cluster_members\".\"user_id\" = $2"),
        "{role_sql}"
    );
    assert!(
        role_sql.contains("\"cluster_members\".\"role\""),
        "{role_sql}"
    );
    // holds_grant: the pair on the legacy table
    assert!(
        grant_sql.contains("\"cluster_access_grants\""),
        "{grant_sql}"
    );
    assert!(
        grant_sql.contains("\"cluster_id\" = $1") && grant_sql.contains("\"user_id\" = $2"),
        "{grant_sql}"
    );
    // none of them filters on a mark of the account in SQL: `deleted_at IS NULL` anywhere would make a deleted owner's cluster
    // "not there" instead of hidden (the rule is the domain's, applied to the marks the join returns)
    for sql in [&owner_sql, &role_sql, &grant_sql] {
        assert!(
            !sql.contains("IS NULL") && !sql.contains("IS NOT NULL"),
            "{sql}"
        );
    }
}

/// The role text is the stored text, whatever it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_role_text_comes_back_exactly_as_stored_and_ranks_only_when_it_is_exact() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(2);
    let owner = ClusterFixture::user(&fixture).await;
    let member = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    let mut admin = db.connection().await;
    let long = "A".repeat(100_000);
    let roles: Vec<&str> = vec![
        "Admin",
        "Manager",
        "Viewer",
        "Owner",
        "Admin ",
        " Admin",
        "admin",
        "ADMIN",
        "Admin\n",
        "Admin\t",
        "Admin\r\n",
        "\u{a0}Admin",
        "\u{410}dmin",
        "Admin\u{200b}",
        "\u{e9}",
        "e\u{301}",
        "",
        "%",
        "Ad'min",
        "Ad\"min",
        "Ad\\min",
        "Admin--",
        "Admin; DROP TABLE cluster_members",
        "\u{1f511}",
        long.as_str(),
    ];
    for role in roles {
        // dollar quoting: the text goes in as it is
        admin
            .batch_execute(&format!(
                "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{cluster}', '{member}', $qa${role}$qa$) \
                 ON CONFLICT (cluster_id, user_id) DO UPDATE SET role = EXCLUDED.role"
            ))
            .await
            .unwrap();
        let read = access.member_role(cluster, member).await.unwrap();
        assert_eq!(
            read.as_deref(),
            Some(role),
            "the role text of {} bytes",
            role.len()
        );
        let rank = cluster_role_rank(read.as_deref().unwrap());
        let exact = matches!(role, "Admin" | "Manager" | "Viewer" | "Owner");
        assert_eq!(
            rank != u8::MAX,
            exact,
            "only the four exact role texts rank; {:?} ranked {rank}",
            if role.len() > 40 { "<long>" } else { role }
        );
    }
    // the owner has no member row: the role is a fact of the member table only
    assert_eq!(access.member_role(cluster, owner).await, Ok(None));
}

/// A cluster whose owner's account row is gone: `Missing`, which hides nothing (the old `LEFT JOIN` read it as `Missing` too).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_owner_whose_account_row_is_gone_is_missing_and_hides_nothing() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(2);
    let owner = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    let mut admin = db.connection().await;
    admin
        .batch_execute(&format!(
            "ALTER TABLE clusters DROP CONSTRAINT clusters_owner_id_fkey; DELETE FROM app_users WHERE id = '{owner}'"
        ))
        .await
        .unwrap();
    let found = access
        .owner(cluster)
        .await
        .unwrap()
        .expect("the cluster is still there");
    assert_eq!(found.id, owner);
    assert_eq!(found.state, OwnerState::Missing);
    assert!(
        !found.state.hides_cluster_from_members(),
        "a missing owner row is not a deleted owner"
    );
}

/// A mark the domain cannot hold is an error of the port, never a panic and never an access decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_mark_beyond_the_domains_range_is_an_error_of_the_port_not_a_panic() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(2);
    let owner = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    let mut admin = db.connection().await;
    for (column, mark) in [
        ("deleted_at", "infinity"),
        ("deleted_at", "-infinity"),
        ("deleted_at", "270000-01-01 00:00:00+00"),
        ("blocked_at", "infinity"),
    ] {
        admin
            .batch_execute(&format!(
                "UPDATE app_users SET {column} = '{mark}'::timestamptz WHERE id = '{owner}'"
            ))
            .await
            .unwrap();
        let result = access.owner(cluster).await;
        eprintln!("QA range {column} = {mark}: {result:?}");
        match result {
            Err(RepoError::Internal(text)) => {
                assert!(
                    !text.contains("app_users") && !text.contains(&owner.to_string()),
                    "{text}"
                );
            }
            Err(other) => panic!("{column} = {mark}: an unexpected class {other:?}"),
            Ok(found) => panic!(
                "{column} = {mark}: answered {found:?} (an instant the domain cannot hold must be an error)"
            ),
        }
        admin
            .batch_execute(&format!(
                "UPDATE app_users SET {column} = NULL WHERE id = '{owner}'"
            ))
            .await
            .unwrap();
    }
    // and the same rows are read again once the mark is off
    assert_eq!(
        access.owner(cluster).await.unwrap().unwrap().state,
        OwnerState::Active
    );
}

/// An id that is not a cluster, and a nil one, in a database that has the legacy table: the three answers of "nothing".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_nothing_is_nothing_with_the_legacy_table_present() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(2);
    fixture.grants_table(true).await;
    let (cluster, user) = (Uuid::new_v4(), Uuid::new_v4());
    assert_eq!(access.owner(cluster).await, Ok(None));
    assert_eq!(access.member_role(cluster, user).await, Ok(None));
    assert_eq!(access.holds_grant(cluster, user).await, Ok(false));
    assert_eq!(access.owner(Uuid::nil()).await, Ok(None));
    // a grant for another cluster, and for another user, is nobody's grant here
    let (mine, theirs) = (
        ClusterFixture::user(&fixture).await,
        ClusterFixture::user(&fixture).await,
    );
    let one = ClusterFixture::cluster(&fixture, mine).await;
    let two = ClusterFixture::cluster(&fixture, mine).await;
    fixture.grant(one, theirs).await;
    assert_eq!(access.holds_grant(one, theirs).await, Ok(true));
    assert_eq!(access.holds_grant(two, theirs).await, Ok(false));
    assert_eq!(access.holds_grant(one, mine).await, Ok(false));
}

/// A statement that FAILS is an error of the port, in each of the three reads, and never an answer: not "no such cluster" (a swallowed
/// owner read would leave a deleted owner's cluster un-hidden: the VEZHA-81 rule failing OPEN), not "no role", not "a grant". Three
/// failures that do not come from the connection: the legacy table of a schema that lacks a column (not the undefined-TABLE case that
/// means "no grant"), a renamed role column, a renamed mark of the account. The statements are the cached ones of the earlier calls (the
/// server re-analyses them, and the call fails). No bound value is in the error text. (Test database only.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_statement_that_fails_is_an_error_of_the_port_and_never_a_decision() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(2);
    let owner = ClusterFixture::user(&fixture).await;
    let member = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    fixture.set_member(cluster, member, "Viewer").await;
    // the three reads work first (the statements are cached by the pool's connections)
    assert!(access.owner(cluster).await.unwrap().is_some());
    assert_eq!(
        access
            .member_role(cluster, member)
            .await
            .unwrap()
            .as_deref(),
        Some("Viewer")
    );
    assert_eq!(access.holds_grant(cluster, member).await, Ok(false));
    // (PG2c-1 QA: the fourth read. A swallowed `server_cluster` failure survived the author's tests: the error became "no such
    // server", the 404 of every server route, where the route owes the 5xx of a failed read.)
    let server = fixture.server(cluster).await;
    assert_eq!(access.server_cluster(server).await, Ok(Some(cluster)));
    // (PG2c-2: the three reads of the licence gates and the directory's `server_owner`, each working first so that the failure below
    // is the cached statement re-analysed against a changed schema, as for the four above)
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
    let directory = db.directory(2);
    assert_eq!(access.server_paused(server).await, Ok(Some(false)));
    assert!(access.server_licences(server).await.unwrap().is_some());
    assert_eq!(
        access.licence_of_server_owner(server, licence).await,
        Ok(Some(true))
    );
    assert_eq!(
        directory
            .server_owner(server)
            .await
            .unwrap()
            .map(|s| s.owner),
        Some(owner)
    );
    let mut admin = db.connection().await;

    admin
        .batch_execute(
            "ALTER TABLE servers RENAME COLUMN platform_paused TO platform_paused_qa_renamed",
        )
        .await
        .unwrap();
    let paused_read = access.server_paused(server).await;
    admin
        .batch_execute(
            "ALTER TABLE servers RENAME COLUMN platform_paused_qa_renamed TO platform_paused",
        )
        .await
        .unwrap();

    admin
        .batch_execute("ALTER TABLE licenses RENAME COLUMN level TO level_qa_renamed")
        .await
        .unwrap();
    let licences_read = access.server_licences(server).await;
    admin
        .batch_execute("ALTER TABLE licenses RENAME COLUMN level_qa_renamed TO level")
        .await
        .unwrap();

    admin
        .batch_execute("ALTER TABLE licenses RENAME COLUMN customer_id TO customer_id_qa_renamed")
        .await
        .unwrap();
    let licence_owner_read = access.licence_of_server_owner(server, licence).await;
    admin
        .batch_execute("ALTER TABLE licenses RENAME COLUMN customer_id_qa_renamed TO customer_id")
        .await
        .unwrap();

    admin
        .batch_execute("ALTER TABLE clusters RENAME COLUMN owner_id TO owner_id_qa_renamed")
        .await
        .unwrap();
    let server_owner_read = directory.server_owner(server).await;
    admin
        .batch_execute("ALTER TABLE clusters RENAME COLUMN owner_id_qa_renamed TO owner_id")
        .await
        .unwrap();

    admin
        .batch_execute("CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL)")
        .await
        .unwrap();
    let grant = access.holds_grant(cluster, member).await;
    fixture.grants_table(false).await;

    admin
        .batch_execute("ALTER TABLE servers RENAME COLUMN cluster_id TO cluster_id_qa_renamed")
        .await
        .unwrap();
    let server_read = access.server_cluster(server).await;
    admin
        .batch_execute("ALTER TABLE servers RENAME COLUMN cluster_id_qa_renamed TO cluster_id")
        .await
        .unwrap();

    admin
        .batch_execute("ALTER TABLE cluster_members RENAME COLUMN role TO role_qa_renamed")
        .await
        .unwrap();
    let role = access.member_role(cluster, member).await;
    admin
        .batch_execute("ALTER TABLE cluster_members RENAME COLUMN role_qa_renamed TO role")
        .await
        .unwrap();

    admin
        .batch_execute("ALTER TABLE app_users RENAME COLUMN blocked_at TO blocked_at_qa_renamed")
        .await
        .unwrap();
    let standing = access.owner(cluster).await;
    admin
        .batch_execute("ALTER TABLE app_users RENAME COLUMN blocked_at_qa_renamed TO blocked_at")
        .await
        .unwrap();

    for (what, result) in [
        (
            "holds_grant",
            grant.map(|_| ()).map_err(|e| format!("{e:?}")),
        ),
        (
            "member_role",
            role.map(|_| ()).map_err(|e| format!("{e:?}")),
        ),
        ("owner", standing.map(|_| ()).map_err(|e| format!("{e:?}"))),
        (
            "server_cluster",
            server_read.map(|_| ()).map_err(|e| format!("{e:?}")),
        ),
        (
            "server_paused",
            paused_read.map(|_| ()).map_err(|e| format!("{e:?}")),
        ),
        (
            "server_licences",
            licences_read.map(|_| ()).map_err(|e| format!("{e:?}")),
        ),
        (
            "licence_of_server_owner",
            licence_owner_read.map(|_| ()).map_err(|e| format!("{e:?}")),
        ),
        (
            "server_owner",
            server_owner_read.map(|_| ()).map_err(|e| format!("{e:?}")),
        ),
    ] {
        let error = result.expect_err(&format!(
            "{what}: a failing statement must be an error, not an answer"
        ));
        assert!(error.contains("Internal"), "{what}: {error}");
        // class 42 (a statement that names something that is not there) says so, with the server's message (a name of the schema:
        // PG1 QA F-1, on purpose); the bound values (the two ids) are never in the text
        assert!(error.contains("42703"), "{what}: {error}");
        for bound in [cluster.to_string(), member.to_string()] {
            assert!(
                !error.contains(&bound),
                "{what}: the error text holds a bound value: {error}"
            );
        }
    }
    // and the same calls are served again once the schema is back
    assert!(access.owner(cluster).await.unwrap().is_some());
    assert_eq!(
        access
            .member_role(cluster, member)
            .await
            .unwrap()
            .as_deref(),
        Some("Viewer")
    );
    assert_eq!(access.server_cluster(server).await, Ok(Some(cluster)));
    // (PG2c-2) and the four new reads
    assert_eq!(access.server_paused(server).await, Ok(Some(false)));
    assert!(access.server_licences(server).await.unwrap().is_some());
    assert_eq!(
        access.licence_of_server_owner(server, licence).await,
        Ok(Some(true))
    );
    assert_eq!(
        directory
            .server_owner(server)
            .await
            .unwrap()
            .map(|s| s.owner),
        Some(owner)
    );
}
