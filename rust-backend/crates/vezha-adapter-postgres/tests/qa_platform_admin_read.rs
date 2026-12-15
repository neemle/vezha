//! VEZHA-29 S-RAW-9 QA: what the developer's contract and plan tests do not reach, on the REAL adapter (database tier).
//!
//! * The time-zone reset of the three reads that take `CURRENT_DATE` (`set_config('TimeZone', NULL, true)` inside a transaction): it must
//!   not leak into the pool. With a pool of ONE connection (so every call and every probe sees the same session) the zone is read back after
//!   a successful call, after a call that FAILS inside the transaction (a table gone), and after a call that is DROPPED half way (a caller's
//!   bound ran out while the statement waited for a lock, after the reset had run): the session must answer the zone diesel-async gives it
//!   (`UTC`), never the zone of the database, and must not be left in a transaction.
//! * The customers page on EDGE data (accounts with no cluster, clusters with no server, accounts with several licences, deleted licences,
//!   deleted accounts) against the OLD statement (three derived tables, copied here as text and run with diesel's `sql_query`: test code):
//!   every account's three counts are the old ones for every sort and both directions, every page walk covers each account exactly once for
//!   the sorts whose order is total, and the order of a page follows its key.
//! * All 17 methods on a pool of ONE connection, 60 calls at once: nothing holds a connection across a second checkout (no deadlock), and
//!   every call answers.
mod common;

use std::collections::HashMap;
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Text, Uuid as SqlUuid};
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::{PgPlatformAdminRead, PgPool};
use vezha_application::platform_admin_read::{
    AdminServerFilter, CustomerFilter, CustomerPageQuery, CustomerSortField, PlatformAdminRead,
    ServerScope, ServerSort, SortDirection,
};

fn database_of(url: &str) -> String {
    url.rsplit('/')
        .next()
        .and_then(|tail| tail.split('?').next())
        .expect("a database name")
        .to_string()
}

async fn zone_of(pool: &PgPool) -> String {
    let mut conn = pool.get().await.expect("a connection of the pool");
    diesel::select(common::current_setting("TimeZone"))
        .get_result::<String>(&mut *conn)
        .await
        .expect("the zone of the session")
}

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

async fn in_transaction_sessions(db: &FavoritesDb) -> i64 {
    let mut probe = db.connection().await;
    diesel::sql_query(format!(
        "SELECT count(*)::bigint AS n FROM pg_stat_activity WHERE datname = '{}' AND state LIKE 'idle in transaction%'",
        database_of(db.url())
    ))
    .get_result::<Count>(&mut probe)
    .await
    .expect("the sessions")
    .n
}

const ONE_OF_EACH: &str = "
INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, platform_paused, ip_mismatch_policy)
  VALUES ('a0000000-0000-4000-8000-000000000001', 'z@qa.test', 'x', 'Z', false, now(), 'Free', false, 'Deny');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at)
  VALUES ('b0000000-0000-4000-8000-000000000001', 'a0000000-0000-4000-8000-000000000001', 'c', 60, now());
INSERT INTO servers (id, cluster_id, name, created_at, ip_stick_mode, ingest_mode)
  VALUES ('c0000000-0000-4000-8000-000000000001', 'b0000000-0000-4000-8000-000000000001', 's', now(), true, 'Active');
INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at)
  VALUES ('d0000000-0000-4000-8000-000000000001', 'a0000000-0000-4000-8000-000000000001', 'Total', CURRENT_DATE - 5, 1, CURRENT_DATE + 5, 'a0000000-0000-4000-8000-000000000001', now());
INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, created_at)
  VALUES ('e0000000-0000-4000-8000-000000000001', 'c0000000-0000-4000-8000-000000000001', 'd0000000-0000-4000-8000-000000000001', CURRENT_DATE - 1, now());
";

const SERVER: Uuid = Uuid::from_u128(0xc0000000_0000_4000_8000_000000000001);
const CUSTOMER: Uuid = Uuid::from_u128(0xa0000000_0000_4000_8000_000000000001);

/// The reset of the zone ends with the transaction that made it: a successful call, a call that fails inside the transaction and a call
/// that is dropped half way each leave the one session of the pool as diesel-async made it, not in the zone the database gives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_zone_reset_never_leaks_into_the_pool() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut admin = db.connection().await;
    admin
        .batch_execute(&format!(
            "ALTER DATABASE {} SET timezone TO 'Pacific/Kiritimati'",
            database_of(db.url())
        ))
        .await
        .expect("the zone of the database");
    admin.batch_execute(ONE_OF_EACH).await.expect("the data");
    let pool = db.pool(1);
    let port = PgPlatformAdminRead::new(pool.clone());

    // the premise: a session of the pool is in UTC although the database's zone is not
    assert_eq!(
        zone_of(&pool).await,
        "UTC",
        "diesel-async's own session setting"
    );
    let mut probe = db.connection().await;
    let database_zone = diesel::select(common::current_setting("TimeZone"))
        .get_result::<String>(&mut probe)
        .await
        .expect("a fresh session's zone");
    assert_eq!(
        database_zone, "UTC",
        "this connection also went through diesel-async's set-up"
    );

    // 1. the three zoned reads succeed and leave the session as it was
    port.server_assignments(SERVER).await.expect("assignments");
    assert_eq!(zone_of(&pool).await, "UTC", "after server_assignments");
    port.customer_licences(CUSTOMER).await.expect("licences");
    assert_eq!(zone_of(&pool).await, "UTC", "after customer_licences");
    port.list_servers(AdminServerFilter::default(), ServerSort::default())
        .await
        .expect("servers");
    assert_eq!(zone_of(&pool).await, "UTC", "after list_servers");
    port.cluster_servers(ServerScope::All)
        .await
        .expect("cluster servers");
    assert_eq!(zone_of(&pool).await, "UTC", "after cluster_servers");
    assert_eq!(pool.stats().size, 1, "the one connection is reused");

    // 2. a statement of the transaction FAILS (its table is gone): the transaction rolls back, the zone is not the database's
    admin
        .batch_execute("ALTER TABLE server_license_assignments RENAME TO assignments_gone")
        .await
        .expect("rename");
    assert!(port.server_assignments(SERVER).await.is_err());
    assert!(port.cluster_servers(ServerScope::All).await.is_err());
    assert_eq!(zone_of(&pool).await, "UTC", "after a failed transaction");
    admin
        .batch_execute("ALTER TABLE assignments_gone RENAME TO server_license_assignments")
        .await
        .expect("rename back");
    port.server_assignments(SERVER)
        .await
        .expect("the connection is usable after the failure");
    assert_eq!(in_transaction_sessions(&db).await, 0);

    // 3. a call DROPPED half way: the statement waits for a lock held by another session, after the reset has run in the transaction
    let mut locker = db.connection().await;
    locker
        .batch_execute("BEGIN; LOCK TABLE licenses IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("the lock");
    let cut =
        tokio::time::timeout(Duration::from_millis(500), port.customer_licences(CUSTOMER)).await;
    assert!(
        cut.is_err(),
        "the read waits for the lock and the caller's bound cuts it"
    );
    locker.batch_execute("ROLLBACK").await.expect("release");
    // the dropped call closed its connection (a half-way call never returns one), the next call opens a new session
    assert_eq!(
        pool.stats().size,
        0,
        "a call dropped half way gives nothing back"
    );
    assert_eq!(
        zone_of(&pool).await,
        "UTC",
        "after a dropped transaction: a new session"
    );
    port.customer_licences(CUSTOMER)
        .await
        .expect("the pool recovers");
    assert_eq!(zone_of(&pool).await, "UTC", "after the recovery");
    // the cut call's backend ends with its socket: no session stays idle in a transaction
    let mut waited = 0;
    while in_transaction_sessions(&db).await != 0 {
        waited += 1;
        assert!(waited < 100, "a session stays idle in a transaction");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

const EDGE_WORLD: &str = "
INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, platform_paused, ip_mismatch_policy, deleted_at)
  SELECT ('a0000000-0000-4000-8000-' || lpad(g::text, 12, '0'))::uuid, 'u' || lpad(g::text, 4, '0') || '@qa.test', 'x',
         'Name ' || lpad(g::text, 4, '0'), false, '2026-01-01 00:00:00+00'::timestamptz + (g || ' minutes')::interval, 'Free', false, 'Deny',
         CASE WHEN g % 11 = 0 THEN '2026-06-01 00:00:00+00'::timestamptz ELSE NULL END
  FROM generate_series(1, 400) g;
-- g % 5 clusters each (0 to 4): accounts with none
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at)
  SELECT ('b0000000-0000-4000-8000-' || lpad(g::text, 4, '0') || lpad(j::text, 8, '0'))::uuid,
         ('a0000000-0000-4000-8000-' || lpad(g::text, 12, '0'))::uuid, 'c-' || g || '-' || j, 60, now()
  FROM generate_series(1, 400) g, generate_series(1, 4) j WHERE j <= g % 5;
-- (g + j) % 4 servers in each cluster (0 to 3): clusters with none
INSERT INTO servers (id, cluster_id, name, created_at, ip_stick_mode, ingest_mode)
  SELECT ('c0000000-0000-4000-8000-' || lpad(g::text, 4, '0') || lpad((j * 10 + k)::text, 8, '0'))::uuid,
         ('b0000000-0000-4000-8000-' || lpad(g::text, 4, '0') || lpad(j::text, 8, '0'))::uuid, 's-' || g || '-' || j || '-' || k, now(), true, 'Active'
  FROM generate_series(1, 400) g, generate_series(1, 4) j, generate_series(1, 3) k WHERE j <= g % 5 AND k <= (g + j) % 4;
-- g % 4 licences each, every third of them deleted
INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at, deleted_at)
  SELECT ('d0000000-0000-4000-8000-' || lpad(g::text, 4, '0') || lpad(m::text, 8, '0'))::uuid,
         ('a0000000-0000-4000-8000-' || lpad(g::text, 12, '0'))::uuid, 'Total', CURRENT_DATE - 5, 1, CURRENT_DATE + 5,
         'a0000000-0000-4000-8000-000000000001', now(), CASE WHEN m % 3 = 0 THEN now() ELSE NULL END
  FROM generate_series(1, 400) g, generate_series(1, 3) m WHERE m <= g % 4;
-- several assignments of several licences to one server, and one licence on several servers
INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, created_at)
  SELECT md5(s.id::text || l.id::text)::uuid, s.id, l.id, CURRENT_DATE - 1, now()
  FROM servers s JOIN clusters c ON c.id = s.cluster_id JOIN licenses l ON l.customer_id = c.owner_id;
";

/// The old statement: three derived tables, the whole table, no page.
const OLD_COUNTS: &str = "
SELECT u.id AS id, COALESCE(cc.cnt, 0) AS clusters, COALESCE(sc.cnt, 0) AS servers, COALESCE(lc.cnt, 0) AS licences
FROM app_users u
LEFT JOIN (SELECT owner_id, COUNT(*)::BIGINT AS cnt FROM clusters GROUP BY owner_id) cc ON cc.owner_id = u.id
LEFT JOIN (SELECT cl.owner_id, COUNT(*)::BIGINT AS cnt FROM servers sv JOIN clusters cl ON cl.id = sv.cluster_id GROUP BY cl.owner_id) sc ON sc.owner_id = u.id
LEFT JOIN (SELECT customer_id, COUNT(*)::BIGINT AS cnt FROM licenses WHERE deleted_at IS NULL GROUP BY customer_id) lc ON lc.customer_id = u.id
";

#[derive(QueryableByName)]
struct OldCounts {
    #[diesel(sql_type = SqlUuid)]
    id: Uuid,
    #[diesel(sql_type = BigInt)]
    clusters: i64,
    #[diesel(sql_type = BigInt)]
    servers: i64,
    #[diesel(sql_type = BigInt)]
    licences: i64,
}

#[derive(QueryableByName)]
struct OldEmail {
    #[diesel(sql_type = SqlUuid)]
    id: Uuid,
    #[diesel(sql_type = Text)]
    email: String,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_customers_page_counts_are_the_old_statements_on_edge_data() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut admin = db.connection().await;
    admin.batch_execute(EDGE_WORLD).await.expect("the world");
    let old: HashMap<Uuid, (i64, i64, i64)> = diesel::sql_query(OLD_COUNTS)
        .load::<OldCounts>(&mut admin)
        .await
        .expect("the old statement")
        .into_iter()
        .map(|r| (r.id, (r.clusters, r.servers, r.licences)))
        .collect();
    assert_eq!(old.len(), 400);
    // the world has every edge: no cluster, a cluster without a server, several licences, a deleted licence
    assert!(old.values().any(|c| c.0 == 0));
    assert!(old.values().any(|c| c.0 > 0 && c.1 == 0));
    assert!(old.values().any(|c| c.2 >= 2));
    let emails: HashMap<Uuid, String> = diesel::sql_query("SELECT id, email FROM app_users")
        .load::<OldEmail>(&mut admin)
        .await
        .expect("emails")
        .into_iter()
        .map(|r| (r.id, r.email))
        .collect();

    let port = PgPlatformAdminRead::new(db.pool(4));
    for include_deleted in [true, false] {
        let filter = CustomerFilter {
            include_deleted,
            ..CustomerFilter::default()
        };
        let total = port.count_customers(&filter).await.expect("count");
        assert_eq!(total, if include_deleted { 400 } else { 400 - 36 });
        for sort in [
            CustomerSortField::CreatedAt,
            CustomerSortField::Email,
            CustomerSortField::Name,
            CustomerSortField::ClusterCount,
            CustomerSortField::ServerCount,
            CustomerSortField::LicenseCount,
        ] {
            for direction in [SortDirection::Asc, SortDirection::Desc] {
                let mut walked: Vec<Uuid> = Vec::new();
                let mut keys: Vec<(i64, String)> = Vec::new();
                let mut offset = 0;
                loop {
                    let rows = port
                        .list_customers(&CustomerPageQuery {
                            filter: filter.clone(),
                            sort,
                            direction,
                            limit: 37,
                            offset,
                        })
                        .await
                        .unwrap_or_else(|e| panic!("{sort:?} {direction:?}: {e}"));
                    if rows.is_empty() {
                        break;
                    }
                    offset += rows.len() as i64;
                    for r in &rows {
                        let truth = old[&r.id];
                        assert_eq!(
                            (r.cluster_count, r.server_count, r.license_count),
                            truth,
                            "the counts of {} ({sort:?} {direction:?})",
                            r.email
                        );
                        assert_eq!(r.email, emails[&r.id]);
                        keys.push((
                            match sort {
                                CustomerSortField::ClusterCount => r.cluster_count,
                                CustomerSortField::ServerCount => r.server_count,
                                CustomerSortField::LicenseCount => r.license_count,
                                _ => 0,
                            },
                            r.email.clone(),
                        ));
                        walked.push(r.id);
                    }
                }
                let mut unique = walked.clone();
                unique.sort();
                unique.dedup();
                assert_eq!(
                    unique.len(),
                    walked.len(),
                    "{sort:?} {direction:?} include_deleted={include_deleted}: an account is on two pages"
                );
                assert_eq!(
                    walked.len() as i64,
                    total,
                    "{sort:?} {direction:?} include_deleted={include_deleted}: an account is on no page"
                );
                // the order of the pages follows the key
                if matches!(
                    sort,
                    CustomerSortField::ClusterCount
                        | CustomerSortField::ServerCount
                        | CustomerSortField::LicenseCount
                ) {
                    for pair in keys.windows(2) {
                        let ordered = match direction {
                            SortDirection::Asc => pair[0].0 <= pair[1].0,
                            SortDirection::Desc => pair[0].0 >= pair[1].0,
                        };
                        assert!(ordered, "{sort:?} {direction:?}: {pair:?}");
                    }
                }
            }
        }
    }
}

/// All 17 methods, 60 calls at once, on a pool of ONE connection: no call holds a connection while it asks for a second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sixty_calls_of_every_method_on_one_connection_all_answer() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut admin = db.connection().await;
    admin.batch_execute(ONE_OF_EACH).await.expect("the data");
    let metrics = FavoritesDb::create().await;
    let mut metrics_conn = metrics.connection().await;
    metrics_conn
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS metric_samples (server_id TEXT NOT NULL, metric_key TEXT NOT NULL, metric_value DOUBLE PRECISION NOT NULL, recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), labels_json TEXT NOT NULL DEFAULT '')",
        )
        .await
        .expect("metrics table");
    let port = std::sync::Arc::new(
        PgPlatformAdminRead::new(db.pool(1)).with_metrics_pool(metrics.pool(1)),
    );
    let mut tasks = Vec::new();
    for round in 0..60 {
        let port = port.clone();
        tasks.push(tokio::spawn(async move {
            match round % 17 {
                0 => port.ping().await.map(|_| ()),
                1 => port.platform_totals().await.map(|_| ()),
                2 => port.entity_counts().await.map(|_| ()),
                3 => port.servers_by_license().await.map(|_| ()),
                4 => port.online_servers(120).await.map(|_| ()),
                5 => port.list_accounts().await.map(|_| ()),
                6 => port.live_accounts().await.map(|_| ()),
                7 => port.list_clusters(None).await.map(|_| ()),
                8 => port.latest_incidents(&[Uuid::nil()]).await.map(|_| ()),
                9 => port.cluster_servers(ServerScope::All).await.map(|_| ()),
                10 => port
                    .list_servers(AdminServerFilter::default(), ServerSort::default())
                    .await
                    .map(|_| ()),
                11 => port.server_assignments(SERVER).await.map(|_| ()),
                12 => port
                    .count_customers(&CustomerFilter::default())
                    .await
                    .map(|_| ()),
                13 => port
                    .list_customers(&CustomerPageQuery {
                        filter: CustomerFilter::default(),
                        sort: CustomerSortField::ServerCount,
                        direction: SortDirection::Desc,
                        limit: 10,
                        offset: 0,
                    })
                    .await
                    .map(|_| ()),
                14 => port.customer_licences(CUSTOMER).await.map(|_| ()),
                15 => port.geo_blocks_of(CUSTOMER).await.map(|_| ()),
                _ => port.global_geo_blocks().await.map(|_| ()),
            }
        }));
    }
    let all = tokio::time::timeout(Duration::from_secs(60), async {
        let mut failures = Vec::new();
        for (i, task) in tasks.into_iter().enumerate() {
            if let Err(e) = task.await.expect("the task") {
                failures.push(format!("call {i}: {e}"));
            }
        }
        failures
    })
    .await
    .expect("no deadlock: every call answered within the bound");
    assert!(all.is_empty(), "{all:?}");
}

// ---- the columns the narrowed reads name (source scan, no database) ---------------------------------------------------------------

const ADAPTER_SOURCE: &str = include_str!("../src/platform_admin_read.rs");

/// The text between two markers of the adapter's source.
fn between(from: &str, to: &str) -> &'static str {
    let start = ADAPTER_SOURCE
        .find(from)
        .unwrap_or_else(|| panic!("`{from}` is in the adapter"));
    let rest = &ADAPTER_SOURCE[start..];
    let end = rest[from.len()..]
        .find(to)
        .unwrap_or_else(|| panic!("`{to}` follows `{from}`"));
    &rest[..from.len() + end]
}

/// Every `<table>::<column>` of a text (the table's own `table` and `dsl` are not columns).
fn columns_of(text: &str, table: &str) -> std::collections::BTreeSet<String> {
    let needle = format!("{table}::");
    let mut found = std::collections::BTreeSet::new();
    let mut rest = text;
    while let Some(at) = rest.find(&needle) {
        let before_ok = rest[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let after = &rest[at + needle.len()..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || *c == '_' || c.is_ascii_digit())
            .collect();
        if before_ok && name != "table" && name != "dsl" && !name.is_empty() {
            found.insert(name);
        }
        rest = after;
    }
    found
}

fn set(names: &[&str]) -> std::collections::BTreeSet<String> {
    names.iter().map(|n| (*n).to_string()).collect()
}

/// The reads that were narrowed (the accounts' list no longer reads the password hash, the cluster list's servers no longer read their
/// identity secrets) name exactly the columns they show, and no read of the adapter names a secret: a column added to one of them (the way a
/// `Queryable` struct grows) fails here, not in a response nobody compares.
#[test]
fn qa_the_narrowed_reads_name_the_columns_they_show_and_no_secret() {
    let accounts = between("async fn list_accounts(", "async fn live_accounts(");
    assert_eq!(
        columns_of(accounts, "app_users"),
        set(&[
            "id",
            "email",
            "name",
            "is_admin",
            "created_at",
            "license_level",
            "license_expires_at",
            "platform_paused",
            "ip_mismatch_policy",
            "blocked_at",
            "deleted_at"
        ]),
        "the accounts list reads ten columns (the deletion mark only in its filter)"
    );
    let live = between("async fn live_accounts(", "/// The assignments of `ids`");
    assert_eq!(
        columns_of(live, "app_users"),
        set(&["id", "email", "deleted_at"])
    );
    let cluster_servers = between("async fn cluster_servers(", "struct ServerRow");
    assert_eq!(
        columns_of(cluster_servers, "servers"),
        set(&["id", "cluster_id", "name", "hostname", "os", "last_seen_at"]),
        "the servers of the cluster list are six columns"
    );
    let listed = between("macro_rules! servers_query", "macro_rules! ordered_servers");
    assert_eq!(
        columns_of(listed, "servers"),
        set(&[
            "id",
            "name",
            "alias",
            "hostname",
            "os",
            "cluster_id",
            "platform_paused",
            "ip_stick_mode",
            "ingest_mode",
            "pinned_ip",
            "created_at"
        ])
    );
    assert_eq!(columns_of(listed, "app_users"), set(&["id", "email"]));
    assert_eq!(
        columns_of(listed, "clusters"),
        set(&["id", "name", "owner_id"])
    );
    // and nowhere in the file
    for secret in [
        "password",
        "identity_secret",
        "pending_identity",
        "all_columns",
        "SELECT *",
        "as_select",
        "agent_capabilities",
    ] {
        assert!(
            !ADAPTER_SOURCE
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .any(|l| l.contains(secret)),
            "the adapter names `{secret}`"
        );
    }
}

#[derive(QueryableByName)]
struct GenericPlans {
    #[diesel(sql_type = BigInt)]
    generic: i64,
    #[diesel(sql_type = BigInt)]
    custom: i64,
}

const MANY_SERVERS: &str = "
INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, platform_paused, ip_mismatch_policy)
  VALUES ('a0000000-0000-4000-8000-000000000001', 'big@qa.test', 'x', 'Big', false, now(), 'Free', false, 'Deny');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at)
  SELECT md5('c' || g)::uuid, 'a0000000-0000-4000-8000-000000000001', 'c-' || g, 60, now() FROM generate_series(1, 100) g;
INSERT INTO servers (id, cluster_id, name, created_at, ip_stick_mode, ingest_mode)
  SELECT md5('s' || g)::uuid, md5('c' || (1 + g % 100))::uuid, 's-' || g, now(), true, 'Active' FROM generate_series(1, 15000) g;
INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at)
  SELECT md5('l' || g)::uuid, 'a0000000-0000-4000-8000-000000000001', 'Total', CURRENT_DATE - 5, 1, CURRENT_DATE + 5, 'a0000000-0000-4000-8000-000000000001', now()
  FROM generate_series(1, 2000) g;
INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, created_at)
  SELECT md5('a' || g)::uuid, md5('s' || g)::uuid, md5('l' || (1 + g % 2000))::uuid, CURRENT_DATE - 1, now() FROM generate_series(1, 15000) g WHERE g % 3 <> 0;
ANALYZE;
";

/// How the server planned the assignments read of a servers list of 15,000 servers on ONE connection: `(generic, custom)` executions after
/// `calls` calls of [`PlatformAdminRead::list_servers`] through the port on a pool built from `config`. (The statement that reads
/// `pg_prepared_statements` is itself a prepared statement of the session with no parameter, always generic, and its own text names the
/// table it filters on: the S-RAW-9 QA's pin counted it, "4 generic and 5 custom after eight calls" was 3 and 5; it is left out by its
/// text, as S-RAW-2c's tests leave it out.)
async fn planned_after(
    db: &FavoritesDb,
    config: vezha_adapter_postgres::PgConfig,
    calls: usize,
) -> (i64, i64) {
    let mut admin = db.connection().await;
    admin.batch_execute(MANY_SERVERS).await.expect("the data");
    let pool = PgPool::build(&config).expect("a pool");
    let port = PgPlatformAdminRead::new(pool.clone());
    let mut listed = 0;
    for _ in 0..calls {
        listed = port
            .list_servers(AdminServerFilter::default(), ServerSort::default())
            .await
            .expect("the servers")
            .servers
            .len();
    }
    assert_eq!(listed, 15_000);
    plans_of_the_session(&pool, "%server_license_assignments%").await
}

/// `(generic, custom)` executions of the prepared statements of the pool's ONE session whose text matches `pattern` (a `LIKE` pattern, bound).
async fn plans_of_the_session(pool: &PgPool, pattern: &str) -> (i64, i64) {
    let mut conn = pool.get().await.expect("the same session");
    let plans = diesel::sql_query(
        "SELECT COALESCE(sum(generic_plans), 0)::bigint AS generic, COALESCE(sum(custom_plans), 0)::bigint AS custom \
         FROM pg_prepared_statements WHERE statement LIKE $1 AND statement NOT LIKE '%pg_prepared_statements%'",
    )
    .bind::<Text, _>(pattern)
    .get_result::<GenericPlans>(&mut *conn)
    .await
    .expect("the prepared statements of the session");
    (plans.generic, plans.custom)
}

/// The customers list on a pool with the repositories' mode: twelve pages of every sort in both directions, on ONE connection, and not one
/// execution of a statement that reads the account table is planned generically (S-RAW-9b: the ranked statements and the page counts take
/// their window and their ids as bound values, which is what a generic plan cannot see). The steady-state series of the lab showed a step of
/// 40 per cent after the fifth call of one sort on a loaded host; this is what it is NOT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_customers_page_is_never_planned_generic_on_the_repositories_pools() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut admin = db.connection().await;
    admin.batch_execute(EDGE_WORLD).await.expect("the world");
    let pool = PgPool::build(
        &db.config(1)
            .with_plan_cache_mode(vezha_adapter_postgres::PlanCacheMode::ForceCustomPlan),
    )
    .expect("a pool");
    let port = PgPlatformAdminRead::new(pool.clone());
    for sort in [
        CustomerSortField::CreatedAt,
        CustomerSortField::Email,
        CustomerSortField::Name,
        CustomerSortField::ClusterCount,
        CustomerSortField::ServerCount,
        CustomerSortField::LicenseCount,
    ] {
        for direction in [SortDirection::Asc, SortDirection::Desc] {
            for page in 0..12 {
                port.list_customers(&CustomerPageQuery {
                    filter: CustomerFilter::default(),
                    sort,
                    direction,
                    limit: 20,
                    offset: page * 20,
                })
                .await
                .unwrap_or_else(|e| panic!("{sort:?} {direction:?} page {page}: {e}"));
            }
        }
    }
    let (generic, custom) = plans_of_the_session(&pool, "%app_users%").await;
    assert_eq!(generic, 0, "no generic plan; custom plans: {custom}");
    assert!(custom >= 12 * 12, "the statements were counted: {custom}");
}

/// **F-1 of the S-RAW-9 QA, fixed in main by S-RAW-2c and pinned here on the read itself.** diesel-async keeps every prepared statement of a
/// connection, and Postgres may replace the custom plan of a statement by a GENERIC one from its sixth execution. The assignments read of the
/// servers list takes the ids of the listed servers as ONE array parameter (`server_id = ANY($1)`); a generic plan cannot see how long the
/// array is and filters the whole assignments table against it, once per row (quadratic: 10 s instead of 75 ms for 60,000 servers). The old
/// routes sent their text through tokio-postgres, which prepares afresh at every call: always a custom plan. On a pool with the mode the
/// repositories' pools carry (`plan_cache_mode = force_custom_plan`, `PlanCacheMode::ForceCustomPlan`, what `pool_config_with` sets for every
/// class) not one of the executions of eight calls is generic. Killed by a pool without the mode (the control below), by one that sets
/// `force_generic_plan`, and by a read that took the mode off its own session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_assignments_read_of_a_large_servers_list_is_never_planned_generic_on_the_repositories_pools()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let config = db
        .config(1)
        .with_plan_cache_mode(vezha_adapter_postgres::PlanCacheMode::ForceCustomPlan);
    let (generic, custom) = planned_after(&db, config, 12).await;
    assert_eq!(
        (generic, custom),
        (0, 12),
        "every execution of the assignments read was planned with its values"
    );
}

/// The premise of the test above, so that it CAN fail: a pool that sends no mode (the server's `auto`) plans the same read generically
/// from its sixth execution (4 generic and 5 custom after eight calls, as the QA measured).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_pool_without_the_mode_plans_the_assignments_read_generic_after_five_calls() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let (generic, custom) = planned_after(&db, db.config(1), 8).await;
    assert_eq!(
        (generic, custom),
        (3, 5),
        "the control: without the mode the first five executions are planned with their values and the three after them generically"
    );
}

const TIED_SERVERS: &str = "
INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, platform_paused, ip_mismatch_policy)
  VALUES ('a0000000-0000-4000-8000-000000000001', 'tie@qa.test', 'x', 'Tie', false, now(), 'Free', false, 'Deny');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at)
  SELECT ('b0000000-0000-4000-8000-0000000000' || lpad(g::text, 2, '0'))::uuid, 'a0000000-0000-4000-8000-000000000001', 'same-cluster-name', 60, now()
  FROM generate_series(1, 4) g;
-- thirty servers with ONE name and no alias, spread over four clusters of one name: every sort key ties, only the id is left
INSERT INTO servers (id, cluster_id, name, created_at, ip_stick_mode, ingest_mode)
  SELECT ('c0000000-0000-4000-8000-' || lpad(g::text, 12, '0'))::uuid, ('b0000000-0000-4000-8000-0000000000' || lpad((1 + g % 4)::text, 2, '0'))::uuid, 'same', now(), true, 'Active'
  FROM generate_series(1, 30) g;
INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at)
  SELECT ('d0000000-0000-4000-8000-' || lpad(g::text, 12, '0'))::uuid, 'a0000000-0000-4000-8000-000000000001', 'Total', CURRENT_DATE - 5, 1, CURRENT_DATE + 5, 'a0000000-0000-4000-8000-000000000001', now()
  FROM generate_series(1, 30) g;
INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, created_at)
  SELECT ('e0000000-0000-4000-8000-' || lpad(g::text, 12, '0'))::uuid, ('c0000000-0000-4000-8000-' || lpad(g::text, 12, '0'))::uuid, ('d0000000-0000-4000-8000-' || lpad(g::text, 12, '0'))::uuid, CURRENT_DATE - 1, now()
  FROM generate_series(1, 30) g;
";

/// Servers that tie on the displayed name, the name, the customer and the cluster are listed by id, ascending, in every one of the six sorts
/// (the old text ended each `ORDER BY` with `s.id ASC`: the order is total), and EVERY listed server carries the assignment it has (the list of
/// the servers and the read of their licences are two statements: a truncated second one would show the licence of the first few servers only).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_servers_that_tie_on_every_key_are_listed_by_id_and_each_carries_its_assignment() {
    use vezha_application::platform_admin_read::ServerSortKey;
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut admin = db.connection().await;
    admin.batch_execute(TIED_SERVERS).await.expect("the data");
    let port = PgPlatformAdminRead::new(db.pool(2));
    for key in [
        ServerSortKey::Name,
        ServerSortKey::Customer,
        ServerSortKey::Cluster,
    ] {
        for direction in [SortDirection::Asc, SortDirection::Desc] {
            let list = port
                .list_servers(AdminServerFilter::default(), ServerSort { key, direction })
                .await
                .unwrap_or_else(|e| panic!("{key:?} {direction:?}: {e}"));
            let ids: Vec<Uuid> = list.servers.iter().map(|s| s.id).collect();
            // within one cluster the ids ascend; the four clusters share a name, so the sort cannot separate them: all thirty by id
            let mut sorted = ids.clone();
            sorted.sort();
            assert_eq!(
                ids, sorted,
                "{key:?} {direction:?}: ties are listed by id, ascending"
            );
            assert_eq!(ids.len(), 30);
            let carried: std::collections::HashSet<Uuid> =
                list.assignments.rows.iter().map(|a| a.server_id).collect();
            assert_eq!(
                carried.len(),
                30,
                "{key:?} {direction:?}: every server carries its assignment"
            );
        }
    }
}

#[derive(QueryableByName)]
struct DayText {
    #[diesel(sql_type = Text)]
    day: String,
}

/// QA note of S-RAW-9 (finding F-10), pinned as it IS today: the access port's licence read (`PgClusterAccess::server_licences`, which the
/// web API's licence gates reach through `licence_level_through_port`) judges the licence on diesel-async's UTC session date, not on the
/// database's own zone, the way this slice's reads now do (VEZHA-180). The slice did not introduce it (the access adapter is older) and
/// does not touch it; the test says what is true so that the fix (the same reset, or one reset at connection set-up) turns the assertion round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_access_ports_licence_facts_are_judged_on_the_utc_date_today() {
    use vezha_application::ClusterAccess;
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut admin = db.connection().await;
    admin.batch_execute(ONE_OF_EACH).await.expect("the data");
    let day_in =
        |zone: &'static str| format!("SELECT (now() AT TIME ZONE '{zone}')::date::text AS day");
    let utc = diesel::sql_query(day_in("UTC"))
        .get_result::<DayText>(&mut admin)
        .await
        .expect("the UTC date")
        .day;
    let mut chosen = None;
    for zone in ["Pacific/Kiritimati", "Etc/GMT+12"] {
        let there = diesel::sql_query(day_in(zone))
            .get_result::<DayText>(&mut admin)
            .await
            .expect("a zone's date")
            .day;
        if there != utc {
            chosen = Some((zone, there));
            break;
        }
    }
    let (zone, there) = chosen.expect("one of the two zones is on another day than UTC");
    admin
        .batch_execute(&format!(
            "ALTER DATABASE {} SET timezone TO '{zone}'",
            database_of(db.url())
        ))
        .await
        .expect("the zone of the database");
    let access = vezha_adapter_postgres::PgClusterAccess::new(db.pool(2));
    let facts = access
        .server_licences(SERVER)
        .await
        .expect("the facts")
        .expect("the server has an assignment");
    let judged = vezha_domain::datetime::day_to_string(facts.judged_on);
    assert_eq!(
        judged, utc,
        "today the licence is judged on the UTC date ({utc}); the database's zone {zone} says {there}"
    );
    assert_ne!(judged, there);
}
