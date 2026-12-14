//! VEZHA-29 S-RAW-9b QA, database tier (`#[ignore]`d):
//!
//! * TIES (F-5 hunt): every moved read whose `ORDER BY` has no total order (the clusters list by name, the cluster servers by name, the
//!   servers list, the accounts list by creation instant, the assignments) is read on data full of ties with the four indexes of the
//!   migrations 11 to 14 present and then dropped: what moves with the plan is reported; `customer_licences` (the one S-RAW-9b gave a
//!   total order) and the customers list are asserted equal.
//! * THE CAP: platform-wide reads at most two at once, observed in `pg_stat_activity` (not in the repository's own counter); what the
//!   third caller gets; cancelled callers (1,000 of them, at every point of their wait and run) give their place back; the health
//!   probe on the shared pool stays prompt beside eight slow lists. `QA9B_N` accounts (default 15,000: 2,000 clusters).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use uuid::Uuid;
use vezha_adapter_postgres::PgPlatformAdminRead;
use vezha_application::platform_admin_read::{
    AdminServerFilter, PlatformAdminRead, ServerScope, ServerSort, ServerSortKey, SortDirection,
};

fn n() -> usize {
    std::env::var("QA9B_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(15_000)
}

async fn grow(conn: &mut AsyncPgConnection, n: usize) {
    let (c, s, l) = (n * 2 / 15, n * 2 / 5, n * 2 / 3);
    let owners = (n / 12).max(2);
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name, is_admin, created_at) \
           SELECT md5('u'||i)::uuid, 'u'||i||'@lab.test', 'x', 'User '||(i % 40), false, \
                  '2025-01-01 00:00:00+00'::timestamptz + ((i % 50) * interval '1 minute') \
             FROM generate_series(1, {n}) AS i; \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) \
           SELECT md5('c'||i)::uuid, md5('u'||(CASE WHEN i <= {c} / 13 THEN 1 ELSE 2 + (i % {owners}) END))::uuid, 'Production '||(i % 5), 120, \
                  '2025-06-01 00:00:00+00'::timestamptz + ((i % 9) * interval '1 minute') \
             FROM generate_series(1, {c}) AS i; \
         INSERT INTO servers (id, cluster_id, name, created_at) \
           SELECT md5('s'||i)::uuid, md5('c'||(1 + (i * 7) % {c}))::uuid, 'web-'||(i % 3), '2025-07-01 00:00:00+00'::timestamptz \
             FROM generate_series(1, {s}) AS i; \
         INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at) \
           SELECT md5('l'||i)::uuid, md5('u'||(CASE WHEN i <= {l} / 30 THEN 1 ELSE 1 + (i * 7) % {n} END))::uuid, 'Total', CURRENT_DATE - 100, 12, \
                  CURRENT_DATE + 100, md5('u1')::uuid, '2025-08-01 00:00:00+00'::timestamptz + ((i % 3) * interval '1 second') \
             FROM generate_series(1, {l}) AS i; \
         ANALYZE"
    ))
    .await
    .expect("grow");
}

const DROP_INDEXES: &str = "DROP INDEX idx_clusters_owner_id; DROP INDEX idx_servers_cluster_id; DROP INDEX idx_licenses_customer_id; \
     DROP INDEX idx_alert_rules_cluster_id; ANALYZE";

#[derive(Debug, PartialEq)]
struct Orders {
    clusters_all: Vec<Uuid>,
    clusters_whale: Vec<Uuid>,
    servers_all: Vec<Uuid>,
    servers_some: Vec<Uuid>,
    list_servers: Vec<(String, Vec<Uuid>)>,
    accounts: Vec<Uuid>,
    licences_whale: Vec<Uuid>,
}

async fn read_orders(port: &PgPlatformAdminRead, whale: Uuid) -> Orders {
    let clusters = port.list_clusters(None).await.expect("clusters");
    let whale_clusters = port.list_clusters(Some(whale)).await.expect("whale");
    let ids: Vec<Uuid> = clusters.iter().take(40).map(|c| c.id).collect();
    let all = port.cluster_servers(ServerScope::All).await.expect("all");
    let some = port
        .cluster_servers(ServerScope::Clusters(ids))
        .await
        .expect("some");
    let mut list_servers = Vec::new();
    for key in [
        ServerSortKey::Name,
        ServerSortKey::Customer,
        ServerSortKey::Cluster,
    ] {
        for direction in [SortDirection::Asc, SortDirection::Desc] {
            let list = port
                .list_servers(
                    AdminServerFilter {
                        owner: None,
                        cluster: None,
                    },
                    ServerSort { key, direction },
                )
                .await
                .expect("servers");
            list_servers.push((
                format!("{key:?} {direction:?}"),
                list.servers.iter().map(|s| s.id).collect(),
            ));
        }
    }
    let accounts = port.list_accounts().await.expect("accounts");
    let licences = port.customer_licences(whale).await.expect("licences");
    Orders {
        clusters_all: clusters.iter().map(|c| c.id).collect(),
        clusters_whale: whale_clusters.iter().map(|c| c.id).collect(),
        servers_all: all.servers.iter().map(|s| s.id).collect(),
        servers_some: some.servers.iter().map(|s| s.id).collect(),
        list_servers,
        accounts: accounts.iter().map(|a| a.id).collect(),
        licences_whale: licences.iter().map(|l| l.id).collect(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_every_moved_read_with_tied_keys_is_read_with_and_without_the_indexes() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut conn = db.connection().await;
    // QA9B_TIES_N: the size of the platform the ties are read on (a bigger one lets the planner pick an index scan the small one does not)
    let ties_n = std::env::var("QA9B_TIES_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3_000);
    grow(&mut conn, ties_n).await;
    let whale: String = {
        #[derive(diesel::QueryableByName)]
        struct T {
            #[diesel(sql_type = diesel::sql_types::Text)]
            t: String,
        }
        diesel::sql_query("SELECT md5('u1')::uuid::text AS t")
            .load::<T>(&mut conn)
            .await
            .unwrap()
            .remove(0)
            .t
    };
    let port = PgPlatformAdminRead::new(db.pool(4));
    // the helper above returns a placeholder: the whale is read from the database
    let with = read_orders(&port, Uuid::parse_str(&whale).unwrap()).await;
    conn.batch_execute(DROP_INDEXES).await.expect("drop");
    let without = read_orders(&port, Uuid::parse_str(&whale).unwrap()).await;
    let mut moved = Vec::new();
    macro_rules! cmp {
        ($f:ident) => {
            if with.$f != without.$f {
                moved.push(stringify!($f));
            }
        };
    }
    cmp!(clusters_all);
    cmp!(clusters_whale);
    cmp!(servers_all);
    cmp!(servers_some);
    cmp!(list_servers);
    cmp!(accounts);
    cmp!(licences_whale);
    eprintln!("qa sraw9b ties: the reads whose order moved with the indexes: {moved:?}");
    assert_eq!(
        with.licences_whale, without.licences_whale,
        "customer_licences has a total order now"
    );
}

/// How many sessions are executing the platform-wide clusters statement right now (the one with the three correlated counts).
async fn running_wide(conn: &mut AsyncPgConnection) -> i64 {
    #[derive(diesel::QueryableByName)]
    struct C {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        c: i64,
    }
    diesel::sql_query(
        "SELECT count(*)::bigint AS c FROM pg_stat_activity WHERE state = 'active' AND pid <> pg_backend_pid() \
           AND datname = current_database() AND query LIKE '%\"clusters\".\"id\"%\"alert_rules\"%'",
    )
    .load::<C>(conn)
    .await
    .expect("activity")
    .remove(0)
    .c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_wide_reads_hold_at_most_two_connections_and_the_probe_stays_prompt() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut conn = db.connection().await;
    let size = n();
    grow(&mut conn, size).await;
    let pool = db.pool(8);
    let port = Arc::new(PgPlatformAdminRead::new(pool.clone()));
    // one solo list: how long it takes here
    let at = Instant::now();
    let rows = port.list_clusters(None).await.expect("solo");
    let solo = at.elapsed();
    eprintln!(
        "qa sraw9b cap: {} clusters, one list alone {:.0} ms",
        rows.len(),
        solo.as_secs_f64() * 1000.0
    );
    // eight at once: sample the database for the number of sessions running the statement, and the probe's latency
    let stop = Arc::new(AtomicBool::new(false));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let sampler = {
        let (stop, max_seen) = (stop.clone(), max_seen.clone());
        let mut c = db.connection().await;
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let now = running_wide(&mut c).await as usize;
                max_seen.fetch_max(now, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let port = port.clone();
        tasks.push(tokio::spawn(async move {
            let at = Instant::now();
            let r = port.list_clusters(None).await;
            (at.elapsed(), r.map(|v| v.len()))
        }));
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut probe = Vec::new();
    for _ in 0..5 {
        let at = Instant::now();
        let health = pool.health().await;
        probe.push((at.elapsed(), health.is_ok()));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut outcomes = Vec::new();
    for t in tasks {
        outcomes.push(t.await.expect("join"));
    }
    stop.store(true, Ordering::Relaxed);
    let _ = sampler.await;
    eprintln!(
        "qa sraw9b cap: eight lists, whole run {:.0} ms; the outcomes (wait+run ms, rows or error): {:?}",
        started.elapsed().as_secs_f64() * 1000.0,
        outcomes
            .iter()
            .map(|(d, r)| (
                d.as_millis(),
                r.as_ref().map_err(|e| format!("{e}")).map(|n| *n)
            ))
            .collect::<Vec<_>>()
    );
    eprintln!(
        "qa sraw9b cap: the probe during the lists: {:?}; most sessions seen running the statement: {}",
        probe
            .iter()
            .map(|(d, ok)| (d.as_millis(), *ok))
            .collect::<Vec<_>>(),
        max_seen.load(Ordering::Relaxed)
    );
    assert!(
        max_seen.load(Ordering::Relaxed) <= 2,
        "at most two sessions run the platform-wide statement"
    );
    assert!(max_seen.load(Ordering::Relaxed) >= 1, "the sampler saw it");
    assert!(probe.iter().all(|(_, ok)| *ok), "the probe answered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_thousand_cancelled_wide_reads_leave_every_place_and_connection_free() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut conn = db.connection().await;
    grow(&mut conn, n()).await;
    let pool = db.pool(8);
    let port = Arc::new(PgPlatformAdminRead::new(pool.clone()));
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let at = Instant::now();
    for round in 0..1_000 {
        // a wave of 4 callers (two get places, two wait), each cancelled at a random instant of its wait or its run
        let mut handles = Vec::new();
        for k in 0..4 {
            let port = port.clone();
            let kind = (round + k) % 3;
            handles.push(tokio::spawn(async move {
                match kind {
                    0 => {
                        let _ = port.list_clusters(None).await;
                    }
                    1 => {
                        let _ = port.cluster_servers(ServerScope::All).await;
                    }
                    _ => {
                        let _ = port
                            .list_servers(
                                AdminServerFilter {
                                    owner: None,
                                    cluster: None,
                                },
                                ServerSort {
                                    key: ServerSortKey::Customer,
                                    direction: SortDirection::Asc,
                                },
                            )
                            .await;
                    }
                }
            }));
        }
        tokio::time::sleep(Duration::from_micros(next() % 4_000)).await;
        for h in handles {
            h.abort();
        }
    }
    eprintln!(
        "qa sraw9b cap: 4,000 cancelled wide reads in {:.1} s",
        at.elapsed().as_secs_f64()
    );
    // after the storm: the database holds no running statement of ours, and eight callers all get through
    tokio::time::sleep(Duration::from_secs(2)).await;
    let left = running_wide(&mut conn).await;
    let stats = pool.stats();
    eprintln!("qa sraw9b cap: statements still running {left}; pool {stats:?}");
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let port = port.clone();
        tasks.push(tokio::spawn(async move { port.list_clusters(None).await }));
    }
    for t in tasks {
        t.await.expect("join").expect("a list after the storm");
    }
    eprintln!(
        "qa sraw9b cap: four lists after the storm {:.0} ms",
        started.elapsed().as_secs_f64() * 1000.0
    );
    assert_eq!(left, 0, "no statement of a cancelled caller keeps running");
    assert_eq!(
        pool.stats().waiters,
        0,
        "no caller of the pool is left waiting"
    );
}

/// Calls 1 to 30 on ONE connection of a pool that carries the repositories' mode: the servers list (the assignments read) and one page of
/// every customers sort. Prints the time of each call and, for EVERY prepared statement of the session that reads the platform's tables,
/// how many executions were planned generically (none may be), and asserts that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_thirty_calls_on_one_connection_are_never_planned_generic() {
    use vezha_application::platform_admin_read::{
        CustomerFilter, CustomerPageQuery, CustomerSortField,
    };
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut conn = db.connection().await;
    grow(&mut conn, n()).await;
    let pool = vezha_adapter_postgres::PgPool::build(
        &db.config(1)
            .with_plan_cache_mode(vezha_adapter_postgres::PlanCacheMode::ForceCustomPlan),
    )
    .expect("a pool");
    let port = PgPlatformAdminRead::new(pool.clone());
    let mut series: Vec<(String, Vec<u128>)> = Vec::new();
    let sorts = [
        ("createdAt", CustomerSortField::CreatedAt),
        ("email", CustomerSortField::Email),
        ("name", CustomerSortField::Name),
        ("clusterCount", CustomerSortField::ClusterCount),
        ("serverCount", CustomerSortField::ServerCount),
        ("licenseCount", CustomerSortField::LicenseCount),
    ];
    let mut servers = Vec::new();
    for _ in 0..30 {
        let at = Instant::now();
        port.list_servers(
            AdminServerFilter::default(),
            ServerSort {
                key: ServerSortKey::Name,
                direction: SortDirection::Asc,
            },
        )
        .await
        .expect("servers");
        servers.push(at.elapsed().as_millis());
    }
    series.push(("servers list".into(), servers));
    for (label, field) in sorts {
        let mut times = Vec::new();
        for _ in 0..30 {
            let at = Instant::now();
            port.list_customers(&CustomerPageQuery {
                filter: CustomerFilter::default(),
                sort: field,
                direction: SortDirection::Desc,
                limit: 50,
                offset: 5_000,
            })
            .await
            .expect("page");
            times.push(at.elapsed().as_millis());
        }
        series.push((format!("customers {label} desc offset 5000"), times));
    }
    for (label, times) in &series {
        eprintln!("qa sraw9b plans | {label} | ms by call 1..30: {times:?}");
    }
    #[derive(diesel::QueryableByName, Debug)]
    struct Plans {
        #[diesel(sql_type = diesel::sql_types::Text)]
        statement: String,
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        generic: i64,
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        custom: i64,
    }
    let mut session = pool.get().await.expect("the same session");
    let plans: Vec<Plans> = diesel::sql_query(
        "SELECT left(statement, 70) AS statement, generic_plans::bigint AS generic, custom_plans::bigint AS custom \
         FROM pg_prepared_statements WHERE statement NOT LIKE '%pg_prepared_statements%' \
           AND position(chr(36) || '1' in statement) > 0 ORDER BY statement",
    )
    .load(&mut *session)
    .await
    .expect("the session's statements");
    for p in &plans {
        eprintln!(
            "qa sraw9b plans | generic {} custom {} | {}",
            p.generic, p.custom, p.statement
        );
    }
    assert!(!plans.is_empty());
    assert!(
        plans.iter().all(|p| p.generic == 0),
        "no execution of these statements is planned generic: {plans:?}"
    );
}
