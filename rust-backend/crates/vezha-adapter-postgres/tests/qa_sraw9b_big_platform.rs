//! VEZHA-29 S-RAW-9b QA, database tier (`#[ignore]`d), a MEASUREMENT on an existing database (`QA9B_DB_URL`, the QA's own "production-shaped"
//! database: 150,000 accounts, 2,000,000 clusters / servers / licences / alert rules): what each read of the platform administrator costs
//! on a platform ONE HUNDRED times the lab's, on a pool with the repositories' bounds (15 s `statement_timeout`, plan mode
//! `force_custom_plan`), and what the caller gets when a platform-wide read does not fit in the bound. Nothing here asserts a clock.
mod common;

use common::NEEDS_DATABASE;
use std::time::{Duration, Instant};
use vezha_adapter_postgres::{PgConfig, PgPlatformAdminRead, PgPool, PlanCacheMode};
use vezha_application::platform_admin_read::{
    AdminServerFilter, CustomerFilter, CustomerPageQuery, CustomerSortField, PlatformAdminRead,
    ServerScope, ServerSort, ServerSortKey, SortDirection,
};

fn pool() -> PgPool {
    let url = std::env::var("QA9B_DB_URL").expect("QA9B_DB_URL names the QA's own database");
    let mut c = PgConfig::new(&url, 8).expect("a connection string");
    c.acquire_timeout = Duration::from_secs(3);
    let c = c
        .with_statement_timeout(Duration::from_secs(15))
        .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan);
    PgPool::build(&c).expect("a pool")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs QA9B_DB_URL (the QA's own big database) and VEZHA_TEST_DATABASE_URL"]
async fn qa_what_each_admin_read_costs_on_a_platform_of_two_million_clusters() {
    let _ = NEEDS_DATABASE;
    if std::env::var("QA9B_DB_URL").is_err() {
        eprintln!("qa sraw9b big: QA9B_DB_URL is not set: nothing measured");
        return;
    }
    let port = PgPlatformAdminRead::new(pool());
    let at = Instant::now();
    let total = port
        .count_customers(&CustomerFilter::default())
        .await
        .expect("count");
    eprintln!(
        "qa sraw9b big | count_customers {total} in {:.0} ms",
        at.elapsed().as_secs_f64() * 1000.0
    );
    for (label, field) in [
        ("createdAt", CustomerSortField::CreatedAt),
        ("email", CustomerSortField::Email),
        ("name", CustomerSortField::Name),
        ("clusterCount", CustomerSortField::ClusterCount),
        ("serverCount", CustomerSortField::ServerCount),
        ("licenseCount", CustomerSortField::LicenseCount),
    ] {
        for (at_label, offset) in [("first", 0), ("deep", 75_000)] {
            let at = Instant::now();
            let page = port
                .list_customers(&CustomerPageQuery {
                    filter: CustomerFilter::default(),
                    sort: field,
                    direction: SortDirection::Desc,
                    limit: 50,
                    offset,
                })
                .await;
            eprintln!(
                "qa sraw9b big | customers {label} desc {at_label} page: {} in {:.0} ms",
                page.map_or_else(|e| format!("ERR {e}"), |p| format!("{} rows", p.len())),
                at.elapsed().as_secs_f64() * 1000.0
            );
        }
    }
    let at = Instant::now();
    let accounts = port.list_accounts().await;
    eprintln!(
        "qa sraw9b big | list_accounts (all, uncapped): {} in {:.0} ms",
        accounts.map_or_else(|e| format!("ERR {e}"), |a| format!("{} rows", a.len())),
        at.elapsed().as_secs_f64() * 1000.0
    );
    let at = Instant::now();
    let clusters = port.list_clusters(None).await;
    eprintln!(
        "qa sraw9b big | list_clusters(None) (capped): {} after {:.0} ms",
        clusters.map_or_else(|e| format!("ERR {e}"), |c| format!("{} rows", c.len())),
        at.elapsed().as_secs_f64() * 1000.0
    );
    let at = Instant::now();
    let servers = port
        .list_servers(
            AdminServerFilter::default(),
            ServerSort {
                key: ServerSortKey::Name,
                direction: SortDirection::Asc,
            },
        )
        .await;
    eprintln!(
        "qa sraw9b big | list_servers (capped): {} after {:.0} ms",
        servers.map_or_else(
            |e| format!("ERR {e}"),
            |s| format!("{} rows", s.servers.len())
        ),
        at.elapsed().as_secs_f64() * 1000.0
    );
    let at = Instant::now();
    let all = port.cluster_servers(ServerScope::All).await;
    eprintln!(
        "qa sraw9b big | cluster_servers(All) (capped): {} after {:.0} ms",
        all.map_or_else(
            |e| format!("ERR {e}"),
            |s| format!("{} rows", s.servers.len())
        ),
        at.elapsed().as_secs_f64() * 1000.0
    );
}

/// `list_accounts` (the route `/api/platform-admin/users`: every account of the platform in one answer) is NOT one of the three capped reads:
/// eight of them at once hold all eight connections of the directory pool for as long as they run. The health probe on the same pool is
/// timed beside them (on the QA's 150,000 accounts one list is about a second; the pool's acquire bound is 3 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs QA9B_DB_URL (the QA's own big database) and VEZHA_TEST_DATABASE_URL"]
async fn qa_eight_uncapped_account_lists_against_the_health_probe() {
    let _ = NEEDS_DATABASE;
    if std::env::var("QA9B_DB_URL").is_err() {
        eprintln!("qa sraw9b big: QA9B_DB_URL is not set: nothing measured");
        return;
    }
    let pool = pool();
    let port = std::sync::Arc::new(PgPlatformAdminRead::new(pool.clone()));
    let mut lists = Vec::new();
    for _ in 0..8 {
        let port = port.clone();
        lists.push(tokio::spawn(async move {
            let at = Instant::now();
            let n = port.list_accounts().await.map(|a| a.len());
            (at.elapsed().as_millis(), n.map_err(|e| e.to_string()))
        }));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut probes = Vec::new();
    for _ in 0..6 {
        let at = Instant::now();
        let ok = pool.health().await.is_ok();
        probes.push((at.elapsed().as_millis(), ok));
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let mut outcomes = Vec::new();
    for l in lists {
        outcomes.push(l.await.expect("join"));
    }
    eprintln!("qa sraw9b big | eight list_accounts at once: {outcomes:?}");
    eprintln!("qa sraw9b big | the probe beside them (ms, ok): {probes:?}");
}
