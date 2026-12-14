//! VEZHA-29 S-RAW-9: the contract suite of the platform-admin read port (`vezha_application::testing::port_contract_platform_admin_read`),
//! the same text that runs against the in-memory double in the application crate, run against the REAL adapter (`PgPlatformAdminRead`)
//! on a database of its own (the baseline schema, `common::favorites_db`) and a second database that stands for the metrics one. A double
//! and an adapter that disagree on one line of it are a bug in one of them. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! Then the adapter's own facts that the port does not express:
//!
//! * a deployment WITHOUT the `licenses` table (an old one): the customers list counts no licence and sorts by it without an error, the
//!   licences of a customer are an empty list, and nothing else of the port notices;
//! * the metrics side: a process with no metrics pool counts 0, a process whose metrics database lacks `metric_samples` or is down gets an
//!   ERROR (the caller keeps its decision to show 0), never a count;
//! * a read never turns a failure into an answer: with the sessions of its pool killed under it every call answers the truth or an error;
//! * a failed statement is the port's error naming the SQLSTATE, with no bound value or row in it.
//!
//! (The text and the plans of the statements are `platform_admin_read_plans.rs`.)
mod common;

use std::sync::Arc;

use common::NEEDS_DATABASE;
use common::admin_read_db::RealAdminReadFixture;
use common::favorites_db::FavoritesDb;
use diesel_async::SimpleAsyncConnection;
use vezha_adapter_postgres::PgPlatformAdminRead;
use vezha_application::RepoError;
use vezha_application::platform_admin_read::{
    CustomerFilter, CustomerPageQuery, CustomerSortField, PlatformAdminRead, SortDirection,
};
use vezha_application::testing::{
    AdminAccountSpec, AdminClusterSpec, AdminLicenceSpec, AdminReadFixture, AdminServerSpec,
    port_contract_platform_admin_read,
};

async fn world(
    with_metrics: bool,
) -> (
    Arc<PgPlatformAdminRead>,
    RealAdminReadFixture,
    FavoritesDb,
    Option<FavoritesDb>,
) {
    // the database a START builds: the customers list reads the views and the indexes of the migrations after the baseline (S-RAW-9b)
    let db = FavoritesDb::create_migrated().await;
    let metrics = if with_metrics {
        Some(FavoritesDb::create().await)
    } else {
        None
    };
    let mut port = PgPlatformAdminRead::new(db.pool(8));
    if let Some(metrics) = &metrics {
        port = port.with_metrics_pool(metrics.pool(2));
    }
    let fixture = RealAdminReadFixture::connect(db.url(), metrics.as_ref().map(|m| m.url())).await;
    (Arc::new(port), fixture, db, metrics)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_platform_admin_read_contract() {
    let _ = NEEDS_DATABASE;
    let (port, fixture, _db, _metrics) = world(true).await;
    port_contract_platform_admin_read(port.as_ref(), &fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_adapter_of_a_process_without_a_metrics_database_passes_it_too() {
    let _ = NEEDS_DATABASE;
    let (port, fixture, _db, _metrics) = world(false).await;
    assert!(!fixture.has_metrics());
    port_contract_platform_admin_read(port.as_ref(), &fixture).await;
}

/// The old deployment that has no `licenses` table: the customers list answers with no licences (the statement had a branch for it and
/// the contract of the port keeps it), the sort by licences does not fail, the licences of a customer are an empty list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deployment_without_the_licences_table_lists_no_licences() {
    let _ = NEEDS_DATABASE;
    let (port, fx, db, _metrics) = world(false).await;
    let tag = fx.tag().await;
    let a = fx
        .account(&tag, &AdminAccountSpec::named("Alpha", 10))
        .await;
    let b = fx
        .account(&tag, &AdminAccountSpec::named("Bravo", 20))
        .await;
    let cluster = fx.cluster(b, &AdminClusterSpec::named("c", 1)).await;
    fx.server(cluster, &AdminServerSpec::named("s", 1)).await;
    fx.licence(a, &AdminLicenceSpec::in_force("Total", 1)).await;
    db.connection()
        .await
        .batch_execute("ALTER TABLE licenses RENAME TO licenses_gone")
        .await
        .expect("the table is gone");
    let filter = CustomerFilter {
        search: Some(tag.clone()),
        ..CustomerFilter::default()
    };
    assert_eq!(port.count_customers(&filter).await.expect("count"), 2);
    for sort in [
        CustomerSortField::LicenseCount,
        CustomerSortField::ClusterCount,
        CustomerSortField::Email,
    ] {
        for direction in [SortDirection::Asc, SortDirection::Desc] {
            let rows = port
                .list_customers(&CustomerPageQuery {
                    filter: filter.clone(),
                    sort,
                    direction,
                    limit: 10,
                    offset: 0,
                })
                .await
                .unwrap_or_else(|e| panic!("{sort:?} {direction:?}: {e}"));
            assert_eq!(rows.len(), 2);
            assert!(rows.iter().all(|r| r.license_count == 0), "{rows:?}");
            let bravo = rows.iter().find(|r| r.id == b).expect("bravo");
            assert_eq!((bravo.cluster_count, bravo.server_count), (1, 1));
        }
    }
    assert!(
        port.customer_licences(a)
            .await
            .expect("licences")
            .is_empty(),
        "a deployment without the table lists no licence"
    );
    // everything that does not touch the table still answers; what does (the clusters list counts the owner's active licences in its
    // statement, as it always did) is an error, never a list of zeros
    port.ping().await.expect("ping");
    assert!(!port.list_accounts().await.expect("accounts").is_empty());
    assert!(
        matches!(
            port.list_clusters(Some(b)).await,
            Err(RepoError::Internal(_))
        ),
        "the clusters list needs the table"
    );
}

#[derive(diesel::QueryableByName)]
struct DateText {
    #[diesel(sql_type = diesel::sql_types::Text)]
    day: String,
}

/// The licence labels and the days a licence has left follow the date of the DATABASE's own time zone (VEZHA-180), not the UTC date every
/// session of diesel-async is set to: a licence that is valid on that one day only is active today, an assignment that starts on the
/// day after is pending and the days left count from it. A zone is chosen whose calendar day is not UTC's right now (UTC+14 or UTC-12:
/// one of the two always differs).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_labels_follow_the_zone_of_the_database_not_utc() {
    use diesel_async::RunQueryDsl;
    let _ = NEEDS_DATABASE;
    let (port, fx, db, _metrics) = world(false).await;
    let mut probe = db.connection().await;
    let day_in =
        |zone: &'static str| format!("SELECT (now() AT TIME ZONE '{zone}')::date::text AS day");
    let utc = diesel::sql_query(day_in("UTC"))
        .get_result::<DateText>(&mut probe)
        .await
        .expect("the UTC date")
        .day;
    let mut chosen = None;
    for zone in ["Pacific/Kiritimati", "Etc/GMT+12"] {
        let there = diesel::sql_query(day_in(zone))
            .get_result::<DateText>(&mut probe)
            .await
            .expect("a zone's date")
            .day;
        if there != utc {
            chosen = Some((zone, there));
            break;
        }
    }
    let (zone, there) = chosen.expect("one of the two zones is on another day than UTC");
    // (+1 day when the zone is ahead of UTC, -1 when it is behind: the ISO dates compare as text)
    let offset: i64 = if there > utc { 1 } else { -1 };
    probe
        .batch_execute(&format!(
            "ALTER DATABASE {} SET timezone TO '{zone}'",
            db_name(&db)
        ))
        .await
        .expect("the zone of the database");
    let tag = fx.tag().await;
    let customer = fx.account(&tag, &AdminAccountSpec::named("Zoned", 1)).await;
    let cluster = fx.cluster(customer, &AdminClusterSpec::named("z", 1)).await;
    let server = fx.server(cluster, &AdminServerSpec::named("zs", 1)).await;
    // valid on the zone's today ONLY (the fixture counts its offsets from the UTC date of its own session)
    let mut spec = AdminLicenceSpec::in_force("Total", 1);
    spec.start = offset;
    spec.end = offset;
    let licence = fx.licence(customer, &spec).await;
    // an assignment that starts on the zone's TOMORROW (UTC's today when the zone is ahead; the day after tomorrow of UTC otherwise)
    fx.assign(server, licence, offset + 1, None, 1).await;
    let rows = port.customer_licences(customer).await.expect("licences");
    assert!(
        rows[0].is_active_today,
        "zone {zone}: valid today in the database's zone only (UTC says {utc}, the zone {there})"
    );
    let assignments = port.server_assignments(server).await.expect("assignments");
    assert!(
        assignments[0].is_pending_today,
        "zone {zone}: an assignment that starts on the zone's tomorrow is pending"
    );
    let listed = port
        .cluster_servers(
            vezha_application::platform_admin_read::ServerScope::Clusters(vec![cluster]),
        )
        .await
        .expect("servers");
    assert_eq!(
        listed.assignments.db_date,
        Some(vezha_application::testing::day_after(
            fx.today().await,
            offset
        ),),
        "the listed assignments carry the database's date in its zone"
    );
}

/// The metrics side fails as a failure: a metrics database without its table is an ERROR (the dashboard keeps its decision to show 0, in the
/// caller), a process without a metrics pool is a plain 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_metrics_side_reports_a_failure_and_a_missing_pool_is_zero() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    // a metrics database that has no `metric_samples`
    let empty = FavoritesDb::create().await;
    let port = PgPlatformAdminRead::new(db.pool(2)).with_metrics_pool(empty.pool(1));
    let failed = port.online_servers(120).await;
    assert!(
        matches!(failed, Err(RepoError::Internal(_))),
        "a missing table is an error, not a zero: {failed:?}"
    );
    // a metrics pool that cannot connect at all
    let dead = PgPlatformAdminRead::new(db.pool(2)).with_metrics_pool(
        vezha_adapter_postgres::PgPool::build(
            &vezha_adapter_postgres::PgConfig::new("postgres://nobody@127.0.0.1:1/none", 1)
                .expect("a configuration"),
        )
        .expect("a lazy pool"),
    );
    let failed = dead.online_servers(120).await;
    assert!(
        matches!(failed, Err(RepoError::Unavailable(_))),
        "an unreachable metrics database is `Unavailable`: {failed:?}"
    );
    // and none at all
    let none = PgPlatformAdminRead::new(db.pool(2));
    assert_eq!(
        none.online_servers(120).await.expect("no pool, no error"),
        0
    );
}

/// A failed statement is the port's error: the SQLSTATE and the driver's kind, no bound value and no row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_statement_is_an_error_that_names_no_value() {
    let _ = NEEDS_DATABASE;
    let (port, fx, db, _metrics) = world(false).await;
    let tag = fx.tag().await;
    let owner = fx
        .account(&tag, &AdminAccountSpec::named("Secretive", 1))
        .await;
    db.connection()
        .await
        .batch_execute("ALTER TABLE geo_blocks RENAME TO geo_gone")
        .await
        .expect("the table is gone");
    let failed = port.geo_blocks_of(owner).await.expect_err("no table");
    let text = failed.to_string();
    assert!(matches!(failed, RepoError::Internal(_)), "{failed:?}");
    assert!(
        !text.contains(&owner.to_string()) && !text.contains("secretive"),
        "no bound value in the error: {text}"
    );
}

/// A read that has the sessions of its pool killed under it answers the truth or an error; with one connection the retry after the kill is
/// a fresh one: the counts are right afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_read_never_answers_a_wrong_count_after_its_sessions_are_killed() {
    let _ = NEEDS_DATABASE;
    let (port, fx, db, _metrics) = world(false).await;
    let tag = fx.tag().await;
    let before = port.platform_totals().await.expect("totals");
    let owner = fx.account(&tag, &AdminAccountSpec::named("Kill", 1)).await;
    let cluster = fx.cluster(owner, &AdminClusterSpec::named("k", 1)).await;
    fx.server(cluster, &AdminServerSpec::named("k1", 1)).await;
    for round in 0..5 {
        let _ = db
            .connection()
            .await
            .batch_execute(&format!(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{}' AND pid <> pg_backend_pid()",
                db_name(&db)
            ))
            .await;
        match port.platform_totals().await {
            Ok(totals) => assert_eq!(
                (
                    totals.users - before.users,
                    totals.clusters - before.clusters,
                    totals.servers - before.servers
                ),
                (1, 1, 1),
                "round {round}: an answer is the true one"
            ),
            Err(e) => assert!(
                !matches!(e, RepoError::NotWired(_)),
                "round {round}: a failure is an error: {e}"
            ),
        }
    }
}

/// The name of the database of `db` (the URL ends with it).
fn db_name(db: &FavoritesDb) -> String {
    db.url()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .split('?')
        .next()
        .unwrap_or_default()
        .to_string()
}
