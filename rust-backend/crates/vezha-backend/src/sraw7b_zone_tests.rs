//! VEZHA-29 S-RAW-7b (QF-3 and QF-6 of the S-RAW-7 QA): EVERY pool class the composition root builds judges a calendar day by the DATABASE's
//! time zone. diesel-async sets every session it opens to UTC, so before this slice a typed `CURRENT_DATE` on the directory pool (the
//! licence gates of the HTTP routes, `effectiveLicenseLevel`, the MCP authorisation, the platform administrator's licence labels) was the UTC
//! day in a database whose zone is not UTC, a day away from the licence check the agent pool (S-RAW-7) and the in-tree connection made. The
//! reset is made in the ONE builder every class goes through (`pool_config_with`).
//!
//! The database test uses the two zones that cover every hour of the day between them: UTC+14 (`Pacific/Kiritimati`: its calendar day is
//! not UTC's from 10:00 UTC) and UTC-12 (`Etc/GMT+12`: not UTC's before 12:00 UTC). At any instant at least one of the two names a day that
//! is NOT the UTC day, so a pool that kept the driver's UTC session fails this test at whatever time it runs.

use uuid::Uuid;
use vezha_application::ClusterAccess;

use crate::bootstrap::config::{
    account_pool_config, agent_pool_config, audit_pool_config, favorites_pool_config,
    incident_reads_pool_config, metrics_read_pool_config, notification_pool_config,
    repository_pool_config,
};
use crate::pg_test_harness::TestDb;

/// Every class of the composition root, built from one connection string.
fn classes(url: &str) -> Vec<(&'static str, vezha_adapter_postgres::PgConfig)> {
    vec![
        ("directory", repository_pool_config(url, 10)),
        ("favourites", favorites_pool_config(url, 10)),
        ("account", account_pool_config(url, 10)),
        ("notification", notification_pool_config(url, 10)),
        ("audit", audit_pool_config(url, 10)),
        ("agent", agent_pool_config(url, 10)),
        ("incident reads", incident_reads_pool_config(url, 10)),
        ("metrics read", metrics_read_pool_config(url, 10)),
    ]
    .into_iter()
    .map(|(name, config)| (name, config.unwrap_or_else(|e| panic!("{name}: {e}"))))
    .collect()
}

#[test]
fn every_pool_class_asks_for_the_database_time_zone_also_for_a_string_with_its_own_options() {
    for url in [
        "postgres://u@h/d",
        // the fallback of `pool_config_with` (a string that sets `options` keeps them and loses the bounds): the reset is not an option
        "postgres://u@h/d?options=-c%20search_path%3Dpublic",
    ] {
        for (name, config) in classes(url) {
            assert!(
                config.database_time_zone,
                "the {name} pool judges a day by the driver's UTC ({url})"
            );
        }
    }
}

/// The reset is made in the one builder, not once per class: a class added later gets it, and none can forget it.
#[test]
fn the_reset_is_in_the_one_builder_every_class_goes_through() {
    let production = include_str!("bootstrap/config.rs").replace("\r\n", "\n");
    let production = &production[..crate::source_corpus::production_end(&production)];
    assert_eq!(
        production.matches(".with_database_time_zone()").count(),
        1,
        "one call, in `pool_config_with`"
    );
    let builder = &production[production
        .find("fn pool_config_with(")
        .expect("the builder")..];
    let builder = &builder[..builder.find("\n}\n").expect("the end of the builder")];
    assert!(builder.contains(".with_database_time_zone()"), "{builder}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_pool_class_reports_the_databases_zone_and_the_directory_pool_judges_the_licence_by_the_databases_day()
 {
    let mut differs_from_utc = 0;
    for zone in ["Pacific/Kiritimati", "Etc/GMT+12"] {
        let db = TestDb::create().await.expect("a database");
        let admin = crate::connect_postgres(db.url(), "sraw7b-zone-admin")
            .await
            .expect("admin");
        admin
            .batch_execute(&format!(
                "ALTER DATABASE \"{}\" SET timezone TO '{zone}'",
                db.name()
            ))
            .await
            .expect("a zone");
        let (owner, cluster, server, licence) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        admin
            .batch_execute(&format!(
                "INSERT INTO app_users (id, email, password, name) VALUES ('{owner}', 'z@z.test', 'x', 'z');
                 INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'z', 120);
                 INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 'z');
                 INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id)
                   VALUES ('{licence}', '{owner}', 'Total', CURRENT_DATE - 30, 12, CURRENT_DATE + 300, '{owner}');
                 INSERT INTO server_license_assignments (id, server_id, license_id, activates_at)
                   VALUES (gen_random_uuid(), '{server}', '{licence}', CURRENT_DATE - 1);"
            ))
            .await
            .expect("seed");
        // the database's own day (this harness session is NOT in the database's zone: the zone is named) and the UTC day
        let database_day: String = admin
            .query_one(
                &format!("SELECT (now() AT TIME ZONE '{zone}')::date::text"),
                &[],
            )
            .await
            .expect("the database's day")
            .get(0);
        let utc_day: String = admin
            .query_one("SELECT (now() AT TIME ZONE 'UTC')::date::text", &[])
            .await
            .expect("the UTC day")
            .get(0);
        if database_day != utc_day {
            differs_from_utc += 1;
        }
        // every class, as a pooled connection itself reports it
        for (name, config) in classes(db.url()) {
            let pool = vezha_adapter_postgres::PgPool::build(&config).expect("a pool");
            assert_eq!(
                pool.setting("TimeZone").await.expect("the zone"),
                zone,
                "the {name} pool's zone"
            );
            pool.close();
        }
        // the licence read of the HTTP routes: the directory pool's access port
        let pool = vezha_adapter_postgres::PgPool::build(
            &repository_pool_config(db.url(), 10).expect("config"),
        )
        .expect("a pool");
        let access = vezha_adapter_postgres::PgClusterAccess::new(pool.clone());
        let facts = access
            .server_licences(server)
            .await
            .expect("the licence read")
            .expect("the server holds a licence");
        assert_eq!(
            vezha_domain::datetime::day_to_string(facts.judged_on),
            database_day,
            "{zone}: the licence is judged by the database's day (the UTC day is {utc_day})"
        );
        pool.close();
        // control: a pool WITHOUT the reset sits in UTC (this test would not see a missing reset otherwise)
        let bare = vezha_adapter_postgres::PgPool::build(
            &vezha_adapter_postgres::PgConfig::new(db.url(), 1).expect("config"),
        )
        .expect("a bare pool");
        assert_eq!(bare.setting("TimeZone").await.expect("zone"), "UTC");
        bare.close();
        eprintln!(
            "SRAW7B zone {zone}: database day {database_day}, UTC day {utc_day}: every class reports the database's zone"
        );
    }
    assert!(
        differs_from_utc >= 1,
        "one of UTC+14 and UTC-12 is on another calendar day than UTC at every instant"
    );
}
