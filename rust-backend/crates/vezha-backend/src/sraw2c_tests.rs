//! VEZHA-29 S-RAW-2c: every pool of the typed adapter runs with `plan_cache_mode = force_custom_plan` (F-1 of the S-RAW-9 QA: diesel-async
//! keeps the prepared statements of a connection and PostgreSQL plans a statement GENERICALLY from its sixth execution on it, which turned a
//! 75 ms read into a 10 s one; the in-tree routes prepared at every call and so planned every call with its values).
//!
//! * plain tier: the four classes' configurations carry the mode and dial it in the startup `options`; an operator's own `options` keep the
//!   pool from sending it and the start-up WARN names it (and holds none of the string); the in-tree pool is not told it lost it;
//! * database tier: a connection of EVERY class (directory, account, favourites, notification) reports `force_custom_plan` for itself
//!   (`SHOW plan_cache_mode` as the pool reads it back, [`vezha_adapter_postgres::PgPool::setting`]), and an operator's `options` that carry
//!   their own `force_custom_plan` get it too.

use std::time::Instant;

use vezha_adapter_postgres::{BoundCause, PgPool, PlanCacheMode, disabled_bounds};

use crate::auth_db_outage_tests::capture_warnings;
use crate::bootstrap::config::{
    ADAPTER_PLAN_CACHE_MODE, account_pool_config, account_pool_config_with, favorites_pool_config,
    favorites_pool_config_with, notification_pool_config, notification_pool_config_with,
    open_pg_adapters_warning_to, repositories_disabled_bounds, repository_pool_config,
    repository_pool_config_with, warn_in_tree_disabled_bounds, warn_repositories_disabled_bounds,
};
use crate::pg_bounds_warning::{BoundsGate, KEYS, WARNING_INTERVAL};

const SECRET: &str = "Sraw2c-S3cret-Pw";
const HOST: &str = "db.sraw2c.invalid";

fn gate() -> BoundsGate {
    BoundsGate::new(WARNING_INTERVAL, KEYS)
}

fn url_with(query: &str) -> String {
    format!("postgres://app:{SECRET}@{HOST}:5432/vezha?{query}")
}

/// What a plain URL (no `options` of its own) becomes for each class of the adapter's pools.
fn class_configs(url: &str) -> Vec<(&'static str, vezha_adapter_postgres::PgConfig)> {
    vec![
        ("directory", repository_pool_config(url, 10).unwrap()),
        ("account", account_pool_config(url, 10).unwrap()),
        ("favourites", favorites_pool_config(url, 10).unwrap()),
        ("notification", notification_pool_config(url, 10).unwrap()),
    ]
}

/// The mode of the production is the one that restores the per-call planning of the in-tree routes.
#[test]
fn the_production_mode_is_force_custom_plan() {
    assert_eq!(ADAPTER_PLAN_CACHE_MODE, PlanCacheMode::ForceCustomPlan);
}

/// Killed by the plant that drops `.with_plan_cache_mode(..)` from `pool_config_with` (every class loses it), by the one that changes the
/// constant (the value test above and this), and, for one class only, by the database test below.
#[test]
fn every_class_of_pool_carries_the_mode_and_dials_it_in_the_startup_options() {
    for (class, config) in class_configs(&url_with("sslmode=disable")) {
        assert_eq!(
            config.plan_cache_mode,
            Some(PlanCacheMode::ForceCustomPlan),
            "{class}"
        );
        // (the per-checkout health check: a connection handed out within the last 5 s is not verified by a round trip)
        assert_eq!(
            config.verify_idle_after,
            vezha_adapter_postgres::config::DEFAULT_VERIFY_IDLE_AFTER,
            "{class}"
        );
        let dialled = config.dial_url().expect(class);
        assert!(
            dialled.contains("%20-c%20plan_cache_mode%3Dforce_custom_plan"),
            "{class}: the startup options carry the mode, after the bounds and the dead-client detection: {dialled}"
        );
        // the mode is the LAST setting of the options: what PG2c-7 pinned (the bounds, the detection) is a prefix of the string
        let options = dialled.split("options=").nth(1).expect(class);
        let options = options.split('&').next().unwrap();
        assert!(
            options.ends_with("plan_cache_mode%3Dforce_custom_plan"),
            "{class}: {options}"
        );
    }
    // the seams of the tests build the same configuration with another statement bound
    let url = url_with("sslmode=disable");
    let bound = std::time::Duration::from_secs(1);
    for config in [
        repository_pool_config_with(&url, 10, bound).unwrap(),
        account_pool_config_with(&url, 10, bound).unwrap(),
        favorites_pool_config_with(&url, 10, bound).unwrap(),
        notification_pool_config_with(&url, 10, bound).unwrap(),
    ] {
        assert!(config.dial_url().unwrap().contains("force_custom_plan"));
    }
}

/// A source guard for the one place the classes are made: a pool configuration of the adapter built anywhere else in the composition root's
/// configuration file would bypass the mode, so the file has exactly two `PgConfig::new(` (the pools' and the WARN's reading of them) and
/// the mode is set at both.
#[test]
fn the_composition_roots_configuration_builds_adapter_pools_in_one_place_and_sets_the_mode_there() {
    let source = include_str!("bootstrap/config.rs");
    let production = source
        .split("\n#[cfg(test)]")
        .next()
        .expect("the source before its tests");
    let code: String = production
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        code.matches("vezha_adapter_postgres::PgConfig::new(")
            .count(),
        2,
        "`pool_config_with` and `repositories_disabled_bounds` are the only builders of an adapter pool's configuration"
    );
    assert_eq!(
        code.matches(".with_plan_cache_mode(ADAPTER_PLAN_CACHE_MODE)")
            .count(),
        2,
        "both set the mode"
    );
}

/// An operator's own `options` replace the pool's whole set: the pool starts and runs without the mode, and says so (the PG2c-8 line, with
/// the one more setting). Nothing of the string is in it.
#[test]
fn an_operators_options_without_the_mode_say_so_once_and_the_line_holds_nothing_of_the_string() {
    let (log, _guard) = capture_warnings();
    let gate = gate();
    let url = url_with("options=-c%20search_path%3Dsecret_schema");
    assert!(open_pg_adapters_warning_to(&url, 10, &gate).is_ok());
    let text = log.text();
    let lines: Vec<&str> = text.lines().filter(|l| l.contains("disables")).collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].contains(
            "plan_cache_mode (server options: the connection string sets its own `options`)"
        ),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].contains("force_custom_plan") && lines[0].contains("GENERICALLY"),
        "the line says what the lost setting costs: {}",
        lines[0]
    );
    for forbidden in [
        SECRET,
        HOST,
        "app:",
        "5432",
        "/vezha",
        "search_path",
        "secret_schema",
        "postgres://",
    ] {
        assert!(
            !text.contains(forbidden),
            "the log must not hold `{forbidden}`: {text}"
        );
    }
    // the rate limit of the PG2c-8 line: the same line is not written twice inside the interval
    assert!(open_pg_adapters_warning_to(&url, 10, &gate).is_ok());
    assert_eq!(
        log.text()
            .lines()
            .filter(|l| l.contains("disables"))
            .count(),
        1
    );
}

/// An operator who sets another mode in their own `options` is told too, with the cause "another value"; one who sets the pool's own value
/// hears nothing about it. Killed by the plant that drops the plan setting from the list the WARN reads (`repositories_disabled_bounds`).
#[test]
fn an_operators_auto_is_named_and_an_operators_force_custom_plan_is_not() {
    let named = |query: &str| -> Vec<BoundCause> {
        repositories_disabled_bounds(&url_with(query))
            .into_iter()
            .filter(|b| b.name == "plan_cache_mode")
            .map(|b| b.cause)
            .collect()
    };
    assert_eq!(
        named("options=-c%20plan_cache_mode%3Dauto"),
        vec![BoundCause::NotThePoolsValue]
    );
    assert_eq!(
        named("options=-c%20plan_cache_mode%3Dforce_generic_plan"),
        vec![BoundCause::NotThePoolsValue]
    );
    assert!(named("options=-c%20plan_cache_mode%3Dforce_custom_plan").is_empty());
    assert!(named("sslmode=disable").is_empty());
    // the line for such a string is written, once, by the same call the start makes
    let (log, _guard) = capture_warnings();
    let gate = gate();
    assert!(warn_repositories_disabled_bounds(
        &url_with("options=-c%20plan_cache_mode%3Dauto"),
        &gate,
        Instant::now()
    ));
    let text = log.text();
    assert!(
        text.contains(
            "plan_cache_mode (server options: the connection string sets it to a value other than the pool's)"
        ),
        "{text}"
    );
    assert!(!text.contains("tcp_keepalives_idle") || text.contains("its own `options`"));
    // a string that carries the pool's own value says nothing about the mode, and (the dead-client detection and the bounds being gone
    // with the pool's `options`) only about those
    assert!(
        !repositories_disabled_bounds(&url_with(
            "options=-c%20plan_cache_mode%3Dforce_custom_plan"
        ))
        .iter()
        .any(|b| b.name == "plan_cache_mode")
    );
}

/// The in-tree pool (tokio-postgres) prepares at every call and sends no such setting: it is never told that it lost it.
#[test]
fn the_in_tree_pool_is_not_told_it_lost_a_setting_it_never_sends() {
    let (log, _guard) = capture_warnings();
    let gate = gate();
    assert!(warn_in_tree_disabled_bounds(
        &url_with("options=-c%20work_mem%3D1MB"),
        &gate,
        Instant::now()
    ));
    assert!(!log.text().contains("plan_cache_mode"), "{}", log.text());
    let bounds = disabled_bounds(
        &url_with("options=-c%20work_mem%3D1MB"),
        Some(&vezha_adapter_postgres::SocketGuard::production()),
        None,
        None,
    );
    assert!(bounds.iter().all(|b| b.name != "plan_cache_mode"));
}

/// DATABASE TIER. A connection of EVERY class of the adapter's pools runs with `plan_cache_mode = force_custom_plan`: the value the server
/// reports for that session, read through the pool's own connection. Killed by: the setting removed from one class (that class reports
/// `auto`), a typo in the setting's name (the server refuses the startup: no connection), the value `force_generic_plan` (reported as
/// such), and the removal from `pool_config_with` (all four report `auto`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_of_every_class_of_pool_runs_with_force_custom_plan() {
    let db = crate::pg_test_harness::TestDb::create()
        .await
        .expect("create the test database");
    for (class, config) in class_configs(db.url()) {
        let pool = PgPool::build(&config).expect(class);
        assert_eq!(
            pool.setting("plan_cache_mode").await.expect(class),
            "force_custom_plan",
            "{class}"
        );
        // the other server-side settings of the same `options` are in force too (the mode did not displace them)
        assert_eq!(
            pool.setting("statement_timeout").await.expect(class),
            "15s",
            "{class}"
        );
        assert_eq!(
            pool.setting("tcp_user_timeout").await.expect(class),
            "30000",
            "{class}"
        );
        // and a connection handed out again is not verified by a statement (counted on the pool's own counters, no clock)
        let before = pool.activity().counts();
        for _ in 0..4 {
            drop(pool.get().await.expect(class));
        }
        assert_eq!(
            pool.activity().counts().since(before).statements,
            0,
            "{class}: a hot connection is handed out without a verifying round trip"
        );
        pool.close();
    }
    // the repositories the way the start builds them: the three pools of `PgRepositories` and the notification pool
    let repositories = vezha_adapter_postgres::PgRepositories::lazy(
        &repository_pool_config(db.url(), 10).unwrap(),
        &favorites_pool_config(db.url(), 10).unwrap(),
        &account_pool_config(db.url(), 10).unwrap(),
    )
    .expect("the repositories");
    for (class, pool) in [
        ("directory", repositories.pool()),
        ("favourites", repositories.favorites_pool()),
        ("account", repositories.account_pool()),
    ] {
        assert_eq!(
            pool.setting("plan_cache_mode").await.expect(class),
            "force_custom_plan",
            "{class} of PgRepositories"
        );
    }
}

/// DATABASE TIER. An operator's `options` replace the pool's: a connection then runs with what THEY set (`auto` for a string without the
/// mode) and the start-up WARN is what tells them; with the mode in their own `options` it is in force. Both start (a start that worked
/// before must keep working).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_string_with_its_own_options_runs_with_what_the_operator_set() {
    let db = crate::pg_test_harness::TestDb::create()
        .await
        .expect("create the test database");
    let plain = format!("{}?options=-c%20work_mem%3D2MB", db.url());
    let own = format!(
        "{}?options=-c%20plan_cache_mode%3Dforce_custom_plan",
        db.url()
    );
    for (url, expected) in [(plain, "auto"), (own, "force_custom_plan")] {
        let pool = PgPool::build(&repository_pool_config(&url, 4).unwrap()).unwrap();
        assert_eq!(pool.setting("plan_cache_mode").await.unwrap(), expected);
        pool.close();
    }
}
