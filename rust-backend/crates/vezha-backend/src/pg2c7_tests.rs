//! VEZHA-35 PG2c-7: what the in-tree pool and the composition root say of the SERVER's half of the dead-client detection (F-4 of the PG2c-6
//! QA) and of the connect bound of a production build (F-9). The adapter's own strings are `vezha-adapter-postgres` `config::tests`; the
//! driver differential over tens of thousands of operator strings is `qa_pg2c6_tests`. Plain tier: no server, no sleeping, no clock.
//! One test needs the disposable server (`#[ignore]`d, database tier).

use std::time::Duration;

use vezha_adapter_postgres::config::DEFAULT_CONNECT_TIMEOUT;
use vezha_adapter_postgres::{ServerKeepalive, SocketGuard};

use crate::bootstrap::config::{
    account_pool_config, favorites_pool_config, notification_pool_config, repository_pool_config,
};
use crate::pg_pool::{PRODUCTION_CONNECT_TIMEOUT, apply_socket_guard, guarded_config};

const URL: &str = "postgres://u:p@db.example.invalid:5432/vezha?sslmode=disable";

/// The four settings as the server reads the driver's `options`, in the order the adapter sends them.
const SERVER_OPTIONS: &str = "-c tcp_keepalives_idle=10 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=3 -c tcp_user_timeout=30000";

/// F-9 of the PG2c-6 QA: the 10 s connect bound of a PRODUCTION build was visible only through the text of the source (a test process has
/// 300 s, `POSTGRES_CONNECT_TIMEOUT` of `pg_pool.rs`). The production value is now a constant that exists in a test process too: it is
/// 10 s, it is the adapter's own connect bound (one rung of the ladder of `pg2c6_tests`: a connect into a black hole ends here, a third of
/// the kernel's 30 s), and `a_production_build_keeps_the_ten_second_connect_bound` (the source pin) pins that the `cfg(not(test))`
/// constant IS this one.
#[test]
fn the_production_connect_bound_is_ten_seconds_and_is_the_adapters_bound() {
    assert_eq!(PRODUCTION_CONNECT_TIMEOUT, Duration::from_secs(10));
    assert_eq!(PRODUCTION_CONNECT_TIMEOUT, DEFAULT_CONNECT_TIMEOUT);
    assert!(
        PRODUCTION_CONNECT_TIMEOUT < SocketGuard::production().tcp_user_timeout,
        "a connect into a hole is cut by the pool, well before the kernel's user timeout"
    );
}

/// F-4: the in-tree pool's connections send the server's dead-client detection in the startup `options` (the adapter's pools send the same
/// four settings in the same parameter, `PgConfig::dial_string`); the operator's own `options` are the operator's whole server-side set.
#[test]
fn the_in_tree_pool_sends_the_servers_dead_client_detection_in_the_startup_options() {
    for url in [
        URL,
        "host=db.example.invalid port=5432 user=u dbname=d",
        "postgres://u:p?options=x@db.example.invalid/vezha",
    ] {
        let config = guarded_config(url).expect("a configuration");
        assert_eq!(config.get_options(), Some(SERVER_OPTIONS), "{url}");
    }
    // the operator's `options` (as the DRIVER reads the string, encoded key included) are left exactly as they are
    for url in [
        "postgres://u@h/d?options=-c%20work_mem%3D1MB",
        "postgres://u@h/d?%6Fptions=-c%20work_mem%3D1MB",
        "postgres://u:p?x@h/d?application_name=a%23b&options=-c%20work_mem%3D1MB",
        "host=h user=u options='-c work_mem=1MB'",
    ] {
        let config = guarded_config(url).expect("a configuration");
        assert_eq!(config.get_options(), Some("-c work_mem=1MB"), "{url}");
    }
    // a guard without the server's half, or with every setting off, sends no `options`
    for server in [
        None,
        Some(ServerKeepalive {
            idle: Duration::ZERO,
            interval: Duration::ZERO,
            count: 0,
            user_timeout: Duration::ZERO,
        }),
    ] {
        let guard = SocketGuard {
            server,
            ..SocketGuard::production()
        };
        let mut config: tokio_postgres::Config = URL.parse().expect("the URL");
        apply_socket_guard(&mut config, URL, &guard);
        assert_eq!(config.get_options(), None);
        assert_eq!(
            config.get_tcp_user_timeout().copied(),
            Some(Duration::from_secs(30)),
            "the client's half is unchanged"
        );
    }
}

/// F-4: every pool of the composition root dials with the server's detection next to its bounds, or, for a string that sets `options`
/// itself, with that string as it is (the fallback of `pool_config_with`); the production guard carries the server's half, so a pool that
/// has a guard cannot forget it; and the server's numbers are the client's (both ends give a swallowed connection up together, after
/// the same four probes at 30 s).
#[test]
fn every_pool_of_the_composition_root_sends_the_servers_dead_client_detection() {
    let guard = SocketGuard::production();
    let server = guard
        .server
        .expect("the production guard has the server's half");
    assert_eq!(server, ServerKeepalive::production());
    assert_eq!(server.idle, guard.keepalive_idle);
    assert_eq!(server.interval, guard.keepalive_interval);
    assert_eq!(server.count, guard.keepalive_retries);
    assert_eq!(server.user_timeout, guard.tcp_user_timeout);
    for (pool, config) in [
        ("directory", repository_pool_config(URL, 10)),
        ("account", account_pool_config(URL, 10)),
        ("favourites", favorites_pool_config(URL, 10)),
        ("notification", notification_pool_config(URL, 10)),
    ] {
        let config = config.expect("a config");
        assert_eq!(config.socket_guard, Some(guard), "{pool}");
        let dial = config.dial_url().expect("a dial string");
        let parsed: tokio_postgres::Config = dial.parse().expect("the driver parses it");
        let options = parsed.get_options().expect("options");
        assert!(
            options.contains("-c statement_timeout=15000"),
            "{pool}: {options}"
        );
        assert!(
            options.ends_with(&format!(
                "{SERVER_OPTIONS} -c plan_cache_mode=force_custom_plan"
            )),
            "{pool}: the dead-client detection comes after the bounds, in one parameter, and the plan cache mode (VEZHA-29 S-RAW-2c) last: {options}"
        );
    }
    // the operator's `options`: the fallback pool keeps the string as it is, with the client's half of the guard
    let own = "postgres://u:p@h/db?options=-c%20work_mem%3D1MB";
    for config in [
        repository_pool_config(own, 10).expect("config"),
        favorites_pool_config(own, 10).expect("config"),
    ] {
        let parsed: tokio_postgres::Config =
            config.dial_url().expect("dial").parse().expect("parse");
        assert_eq!(parsed.get_options(), Some("-c work_mem=1MB"));
        assert_eq!(
            parsed.get_tcp_user_timeout().copied(),
            Some(Duration::from_secs(30))
        );
    }
}

/// F-4 against a REAL server (database tier): a connection of the in-tree pool carries the four settings (the adapter's pool for a PLAIN
/// role is `vezha-adapter-postgres/tests/pg2c7_server_keepalive.rs`). The server prints the four settings as bare numbers (seconds,
/// seconds, a count, milliseconds).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pg2c7_a_connection_has_the_servers_dead_client_detection_set() {
    let db = crate::pg_test_harness::TestDb::create_empty()
        .await
        .expect("a test database");
    let client = crate::connect_postgres(db.url(), "pg2c7")
        .await
        .expect("a connection");
    let settings = |client: tokio_postgres::Client| async move {
        let mut seen = Vec::new();
        for name in [
            "tcp_keepalives_idle",
            "tcp_keepalives_interval",
            "tcp_keepalives_count",
            "tcp_user_timeout",
        ] {
            let row = client
                .query_one("SELECT current_setting($1)", &[&name])
                .await
                .expect("a setting");
            seen.push(row.get::<_, String>(0));
        }
        seen
    };
    assert_eq!(
        settings(client).await,
        ["10", "5", "3", "30000"],
        "the in-tree pool's connection"
    );
}
