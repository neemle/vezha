//! VEZHA-29 S-RAW-1: the start-up path of EVERY `MODE` now runs the migrator of the Postgres adapter instead of a schema script. Plain tests (no
//! database): the wiring is pinned by the source, the bounds by values, the error words by the mapping. The behaviour against a real server
//! (the lock, the bounds, the failure paths, the rolling start) is the adapter's `tests/migrator.rs` and the start-up tests of this crate
//! (`startup_tests.rs`, `startup_qa_tests.rs`), which drive the same functions.

use std::time::Duration;

use vezha_adapter_postgres::MigrateError;

use crate::startup::{StartupLimits, migration_failure};

const CONFIG: &str = include_str!("bootstrap/config.rs");
const MODES: &str = include_str!("bootstrap/modes.rs");
const INGRESS: &str = include_str!("bootstrap/enrolment_ingress.rs");
const UTILITY: &str = include_str!("bootstrap/utility.rs");
const STARTUP: &str = include_str!("startup.rs");
const SCHEMA: &str = include_str!("bootstrap/schema.rs");

/// The code of a source: the `//` comment lines gone, and everything from the first `#[cfg(test)]` of a file that keeps its tests at the end.
fn code(source: &str) -> String {
    // (read as LF: the markers below are line breaks, and a CRLF checkout holds `\r\n`)
    let source = &source.replace("\r\n", "\n");
    let production = source
        .split("\n#[cfg(test)]\nmod tests")
        .next()
        .unwrap_or(source);
    production
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The body of `name`: from its signature to the next top-level item.
fn function(source: &str, name: &str) -> String {
    let source = &source.replace("\r\n", "\n");
    let at = source
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("fn {name}"));
    let rest = &source[at..];
    let end = rest[1..].find("\n}\n").map_or(rest.len(), |e| e + 4);
    rest[..end].to_owned()
}

#[test]
fn the_business_api_migrates_once_before_its_pool_opens_and_prepares_after() {
    let open = function(CONFIG, "open_business_pool");
    let migrate = open
        .find("startup::migrate_database(")
        .expect("the migrator is called");
    let pool = open.find("PgPool::new(").expect("the pool opens");
    let prepare = open
        .find("startup::prepare_business_database(")
        .expect("then the report and the legacy sync");
    assert!(
        migrate < pool && pool < prepare,
        "migrate, then the pool, then prepare"
    );
    assert_eq!(
        open.matches("migrate_database(").count(),
        1,
        "once per start"
    );
    assert!(open.contains("MigrationSet::Business"));
    // `prepare_business_database` no longer runs a schema script: the report and the sync only
    let prepare_fn = function(STARTUP, "prepare_business_database");
    assert!(
        !prepare_fn.contains("migrate") && !prepare_fn.contains("SCHEMA"),
        "{prepare_fn}"
    );
}

#[test]
fn the_auxiliary_modes_the_grpc_modes_and_the_commands_each_call_the_migrator_once() {
    let aux = function(MODES, "build_aux_mode_state");
    assert_eq!(
        aux.matches("startup::apply_business_schema_at_start(")
            .count(),
        1
    );
    assert_eq!(
        aux.matches("startup::apply_metrics_schema_at_start(")
            .count(),
        1
    );
    let ingress = function(INGRESS, "build_grpc_runtime_state");
    let at = ingress
        .find("startup::apply_business_schema_at_start(")
        .expect("the gRPC modes migrate");
    assert!(
        at < ingress.find("PgPool::new(").expect("their pool"),
        "before their pool opens"
    );
    assert_eq!(
        ingress.matches("apply_business_schema_at_start(").count(),
        1
    );
    let migrate = function(UTILITY, "run_migrate");
    assert_eq!(
        migrate
            .matches("startup::apply_business_schema_at_start(")
            .count(),
        1
    );
    assert_eq!(
        migrate
            .matches("startup::apply_metrics_schema_at_start(")
            .count(),
        1
    );
    assert_eq!(
        function(UTILITY, "run_seed")
            .matches("apply_business_schema_at_start(")
            .count(),
        1
    );
    assert!(
        function(UTILITY, "run_db_migrator_mode").contains("run_migrate("),
        "MODE=db-migrator is `migrate up`"
    );
}

#[test]
fn no_production_code_runs_a_schema_text_or_names_the_schema_constants() {
    for (file, source) in [
        ("startup.rs", STARTUP),
        ("bootstrap/config.rs", CONFIG),
        ("bootstrap/modes.rs", MODES),
        ("bootstrap/enrolment_ingress.rs", INGRESS),
        ("bootstrap/utility.rs", UTILITY),
    ] {
        let production = code(source);
        for gone in [
            "BUSINESS_SCHEMA_SQL",
            "METRICS_SCHEMA_SQL",
            "PARTITIONED_METRICS_SCHEMA_SQL",
        ] {
            // (utility.rs keeps `apply_migration` for the test harness only, behind `#[cfg(test)]`, and the test constants are cfg(test))
            let in_production = production
                .split("#[cfg(test)]")
                .next()
                .unwrap_or_default()
                .contains(gone);
            assert!(!in_production, "{file} names {gone} in production code");
        }
    }
    // the two constants that are left are test builds only, over the baseline migrations
    let schema = SCHEMA.replace("\r\n", "\n");
    assert!(schema.contains("#[cfg(test)]\npub(crate) const BUSINESS_SCHEMA_SQL"));
    assert!(schema.contains("#[cfg(test)]\npub(crate) const METRICS_SCHEMA_SQL"));
    assert!(
        UTILITY
            .replace("\r\n", "\n")
            .contains("#[cfg(test)]\npub(crate) async fn apply_migration("),
        "the script runner is test-only"
    );
}

#[test]
fn the_metrics_start_names_the_timescale_set_and_no_other_metrics_set() {
    let startup = code(STARTUP);
    assert_eq!(startup.matches("MigrationSet::MetricsTimescale").count(), 1);
    for (file, source) in [
        ("startup.rs", STARTUP),
        ("bootstrap/config.rs", CONFIG),
        ("bootstrap/modes.rs", MODES),
        ("bootstrap/enrolment_ingress.rs", INGRESS),
        ("bootstrap/utility.rs", UTILITY),
    ] {
        assert!(
            !code(source).contains("MetricsPartitioned"),
            "{file}: the partitioned baseline ships with the VEZHA-31 cut-over release, not before: nothing selects it today"
        );
    }
}

#[test]
fn the_backend_names_no_orm_type_for_the_migrations() {
    for (file, source) in [
        ("startup.rs", STARTUP),
        ("bootstrap/utility.rs", UTILITY),
        ("bootstrap/config.rs", CONFIG),
    ] {
        let production = code(source);
        for orm in [
            "diesel",
            "AsyncPgConnection",
            "embed_migrations",
            "MigrationHarness",
        ] {
            assert!(!production.contains(orm), "{file} names {orm}");
        }
    }
}

#[test]
fn the_production_bounds_reach_the_migrator_unchanged() {
    let limits = StartupLimits::production();
    let migration = limits.migration();
    assert_eq!(migration.connect, limits.connect);
    assert_eq!(migration.phase, limits.phase);
    // the values the schema transaction set with SET LOCAL: 120 s for a lock, 300 s per statement, 60 s idle in a transaction
    assert_eq!(migration.lock_timeout, Duration::from_secs(120));
    assert_eq!(migration.statement_timeout, Duration::from_secs(300));
    assert_eq!(
        migration.idle_in_transaction_timeout,
        Duration::from_secs(60)
    );
    // and the server answers before the client gives up on the whole run
    assert!(migration.lock_timeout + migration.statement_timeout < migration.phase);
    let settings = migration.settings();
    assert_eq!(settings[0], ("lock_timeout", "120000".to_string()));
    assert_eq!(settings[1], ("statement_timeout", "300000".to_string()));
}

#[test]
fn a_migration_error_keeps_the_words_the_start_up_always_used() {
    let text = |e: MigrateError| {
        format!(
            "{:#}",
            migration_failure("business", "the schema script", e)
        )
    };
    let lock = text(MigrateError::Lock(
        "canceling statement due to lock timeout".into(),
    ));
    assert!(
        lock.contains("start-up lock") && lock.contains("lock timeout"),
        "{lock}"
    );
    assert!(lock.contains("does not start without it"), "{lock}");
    let timeout = text(MigrateError::PhaseTimeout(Duration::from_secs(600)));
    assert!(
        timeout.contains(
            "the business database did not finish the schema script within 600s at start-up"
        ),
        "{timeout}"
    );
    let connect = text(MigrateError::ConnectTimeout(Duration::from_secs(10)));
    assert!(
        connect.contains("the business database is unreachable at start-up"),
        "{connect}"
    );
    assert!(
        connect.contains("timed out after 10s connecting to business database"),
        "{connect}"
    );
    let refused = text(MigrateError::Connect("connection refused".into()));
    assert!(
        refused.contains("unreachable at start-up") && refused.contains("connection refused"),
        "{refused}"
    );
    let failed = text(MigrateError::Migration {
        name: "00000000000004_x".into(),
        cause: "boom".into(),
    });
    assert!(
        failed.contains("failed to ensure business database schema"),
        "{failed}"
    );
    assert!(
        failed.contains("00000000000004_x") && failed.contains("boom"),
        "{failed}"
    );
    // the metrics database says it is the metrics one
    let metrics = format!(
        "{:#}",
        migration_failure(
            "metrics",
            "the schema script",
            MigrateError::Migration {
                name: "a".into(),
                cause: "b".into()
            }
        )
    );
    assert!(
        metrics.contains("failed to ensure metrics database schema"),
        "{metrics}"
    );
}

/// The template database of the backend's test tier is NAMED by the FNV-1a hash of the business schema text. The baseline migration IS the old
/// constant, so the hash of the BASELINE alone (`template_name_for`) is the name the tier had before the facility (a changed baseline would
/// rename, and rebuild, every template). Since S-RAW-9b the business template is what a start builds, the baseline AND the migrations after
/// it, so its name is the hash of the baseline and the names of the migrations: not the old name, and a new migration is a new name.
#[test]
fn the_template_database_hash_of_the_business_schema_is_the_one_before_the_facility() {
    let name = crate::pg_test_harness::template_name_for(crate::BUSINESS_SCHEMA_SQL);
    // S-RAW-1b (QF-4): the baseline of the merged tree (62 582 B / `a8580fc29e1ea4ee` before batch 14's S9b-3 block was merged in)
    assert!(name.ends_with("913d183360c01d7e"), "{name}");
    assert_ne!(
        crate::pg_test_harness::business_template_name(),
        name,
        "the business template holds the migrations after the baseline too: another name than the baseline's"
    );
    assert_eq!(crate::BUSINESS_SCHEMA_SQL.len(), 64_322);
    assert_eq!(crate::METRICS_SCHEMA_SQL.len(), 6_652);
}
