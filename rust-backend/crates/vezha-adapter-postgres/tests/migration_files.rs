//! VEZHA-29 S-RAW-1: the migration directories as files (plain tests, no database). What keeps a baseline the schema constant it
//! was, a CONCURRENTLY migration out of a transaction, and the embedded sets the ones on disk.
//!
//! The expected hashes are of the constants `BUSINESS_SCHEMA_SQL`, `METRICS_SCHEMA_SQL` and `PARTITIONED_METRICS_SCHEMA_SQL` as they were in
//! the tree this slice started from (`bc4a20a7`), computed from `git show` of that tree with an extractor that shares no code with the one that
//! wrote the files: the baseline migrations are those constants BYTE FOR BYTE (a database template of the backend's test tier is named by a hash
//! of the business constant, and a start-up that re-applies an edited baseline is a different release).

use std::fs;
use std::path::{Path, PathBuf};

use vezha_adapter_postgres::MigrationSet;

fn migrations_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations")
}

/// FNV-1a, 64 bit: what the backend's test harness names its template database by.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn set_dirs(set: &str) -> Vec<(String, PathBuf)> {
    let mut dirs: Vec<(String, PathBuf)> = fs::read_dir(migrations_dir().join(set))
        .unwrap_or_else(|e| panic!("migrations/{set}: {e}"))
        .map(|e| e.expect("an entry"))
        .filter(|e| e.path().is_dir())
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    dirs.sort();
    dirs
}

#[test]
fn the_three_baselines_are_the_old_schema_constants_byte_for_byte() {
    for (path, len, fnv) in [
        (
            "business/00000000000001_baseline/up.sql",
            // S-RAW-1b (QF-4): the old constant of the MERGED tree (the einc chain's constant and batch 14's S9b-2 QA F-15 comment and
            // S9b-3 `retention_failures` block, a 3-way merge of the two constants): 62 582 B / `a8580fc29e1ea4ee` before the merge
            64_322usize,
            0x913d_1833_60c0_1d7e_u64,
        ),
        (
            "metrics/00000000000001_timescale_baseline/up.sql",
            6_652,
            0xe810_d041_1c84_e285,
        ),
        (
            "metrics_partitioned/00000000000001_partitioned_baseline/up.sql",
            1_114,
            0xd711_7abf_be96_e509,
        ),
    ] {
        let bytes = fs::read(migrations_dir().join(path)).expect("the baseline");
        assert!(
            !bytes.contains(&b'\r'),
            "{path}: LF only (.gitattributes keeps it so)"
        );
        assert_eq!(bytes.len(), len, "{path}: the length of the old constant");
        assert_eq!(
            fnv1a_64(&bytes),
            fnv,
            "{path}: the hash of the old constant"
        );
    }
}

#[test]
fn the_embedded_sets_are_exactly_the_directories_on_disk() {
    for (set, dir) in [
        (MigrationSet::Business, "business"),
        (MigrationSet::MetricsTimescale, "metrics"),
        (MigrationSet::MetricsPartitioned, "metrics_partitioned"),
    ] {
        let on_disk: Vec<String> = set_dirs(dir).into_iter().map(|(n, _)| n).collect();
        assert_eq!(
            set.names(),
            on_disk,
            "migrations/{dir}: the build embeds another set than the directory holds (a new migration directory is not tracked by cargo: touch src/migrator.rs)"
        );
    }
}

#[test]
fn versions_are_fourteen_digits_unique_and_the_business_set_is_numbered_without_gaps() {
    for dir in ["business", "metrics", "metrics_partitioned"] {
        let mut versions = Vec::new();
        for (name, path) in set_dirs(dir) {
            let (version, rest) = name.split_once('_').expect("<version>_<name>");
            assert!(
                version.len() == 14 && version.chars().all(|c| c.is_ascii_digit()),
                "{dir}/{name}: a 14-digit version (the string order is the apply order)"
            );
            assert!(
                !rest.is_empty()
                    && rest
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{dir}/{name}: a snake_case name"
            );
            assert!(path.join("up.sql").is_file(), "{dir}/{name}: up.sql");
            versions.push(version.to_string());
        }
        let mut sorted = versions.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(versions, sorted, "{dir}: versions are unique and in order");
    }
    let numbers: Vec<u64> = set_dirs("business")
        .iter()
        .map(|(n, _)| n.split('_').next().unwrap().parse().unwrap())
        .collect();
    assert_eq!(numbers, (1..=numbers.len() as u64).collect::<Vec<_>>());
}

/// The statements of a SQL file's code: comment lines gone, split at `;` (no migration of the facility holds a `;` inside a string or a
/// dollar-quoted body AND is a CONCURRENTLY one, which is all this is used for).
fn statements(sql: &str) -> Vec<String> {
    sql.lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join(" ")
        .split(';')
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .collect()
}

#[test]
fn exactly_the_concurrently_migrations_run_outside_a_transaction_and_hold_one_statement() {
    let mut concurrent = Vec::new();
    for dir in ["business", "metrics", "metrics_partitioned"] {
        for (name, path) in set_dirs(dir) {
            let up = fs::read_to_string(path.join("up.sql")).unwrap();
            let metadata = fs::read_to_string(path.join("metadata.toml")).unwrap_or_default();
            let flag_off = metadata.lines().any(|l| {
                l.split('#').next().unwrap().replace(' ', "") == "run_in_transaction=false"
            });
            let code = statements(&up);
            let uses_concurrently = code.iter().any(|s| s.contains("CONCURRENTLY"));
            assert_eq!(
                uses_concurrently, flag_off,
                "{dir}/{name}: a CONCURRENTLY migration must say `run_in_transaction = false` and no other may"
            );
            if uses_concurrently {
                assert_eq!(
                    code.len(),
                    1,
                    "{dir}/{name}: ONE statement: a string of several is one implicit transaction to the server"
                );
                assert!(
                    code[0].starts_with("CREATE INDEX CONCURRENTLY IF NOT EXISTS "),
                    "{}",
                    code[0]
                );
                concurrent.push(name);
            }
        }
    }
    assert_eq!(
        concurrent,
        [
            "00000000000004_notification_deliveries_s7d1_cluster_id_index",
            "00000000000005_notification_deliveries_s7d1_channel_cluster_index",
            "00000000000007_notification_policy_s9b2_cluster_wake_index",
        ]
    );
}

#[test]
fn every_migration_after_the_baseline_has_a_down_and_the_baselines_have_none() {
    for (name, path) in set_dirs("business") {
        let down = path.join("down.sql").is_file();
        if name.starts_with("00000000000001_") {
            assert!(
                !down,
                "the baseline is never reverted: it would drop the schema"
            );
        } else {
            assert!(down, "{name}: a down migration (rulebook 202.7)");
            let sql = fs::read_to_string(path.join("down.sql")).unwrap();
            assert!(
                !sql.lines()
                    .any(|l| matches!(l.trim(), "BEGIN;" | "COMMIT;")),
                "{name}: the facility wraps a down in a transaction itself (a BEGIN or COMMIT of its own would end it early)"
            );
        }
    }
    for dir in ["metrics", "metrics_partitioned"] {
        for (name, path) in set_dirs(dir) {
            assert!(
                !path.join("down.sql").is_file(),
                "{dir}/{name}: a baseline has no down"
            );
        }
    }
}

#[test]
fn the_downs_that_take_a_block_of_the_baseline_away_make_the_next_up_apply_the_baseline_again() {
    for name in [
        "00000000000002_notification_channels_s7b",
        "00000000000003_notification_channels_s7b2",
        "00000000000006_notification_policy_s9b",
        "00000000000008_incident_one_open",
    ] {
        let sql = fs::read_to_string(
            migrations_dir()
                .join("business")
                .join(name)
                .join("down.sql"),
        )
        .unwrap();
        assert!(
            sql.contains("DELETE FROM __diesel_schema_migrations WHERE version = '00000000000001'"),
            "{name}: forgets the baseline's record"
        );
    }
}

#[test]
fn sql_lives_only_in_the_migrations_directory_of_the_adapter() {
    // the eight scripts moved in: the old directory is gone, and nothing in the crate outside migrations/ is a .sql file
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    // (an EMPTY leftover directory of a working tree is not tracked by git and holds nothing: only files count)
    assert!(
        fs::read_dir(crate_dir.join("sql"))
            .ok()
            .is_none_or(|mut d| d.next().is_none()),
        "the old sql/ directory holds nothing any more"
    );
    fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path
                    .file_name()
                    .is_some_and(|n| n == "target" || n == "migrations")
                {
                    continue;
                }
                walk(&path, found);
            } else if path.extension().is_some_and(|e| e == "sql" || e == "psql") {
                found.push(path);
            }
        }
    }
    let mut found = Vec::new();
    walk(crate_dir, &mut found);
    assert!(found.is_empty(), "SQL files outside migrations/: {found:?}");
    // the one runbook that is a psql script rather than a migration statement is in its migration's directory
    assert!(
        migrations_dir()
            .join("business/00000000000008_incident_one_open/runbook-up-concurrently.sql")
            .is_file()
    );
}
