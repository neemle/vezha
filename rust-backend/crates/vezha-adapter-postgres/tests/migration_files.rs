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
            // S-RAW-1b (QF-3): the one other reason for `run_in_transaction = false` is a down script that carries its OWN BEGIN .. COMMIT (the
            // facility must not wrap it in a second transaction); such a migration has nothing to do in its up.sql (a comment)
            let own_transaction_down = fs::read_to_string(path.join("down.sql"))
                .map(|down| {
                    let s = statements(&down);
                    s.first().is_some_and(|f| f == "BEGIN")
                        && s.last().is_some_and(|l| l == "COMMIT")
                })
                .unwrap_or(false);
            if own_transaction_down {
                assert!(
                    code.is_empty(),
                    "{dir}/{name}: a migration whose down is its own transaction has no statement in its up (it runs outside a transaction too)"
                );
            }
            assert_eq!(
                uses_concurrently || own_transaction_down,
                flag_off,
                "{dir}/{name}: a CONCURRENTLY migration (or one whose down is its own BEGIN .. COMMIT) must say `run_in_transaction = false` and no other may"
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
            "00000000000011_clusters_owner_id_index",
            "00000000000012_servers_cluster_id_index",
            "00000000000013_licenses_customer_id_index",
            "00000000000014_alert_rules_cluster_id_index",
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

fn flag_is_off(path: &Path) -> bool {
    fs::read_to_string(path.join("metadata.toml"))
        .unwrap_or_default()
        .lines()
        .any(|l| l.split('#').next().unwrap().replace(' ', "") == "run_in_transaction=false")
}

/// S-RAW-1b (QF-3): the headers of the downs say what is true. A down is ONE of: (a) its own transaction (`BEGIN .. COMMIT` in the file, so
/// `psql -f` and the facility alike run it whole or not at all; the facility does not wrap it, `run_in_transaction = false`), (b) ONE statement
/// (atomic by itself; the facility wraps it), or (c) a `DROP INDEX CONCURRENTLY`, which cannot be in a transaction: ONE statement, outside a
/// transaction, and the header says so and says never to use `-1`. A header never promises "one transaction" for a down that is not (a).
#[test]
fn every_down_is_transactional_or_says_why_not() {
    let mut kinds = Vec::new();
    for (name, path) in set_dirs("business") {
        let Ok(down) = fs::read_to_string(path.join("down.sql")) else {
            continue;
        };
        let code = statements(&down);
        let header: String = down
            .lines()
            .filter(|l| l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        let flag_off = flag_is_off(&path);
        let own = code.first().is_some_and(|s| s == "BEGIN")
            && code.last().is_some_and(|s| s == "COMMIT");
        let concurrent = code.iter().any(|s| s.contains("CONCURRENTLY"));
        let transaction_words = |s: &&String| s.as_str() == "BEGIN" || s.as_str() == "COMMIT";
        if own {
            assert_eq!(
                code.iter().filter(transaction_words).count(),
                2,
                "{name}: ONE BEGIN and ONE COMMIT, the first and the last statement"
            );
            assert!(
                flag_off,
                "{name}: a down with its own transaction must not be wrapped by the facility (`run_in_transaction = false`)"
            );
            assert!(
                header.contains("BEGIN .. COMMIT") && !header.contains("--single-transaction"),
                "{name}: the header says the transaction is the file's own"
            );
            kinds.push((name.clone(), "own"));
        } else if concurrent {
            assert_eq!(code.len(), 1, "{name}: ONE statement");
            assert!(
                code[0].starts_with("DROP INDEX CONCURRENTLY IF EXISTS "),
                "{name}: {}",
                code[0]
            );
            assert!(
                flag_off,
                "{name}: a CONCURRENTLY down runs outside a transaction"
            );
            assert!(
                header.contains("NOT IN A TRANSACTION")
                    && header.contains("NEVER")
                    && header.contains("`-1`"),
                "{name}: the header says why it is not a transaction and not to run it with -1"
            );
            kinds.push((name.clone(), "concurrently"));
        } else {
            assert_eq!(
                code.len(),
                1,
                "{name}: a down of several statements is its own BEGIN .. COMMIT (or the header could not say 'one transaction')"
            );
            assert!(
                !flag_off,
                "{name}: the facility wraps a single-statement down"
            );
            assert!(
                header.contains("atomic by itself"),
                "{name}: the header says a single statement is atomic by itself"
            );
            kinds.push((name.clone(), "single"));
        }
        if !own {
            assert!(
                !header.to_lowercase().contains("one transaction"),
                "{name}: the header promises a transaction the file is not"
            );
        }
        // a down never carries a stray BEGIN or COMMIT: either the pair above or none
        if !own {
            assert!(
                !code.iter().any(|s| transaction_words(&s)),
                "{name}: a stray BEGIN or COMMIT"
            );
        }
    }
    let own: Vec<&str> = kinds
        .iter()
        .filter(|(_, k)| *k == "own")
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(
        own,
        [
            "00000000000002_notification_channels_s7b",
            "00000000000003_notification_channels_s7b2",
            "00000000000006_notification_policy_s9b",
            "00000000000008_incident_one_open",
        ]
    );
    assert_eq!(
        kinds.len(),
        13,
        "every migration after the baseline: {kinds:?}"
    );
}

/// The convention `migrator::is_index_migration` tells the migrations its check may clean up after by: a directory name that ends in `_index`
/// is a ONE-statement `CREATE INDEX CONCURRENTLY IF NOT EXISTS` migration, outside a transaction, whose down is ONE `DROP INDEX CONCURRENTLY IF
/// EXISTS`; and every such migration has that name. A down that DROPS TABLES (02, 03, 06, 08) must never be taken for one: the check runs a
/// down as its clean-up.
#[test]
fn the_names_that_end_in_index_are_exactly_the_concurrently_migrations() {
    for dir in ["business", "metrics", "metrics_partitioned"] {
        for (name, path) in set_dirs(dir) {
            let up = statements(&fs::read_to_string(path.join("up.sql")).unwrap());
            let concurrent = up.iter().any(|s| s.contains("CONCURRENTLY"));
            assert_eq!(
                name.ends_with("_index"),
                concurrent,
                "{dir}/{name}: a name ending in `_index` is a CONCURRENTLY index migration and nothing else is"
            );
            if concurrent {
                let down = statements(&fs::read_to_string(path.join("down.sql")).unwrap());
                assert_eq!(down.len(), 1, "{name}");
                assert!(
                    down[0].starts_with("DROP INDEX CONCURRENTLY IF EXISTS "),
                    "{name}: its down is what the check runs to drop a half-built index: {}",
                    down[0]
                );
                assert!(flag_is_off(&path), "{name}");
            }
        }
    }
}

/// S-RAW-1c (QB-1, QB-8): the migrator reads the index a migration builds from its `up` script (`concurrent_index_names`), and what it
/// cleans up is an INVALID index of THAT name. For every migration of the three sets: the names it reads are exactly the index the `down`
/// drops, and a migration builds an index concurrently exactly when its directory ends in `_index` (the convention is a lint now, not the
/// trigger: the trigger is what the script does).
#[test]
fn the_index_the_migrator_reads_from_an_up_script_is_the_one_its_down_drops() {
    let mut seen = Vec::new();
    for dir in ["business", "metrics", "metrics_partitioned"] {
        for (name, path) in set_dirs(dir) {
            let up = fs::read_to_string(path.join("up.sql")).unwrap();
            let built = vezha_adapter_postgres::concurrent_index_names(&up);
            assert_eq!(
                !built.is_empty(),
                name.ends_with("_index"),
                "{dir}/{name}: it builds an index concurrently exactly when its name ends in `_index`"
            );
            if built.is_empty() {
                continue;
            }
            assert_eq!(built.len(), 1, "{name}: one index, one statement");
            let down = statements(&fs::read_to_string(path.join("down.sql")).unwrap());
            assert_eq!(down.len(), 1, "{name}");
            assert_eq!(
                down[0].trim_end_matches(';').trim(),
                format!("DROP INDEX CONCURRENTLY IF EXISTS {}", built[0]),
                "{name}: the down drops the index the up builds, by that name"
            );
            seen.push(built[0].clone());
        }
    }
    assert_eq!(
        seen,
        [
            "idx_notification_deliveries_cluster_id",
            "idx_notification_deliveries_channel_cluster",
            "idx_notification_policy_rows_cluster_wake",
            "idx_clusters_owner_id",
            "idx_servers_cluster_id",
            "idx_licenses_customer_id",
            "idx_alert_rules_cluster_id"
        ],
        "the production index migrations (04, 05, 07 by the names the owner-run scripts gave their indexes; 11 to 14 of S-RAW-9b)"
    );
}

/// Every file of every migration directory with its length and FNV-1a hash, as the lines of `migrations/released-hashes.txt`.
fn computed_hash_lines() -> Vec<String> {
    let mut lines = Vec::new();
    for dir in ["business", "metrics", "metrics_partitioned"] {
        for (name, path) in set_dirs(dir) {
            let mut files: Vec<PathBuf> = fs::read_dir(&path)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.is_file())
                .collect();
            files.sort();
            for file in files {
                let bytes = fs::read(&file).unwrap();
                lines.push(format!(
                    "{dir}/{name}/{} {} {:016x}",
                    file.file_name().unwrap().to_string_lossy(),
                    bytes.len(),
                    fnv1a_64(&bytes)
                ));
            }
        }
    }
    lines
}

/// S-RAW-1b (QF-7): diesel records no checksum, so an edit to a migration that a database has already applied changes a NEW database and not
/// a migrated one, silently. Every file of every migration is pinned by length and hash in `migrations/released-hashes.txt`; the baseline
/// guard (`scripts/ci/baseline-guard.sh`, kind `migration-hashes`) lets a pull request only ADD lines to that file, so changing a released
/// migration means changing a line, which the guard refuses. A NEW migration appends its lines in the commit that adds it.
#[test]
fn every_migration_file_is_pinned_by_a_hash_and_none_has_changed_since_it_was_listed() {
    let listed = fs::read_to_string(migrations_dir().join("released-hashes.txt"))
        .expect("migrations/released-hashes.txt");
    let listed: Vec<&str> = listed
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .collect();
    let computed = computed_hash_lines();
    let mut problems = Vec::new();
    for line in &listed {
        if !computed.iter().any(|c| c == line) {
            let path = line.split(' ').next().unwrap_or("");
            problems.push(format!(
                "CHANGED or REMOVED after it was listed: `{line}` (now: {})",
                computed
                    .iter()
                    .find(|c| c.starts_with(&format!("{path} ")))
                    .map_or("gone", String::as_str)
            ));
        }
    }
    for line in &computed {
        if !listed.contains(&line.as_str())
            && !problems
                .iter()
                .any(|p| p.contains(&format!("(now: {line})")))
        {
            problems.push(format!("NOT LISTED (append it): {line}"));
        }
    }
    assert!(
        problems.is_empty(),
        "migrations/released-hashes.txt: {}\nwhole expected list:\n{}",
        problems.join("\n"),
        computed.join("\n")
    );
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
