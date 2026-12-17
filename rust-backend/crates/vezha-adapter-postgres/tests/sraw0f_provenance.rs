//! VEZHA-29 S-RAW-0f (plain tier: reads the sources, no server): WHERE THE SQL TEXT OF A MIGRATION COMES FROM, and that no code of the adapter
//! hands a string to a connection.
//!
//! The migrator executes migration TEXT, and decision D1 of the raw-SQL removal program allows SQL in exactly one place: the migration files.
//! The adapter has no call of `batch_execute` of its own (the text is run by `diesel_migrations`' harness, inside that dependency), so the
//! "runner" is `diesel_migrations`, and what has to stay true is where ITS text comes from:
//!
//! * `embed_migrations!` is the only source: three invocations, in `migrator.rs`, naming the three directories under `migrations/`; a
//!   `FileBasedMigrations` (a directory read at run time) or a `MigrationSource` built by hand does not exist in production code;
//! * the generic `migrate_up_with` (which takes ANY `MigrationSource`: the tests run sets of their own through it) is called in production
//!   code once, by `migrate_up`, with `MigrationSet::embedded()`;
//! * the only `impl SimpleConnection` is the migrator's `Recorder`, whose `batch_execute` stores the text in a `Vec` and has no connection to
//!   run it on (the arch gate pins its tokens, `[[inert_connection_impl]]`); no other `batch_execute` is called or defined in the adapter.
//!
//! The arch gate and the compiler guard enforce the same thing structurally (a new call of `batch_execute` is a site of the sql-lint pin, a
//! new `impl SimpleConnection` is a finding); these are the readable statements of it, so a change that reaches around a gate meets a test
//! that says in words what was promised.
use std::path::{Path, PathBuf};

fn crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates directory")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The production part of every `crates/*/src/**.rs` that is not a test file: `(path relative to crates/, the code lines)`. A file whose
/// name has `test` in it, a `tests` directory and the `#[cfg(test)] mod tests` tail of a file are not production; comment lines are dropped.
fn production() -> Vec<(String, Vec<String>)> {
    let mut files = Vec::new();
    for krate in std::fs::read_dir(crates()).expect("crates") {
        let src = krate.expect("crate").path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    let mut out = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(crates())
            .expect("relative")
            .to_string_lossy()
            .replace('\\', "/");
        let in_tests_dir = rel.split('/').any(|part| part == "tests");
        let name = path
            .file_name()
            .expect("name")
            .to_string_lossy()
            .to_string();
        if in_tests_dir || name.contains("test") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .expect("read")
            .replace("\r\n", "\n");
        let production = match text.find("\n#[cfg(test)]\nmod tests") {
            Some(at) => &text[..at],
            None => &text,
        };
        let lines: Vec<String> = production
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .map(str::to_string)
            .collect();
        out.push((rel, lines));
    }
    assert!(out.len() > 100, "the scan found only {} files", out.len());
    out
}

fn occurrences(needle: &str) -> Vec<(String, String)> {
    production()
        .into_iter()
        .flat_map(|(file, lines)| {
            lines
                .into_iter()
                .filter(|l| l.contains(needle))
                .map(move |l| (file.clone(), l.trim().to_string()))
        })
        .collect()
}

#[test]
fn the_only_source_of_migration_text_is_embed_migrations_over_the_three_directories() {
    let embedded = occurrences("embed_migrations!(");
    let mut seen: Vec<String> = embedded
        .iter()
        .map(|(file, line)| {
            assert_eq!(
                file, "vezha-adapter-postgres/src/migrator.rs",
                "`embed_migrations!` outside the migrator: {line}"
            );
            line.split("embed_migrations!(")
                .nth(1)
                .expect("an argument")
                .trim_end_matches(");")
                .to_string()
        })
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        [
            "\"migrations/business\"",
            "\"migrations/metrics\"",
            "\"migrations/metrics_partitioned\""
        ],
        "the three embedded directories, no other"
    );
    // a directory read at run time, or a source built by hand, would be text that is not in the binary
    for name in [
        "FileBasedMigrations",
        "migrations_directory",
        "find_migrations_directory",
        "MigrationSource<Pg> for",
        "impl Migration<Pg> for",
    ] {
        let found: Vec<_> = occurrences(name)
            .into_iter()
            // the migrator's own `Checked` wraps an embedded migration and runs the same text through the same harness
            .filter(|(file, line)| {
                !(file == "vezha-adapter-postgres/src/migrator.rs"
                    && line == "impl Migration<Pg> for Checked<'_> {")
            })
            .collect();
        assert!(
            found.is_empty(),
            "`{name}` in production code: {found:?} (migration text must come from the embedded files only)"
        );
    }
}

#[test]
fn the_generic_migrate_up_with_is_called_in_production_once_by_migrate_up_with_the_embedded_set() {
    let calls: Vec<_> = occurrences("migrate_up_with(")
        .into_iter()
        .filter(|(_, line)| !line.contains("pub async fn migrate_up_with"))
        .collect();
    assert_eq!(
        calls,
        [(
            "vezha-adapter-postgres/src/migrator.rs".to_string(),
            "migrate_up_with(connection, set.embedded(), set.lock_name(), limits).await"
                .to_string()
        )],
        "production code reaches the generic runner only through `migrate_up` and `MigrationSet::embedded()`"
    );
    // the re-export is a name, not a call; the backend's start-up names the enum and the function, never the generic
    let backend = occurrences("migrate_up_with");
    assert!(
        backend
            .iter()
            .all(|(file, _)| file.starts_with("vezha-adapter-postgres/src/")),
        "the generic runner is named outside the adapter's production code: {backend:?}"
    );
}

#[test]
fn the_adapter_defines_one_simple_connection_that_runs_nothing_and_calls_batch_execute_nowhere() {
    let adapter = |hits: Vec<(String, String)>| -> Vec<(String, String)> {
        hits.into_iter()
            .filter(|(file, _)| file.starts_with("vezha-adapter-postgres/src/"))
            .collect()
    };
    let impls = adapter(occurrences("SimpleConnection"));
    assert_eq!(
        impls,
        [(
            "vezha-adapter-postgres/src/migrator.rs".to_string(),
            "impl diesel::connection::SimpleConnection for Recorder {".to_string()
        )],
        "the one impl of the trait that runs a SQL string, and no `use` of it"
    );
    assert!(adapter(occurrences("SimpleAsyncConnection")).is_empty());
    // `batch_execute`: the definition inside that impl, and not one call
    let batch = adapter(occurrences("batch_execute"));
    assert_eq!(
        batch,
        [(
            "vezha-adapter-postgres/src/migrator.rs".to_string(),
            "fn batch_execute(&mut self, query: &str) -> QueryResult<()> {".to_string()
        )],
        "a call of `batch_execute` in the adapter (the text of a statement run on a connection)"
    );
    // the recorder has no connection to run anything on: its one field is the list of the texts it was given
    let migrator =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/migrator.rs"))
            .expect("migrator.rs")
            .replace("\r\n", "\n");
    let recorder = &migrator[migrator.find("struct Recorder {").expect("Recorder")..];
    let recorder = &recorder[..recorder.find("}\n").expect("end of struct")];
    assert_eq!(
        recorder.lines().map(str::trim).collect::<Vec<_>>(),
        ["struct Recorder {", "scripts: Vec<String>,"],
        "the recorder holds a list of texts and nothing that could execute one"
    );
    let body_start = migrator
        .find("impl diesel::connection::SimpleConnection for Recorder {")
        .expect("impl");
    let body = &migrator[body_start..];
    let body = &body[..body.find("\n}\n").expect("end of impl")];
    assert_eq!(
        body.lines().map(str::trim).collect::<Vec<_>>(),
        [
            "impl diesel::connection::SimpleConnection for Recorder {",
            "fn batch_execute(&mut self, query: &str) -> QueryResult<()> {",
            "self.scripts.push(query.to_string());",
            "Ok(())",
            "}"
        ]
    );
}

/// The arch config pins the same impl (file, type, tokens) and the allowance of the harness crate, and names no other.
#[test]
fn the_arch_config_pins_that_one_impl_and_the_harness_crate_and_nothing_wider() {
    let config = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../ci/arch/architecture.toml"),
    );
    // the config is outside the crate: absent in a checkout that holds the crate only (a packaged copy), present in the repository
    let Ok(config) = config else { return };
    let table = |name: &str| config.lines().filter(|l| l.trim() == name).count();
    assert_eq!(table("[[inert_connection_impl]]"), 1);
    assert!(config.contains(
        "file = \"rust-backend/crates/vezha-adapter-postgres/src/migrator.rs\"\ntype = \"Recorder\""
    ));
    // no raw-SQL waiver rides along with it
    assert!(config.contains("no_sql_waivers = true"));
    assert_eq!(table("[[allow_sql]]"), 0);
}
