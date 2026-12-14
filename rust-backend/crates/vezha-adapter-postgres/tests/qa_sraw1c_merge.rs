//! VEZHA-29 S-RAW-1c QA: pins for what the MERGE of S-RAW-1/1b (the migrator, the E-INC chain) with main's S-RAW-2 typed foundation left
//! open (plain tier: they read the adapter's own source, no server).
//!
//! * A SQL function is declared in ONE file. The merge compiled with the same function declared by both sides (as different Rust paths),
//!   which is why only the duplicate table was an error; the dev removed five by hand and nothing keeps them removed. This pins it, with
//!   the two pairs that exist today named (and one of them has a reason).
//! * The E-INC-8 QA pin that bans `postfix_operator!` allows the library's one, but it counted FILES, not declarations: a second operator
//!   in `functions.rs` passed. This counts declarations.
use std::collections::BTreeMap;
use std::path::Path;

fn src() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// `(sql name, rust name, file)` of every `define_sql_function!` declaration of the adapter's production source.
fn declared_functions() -> Vec<(String, String, String)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(src()).expect("src") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let file = path
            .file_name()
            .expect("name")
            .to_string_lossy()
            .to_string();
        let text = std::fs::read_to_string(&path).expect("read");
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut rest = code.as_str();
        while let Some(at) = rest.find("define_sql_function! {") {
            let body_start = at + "define_sql_function! {".len();
            let body_end = rest[body_start..]
                .find("\n}")
                .map_or(rest.len(), |e| body_start + e);
            let body = &rest[body_start..body_end];
            let rust_name = body
                .split("fn ")
                .nth(1)
                .and_then(|s| s.split(['(', '<']).next())
                .expect("a function")
                .trim()
                .to_string();
            let sql_name = body
                .split("#[sql_name = \"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .map_or_else(|| rust_name.clone(), str::to_string);
            found.push((sql_name, rust_name, file.clone()));
            rest = &rest[body_end..];
        }
    }
    found
}

/// The pairs of files that declare the same SQL function today, each with its reason: NONE since VEZHA-29 S-RAW-0f moved the last
/// declarations of `now` (channels, incident reads), `set_config` (tx, migrator), `pg_backend_pid` and four incident-read functions into
/// the typed library (`functions.rs`), one declaration per SQL name (the three `coalesce` forms are one file, the library's).
const KNOWN_DUPLICATES: [(&str, [&str; 2]); 0] = [];

#[test]
fn a_sql_function_is_declared_in_one_file_and_that_file_is_the_library() {
    // S-RAW-0f: every declaration of the adapter's production source is in `functions.rs` (the typed library, which both gates count as
    // zero); `migrator.rs`, `incident_reads.rs`, `channels.rs` and `tx.rs` hold none
    let outside: Vec<(String, String)> = declared_functions()
        .into_iter()
        .filter(|(_, _, file)| file != "functions.rs")
        .map(|(sql, _, file)| (sql, file))
        .collect();
    assert!(
        outside.is_empty(),
        "a SQL function is declared outside the typed library (functions.rs): {outside:?}"
    );
    let mut files_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (sql, _rust, file) in declared_functions() {
        let files = files_of.entry(sql).or_default();
        if !files.contains(&file) {
            files.push(file);
        }
    }
    assert!(
        files_of.len() > 25,
        "the scan found only {} functions",
        files_of.len()
    );
    let mut duplicates: Vec<(String, Vec<String>)> = files_of
        .into_iter()
        .filter(|(_, files)| files.len() > 1)
        .collect();
    for (_, files) in &mut duplicates {
        files.sort();
    }
    let mut known: Vec<(String, Vec<String>)> = KNOWN_DUPLICATES
        .iter()
        .map(|(name, files)| {
            (
                (*name).to_string(),
                files.iter().map(|f| (*f).to_string()).collect(),
            )
        })
        .collect();
    known.sort();
    assert_eq!(
        duplicates, known,
        "a SQL function is declared in more than one file (a new pair), or a known pair is gone (delete its entry)"
    );
}

#[test]
fn the_library_declares_exactly_one_postfix_operator_and_the_rest_of_the_adapter_none() {
    let mut per_file: BTreeMap<String, usize> = BTreeMap::new();
    for entry in std::fs::read_dir(src()).expect("src") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read");
        let count = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .map(|l| l.matches("postfix_operator!(").count())
            .sum::<usize>();
        if count > 0 {
            per_file.insert(
                path.file_name()
                    .expect("name")
                    .to_string_lossy()
                    .to_string(),
                count,
            );
        }
    }
    assert_eq!(
        per_file,
        BTreeMap::from([("functions.rs".to_string(), 1usize)]),
        "the adapter declares ONE postfix operator (the jsonb cast of the typed library), counted by declaration"
    );
}

// ---- S-RAW-1c QA: the order and the completeness of the run, read from the source (two plants of the QA survived the dev's tests: a
// session lock taken BEFORE the probe, and a reset that forgets `client_connection_check_interval`). The dev's pins look for the names
// `set_config` and `take_lock` before the probe; an advisory lock asked for by another name, or a reset of three of four settings, passed.

fn migrator_source() -> String {
    std::fs::read_to_string(src().join("migrator.rs")).expect("migrator.rs")
}

/// The code (comments stripped) between two markers of the source.
fn code_between(text: &str, start: &str, end: &str) -> String {
    let from = text.find(start).unwrap_or_else(|| panic!("`{start}`"));
    let to = from + text[from..].find(end).unwrap_or_else(|| panic!("`{end}`"));
    text[from..to]
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn nothing_asks_the_server_for_a_lock_a_setting_or_anything_before_the_probe_in_the_run() {
    let source = migrator_source();
    let run = code_between(&source, "async fn run<S>", "async fn establish(");
    let before = &run[..run.find("prove_direct(").expect("the probe")];
    for banned in [
        "advisory",
        "take_lock",
        "set_session_limits",
        "set_config",
        "diesel::select",
        "batch_execute",
        "execute(",
        "get_result",
        "load(",
    ] {
        assert!(
            !before.contains(banned),
            "`{banned}` runs on the connection before it is proven direct:\n{before}"
        );
    }
}

#[test]
fn the_reset_puts_all_four_settings_back_to_null_and_the_set_sets_all_four() {
    let source = migrator_source();
    let reset = code_between(
        &source,
        "async fn reset_session_limits(",
        "/// Releases the start-up lock",
    );
    for i in 0..4 {
        assert!(
            reset.contains(&format!("SESSION_SETTINGS[{i}]")),
            "the reset forgets SESSION_SETTINGS[{i}]:\n{reset}"
        );
    }
    assert!(
        !reset.contains("Some("),
        "a reset sets no value (a NULL `set_config` is a RESET):\n{reset}"
    );
    let set = code_between(
        &source,
        "async fn set_session_limits(",
        "/// Puts the four session settings",
    );
    assert!(set.contains("limits.settings()"), "{set}");
    assert!(set.contains("SESSION_SETTINGS[3]"), "{set}");
}
