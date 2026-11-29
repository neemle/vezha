//! VEZHA-34 D5 QA: the entities stay DATA. `entities_tests` pins the fields, their order and visibility, the single derive and the
//! declared-once rule of the names; these add what a derive-only check cannot see:
//!
//! * `entities.rs` holds structs and nothing else (no `impl`, no function, no macro, no constant, no `serde`, only the two `use`
//!   lines of the field types): a hand-written `impl Debug for User` would print the password hash and passes a check that reads
//!   only the `#[derive(..)]` line;
//! * no module of the crate (the sub-directories too: the declared-once scan reads the top directory only) implements a trait
//!   for an entity, adds an inherent `impl`, or re-declares the name through `use .. as <Name>`.

use std::path::{Path, PathBuf};

const NAMES: [&str; 8] = [
    "User",
    "Cluster",
    "Server",
    "AlertRule",
    "Incident",
    "NotificationChannel",
    "GeoBlock",
    "GlobalGeoBlock",
];

/// The code lines of a source file: whole-line `//` comments dropped.
fn code_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .map(str::to_string)
        .collect()
}

#[test]
fn qa_entities_rs_holds_structs_and_nothing_else() {
    let text = include_str!("entities.rs");
    let mut in_struct = false;
    let mut structs = 0;
    for line in code_lines(text) {
        if in_struct {
            if line == "}" {
                in_struct = false;
            } else {
                // a field line: `pub name: Type,` or an attribute
                assert!(
                    line.starts_with("pub ") || line.starts_with("#["),
                    "a line inside a struct that is no field: {line}"
                );
                assert!(!line.contains("serde"), "an entity is no wire type: {line}");
            }
            continue;
        }
        if line.starts_with("pub struct ") && line.ends_with(" {") {
            in_struct = true;
            structs += 1;
        } else {
            // the only other lines: the derive and the two `use` lines of the field types
            assert!(
                line == "#[derive(Clone)]"
                    || line == "use crate::datetime::Timestamp;"
                    || line == "use uuid::Uuid;",
                "entities.rs holds something that is not a plain-data struct: {line}"
            );
        }
    }
    assert_eq!(structs, 8, "the eight entities");
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn mentions_as_a_word(line: &str, pat: &str) -> bool {
    let mut from = 0;
    while let Some(at) = line[from..].find(pat) {
        let start = from + at;
        let end = start + pat.len();
        let before = line[..start].chars().next_back();
        let after = line[end..].chars().next();
        let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        if !word(before) && !word(after) {
            return true;
        }
        from = end;
    }
    false
}

#[test]
fn qa_no_module_of_the_crate_adds_behaviour_or_a_second_name_to_an_entity() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(files.len() > 40, "the scan found the sources");
    let mut problems = Vec::new();
    for path in &files {
        let file = path.file_name().unwrap().to_string_lossy().into_owned();
        // the test modules hold oracles with the old names on purpose
        if file.ends_with("_tests.rs") || file == "entities.rs" {
            continue;
        }
        let text = std::fs::read_to_string(path).expect("readable");
        for line in code_lines(&text) {
            for name in NAMES {
                let impl_for = line.starts_with("impl")
                    && (mentions_as_a_word(&line, name) && line.contains(" for ")
                        || line.starts_with(&format!("impl {name} "))
                        || line.starts_with(&format!("impl {name}{{")));
                let renamed = (line.starts_with("use ") || line.starts_with("pub use "))
                    && line.contains(&format!(" as {name}"));
                if impl_for || renamed {
                    problems.push(format!("{file}: {line}"));
                }
            }
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn qa_the_scan_helpers_see_what_they_are_meant_to() {
    assert!(mentions_as_a_word("impl Debug for User {", "User"));
    assert!(!mentions_as_a_word("impl Debug for UserId {", "User"));
    assert!(!mentions_as_a_word("impl Debug for SuperUser {", "User"));
    assert_eq!(
        code_lines("// c\n\n  pub struct A {\n"),
        vec!["pub struct A {".to_string()]
    );
}
