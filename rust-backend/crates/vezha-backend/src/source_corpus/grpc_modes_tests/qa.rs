//! VEZHA-37 G1a QA: holes the independent review found in the guards of the `grpc_modes` corpus, closed here.
//!
//! * the cut of the production view (`production_end`) is a line match on the raw text, the position guard reads the
//!   blanked text: a `#[cfg(test)]` + `mod` pair at the start of two lines INSIDE a raw string or a block comment cuts
//!   the production view short and the position guard never sees it (`qa_the_cut_of_every_file_is_a_real_test_module`);
//! * the builder follows a `mod x;` at the start of a line; what it does not understand it silently leaves out
//!   (`#[path]`, a declaration with a trailing comment, `pub(in ..)`), or takes for production (`cfg(all(test, ..))`)
//!   (`qa_every_declaration_of_the_tree_is_one_the_builder_follows`);
//! * the ban on reading a file of the tree by `include_str!` looked for the word `grpc_modes` in the path: a relative
//!   path from a child test file (`include_str!("../command_waiter_guard.rs")`, which the hardening of VEZHA-25 wrote)
//!   names neither the directory nor the root (`qa_no_read_of_a_file_of_the_tree_by_a_path_that_resolves_into_it`).

use super::*;

// ---------------------------------------------------------------------------------------------------------------
// the cut is a real test module
// ---------------------------------------------------------------------------------------------------------------

/// Whether the cut `production_end` makes in `text` is at a top-level test module of the file as the position guard
/// reads it (blanked text, depth tracked), or there is no cut. A cut anywhere else (a literal, a comment) hides the
/// production code below it from every scan, and the position guard cannot see it.
fn the_cut_is_a_real_test_module(text: &str) -> Result<(), String> {
    let cut = production_end(text);
    if cut >= text.len() {
        return Ok(());
    }
    let cut_line = text[..cut].matches('\n').count() + 1;
    let items = top_level_items(text);
    if items.iter().any(|item| {
        item.test_only
            && item.is_module
            && item.head.starts_with("mod ")
            && item.line == cut_line + 1
    }) {
        Ok(())
    } else {
        Err(format!(
            "the production view of the file ends at line {cut_line}, which is not a top-level `#[cfg(test)] mod` item: {} bytes of the file are hidden from every scan",
            text.len() - cut
        ))
    }
}

/// For the root and every production child: the cut of the production view is at a test module, never inside a
/// literal or a comment. (The position guard checks that nothing follows the first TEST MODULE; this checks that the
/// first cut IS one.)
#[test]
fn qa_the_cut_of_every_file_is_a_real_test_module() {
    let files = grpc_modes_files();
    let checked = with_text(&files);
    assert!(checked.len() >= 5, "the check saw {} files", checked.len());
    for file in checked {
        assert_eq!(
            the_cut_is_a_real_test_module(file.text),
            Ok(()),
            "{}",
            file.path
        );
    }
}

/// The check on planted text: the raw string, the block comment and the multi-line string that hide production
/// code (the cut fires inside them), against the real shapes (a declared test module, an inline one, none).
#[test]
fn qa_the_cut_check_sees_a_cut_inside_a_literal_or_a_comment() {
    for hidden in [
        "use x;\nconst S: &str = r#\"\n#[cfg(test)]\nmod fake;\n\"#;\nfn production() {}\n",
        "use x;\n/* a note:\n#[cfg(test)]\nmod fake;\n*/\nfn production() {}\n",
        "use x;\nconst S: &str = \"\n#[cfg(test)]\nmod fake;\n\";\nfn production() {}\n",
    ] {
        assert!(
            the_cut_is_a_real_test_module(hidden).is_err(),
            "not reported: {hidden:?}"
        );
    }
    for real in [
        "use x;\nfn production() {}\n#[cfg(test)]\nmod tests;\n",
        "use x;\nfn production() {}\n#[cfg(test)]\nmod tests {\n    fn t() { let _ = \"}\"; }\n}\n",
        "use x;\nfn production() {}\n",
        "#[cfg(test)]\nmod tests;\n",
    ] {
        assert_eq!(the_cut_is_a_real_test_module(real), Ok(()), "{real:?}");
    }
}

/// The position scanner on the shapes the dev's own plants leave out: nested braces and generics, attributes between
/// the `#[cfg(test)]` and the `mod`, a raw string with a brace, a byte string, a lifetime, a nested block comment.
#[test]
fn qa_the_position_guard_survives_nested_braces_literals_and_attributes() {
    for (name, planted) in [
        (
            "nested braces and generics in the test module",
            "use a;\n#[cfg(test)]\nmod t {\n    fn f<T: Fn() -> Vec<u8>>(x: T) { if true { for _ in 0..1 { let _ = x(); } } }\n}\nfn production() {}\n",
        ),
        (
            "a raw string with an unbalanced brace in the test module",
            "#[cfg(test)]\nmod t {\n    const S: &str = r#\"}}}\"#;\n}\nfn production() {}\n",
        ),
        (
            "a byte string and a char with a brace",
            "#[cfg(test)]\nmod t {\n    const B: &[u8] = b\"{{\";\n    const C: char = '{';\n}\nfn production() {}\n",
        ),
        (
            "a lifetime and a nested block comment in the test module",
            "#[cfg(test)]\nmod t {\n    /* { /* { */ */\n    fn f<'a>(x: &'a str) -> &'a str { x }\n}\nfn production() {}\n",
        ),
        (
            "an attribute between the cfg and the mod",
            "#[cfg(test)]\n#[allow(dead_code)]\nmod t;\nfn production() {}\n",
        ),
        (
            "a test module declared with a doc comment above and a blank line",
            "/// the tests\n#[cfg(test)]\n\nmod t;\nfn production() {}\n",
        ),
        (
            "the production item is a macro invocation",
            "#[cfg(test)]\nmod t;\nthread_local! {\n    static X: u8 = 1;\n}\n",
        ),
        (
            "the production item is a static with a multi-line initialiser",
            "#[cfg(test)]\nmod t;\nstatic X: [u8; 2] = [\n    1,\n    2,\n];\n",
        ),
    ] {
        assert_eq!(
            production_code_after_a_test_module(planted).len(),
            1,
            "{name}: not reported: {planted:?}"
        );
    }
    // and nothing is reported for the legal shapes the guard must not block
    for (name, clean) in [
        (
            "an inline module that is itself cfg(test) and nested test-only items",
            "fn f() {}\n#[cfg(test)]\nmod t {\n    mod inner {\n        fn g() {}\n    }\n}\n#[cfg(test)]\nimpl X {\n    fn h() {}\n}\n",
        ),
        (
            "a cfg(all(test, ..)) module is not the cut, so production after it is not hidden",
            "#[cfg(all(test, feature = \"x\"))]\nmod t;\nfn f() {}\n",
        ),
        (
            "a cfg(not(test)) declaration",
            "#[cfg(not(test))]\nmod t;\nfn f() {}\n",
        ),
        (
            "an indented test module inside a production module",
            "mod outer {\n    #[cfg(test)]\n    mod t;\n    fn f() {}\n}\nfn g() {}\n",
        ),
    ] {
        assert_eq!(
            production_code_after_a_test_module(clean),
            Vec::<String>::new(),
            "{name}: reported for legal text: {clean:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// the declarations the builder follows
// ---------------------------------------------------------------------------------------------------------------

/// The `mod x;` declarations of a blanked text, with any visibility (`pub`, `pub(crate)`, `pub(in a::b)`), at any
/// indentation and with a trailing comment already blanked: the names.
fn declared_names(blanked: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in blanked.lines() {
        let mut rest = line.trim();
        if let Some(after) = rest.strip_prefix("pub") {
            let after = after.trim_start();
            rest = match after.strip_prefix('(') {
                Some(inner) => inner
                    .split_once(')')
                    .map_or(after, |(_, tail)| tail.trim_start()),
                None => after,
            };
        }
        if let Some(name) = rest
            .strip_prefix("mod ")
            .and_then(|rest| rest.trim_end().strip_suffix(';'))
        {
            let name = name.trim();
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                names.push(name.to_string());
            }
        }
    }
    names
}

/// The attribute lines directly above each `mod x;` of a blanked text that mention `test` but are not exactly
/// `#[cfg(test)]` (`cfg(all(test, ..))`, `cfg(any(test, ..))`, `cfg(not(test))`, `cfg_attr(..)`): `name: attribute`.
fn odd_test_attributes(blanked: &str) -> Vec<String> {
    let lines: Vec<&str> = blanked.lines().collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let is_declaration = trimmed.ends_with(';')
            && (trimmed.starts_with("mod ")
                || trimmed.starts_with("pub mod ")
                || trimmed.starts_with("pub(crate) mod ")
                || trimmed.starts_with("pub(super) mod "));
        if !is_declaration {
            continue;
        }
        let mut above = at;
        while above > 0 {
            let previous = lines[above - 1].trim();
            if previous.starts_with("#[") {
                if previous.contains("test") && previous != "#[cfg(test)]" {
                    found.push(format!("{trimmed}: {previous}"));
                }
                above -= 1;
            } else if previous.is_empty() {
                above -= 1;
            } else {
                break;
            }
        }
    }
    found
}

/// Every `mod x;` of every file of the tree (test files too) is one the builder followed: the file it names is in the
/// list and is not an orphan; no file uses `#[path = ..]`; no declaration is behind a `cfg` that mentions `test` in any
/// form but the plain `#[cfg(test)]` (the builder reads only that one as "test", so `cfg(all(test, ..))` would be
/// taken for production). What the builder leaves out it leaves out silently: the compiler compiles the file, the
/// corpus does not hold it, and every scan is blind to it.
#[test]
fn qa_every_declaration_of_the_tree_is_one_the_builder_follows() {
    let files = grpc_modes_files();
    let listed: Vec<&str> = files
        .iter()
        .filter(|file| file.kind != FileKind::Orphan)
        .map(|file| file.path)
        .collect();
    let mut problems: Vec<String> = Vec::new();
    for file in &files {
        let text = as_in_the_corpus(file.path);
        let blanked = blank_comments_and_literals(&text);
        if blanked.contains("#[path") {
            problems.push(format!(
                "{}: a `#[path = ..]` attribute: the builder does not follow it",
                file.path
            ));
        }
        let directory = match file.path.strip_suffix("/mod.rs") {
            Some(parent) => parent.to_string(),
            None => file.path.trim_end_matches(".rs").to_string(),
        };
        for name in declared_names(&blanked) {
            let candidates = [
                format!("{directory}/{name}.rs"),
                format!("{directory}/{name}/mod.rs"),
            ];
            if !candidates.iter().any(|c| listed.contains(&c.as_str())) {
                problems.push(format!(
                    "{}: `mod {name};` names no file the corpus follows (looked for {candidates:?})",
                    file.path
                ));
            }
        }
        for odd in odd_test_attributes(&blanked) {
            problems.push(format!(
                "{}: {odd}: the builder reads only `#[cfg(test)]` as a test declaration",
                file.path
            ));
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The reader of the check above on planted text.
#[test]
fn qa_the_declaration_reader_sees_what_the_builder_does_not_follow() {
    let names = |text: &str| declared_names(&blank_comments_and_literals(text));
    assert_eq!(
        names(
            "mod a;\npub mod b;\npub(crate) mod c;\npub(in crate::x) mod d;\nmod e; // note\n    mod f;\n"
        ),
        ["a", "b", "c", "d", "e", "f"]
    );
    assert!(
        names("// mod a;\n/* mod b;\n*/\nconst S: &str = \"\nmod c;\n\";\nmod g {}\n").is_empty()
    );
    let odd = |text: &str| odd_test_attributes(&blank_comments_and_literals(text));
    assert_eq!(odd("#[cfg(all(test, feature = \"x\"))]\nmod a;\n").len(), 1);
    assert_eq!(
        odd("#[cfg(any(test, feature = \"x\"))]\n#[allow(dead_code)]\nmod a;\n").len(),
        1
    );
    assert_eq!(odd("#[cfg(not(test))]\npub mod a;\n").len(), 1);
    assert!(odd("#[cfg(test)]\nmod a;\n#[cfg(feature = \"x\")]\nmod b;\nmod c;\n").is_empty());
}

// ---------------------------------------------------------------------------------------------------------------
// the ban on reading a file of the tree by itself
// ---------------------------------------------------------------------------------------------------------------

/// The file-reading calls the ban looks at: the macros that read a file at compile time and the library calls.
const READING_CALLS: [&str; 6] = [
    "include_str!(",
    "include_bytes!(",
    "include!(",
    "read_to_string(",
    "fs::read(",
    "File::open(",
];

/// The text of the string literals in `argument`, joined (a path split over `concat!` pieces is one path).
fn joined_literals(argument: &str) -> String {
    let mut joined = String::new();
    let mut in_literal = false;
    let mut chars = argument.chars();
    while let Some(c) = chars.next() {
        match (in_literal, c) {
            (false, '"') => in_literal = true,
            (true, '"') => in_literal = false,
            (true, '\\') => {
                if let Some(escaped) = chars.next() {
                    joined.push(escaped);
                }
            }
            (true, other) => joined.push(other),
            _ => {}
        }
    }
    joined
}

/// `a/b/../c` -> `a/c` (and `./`); a path that climbs above its start keeps its leading `..`.
fn normalised(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// The 1-based lines of `text` (a file at `relative` below `src/`) with a reading call whose literal path, resolved
/// the two ways such a path is resolved (against the directory of the file for the `include*!` macros, against `src/`
/// or the crate root for a run-time read), is a file of the gRPC tree (`known`: the list of the corpus, below `src/`).
fn reads_of_a_tree_file(text: &str, relative: &str, known: &[&str]) -> Vec<usize> {
    let lines: Vec<&str> = text.lines().collect();
    let directory = relative.rsplit_once('/').map_or("", |(dir, _)| dir);
    let mut found = Vec::new();
    for (number, line) in lines.iter().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for call in READING_CALLS {
            let Some(at) = line.find(call) else { continue };
            let window = lines[number..(number + 4).min(lines.len())].join(" ");
            let start = window.find(call).unwrap_or(at) + call.len();
            let mut depth = 1;
            let mut argument = String::new();
            for c in window[start..].chars() {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    break;
                }
                argument.push(c);
            }
            let literal = joined_literals(&argument);
            if literal.is_empty() {
                continue;
            }
            let against_the_file = normalised(&format!("{directory}/{literal}"));
            let against_src = normalised(&literal);
            // a run-time read is relative to the crate root (the directory `cargo test` runs in): `src/grpc_modes/x.rs` has
            // no `/src/` inside it and was resolved against nothing (VEZHA-37 G1e QA, plant A3: `fs::read("src/grpc_modes/
            // agent_stream.rs")` passed the ban)
            let against_the_crate = normalised(literal.split_once("/src/").map_or_else(
                || literal.strip_prefix("src/").unwrap_or(literal.as_str()),
                |(_, after)| after,
            ));
            if [against_the_file, against_src, against_the_crate]
                .iter()
                .any(|resolved| known.contains(&resolved.as_str()))
            {
                found.push(number + 1);
                break;
            }
        }
    }
    found
}

/// No file under `src/` (the corpus's own files excepted) reads a file of the gRPC tree by a path that resolves into
/// it: not by the word `grpc_modes` (the dev's guard), but by the path itself, relative to the file that reads it
/// (`../command_waiter_guard.rs` from a test file of `grpc_modes/`), split over `concat!` pieces, or by `include_bytes!`
/// and the library calls. A path that names no tree file is left alone.
#[test]
fn qa_no_read_of_a_file_of_the_tree_by_a_path_that_resolves_into_it() {
    let files = grpc_modes_files();
    let known: Vec<&str> = files.iter().map(|file| file.path).collect();
    let mut sources: Vec<PathBuf> = Vec::new();
    rs_files(&src_dir(), &mut sources);
    assert!(
        sources.len() > 200,
        "the walk found {} files",
        sources.len()
    );
    let mut offenders: Vec<String> = Vec::new();
    for path in sources {
        let relative = path
            .strip_prefix(src_dir())
            .expect("below src")
            .to_string_lossy()
            .replace('\\', "/");
        if relative == "source_corpus.rs" || relative.starts_with("source_corpus/") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read a source file");
        for line in reads_of_a_tree_file(&text, &relative, &known) {
            offenders.push(format!("{relative}:{line}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "read the gRPC module tree through `crate::source_corpus`: {offenders:#?}"
    );
}

/// The reader of the ban on planted text: the relative path of a child's test file, the split path, the other macros;
/// and what it leaves alone.
#[test]
fn qa_the_path_reader_resolves_relative_split_and_other_reading_calls() {
    let known = [
        "grpc_modes.rs",
        "grpc_modes/command_waiter_guard.rs",
        "grpc_modes/identity_rotation.rs",
        "grpc_modes/command_waiter_tests/guard_qa_tests.rs",
    ];
    // (the file that reads, the code)
    for (relative, planted) in [
        (
            "grpc_modes/command_waiter_tests/guard_qa_tests.rs",
            "let g = include_str!(\"../command_waiter_guard.rs\");",
        ),
        (
            "grpc_modes/x_tests.rs",
            "let g = include_str!(\"identity_rotation.rs\");",
        ),
        (
            "grpc_modes/x_tests.rs",
            "let g = include_str!(\"../grpc_modes.rs\");",
        ),
        (
            "a_tests.rs",
            "let g = include_str!(concat!(\"grpc_\", \"modes.rs\"));",
        ),
        ("a_tests.rs", "let g = include_bytes!(\"grpc_modes.rs\");"),
        (
            "a_tests.rs",
            "let g = include_str!(\"grpc_modes/../grpc_modes.rs\");",
        ),
        (
            "a_tests.rs",
            "let g = std::fs::read_to_string(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/\", \"grpc_modes/\", \"identity_rotation.rs\"));",
        ),
        (
            "grpc_modes/x_tests.rs",
            "let g = include_str!(\n    \"identity_rotation.rs\"\n);",
        ),
        // VEZHA-37 G1e QA: a run-time read relative to the crate root, with no `/src/` inside the path
        (
            "a_tests.rs",
            "let g = std::fs::read(\"src/grpc_modes/identity_rotation.rs\");",
        ),
        (
            "grpc_modes/x_tests.rs",
            "let g = std::fs::read_to_string(\"src/grpc_modes/command_waiter_guard.rs\");",
        ),
        (
            "a_tests.rs",
            "let g = std::fs::File::open(\"src/grpc_modes.rs\");",
        ),
    ] {
        assert_eq!(
            reads_of_a_tree_file(planted, relative, &known),
            [1],
            "not found: {planted}"
        );
    }
    for (relative, clean) in [
        (
            "grpc_modes/x_tests.rs",
            "let g = include_str!(\"../pg_pool.rs\");",
        ),
        ("a_tests.rs", "let g = include_str!(\"alert_eval.rs\");"),
        (
            "grpc_modes/x_tests.rs",
            "let g = include_str!(\"identity_rotation_other.rs\");",
        ),
        ("a_tests.rs", "// include_str!(\"grpc_modes.rs\")"),
        ("a_tests.rs", "let g = crate::source_corpus::GRPC_MODES;"),
        // a crate-root-relative read of a file that is not of the tree
        ("a_tests.rs", "let g = std::fs::read(\"src/pg_pool.rs\");"),
        (
            "a_tests.rs",
            "let g = std::fs::read_to_string(&path).unwrap();",
        ),
    ] {
        assert_eq!(
            reads_of_a_tree_file(clean, relative, &known),
            Vec::<usize>::new(),
            "reported for: {clean}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// a scan that walks `src/` without the corpus
// ---------------------------------------------------------------------------------------------------------------

/// `disk_usage_tests::no_production_code_reads_the_retention_variable` lists the files DIRECTLY in `src/`
/// (`read_dir(&src)`, no recursion): code that a cut moves from `grpc_modes.rs` into `grpc_modes/<name>.rs` leaves
/// its view, as does everything in `bootstrap/`, `http/`, `integration/` and `mcp/` today. It is not an
/// `include_str!`, so the ban above does not see it. The same rule for the gRPC tree, read through the corpus: no
/// production file of the tree reads the legacy retention variable (the name is built from two parts, as in that test,
/// so that this file does not name it).
#[test]
fn qa_no_production_file_of_the_grpc_tree_reads_the_retention_variable() {
    let long = ["VEZHA_TIMESCALE", "RETENTION_DAYS"].join("_");
    let short = ["TIMESCALE", "RETENTION_DAYS"].join("_");
    let files = grpc_modes_production_files();
    assert!(files.len() >= 5, "the check saw {} files", files.len());
    for (path, production) in files {
        for (number, line) in production.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            assert!(
                !line.contains(&long) && !line.contains(&short),
                "{path}:{}: reads the retention variable: {line}",
                number + 1
            );
        }
    }
}
