//! VEZHA-37 G1a: guards of the `grpc_modes` source corpus (`build.rs` `module_tree_corpus`, `super::GRPC_MODES`).
//!
//! A scan of the ingress code reads one logical text made of `grpc_modes.rs` and its child modules, so that the cut of
//! a cluster out of the root file (VEZHA-37 G1) leaves it reading the moved code. What can still go wrong, and what
//! stops it here: a file of the tree that the corpus does not hold (the list is checked against the disk), a
//! test module declared above production code (the position guard: the cut at the first test module of a file
//! would hide the rest of THAT file), a scan that reads a file of the tree by an `include_str!` of its own (the
//! scan guard), and the two copies of the cut rule drifting apart (`build.rs` and `super::production_end`).

use super::{
    CorpusFile, FileKind, GRPC_MODES, GRPC_MODES_PRODUCTION, grpc_modes_file, grpc_modes_files,
    grpc_modes_production_files, production_end,
};
use crate::grpc_ingress_tests::blank_comments_and_literals;
use std::path::{Path, PathBuf};

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// A file as the corpus holds it: LF line endings and a newline at the end.
fn as_in_the_corpus(path: &str) -> String {
    let mut text = std::fs::read_to_string(src_dir().join(path))
        .unwrap_or_else(|err| panic!("read {path}: {err}"))
        .replace("\r\n", "\n");
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

fn with_text(files: &[CorpusFile]) -> Vec<&CorpusFile> {
    files
        .iter()
        .filter(|file| matches!(file.kind, FileKind::Root | FileKind::Production))
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// the list of files and the text
// ---------------------------------------------------------------------------------------------------------------

/// Every `.rs` file of the tree on disk is in the list, the list names nothing that is not on disk, the root
/// comes first and the rest is sorted, and no file is an orphan (a file below `grpc_modes/` that no `mod x;`
/// reaches is never compiled, so a scan of it proves nothing and the corpus does not hold it).
#[test]
fn the_corpus_lists_every_rs_file_of_the_grpc_modes_tree_and_none_is_an_orphan() {
    let src = src_dir();
    let mut on_disk: Vec<PathBuf> = Vec::new();
    rs_files(&src.join("grpc_modes"), &mut on_disk);
    let mut on_disk: Vec<String> = on_disk
        .iter()
        .map(|path| {
            path.strip_prefix(&src)
                .expect("below src")
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    on_disk.push("grpc_modes.rs".to_string());
    on_disk.sort();
    let files = grpc_modes_files();
    assert!(
        files.len() >= 30,
        "the list has {} files: the walk is broken, not the tree",
        files.len()
    );
    let mut listed: Vec<String> = files.iter().map(|file| file.path.to_string()).collect();
    listed.sort();
    assert_eq!(
        listed, on_disk,
        "the corpus list and the files below src/grpc_modes differ (build.rs `module_tree_corpus`)"
    );
    assert_eq!(files[0].path, "grpc_modes.rs", "the root comes first");
    assert_eq!(files[0].kind, FileKind::Root);
    assert_eq!(
        files
            .iter()
            .filter(|file| file.kind == FileKind::Root)
            .count(),
        1
    );
    let rest: Vec<&str> = files[1..].iter().map(|file| file.path).collect();
    let mut sorted = rest.clone();
    sorted.sort();
    assert_eq!(rest, sorted, "the other files are sorted by path");
    let orphans: Vec<&str> = files
        .iter()
        .filter(|file| file.kind == FileKind::Orphan)
        .map(|file| file.path)
        .collect();
    assert!(
        orphans.is_empty(),
        "files below grpc_modes/ that no `mod` declaration reaches (declare them, or delete them): {orphans:?}"
    );
}

/// The kind of each file is what the declaration of its module says, read here the other way round from
/// `build.rs` (the declaring line and the line above it, instead of a scan that carries a flag): a child behind a
/// `#[cfg(test)]` line is a test file, any other child is production, and a child of a test file is a test file.
/// A few files are also pinned by name, so that a classifier that calls everything production fails.
#[test]
fn the_kind_of_each_file_is_what_its_declaration_says() {
    let files = grpc_modes_files();
    for file in files.iter().filter(|file| file.kind != FileKind::Root) {
        let stem = file.path.trim_end_matches(".rs").trim_end_matches("/mod");
        let (parent_dir, name) = stem.rsplit_once('/').expect("a child has a directory");
        let candidates: Vec<String> = if parent_dir == "grpc_modes" {
            vec!["grpc_modes.rs".to_string()]
        } else {
            vec![format!("{parent_dir}.rs"), format!("{parent_dir}/mod.rs")]
        };
        let parent = files
            .iter()
            .find(|other| candidates.iter().any(|c| c == other.path))
            .unwrap_or_else(|| panic!("{}: no parent file among {candidates:?}", file.path));
        let parent_text = as_in_the_corpus(parent.path);
        let lines: Vec<&str> = parent_text.lines().collect();
        let declaration = lines
            .iter()
            .position(|line| {
                ["", "pub(crate) ", "pub(super) ", "pub "]
                    .iter()
                    .any(|vis| *line == format!("{vis}mod {name};"))
            })
            .unwrap_or_else(|| {
                panic!(
                    "{}: `mod {name};` is not declared in {}",
                    file.path, parent.path
                )
            });
        // the attributes and comments directly above the declaration
        let mut cfg_test = false;
        for above in lines[..declaration].iter().rev() {
            let above = above.trim();
            if above == "#[cfg(test)]" {
                cfg_test = true;
            } else if !(above.starts_with("#[") || above.starts_with("//") || above.is_empty()) {
                break;
            }
        }
        let expected = if cfg_test || parent.kind == FileKind::Test {
            FileKind::Test
        } else {
            FileKind::Production
        };
        assert_eq!(
            file.kind, expected,
            "{}: the corpus calls it {:?} and its declaration in {} says {expected:?}",
            file.path, file.kind, parent.path
        );
    }
    let kind_of = |path: &str| {
        files
            .iter()
            .find(|file| file.path == path)
            .unwrap_or_else(|| panic!("{path} is not in the list"))
            .kind
    };
    for production in [
        "grpc_modes/agent_frames.rs",
        "grpc_modes/identity_rotation.rs",
        "grpc_modes/policy_wire.rs",
    ] {
        assert_eq!(kind_of(production), FileKind::Production, "{production}");
    }
    for test in [
        "grpc_modes/policy_probes.rs",
        "grpc_modes/db_outage_tests.rs",
        "grpc_modes/agent_frames_tests.rs",
        "grpc_modes/agent_frames_tests/qa.rs",
    ] {
        assert_eq!(kind_of(test), FileKind::Test, "{test}");
    }
    // no production child carries a test name (the name proves nothing, but a mismatch is for a human to look at)
    for file in files
        .iter()
        .filter(|file| file.kind == FileKind::Production)
    {
        assert!(
            !file.path.contains("_tests") && !file.path.contains("probes"),
            "{} is a production child with the name of a test file: check its declaration",
            file.path
        );
    }
}

/// The text of the corpus is the root and the production children, byte for byte as on disk (LF endings, a final
/// newline), in the order of the list, the offsets of the list are contiguous, and a test file or an orphan has
/// no text. The scans that read a whole file read exactly what `include_str!` of that file gave.
#[test]
fn the_corpus_text_is_the_files_on_disk_end_to_end() {
    let files = grpc_modes_files();
    let mut expected = String::new();
    for file in with_text(&files) {
        let on_disk = as_in_the_corpus(file.path);
        assert_eq!(file.text, on_disk, "{} differs from the disk", file.path);
        expected.push_str(&on_disk);
    }
    assert_eq!(
        GRPC_MODES, expected,
        "the corpus is not the concatenation of its files"
    );
    for file in files
        .iter()
        .filter(|file| matches!(file.kind, FileKind::Test | FileKind::Orphan))
    {
        assert!(
            file.text.is_empty() && file.production.is_empty(),
            "{} is not a production file and has no text in the corpus",
            file.path
        );
    }
    assert!(
        GRPC_MODES.starts_with(&as_in_the_corpus("grpc_modes.rs")),
        "the root file opens the corpus"
    );
}

/// The production text is each file cut at its OWN first test module, computed here with `production_end` and
/// compared with what `build.rs` wrote: the two copies of the cut rule agree on every real file, and no file's
/// production part contains a test module line.
#[test]
fn the_production_text_cuts_every_file_at_its_own_first_test_module() {
    let files = grpc_modes_files();
    let mut expected = String::new();
    for file in with_text(&files) {
        let cut = &file.text[..production_end(file.text)];
        assert_eq!(
            file.production, cut,
            "{}: build.rs and production_end cut it differently",
            file.path
        );
        assert!(
            !file.production.contains("\n#[cfg(test)]\nmod ")
                && !file.production.starts_with("#[cfg(test)]\nmod "),
            "{}: a test module is left in its production part",
            file.path
        );
        expected.push_str(cut);
    }
    assert_eq!(
        GRPC_MODES_PRODUCTION, expected,
        "the production text is not the concatenation of the per-file cuts"
    );
    // the root loses only its trailing test modules (the declarations and, since VEZHA-37 G1b, the inline `proof_work` seam:
    // about 2.1 kB together), and the cut is where it should be
    // (VEZHA-37 G1k, step d8: the root's production text is its `mod` and `use` lines since the last two cuts, so the
    // anchors are the re-export of the runtime state that left with `enum TokenFate` (since VEZHA-37 F1a `pub(crate) use
    // runtime_state::GrpcRuntimeState;`, once a glob) and the last glob of the list, `use util::*;`;
    // the file's own tail holds the test modules and the test seam)
    let root = &files[0];
    assert!(
        root.production
            .contains("pub(crate) use runtime_state::GrpcRuntimeState;")
    );
    assert!(root.production.contains("\nuse util::*;\n"));
    assert!(
        root.text.len() - root.production.len() < 3000,
        "the root's test tail is {} bytes: production code was cut off with it",
        root.text.len() - root.production.len()
    );
}

/// `production_end`: the rule on text, with the cases that matter (a test module at the very start, an inline
/// module that is not `mod` directly under the attribute, no test module, CRLF is normalised before).
#[test]
fn production_end_cuts_at_the_first_line_that_is_cfg_test_then_mod() {
    let cut = |text: &str| text[..production_end(text)].to_string();
    assert_eq!(cut("fn a() {}\n"), "fn a() {}\n");
    assert_eq!(
        cut("fn a() {}\n#[cfg(test)]\nmod t;\nfn b() {}\n"),
        "fn a() {}\n"
    );
    assert_eq!(cut("#[cfg(test)]\nmod t;\nfn b() {}\n"), "");
    // `pub(crate) mod` and an item under the attribute are not the cut (the rule of `production_code_only`)
    assert_eq!(
        cut("fn a() {}\n#[cfg(test)]\npub(crate) mod m {}\nfn b() {}\n"),
        "fn a() {}\n#[cfg(test)]\npub(crate) mod m {}\nfn b() {}\n"
    );
    assert_eq!(
        cut("#[cfg(test)]\nuse x::y;\nfn b() {}\n#[cfg(test)]\nmod t;\n"),
        "#[cfg(test)]\nuse x::y;\nfn b() {}\n"
    );
}

/// The trap the D2 QA found, as a unit test of the corpus design: a test module declared EARLY in one file. A cut
/// of the concatenated text at the first test module reads the `use` lines of that file and nothing after (the
/// other file included); the per-file cut keeps the production code of both.
#[test]
fn a_test_module_declared_early_in_one_file_cannot_blind_the_scan_of_the_others() {
    let a = "use x;\n#[cfg(test)]\nmod early_tests;\nfn production_of_a() {}\n";
    let b = "fn production_of_b() {}\n";
    let concatenated = format!("{a}{b}");
    let blind = &concatenated[..production_end(&concatenated)];
    assert!(
        !blind.contains("production_of_a") && !blind.contains("production_of_b"),
        "the one cut of the whole text reads {blind:?}"
    );
    let per_file = format!("{}{}", &a[..production_end(a)], &b[..production_end(b)]);
    assert!(
        per_file.contains("production_of_b"),
        "the per-file cut keeps the other file: {per_file:?}"
    );
    // ... and the position guard is what makes the cut of file A itself trustworthy: it finds production code
    // that follows a test module
    let found = production_code_after_a_test_module(a);
    assert_eq!(
        found.len(),
        1,
        "the production fn after the early test module is reported: {found:?}"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// the position guard
// ---------------------------------------------------------------------------------------------------------------

/// One item at the top level of a file.
struct TopItem {
    line: usize,
    test_only: bool,
    is_module: bool,
    head: String,
}

/// The `{ ( [` minus the `} ) ]` of a blanked line.
fn depth_change(line: &str) -> i32 {
    line.chars()
        .map(|c| match c {
            '{' | '(' | '[' => 1,
            '}' | ')' | ']' => -1,
            _ => 0,
        })
        .sum()
}

/// The top-level items of `source` (comments and literals blanked, so a brace in a string does not count): each
/// with its first line, whether a `#[cfg(test)]` attribute is on it, and whether it is a `mod`.
fn top_level_items(source: &str) -> Vec<TopItem> {
    let blanked = blank_comments_and_literals(source);
    let mut items: Vec<TopItem> = Vec::new();
    let mut depth = 0;
    let mut pending_test = false;
    let mut current: Option<TopItem> = None;
    for (number, line) in blanked.lines().enumerate() {
        let mut text = line.trim();
        if depth == 0 && current.is_none() {
            // attributes (several, and on the same line as the item)
            while text.starts_with("#[") {
                let Some(end) = text.find(']') else { break };
                if &text[..=end] == "#[cfg(test)]" {
                    pending_test = true;
                }
                text = text[end + 1..].trim_start();
            }
            if text.is_empty() || text.starts_with("#[") {
                depth += depth_change(line);
                continue;
            }
            let without_vis = text
                .strip_prefix("pub")
                .map(|rest| {
                    let rest = rest.trim_start();
                    match rest.strip_prefix('(') {
                        Some(inner) => inner
                            .split_once(')')
                            .map_or(rest, |(_, after)| after)
                            .trim_start(),
                        None => rest,
                    }
                })
                .unwrap_or(text);
            current = Some(TopItem {
                line: number + 1,
                test_only: pending_test,
                is_module: without_vis.starts_with("mod "),
                head: text.to_string(),
            });
            pending_test = false;
        }
        depth += depth_change(line);
        let ends = line.trim_end().ends_with(';') || line.trim_end().ends_with('}');
        if depth == 0 && ends {
            items.extend(current.take());
        }
    }
    items.extend(current.take());
    items
}

/// The production items of `source` that come AFTER its first test module, the module the cut stops at (a
/// `#[cfg(test)]` directly above a `mod` item without a visibility, inline or declared): `line: head`. Everything
/// after it must itself be test-only, because the scans (and `production_end`) treat the file as production code
/// up to that module.
fn production_code_after_a_test_module(source: &str) -> Vec<String> {
    let items = top_level_items(source);
    let Some(first) = items
        .iter()
        .position(|item| item.test_only && item.is_module && item.head.starts_with("mod "))
    else {
        return Vec::new();
    };
    items[first + 1..]
        .iter()
        .filter(|item| !item.test_only)
        .map(|item| format!("line {}: {}", item.line, item.head))
        .collect()
}

/// The `#[cfg(test)]` modules WITH a visibility (`pub(crate) mod x`) that production code follows: the cut of
/// `production_end` does not stop at them (the cut is a `mod` line right under the attribute), so they hide
/// nothing today; the text of such a module stays in the production view. `head` of each.
fn qualified_test_modules_above_production_code(source: &str) -> Vec<String> {
    let items = top_level_items(source);
    let mut found = Vec::new();
    for (at, item) in items.iter().enumerate() {
        if item.test_only
            && item.is_module
            && !item.head.starts_with("mod ")
            && items[at + 1..].iter().any(|later| !later.test_only)
        {
            found.push(item.head.clone());
        }
    }
    found
}

/// No file of the tree declares a `#[cfg(test)]` module above production code: after the first test module of a
/// file every item is `#[cfg(test)]` too. A test module declared early (`mod policy_probes;` stood at line 44 of
/// `grpc_modes.rs`, above 8000 lines of production code, in the D2 slice) would hide the production code below it
/// from every scan that cuts the file there. Test files are not checked: all of their code is test code.
///
/// There is no exception. The one that stood here (`grpc_modes.rs` declared `#[cfg(test)] pub(crate) mod proof_work`
/// inline in the middle of its production code, about 150 lines of production code after it) was moved to the END
/// of the file in VEZHA-37 G1b. A `#[cfg(test)]` module WITH a visibility is not the cut (the cut stops at a `mod`
/// without one), so it would hide nothing, but its text would stay in the production view: it stands at the end
/// like every other test module, and the second check below fails on any that production code follows.
#[test]
fn no_file_of_the_grpc_modes_tree_declares_a_test_module_above_production_code() {
    let files = grpc_modes_files();
    let checked = with_text(&files);
    assert!(
        checked.len() >= 4,
        "the guard checked {} files",
        checked.len()
    );
    for file in checked {
        let items = top_level_items(file.text);
        // two is the least a real file has: the glob import of the root and one item (a method file of the AgentHub cut,
        // VEZHA-37 G1h, is `use super::*;` and its `impl AgentHub` blocks, `hub_publish.rs` exactly one); a scanner that
        // reads none or one item of a file is broken
        assert!(
            items.len() >= 2,
            "{}: the item scan found {} items, the scanner is broken",
            file.path,
            items.len()
        );
        let found = production_code_after_a_test_module(file.text);
        assert!(
            found.is_empty(),
            "{}: production code stands below a `#[cfg(test)] mod` (move the test module to the end of the file): {found:?}",
            file.path
        );
        let qualified = qualified_test_modules_above_production_code(file.text);
        assert_eq!(
            qualified,
            Vec::<String>::new(),
            "{}: a `#[cfg(test)]` module with a visibility stands above production code (move it to the end of the file)",
            file.path
        );
    }
    // the root really has its test modules (the guard is not passing for want of anything to see)
    let root_items = top_level_items(files[0].text);
    assert!(
        root_items
            .iter()
            .filter(|item| item.test_only && item.is_module)
            .count()
            >= 20,
        "the root file declares its test modules at the end"
    );
}

/// The scanner of the guard, on planted text: a test module above a function (reported), at the end (clean), an
/// inline test module with braces in strings and nested items (clean), several test items after the first (clean),
/// a `#[cfg(test)]` attribute on the line of the item, a multi-line `use` and attribute, `pub(crate) mod`.
#[test]
fn the_position_guard_sees_a_test_module_above_production_code_and_only_that() {
    // red: a declared test module above a function, above a struct, above an impl
    for planted in [
        "use a;\n#[cfg(test)]\nmod t;\nfn f() {}\n",
        "use a;\n#[cfg(test)]\nmod t;\n\npub(crate) struct S {\n    x: u8,\n}\n",
        "use a;\n#[cfg(test)]\nmod t {\n    fn x() {}\n}\nimpl S {\n    fn g() {}\n}\n",
        "#[cfg(test)] mod t;\nconst X: u8 = 1;\n",
        "#[cfg(test)]\nmod t {\n    fn inner() { let _ = \"}\"; }\n}\n#[derive(Debug)]\nenum E {\n    A,\n}\n",
        "#[cfg(test)]\nmod t;\n#[cfg_attr(\n    feature = \"x\",\n    derive(Debug)\n)]\nstruct S;\n",
        "#[cfg(test)]\nmod t;\nuse crate::x::{\n    a,\n    b,\n};\n",
    ] {
        assert_eq!(
            production_code_after_a_test_module(planted).len(),
            1,
            "not reported: {planted:?}"
        );
    }
    // green: the test modules at the end, with test-only items among them
    for clean in [
        "use a;\nfn f() {}\n#[cfg(test)]\nmod t;\n",
        "use a;\nfn f() {}\n#[cfg(test)]\nmod t {\n    fn x() { if true { let _ = '}'; } }\n}\n#[cfg(test)]\nmod u;\n",
        "fn f() {}\n// a comment about `fn g() {}` that is not code\n#[cfg(test)]\npub(crate) mod t {}\n#[cfg(test)]\nuse crate::x::{\n    a,\n    b,\n};\n#[cfg(test)]\nfn helper() {}\n#[cfg(test)]\nmod z;\n",
        "fn f() {}\n#[cfg(test)]\nmod t;\n/* fn gone() {} */\n",
        // no test module at all
        "fn f() {}\nfn g() {}\n",
        // a test-only ITEM (not a module) above production code is fine: only a module is the cut
        "#[cfg(test)]\nuse a::b;\nfn f() {}\n#[cfg(test)]\nmod t;\n",
    ] {
        assert_eq!(
            production_code_after_a_test_module(clean),
            Vec::<String>::new(),
            "reported for clean text: {clean:?}"
        );
    }
    // and the cfg(not(test)) / cfg(any(test, ..)) attribute is not a test module (production, as in the arch gate)
    assert_eq!(
        production_code_after_a_test_module(
            "#[cfg(any(test, feature = \"x\"))]\nmod t;\nfn f() {}\n"
        )
        .len(),
        0
    );
    // a test module with a visibility is not the cut, and is reported by its own check when production follows it
    let qualified = "use a;\n#[cfg(test)]\npub(crate) mod proof {\n    fn x() {}\n}\nfn g() {}\n";
    assert_eq!(production_code_after_a_test_module(qualified).len(), 0);
    assert_eq!(
        qualified_test_modules_above_production_code(qualified),
        vec!["pub(crate) mod proof {".to_string()]
    );
    assert!(
        qualified_test_modules_above_production_code(
            "fn g() {}\n#[cfg(test)]\npub(crate) mod proof {}\n#[cfg(test)]\nmod t;\n"
        )
        .is_empty()
    );
}

// ---------------------------------------------------------------------------------------------------------------
// what the scans read
// ---------------------------------------------------------------------------------------------------------------

/// The anchors the scans look for are in the corpus whichever file they sit in: root, and its production
/// children, in the whole text and in the production text (a few names per cluster that a cut moves; the policy
/// cluster stands in `grpc_modes/policy.rs` since VEZHA-37 G1b, the enrolment and identity cluster in
/// `grpc_modes/enrolment.rs` since G1c, the NATS and Redis dispatch cluster in `grpc_modes/nats_dispatch.rs`
/// since G1d, the utilities and database-error helpers in `grpc_modes/util.rs` and the agent stream helpers and loop
/// in `grpc_modes/agent_stream.rs` since G1e, the two gRPC services and their server runners in
/// `grpc_modes/services.rs` since G1f).
#[test]
fn the_corpus_holds_the_code_the_scans_look_for() {
    let files = grpc_modes_files();
    let in_file = |path: &str| {
        files
            .iter()
            .find(|file| file.path == path)
            .unwrap_or_else(|| panic!("{path}"))
    };
    for (path, anchor) in [
        ("grpc_modes/policy.rs", "async fn run_policy_loop("),
        ("grpc_modes/policy.rs", "async fn load_policy_facts("),
        ("grpc_modes/policy.rs", "async fn settle_hello_pin("),
        ("grpc_modes/policy.rs", "async fn compute_license_days("),
        (
            "grpc_modes/enrolment.rs",
            "async fn validate_enrolment_otp(",
        ),
        ("grpc_modes/enrolment.rs", "async fn verify_hello_identity("),
        ("grpc_modes/enrolment.rs", "async fn redeem_join_otp("),
        ("grpc_modes/enrolment.rs", "fn check_identity_proof("),
        (
            "grpc_modes/nats_dispatch.rs",
            "async fn publish_telemetry_to_redis(",
        ),
        (
            "grpc_modes/nats_dispatch.rs",
            "async fn run_nats_command_listener(",
        ),
        (
            "grpc_modes/nats_dispatch.rs",
            "async fn handle_nats_command(",
        ),
        (
            "grpc_modes/nats_dispatch.rs",
            "async fn dispatch_tunnel_command(",
        ),
        // the two gRPC services and their server runners stand in `grpc_modes/services.rs` since G1f (cut c)
        (
            "grpc_modes/services.rs",
            "pub async fn run_ingress_server<F>(",
        ),
        (
            "grpc_modes/services.rs",
            "pub async fn run_enrollment_server<F>(",
        ),
        ("grpc_modes/services.rs", "fn scrub_decode_status<B>("),
        ("grpc_modes/services.rs", "async fn do_join_with_otp("),
        ("grpc_modes/services.rs", "async fn do_reconnect_with_otp("),
        ("grpc_modes/services.rs", "async fn mint_cert("),
        ("grpc_modes/services.rs", "async fn agent_stream("),
        // the stream RPC's response type: unique in the file (the old root tail `Ok(wrap_stream(rx))` is the text of
        // two returns of `agent_stream`, so it is no anchor of its own any more)
        (
            "grpc_modes/services.rs",
            "type AgentStreamStream = AgentStreamResponse;",
        ),
        // the publish-bound methods of `AgentHub` (the group `publish` of the AgentHub cut) stand in
        // `grpc_modes/hub_publish.rs` since G1h (step d2)
        (
            "grpc_modes/hub_publish.rs",
            "async fn publish_to_nats_bounded(",
        ),
        (
            "grpc_modes/hub_publish.rs",
            "async fn publish_to_redis_bounded(",
        ),
        ("grpc_modes/hub_publish.rs", "fn set_nats_publish_bound("),
        ("grpc_modes/hub_publish.rs", "fn set_redis_publish_bound("),
        // the ingest group (the telemetry store, the reads, the ingest gates) stands in `grpc_modes/hub_ingest.rs` since
        // G1h (step d3)
        ("grpc_modes/hub_ingest.rs", "async fn store_telemetry("),
        ("grpc_modes/hub_ingest.rs", "async fn latest_telemetry("),
        ("grpc_modes/hub_ingest.rs", "fn bind_ingest_gate("),
        ("grpc_modes/hub_ingest.rs", "fn ingest_drop_reason("),
        ("grpc_modes/hub_ingest.rs", "fn panic_on_next_telemetry("),
        // the value types, constants and counters of the hub stand in `grpc_modes/hub_types.rs`, the eviction log and the
        // flap verdict in `grpc_modes/eviction.rs`, the tunnel handle and guard in `grpc_modes/tunnel_guard.rs` since G1h
        // (step d1)
        ("grpc_modes/hub_types.rs", "pub struct ViewerCounts"),
        ("grpc_modes/hub_types.rs", "enum HubErrorKind"),
        ("grpc_modes/hub_types.rs", "struct TunnelRelayCounters"),
        ("grpc_modes/hub_types.rs", "struct PublishGate"),
        ("grpc_modes/hub_types.rs", "struct ClosedBatchInFlight"),
        // the items that waited for the O1b merge stand in `hub_types.rs` and the new `cleanup.rs` since G1j (step d1-rest)
        ("grpc_modes/hub_types.rs", "struct Registration"),
        (
            "grpc_modes/hub_types.rs",
            "fn tunnel_out_requires_owner_from(",
        ),
        ("grpc_modes/hub_types.rs", "async fn publish_closed_batch("),
        ("grpc_modes/hub_types.rs", "fn log_session_id("),
        ("grpc_modes/cleanup.rs", "pub(crate) struct StreamCleanup"),
        ("grpc_modes/cleanup.rs", "struct CleanupParts"),
        ("grpc_modes/cleanup.rs", "impl Drop for StreamCleanup"),
        // the struct of the hub with its 31 fields, the test-only step enum and gate and the on-demand settings stand in
        // `grpc_modes/agent_hub.rs` since G1k (step d8)
        ("grpc_modes/agent_hub.rs", "pub struct AgentHub {"),
        ("grpc_modes/agent_hub.rs", "pub(crate) enum TunnelStep {"),
        ("grpc_modes/agent_hub.rs", "pub(crate) struct TunnelGate {"),
        ("grpc_modes/agent_hub.rs", "impl TunnelGate {"),
        ("grpc_modes/agent_hub.rs", "struct RemoteOnDemand {"),
        ("grpc_modes/eviction.rs", "struct EvictionLog"),
        ("grpc_modes/eviction.rs", "enum FlapVerdict"),
        ("grpc_modes/eviction.rs", "fn session_evicted_message("),
        ("grpc_modes/eviction.rs", "fn stop_message("),
        ("grpc_modes/tunnel_guard.rs", "struct TunnelHandle"),
        ("grpc_modes/tunnel_guard.rs", "pub struct TunnelGuard"),
        ("grpc_modes/tunnel_guard.rs", "fn remove_own_entry("),
        ("grpc_modes/tunnel_guard.rs", "impl Drop for TunnelGuard"),
        // the command group (send, fire, the bounded sends, the waiters) stands in `grpc_modes/hub_commands.rs` since G1h
        // (step d4)
        ("grpc_modes/hub_commands.rs", "async fn send_command("),
        ("grpc_modes/hub_commands.rs", "async fn send_bounded("),
        ("grpc_modes/hub_commands.rs", "async fn evict_stuck_stream("),
        ("grpc_modes/hub_commands.rs", "async fn await_result("),
        (
            "grpc_modes/hub_commands.rs",
            "async fn deliver_command_result(",
        ),
        // the live session counts, the remote session tracker, the test-only registry views and tunnel gates and the close
        // of a stalled tunnel (the tunnels blocks that the O1b work does not touch) stand in `grpc_modes/hub_tunnels.rs`
        // since G1i (step d6a)
        ("grpc_modes/hub_tunnels.rs", "async fn live_session_counts("),
        ("grpc_modes/hub_tunnels.rs", "async fn count_live_sessions("),
        ("grpc_modes/hub_tunnels.rs", "fn track_remote_session("),
        ("grpc_modes/hub_tunnels.rs", "async fn pass_tunnel_gate("),
        (
            "grpc_modes/hub_tunnels.rs",
            "async fn close_stalled_tunnel(",
        ),
        // the rest of the tunnels group (the senders, the tunnel registration, the NATS session record, the relay gates
        // `admit_tunnel_out` and `classify_tunnel_out`, the delivery, the input-mode notes, `end_session_of_agent`) stands in
        // the same file since G1j (step d6b)
        ("grpc_modes/hub_tunnels.rs", "async fn send_terminal_data("),
        (
            "grpc_modes/hub_tunnels.rs",
            "async fn register_tunnel_with_stop(",
        ),
        (
            "grpc_modes/hub_tunnels.rs",
            "async fn route_agent_tunnel_frame(",
        ),
        ("grpc_modes/hub_tunnels.rs", "fn admit_tunnel_out("),
        ("grpc_modes/hub_tunnels.rs", "fn classify_tunnel_out("),
        (
            "grpc_modes/hub_tunnels.rs",
            "async fn deliver_tunnel_data_from(",
        ),
        (
            "grpc_modes/hub_tunnels.rs",
            "async fn end_session_of_agent(",
        ),
        (
            "grpc_modes/hub_tunnels.rs",
            "async fn companions_with_queued_frames(",
        ),
        // the config group (the constructors, the viewer counts, the config push, the NATS relay and licence-day setters)
        // stands in `grpc_modes/hub_config.rs` since G1j (step d5)
        ("grpc_modes/hub_config.rs", "fn with_flap_limit("),
        ("grpc_modes/hub_config.rs", "async fn increment_viewers("),
        (
            "grpc_modes/hub_config.rs",
            "async fn push_collection_config(",
        ),
        ("grpc_modes/hub_config.rs", "async fn ensure_nats_relay("),
        ("grpc_modes/hub_config.rs", "async fn stop_nats_relay("),
        // the registration group (the register and deregister paths, the flap verdict, the notice to a replaced stream, the
        // end of a registration, the closed and ended messages of the NATS sessions) stands in
        // `grpc_modes/hub_registration.rs` since G1j (step d7)
        (
            "grpc_modes/hub_registration.rs",
            "async fn register_relaying(",
        ),
        ("grpc_modes/hub_registration.rs", "fn flap_verdict("),
        (
            "grpc_modes/hub_registration.rs",
            "fn notify_replaced_stream(",
        ),
        (
            "grpc_modes/hub_registration.rs",
            "async fn deregister_relaying(",
        ),
        (
            "grpc_modes/hub_registration.rs",
            "async fn end_registration(",
        ),
        ("grpc_modes/hub_registration.rs", "fn publish_end_message("),
        // the root utilities and database-error helpers stand in `grpc_modes/util.rs` since G1e (cut b), the agent
        // stream helpers and loop in `grpc_modes/agent_stream.rs` (cut a); since G1k (step d8) the runtime state, the
        // bounded database helpers and the bootstrap-token block (up to the failure verdict `enum TokenFate`, the last
        // production item the root kept) stand in `grpc_modes/runtime_state.rs` and the root holds no item of its own: its
        // anchors are two of its re-export lines (since VEZHA-37 F1a the explicit `GrpcRuntimeState` and `AgentHub`
        // lines, once two globs)
        (
            "grpc_modes.rs",
            "pub(crate) use runtime_state::GrpcRuntimeState;",
        ),
        ("grpc_modes.rs", "pub(crate) use agent_hub::AgentHub;"),
        (
            "grpc_modes/runtime_state.rs",
            "pub struct GrpcRuntimeState {",
        ),
        (
            "grpc_modes/runtime_state.rs",
            "async fn within_db_bound_on<T>(",
        ),
        ("grpc_modes/runtime_state.rs", "struct BootstrapSession {"),
        ("grpc_modes/runtime_state.rs", "impl GrpcRuntimeState {"),
        ("grpc_modes/runtime_state.rs", "fn bootstrap_token_hash("),
        ("grpc_modes/runtime_state.rs", "struct TakenToken {"),
        ("grpc_modes/runtime_state.rs", "enum TokenFate {"),
        ("grpc_modes/agent_stream.rs", "fn check_tunnel_frame_size("),
        ("grpc_modes/agent_stream.rs", "async fn resolve_admission("),
        ("grpc_modes/agent_stream.rs", "async fn run_agent_loop("),
        (
            "grpc_modes/agent_stream.rs",
            "async fn handle_agent_message(",
        ),
        (
            "grpc_modes/agent_stream.rs",
            "async fn relay_agent_tunnel_frame(",
        ),
        (
            "grpc_modes/agent_stream.rs",
            "async fn run_mode_republisher(",
        ),
        ("grpc_modes/util.rs", "fn parse_uuid("),
        ("grpc_modes/util.rs", "fn db_status("),
        (
            "grpc_modes/util.rs",
            "async fn retry_once_if_closed<T, F, Fut>(",
        ),
        ("grpc_modes/util.rs", "fn is_transient_closed("),
        ("grpc_modes/util.rs", "fn is_undefined_column("),
        (
            "grpc_modes/identity_rotation.rs",
            "pub(super) async fn renew(",
        ),
        ("grpc_modes/policy_wire.rs", "fn wire_ingest_mode("),
        ("grpc_modes/agent_frames.rs", "struct AgentFrameCounters"),
    ] {
        let file = in_file(path);
        assert!(file.text.contains(anchor), "{path} lacks `{anchor}`");
        assert!(
            file.production.contains(anchor),
            "the production part of {path} lacks `{anchor}`"
        );
        assert!(GRPC_MODES.contains(anchor), "GRPC_MODES lacks `{anchor}`");
        assert!(
            GRPC_MODES_PRODUCTION.contains(anchor),
            "GRPC_MODES_PRODUCTION lacks `{anchor}`"
        );
    }
    // a test-only child is not in the corpus: its text is not what a production scan reads
    assert!(
        !GRPC_MODES.contains(
            "fn the_policy_loop_bounds_both_of_its_database_steps_with_the_runtimes_limit"
        )
    );
    assert_eq!(
        grpc_modes_file("grpc_modes/policy_wire.rs"),
        in_file("grpc_modes/policy_wire.rs").text
    );
    assert_eq!(grpc_modes_production_files().len(), with_text(&files).len());
}

/// A scan that asks for a file that is not a production file of the tree fails loudly.
#[test]
#[should_panic(expected = "is not a production file of the grpc_modes corpus")]
fn asking_for_a_test_file_of_the_tree_panics() {
    let _ = grpc_modes_file("grpc_modes/db_outage_tests.rs");
}

/// No scan test reads a file of the tree by an `include_str!` (or a `read_to_string`) of its own: such a scan
/// reads `grpc_modes.rs` alone and goes blind to what a cut moves into a child module. The scans read
/// `crate::source_corpus::GRPC_MODES`, `GRPC_MODES_PRODUCTION` or `grpc_modes_files()`. A path that names
/// `grpc_modes` inside the window of such a call, in a line that is not a comment, is reported (this module and
/// `source_corpus.rs` are the corpus itself and are not read).
#[test]
fn no_scan_reads_a_file_of_the_grpc_modes_tree_except_through_the_corpus() {
    let mut files: Vec<PathBuf> = Vec::new();
    rs_files(&src_dir(), &mut files);
    assert!(files.len() > 200, "the walk found {} files", files.len());
    let mut offenders: Vec<String> = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(src_dir())
            .expect("below src")
            .to_string_lossy()
            .replace('\\', "/");
        if relative == "source_corpus.rs" || relative.starts_with("source_corpus/") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read a source file");
        for line in reads_of_the_grpc_modes_tree(&text) {
            offenders.push(format!("{relative}:{line}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "read the gRPC module tree through `crate::source_corpus` (GRPC_MODES, GRPC_MODES_PRODUCTION, grpc_modes_files, grpc_modes_file): {offenders:#?}"
    );
}

/// The calls of `text` that read a file of the gRPC tree by themselves: the 1-based lines of an `include_str!` or a
/// `read_to_string` whose argument (up to its closing parenthesis, over the lines rustfmt wraps it onto) names
/// `grpc_modes`. Comment lines are not looked at.
fn reads_of_the_grpc_modes_tree(text: &str) -> Vec<usize> {
    let calls = ["include_str!(", "read_to_string("];
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    for (number, line) in lines.iter().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for call in calls {
            if !line.contains(call) {
                continue;
            }
            let window = lines[number..(number + 4).min(lines.len())].join(" ");
            let start = window.find(call).expect("the line has the call") + call.len();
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
            if argument.contains("grpc_modes") {
                found.push(number + 1);
            }
        }
    }
    found
}

/// The scan guard itself, on planted text: an `include_str!` of the root, of a child, with a replace, of a path
/// wrapped onto the next line, a `read_to_string` of a path built from `CARGO_MANIFEST_DIR`; and what it must
/// leave alone (a comment, another file, the corpus, a `read_to_string` of something else next to a mention).
#[test]
fn the_scan_guard_recognises_the_calls_it_guards() {
    for planted in [
        "let s = include_str!(\"grpc_modes.rs\");",
        "let s = include_str!(\"../grpc_modes.rs\").replace(\"\\r\\n\", \"\\n\");",
        "let s = include_str!(\n    \"grpc_modes/identity_rotation.rs\",\n);",
        "let s = std::fs::read_to_string(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/grpc_modes.rs\"));",
    ] {
        assert_eq!(
            reads_of_the_grpc_modes_tree(planted).len(),
            1,
            "not found: {planted}"
        );
    }
    for clean in [
        "// include_str!(\"grpc_modes.rs\")",
        "let s = include_str!(\"alert_eval.rs\");",
        "let s = crate::source_corpus::GRPC_MODES;",
        "let t = std::fs::read_to_string(&path).unwrap();\nassert!(name == \"grpc_modes.rs\");",
        "let s = include_str!(\"../x.rs\");\nlet n = \"grpc_modes\";",
    ] {
        assert_eq!(
            reads_of_the_grpc_modes_tree(clean),
            Vec::<usize>::new(),
            "reported for: {clean}"
        );
    }
}

#[cfg(test)]
mod qa;

#[cfg(test)]
mod qa_g1c;

#[cfg(test)]
mod qa_g1e;

#[cfg(test)]
mod qa_g1f;

#[cfg(test)]
mod qa_g1j;

#[cfg(test)]
mod qa_f1a;

#[cfg(test)]
mod qa_f1a_review;
