//! The line endings of the text the source-scan tests read (S-RAW-CI1).
//!
//! The first hosted run on `windows-latest` (CI run 49844338027) failed two scans of the RDP bridge: they
//! cut a function body out of a source file at an end marker that is a line break (`"\n    }\n"`), and a
//! checkout with `core.autocrlf=true` (the default of that runner) holds the file with CRLF, so the marker
//! was not found. A third scan of the same kind (`upgrade::tests::keyed`) was hidden because that job runs
//! the RDP modules only.
//!
//! Two things keep that from coming back:
//!
//! * `.gitattributes` pins Rust sources to LF in every working tree (the root fix: the files a scan reads are
//!   what the tests were written against), and
//! * a scan that searches for a LINE BREAK reads its text through `.replace("\r\n", "\n")` (belt and braces: a
//!   clone made before the attribute, or an editor that writes CRLF, must not turn a scan red).
//!
//! The first is pinned by the attribute test below. The second is pinned by a scan of the agent's own test
//! sources: a file that reads a source of the tree (`include_str!` of a `.rs` file, or a path under
//! `CARGO_MANIFEST_DIR`) and passes a marker with a `\n` in it to a text search must fold the line endings
//! somewhere in the file, or be listed in [`ACCEPTED`] with the reason why its marker never meets a source.
//! The predicate is a text rule, not a proof (a file that folds one read and not another passes); what it
//! catches is the shape of the two failures above: a new scan with a line-break marker and no fold at all.

use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Files whose line-break markers are searched in text that is NOT a source file of the tree (generated text,
/// a literal of the test), while the sources they read are looked at line by line. Each entry must stay
/// flagged by the rule (an entry that is no longer needed is removed: the list only gets shorter).
const ACCEPTED: &[(&str, &str)] = &[(
    "src/adapters/declarative/discovery_tests.rs",
    "the marker `enabled = true\\n#` searches the rendered suggestion text; the sources it reads go through `lines()`",
)];

/// A text search whose first argument is a string literal: the literal is captured.
fn search_with_literal() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r##"\.(?:find|rfind|split|rsplit|splitn|rsplitn|split_once|rsplit_once|matches|match_indices|contains|starts_with|ends_with|strip_prefix|strip_suffix|trim_start_matches|trim_end_matches)\(\s*(?:\d+\s*,\s*)?r?#*"((?:[^"\\]|\\.)*)""##,
        )
        .expect("the search pattern")
    })
}

/// The read of a source of the tree: an `include_str!` of a `.rs` file, or a path under the crate's directory.
fn reads_a_source() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r##"include_str!\(\s*"[^"]*\.rs"|CARGO_MANIFEST_DIR"##)
            .expect("the read pattern")
    })
}

/// The fold of the line endings: `.replace("\r\n", "\n")`.
fn folds_line_endings() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r##"replace\(\s*"\\r\\n""##).expect("the fold pattern"))
}

/// The line-break markers of `text` (as written in the source: `\n` is two characters) that a CRLF source would not
/// match: a `\n` that follows something (`}\n`, `\n\n`) and no `\r` in the marker. A marker that only STARTS with a
/// line break (`"\n[["`) matches CRLF text too: the `\n` of `\r\n` is there.
fn line_break_markers(text: &str) -> Vec<String> {
    search_with_literal()
        .captures_iter(text)
        .map(|c| c[1].to_owned())
        .filter(|m| m.match_indices("\\n").any(|(at, _)| at > 0) && !m.contains("\\r"))
        .collect()
}

/// Whether a test file is a scan that a CRLF checkout can turn red: it reads a source of the tree, searches it for a
/// marker with a line break in it, and folds the line endings nowhere. The text is the file read on any platform.
fn breaks_under_crlf(file: &str) -> bool {
    let text = file.replace("\r\n", "\n");
    reads_a_source().is_match(&text)
        && !line_break_markers(&text).is_empty()
        && !folds_line_endings().is_match(&text)
}

/// The crate directory at RUN time: the parent of `src/` (`VEZHA_AGENT_SRC` names `src/` for a cross-built test
/// executable, as for the thread guard's scans).
fn crate_dir() -> PathBuf {
    match std::env::var_os("VEZHA_AGENT_SRC") {
        Some(src) => PathBuf::from(src)
            .parent()
            .expect("the parent of src")
            .to_path_buf(),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")),
    }
}

/// Every `.rs` file of `src/` and `tests/`, as a path below the crate directory with `/` separators, with its text.
fn test_sources(root: &Path) -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut paths = Vec::new();
    walk(&root.join("src"), &mut paths);
    walk(&root.join("tests"), &mut paths);
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            let name = p
                .strip_prefix(root)
                .expect("below the crate")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&p).expect("a source file");
            (name, text)
        })
        .collect()
}

/// The two failures of the hosted run, and what they must not be mistaken for.
#[test]
fn the_rule_sees_a_line_break_marker_on_an_unfolded_source_and_nothing_else() {
    // the shape of the two RDP scans of CI run 49844338027
    let broken = "let text = include_str!(\"input_queue.rs\");\n\
                  let body = &body[..body.find(\"\\n    }\\n\").expect(\"end\")];\n";
    assert!(breaks_under_crlf(broken));
    // the same, read through `CARGO_MANIFEST_DIR` at run time
    let runtime = "let p = Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"src/x.rs\");\n\
                   let n = text.split(\"\\n}\\n\").count();\n";
    assert!(breaks_under_crlf(runtime));
    // folded: the fix
    let folded = "let text = include_str!(\"input_queue.rs\").replace(\"\\r\\n\", \"\\n\");\n\
                  let body = &body[..body.find(\"\\n    }\\n\").expect(\"end\")];\n";
    assert!(!breaks_under_crlf(folded));
    // a marker that is a CRLF one on purpose is not a marker that a CRLF source breaks
    let crlf_marker =
        "let t = include_str!(\"x.rs\");\nlet h = t.contains(\"GET / HTTP/1.0\\r\\n\");\n";
    assert!(!breaks_under_crlf(crlf_marker));
    // a one-line pin of a source, and a marker on text that is no source, are not the rule's business
    let one_line = "let t = include_str!(\"x.rs\");\nassert!(t.contains(\"fn a()\"));\n";
    assert!(!breaks_under_crlf(one_line));
    let generated = "let t = render();\nassert!(t.contains(\"a\\nb\"));\n";
    assert!(!breaks_under_crlf(generated));
    // the same text with CRLF in the FILE reads the same
    assert!(breaks_under_crlf(&broken.replace('\n', "\r\n")));
    assert!(!breaks_under_crlf(&folded.replace('\n', "\r\n")));
    // a data file is not a source of the tree
    let data = "let t = include_str!(\"x.toml\");\nassert!(t.contains(\"a\\nb\"));\n";
    assert!(!breaks_under_crlf(data));
    // a marker that only starts with a line break meets CRLF text too (`\r\n[` holds `\n[`)
    let starts = "let t = include_str!(\"x.rs\");\nlet n = t.split(\"\\n[[a]]\").count();\n";
    assert!(!breaks_under_crlf(starts));
}

/// The rule over the agent's own test files: none breaks, and nothing in [`ACCEPTED`] has become needless.
#[test]
fn no_scan_of_the_agent_searches_a_source_for_a_line_break_without_folding_the_line_endings() {
    let sources = test_sources(&crate_dir());
    assert!(
        sources.len() > 100,
        "the walk found {} files",
        sources.len()
    );
    let own = "src/scan_eol_tests.rs";
    let flagged: Vec<&str> = sources
        .iter()
        .filter(|(name, text)| name != own && breaks_under_crlf(text))
        .map(|(name, _)| name.as_str())
        .collect();
    let accepted: Vec<&str> = ACCEPTED.iter().map(|(name, _)| *name).collect();
    let unexplained: Vec<&&str> = flagged.iter().filter(|f| !accepted.contains(f)).collect();
    assert!(
        unexplained.is_empty(),
        "a scan searches a source for a line break and does not fold CRLF to LF (add \
         `.replace(\"\\r\\n\", \"\\n\")` to its read): {unexplained:?}"
    );
    let stale: Vec<&&str> = accepted.iter().filter(|a| !flagged.contains(a)).collect();
    assert!(
        stale.is_empty(),
        "accepted without the need (remove the entry): {stale:?}"
    );
    for (name, reason) in ACCEPTED {
        assert!(!reason.is_empty(), "{name}: no reason");
    }
}

/// The root fix: the attribute that keeps Rust sources LF in every working tree (the file is in the checkout and in the public export).
#[test]
fn the_attribute_that_keeps_rust_sources_lf_is_in_the_tree() {
    let path = crate_dir().join("../.gitattributes");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} is not readable: {e}", path.display()))
        .replace("\r\n", "\n");
    let rules: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .collect();
    for rule in [
        "*.rs text eol=lf",
        "*.sql text eol=lf",
        "**/migrations/** text eol=lf",
    ] {
        assert!(
            rules.contains(&rule),
            "`{rule}` is missing from .gitattributes: a Windows checkout would hold the sources with CRLF"
        );
    }
}
