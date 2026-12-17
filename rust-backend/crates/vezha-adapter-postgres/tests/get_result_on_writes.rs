//! VEZHA-29 S-RAW-12b / 12c / 12d / 12e: a permanent source scan, the BACKSTOP of the compiler guard. The readers that take one row of an
//! answer and drop the rest (`get_result`, `load_stream`, `load_iter`, `save_changes`, `update_and_fetch`, `internal_load`, and the connection's
//! own `load` of the traits `AsyncConnectionCore` / `LoadConnection`) are banned in the production sources of EVERY crate.
//!
//! Why. diesel-async's `get_result` is `LoadNext`: it takes the FIRST row of the answer and DROPS the stream. What the server sends after
//! the rows of a `RETURNING` statement is read by nobody, and for an AUTOCOMMIT statement that includes the COMMIT: a deferred constraint
//! trigger that raises at COMMIT leaves `get_result` answering `Ok(row)` for a write the server rolled back (S-RAW-12 QA, finding F-1: the
//! write-ahead audit row of an MCP call, `McpStore::insert_audit_row`, answered an id for a row that was never stored, so the call ran with
//! no audit row). A write inside an explicit transaction is immune (its COMMIT is a statement of its own whose error the caller reads);
//! an autocommit write must read the WHOLE stream: `execute` (and its row count), `get_results`, or the crate's one reader
//! `call::FirstRow::first_row` (the whole answer, its first row, `NotFound` for none).
//!
//! The two layers. The PRIMARY guard is the compiler's: every one of those readers is a `disallowed-method` of `ci/sql-lint/clippy.toml`,
//! resolved by the type system whatever the shape of the call, in the six configurations that the guard compiles
//! (`scripts/ci/check-sql-lint.sh`, pinned at ZERO sites in `ci/baselines/sql-lint.txt`). THIS file is the plain-tier backstop that runs in
//! every `cargo test`, reads TEXT, and therefore also reads what no configuration compiles (`#[cfg(windows)]`, a macOS or aarch64-gnu target,
//! a feature that is never on).
//!
//! **The rule (S-RAW-12e, QF-1 of the S-RAW-12d QA): a reader word is named wherever it stands.** Every whole-word occurrence of one of the
//! [`READERS`] or [`READER_TRAITS`] in the CODE of every `.rs` (and `.inc`) file under `src/` of every crate of the workspace, and in each
//! crate's `build.rs`, is a problem: after a `.`, after a `::`, bare, behind a raw identifier (`r#get_result`), as a macro argument that the macro
//! turns into a method name (`rd!(q, c, get_result)`), in a `use`, in a type alias, in a user trait's bound, inside a transaction closure,
//! under any `cfg`. There is no judgement of the surrounding statement: S-RAW-12b..12d guessed whether a call was a write from the words around
//! it (`insert_into(`, `update(`, a builder type in the signature ..), and every guess had a shape that walked around it (the QA's twelve:
//! a turbofish `delete::<_>(`, an alias of the constructor, a helper behind a type alias, the builder bounds in a user trait or on an `impl`,
//! the reader's name as a macro `ident`, a raw identifier, the decoys `transaction(..)`). The production sources hold ZERO such words, so the
//! unconditional rule costs nothing and closes the whole text-blind space at once. A comment and a string are not code and are blanked first
//! ([`blank`]; its lexer is held by the sources `b00` .. `b30` and the mutants of `scripts/ci/test-get-result-scan-mutants.sh`). There is NO
//! allow-list: the repository defines and forwards none of these names, and a name that a future type must use is reworded, not excused.
//!
//! `include!` and `#[path = ".."]` are followed: a file that a source pulls in must be one that this scan reads (`unscanned_targets`), so
//! code cannot be hidden in a file the scan never opens.
//!
//! **Limits, written down (the compiler guard has none of them in compiled code):** (1) the connection's own `load` called through a generic
//! bound that names neither trait (`C: AsyncConnection`): `load` is also the SAFE reader's name, so the NAME cannot be banned, and the two trait
//! names are all the text can ban; (2) a reader that no source text names: built from a string by a function-like proc macro, or produced by a
//! macro of a third-party crate (this repository has no proc-macro crate and no `#[macro_export]`: the arch gate refuses them). Each is
//! caught by the compiler layer in every configuration that compiles it; only under a cfg that NO configuration compiles are they in neither
//! layer ([`BLIND`] records them; `ci/README.md`, NOT PROVEN 6). The shapes that both layers are held against are the corpus
//! `ci/sql-lint/corpus-adapter.rs.in` with its table `ci/sql-lint/corpus.txt`. No wall-clock threshold; plain tier (no database).

use std::fs;
use std::path::{Path, PathBuf};

/// The reader methods that leave the rest of an answer unread (the same class as the S-RAW-12c / 12d entries of `ci/sql-lint/clippy.toml`).
const READERS: &[&str] = &[
    "get_result",
    "load_stream",
    "load_iter",
    "save_changes",
    "update_and_fetch",
    "internal_load",
];

/// The traits whose `load` is the connection's own reader (`AsyncConnectionCore::load`, `LoadConnection::load`): the method's name is the safe
/// reader's, so the TRAIT's name is what the text bans (a method call on a concrete connection needs the trait in scope, and a bound on it names it).
const READER_TRAITS: &[&str] = &["AsyncConnectionCore", "LoadConnection"];

/// Every word the scan names.
fn banned_words() -> impl Iterator<Item = &'static str> {
    READERS.iter().chain(READER_TRAITS.iter()).copied()
}

/// One banned word in code.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Site {
    file: String,
    line: usize,
    word: &'static str,
}

/// `src` with every comment and every string / char literal replaced by spaces (newlines kept): the same length, so offsets agree.
fn blank(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let blank_range = |out: &mut Vec<u8>, from: usize, to: usize| {
        for byte in out.iter_mut().take(to).skip(from) {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    while i < b.len() {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            let end = b[i..]
                .iter()
                .position(|&x| x == b'\n')
                .map_or(b.len(), |n| i + n);
            blank_range(&mut out, i, end);
            i = end;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let mut depth = 1;
            let mut j = i + 2;
            while j < b.len() && depth > 0 {
                if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                    depth += 1;
                    j += 2;
                } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            blank_range(&mut out, i, j);
            i = j;
        } else if c == b'r' && is_raw_string_start(b, i) {
            let mut j = i + 1;
            let mut hashes = 0;
            while b.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            j += 1; // the opening quote
            loop {
                if j >= b.len() {
                    break;
                }
                if b[j] == b'"' && (0..hashes).all(|k| b.get(j + 1 + k) == Some(&b'#')) {
                    j += 1 + hashes;
                    break;
                }
                j += 1;
            }
            blank_range(&mut out, i, j);
            i = j;
        } else if c == b'r' && is_raw_identifier_start(b, i) {
            // `r#get_result` is the identifier `get_result`: stays code (the `#` is no string)
            i += 2;
        } else if c == b'"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            let end = (j + 1).min(b.len());
            blank_range(&mut out, i, end);
            i = end;
        } else if c == b'\'' {
            // a char literal ('x', '\n', '\'', '\u{..}') or a lifetime ('a): only the first is blanked
            let close = if b.get(i + 1) == Some(&b'\\') {
                // the escaped character itself (`'\''`, `'\\'`) is never the closing quote: look from the byte after it
                b.get(i + 3..)
                    .and_then(|rest| rest.iter().position(|&x| x == b'\'').map(|n| i + 3 + n))
            } else {
                // one char (possibly multi-byte) then a quote
                let len = std::str::from_utf8(&b[i + 1..])
                    .ok()
                    .and_then(|s| s.chars().next())
                    .map_or(0, char::len_utf8);
                (len > 0 && b.get(i + 1 + len) == Some(&b'\'')).then_some(i + 1 + len)
            };
            if let Some(close) = close {
                blank_range(&mut out, i, close + 1);
                i = close + 1;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    String::from_utf8(out).expect("blanking keeps the text valid UTF-8")
}

/// `r"` / `r#"` begins a raw string when the `r` does not end an identifier, or when it is the `r` of a raw BYTE string `br"` / a raw C string
/// `cr"` (S-RAW-12e, QF-2 of the S-RAW-12d QA: the prefix letter made the `r` look like the end of an identifier, the string was read as an
/// ordinary one, a closing backslash escaped the quote and the rest of the file was blanked).
fn is_raw_string_start(b: &[u8], i: usize) -> bool {
    if i > 0 && is_word_byte(b[i - 1]) {
        let prefix = matches!(b[i - 1], b'b' | b'c');
        if !(prefix && (i < 2 || !is_word_byte(b[i - 2]))) {
            return false;
        }
    }
    let mut j = i + 1;
    while b.get(j) == Some(&b'#') {
        j += 1;
    }
    b.get(j) == Some(&b'"')
}

/// `r#name`: a raw identifier (the `r` does not end another identifier, `#` and an identifier start follow).
fn is_raw_identifier_start(b: &[u8], i: usize) -> bool {
    (i == 0 || !is_word_byte(b[i - 1]))
        && b.get(i + 1) == Some(&b'#')
        && b.get(i + 2)
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
}

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Whether `word` occurs in `text` as a whole identifier, followed (after blanks) by `next` when given.
fn has_word(text: &str, word: &str, next: Option<u8>) -> bool {
    let b = text.as_bytes();
    let mut from = 0;
    while let Some(at) = text[from..].find(word) {
        let start = from + at;
        let end = start + word.len();
        from = end;
        if start > 0 && is_word_byte(b[start - 1]) {
            continue;
        }
        if end < b.len() && is_word_byte(b[end]) {
            continue;
        }
        match next {
            None => return true,
            Some(n) => {
                let mut k = end;
                while k < b.len() && b[k].is_ascii_whitespace() {
                    k += 1;
                }
                if b.get(k) == Some(&n) {
                    return true;
                }
            }
        }
    }
    false
}

/// Every banned word in the code of `src`: a whole identifier (not `get_results`, not `my_get_result`), wherever it stands.
fn scan(file: &str, src: &str) -> Vec<Site> {
    let code = blank(src);
    let b = code.as_bytes();
    let mut sites = Vec::new();
    for word in banned_words() {
        let mut from = 0;
        while let Some(found) = code[from..].find(word) {
            let start = from + found;
            let end = start + word.len();
            from = end;
            if (start > 0 && is_word_byte(b[start - 1])) || (end < b.len() && is_word_byte(b[end]))
            {
                continue;
            }
            sites.push(Site {
                file: file.to_string(),
                line: code[..start].bytes().filter(|&c| c == b'\n').count() + 1,
                word,
            });
        }
    }
    sites.sort_by(|a, c| (a.line, a.word).cmp(&(c.line, c.word)));
    sites
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|e| e.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs" || e == "inc") {
            out.push(path);
        }
    }
}

/// The directories of the crates of the workspace that have a `src/`.
fn crate_dirs() -> Vec<PathBuf> {
    let this = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut dirs: Vec<PathBuf> = fs::read_dir(this.parent().expect("the crates directory"))
        .expect("the crates directory")
        .map(|e| e.expect("a directory entry").path())
        .filter(|p| p.join("src").is_dir())
        .collect();
    dirs.sort();
    dirs
}

/// The (`<crate>/<file under src/>`, text) of every `.rs` / `.inc` file under `src/` of EVERY crate of the workspace and the `build.rs` of each
/// crate that has one (`<crate>/build.rs`), or, with `dir = "tests"`, of the integration tests of THIS crate (the scan's eyes: they are full of
/// `get_result` calls, so a scan that finds none has lost them).
fn texts_of(dir: &str) -> Vec<(String, String)> {
    let this = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates = if dir == "src" {
        crate_dirs()
    } else {
        vec![this.to_path_buf()]
    };
    let mut texts = Vec::new();
    for krate in crates {
        let root = krate.join(dir);
        let mut files = Vec::new();
        rust_files(&root, &mut files);
        let label = krate
            .file_name()
            .expect("a crate directory")
            .to_string_lossy()
            .into_owned();
        for p in files {
            let name = p
                .strip_prefix(&root)
                .expect("under the directory")
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            texts.push((format!("{label}/{name}"), text));
        }
        let build = krate.join("build.rs");
        if dir == "src" && build.is_file() {
            let text =
                fs::read_to_string(&build).unwrap_or_else(|e| panic!("{}: {e}", build.display()));
            texts.push((format!("{label}/../build.rs"), text));
        }
    }
    texts
}

/// The crates of the workspace that have a `src/`, by their directory under `crates/`: listed here, independently of [`texts_of`], so that a scan
/// that silently reads fewer crates is a failure (QF-3 of the S-RAW-12c QA: the scope of the scan was restricted by a mutant and every test stayed green).
fn crates_with_sources() -> Vec<String> {
    let mut labels: Vec<String> = crate_dirs()
        .iter()
        .map(|p| {
            p.file_name()
                .expect("a crate directory")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    labels.sort();
    labels
}

/// The sources of every crate of the workspace (what the guard judges).
fn crate_texts() -> Vec<(String, String)> {
    let mut texts = texts_of("src");
    assert!(
        texts.len() > 500,
        "the scan found only {} files under src/ of the crates",
        texts.len()
    );
    assert!(
        texts
            .iter()
            .any(|(f, _)| f == "vezha-adapter-postgres/mcp_store.rs"),
        "the adapter is in the scan"
    );
    // every crate that has a `src/` has at least one file in the scan (S-RAW-12d, QF-3: M12 narrowed `texts_of("src")` to two crates)
    let labels = crates_with_sources();
    assert!(
        labels.len() >= 10,
        "the workspace has {} crates with a src/: the listing lost them",
        labels.len()
    );
    let missing = crates_missing_from_the_scan(&labels, &texts);
    assert!(
        missing.is_empty(),
        "these crates have a src/ and no file in the scan: {missing:?}"
    );
    // a `build.rs` is code too (the compiler guard lints it; this scan reads it)
    for build in ["mock-agent/../build.rs", "vezha-backend/../build.rs"] {
        assert!(
            texts.iter().any(|(f, _)| f == build),
            "{build} is not in the scan"
        );
    }
    // the files that a source pulls in with `#[path]` / `include!` are read too, wherever they are (test-support modules of another crate's `tests/`)
    follow_includes(&mut texts);
    for pulled in [
        "vezha-adapter-smtp/../tests/support/pki.rs",
        "vezha-backend/qa_o3b_trace_part.txt",
    ] {
        assert!(
            texts.iter().any(|(f, _)| f == pulled),
            "{pulled} is pulled in by a source and is not in the scan"
        );
    }
    texts
}

/// The crates of `labels` that have no file in `texts` (a scan that reads fewer crates than the workspace has).
fn crates_missing_from_the_scan(labels: &[String], texts: &[(String, String)]) -> Vec<String> {
    labels
        .iter()
        .filter(|label| {
            let prefix = format!("{label}/");
            !texts.iter().any(|(f, _)| f.starts_with(&prefix))
        })
        .cloned()
        .collect()
}

#[test]
fn a_crate_with_no_file_in_the_scan_is_reported() {
    let labels = vec!["a".to_string(), "b".to_string()];
    let only_a = vec![("a/lib.rs".to_string(), String::new())];
    assert_eq!(crates_missing_from_the_scan(&labels, &only_a), vec!["b"]);
    let both = vec![
        ("a/lib.rs".to_string(), String::new()),
        ("b/x.rs".to_string(), String::new()),
    ];
    assert!(crates_missing_from_the_scan(&labels, &both).is_empty());
    // a crate whose name only STARTS like another is not that crate
    let ab = vec![("ab/lib.rs".to_string(), String::new())];
    assert_eq!(crates_missing_from_the_scan(&labels, &ab), vec!["a", "b"]);
}

/// Every site of every file of `texts`.
fn crate_sites(texts: &[(String, String)]) -> Vec<Site> {
    texts
        .iter()
        .flat_map(|(name, text)| scan(name, text))
        .collect()
}

// ---- `include!` and `#[path]`: the files that a source pulls in are files that this scan reads ----

/// The label of the file that `rel` names, relative to the directory of the file labelled `from` (`<crate>/<path under src/>`), or `None` when
/// it leaves the `crates/<crate>/src/` layout (a file outside every `src/` is not read by the scan).
fn resolve_label(from: &str, rel: &str) -> Option<String> {
    let (krate, rest) = from.split_once('/')?;
    let mut parts: Vec<&str> = vec![krate, "src"];
    let mut dirs: Vec<&str> = rest.split('/').collect();
    dirs.pop(); // the file itself: relative paths start at its directory
    for piece in dirs.into_iter().chain(rel.split('/')) {
        match piece {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            name => parts.push(name),
        }
    }
    match parts.as_slice() {
        [] | [_] | [_, "src"] => None,
        [krate, "src", rest @ ..] => Some(format!("{krate}/{}", rest.join("/"))),
        // a file of the crate outside its `src/` (`tests/`, `build.rs`): `<crate>/../<path under the crate>`
        [krate, rest @ ..] => Some(format!("{krate}/../{}", rest.join("/"))),
    }
}

/// The file that a label stands for: `crates/<crate>/src/<rest>` (`rest` may start with `../` for a file outside `src/`).
fn path_of_label(label: &str) -> PathBuf {
    let (krate, rest) = label.split_once('/').expect("a label is <crate>/<file>");
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crates directory")
        .join(krate)
        .join("src")
        .join(rest)
}

/// Adds to `texts` every file that an `include!` / `#[path]` of a text names and that exists on disk (the closure): test-support modules of
/// `tests/` and the one `include!` of a `.txt` file hold code, and code that a source pulls in is code that this scan reads. A target that does
/// not exist stays out and is a problem of [`unscanned_targets`].
fn follow_includes(texts: &mut Vec<(String, String)>) {
    let mut at = 0;
    while at < texts.len() {
        let (label, text) = (texts[at].0.clone(), texts[at].1.clone());
        for (_, literal, _) in includes_of(&text) {
            let Some(target) = literal.and_then(|l| resolve_label(&label, &l)) else {
                continue;
            };
            if texts.iter().any(|(f, _)| *f == target) {
                continue;
            }
            if let Ok(found) = fs::read_to_string(path_of_label(&target)) {
                texts.push((target, found));
            }
        }
        at += 1;
    }
}

/// The `include!(..)` and `#[path = ".."]` of `text` as (offset of the keyword, the string literal or `None` for a computed path). The keywords
/// are found in the blanked code (a comment or a string holds none); the literal is read from the raw text at the same offsets.
fn includes_of(text: &str) -> Vec<(usize, Option<String>, &'static str)> {
    let code = blank(text);
    let (c, t) = (code.as_bytes(), text.as_bytes());
    let literal_at = |mut k: usize| -> Option<String> {
        while k < t.len() && t[k].is_ascii_whitespace() {
            k += 1;
        }
        if t.get(k) != Some(&b'"') {
            return None;
        }
        let close = t[k + 1..].iter().position(|&x| x == b'"')?;
        Some(String::from_utf8_lossy(&t[k + 1..k + 1 + close]).into_owned())
    };
    let skip_ws = |mut k: usize| {
        while k < c.len() && c[k].is_ascii_whitespace() {
            k += 1;
        }
        k
    };
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = code[from..].find("include") {
        let start = from + at;
        let end = start + "include".len();
        from = end;
        if (start > 0 && is_word_byte(c[start - 1])) || c.get(end).is_some_and(|x| is_word_byte(*x))
        {
            continue;
        }
        let bang = skip_ws(end);
        if c.get(bang) != Some(&b'!') {
            continue;
        }
        let open = skip_ws(bang + 1);
        if !matches!(c.get(open), Some(b'(' | b'[' | b'{')) {
            continue;
        }
        found.push((start, literal_at(open + 1), "include!"));
    }
    from = 0;
    while let Some(at) = code[from..].find("path") {
        let start = from + at;
        let end = start + "path".len();
        from = end;
        if (start > 0 && is_word_byte(c[start - 1])) || c.get(end).is_some_and(|x| is_word_byte(*x))
        {
            continue;
        }
        // `#[path = ".."]`, and `#[cfg_attr(.., path = "..")]` (not `warn!(path = %p, ..)` of tracing): the word stands right after `[`, or after `(` /
        // `,` inside a `cfg_attr(` that has not been left (no `;`, `{` or `}` between)
        let mut k = start;
        while k > 0 && c[k - 1].is_ascii_whitespace() {
            k -= 1;
        }
        let in_cfg_attr = || {
            let window = String::from_utf8_lossy(&c[start.saturating_sub(400)..start]).into_owned();
            window.rfind("cfg_attr").is_some_and(|at| {
                !window[at..].contains([';', '{', '}']) && window[..at].trim_end().ends_with('[')
            })
        };
        let attribute = k > 0
            && match c[k - 1] {
                b'[' => true,
                b'(' | b',' => in_cfg_attr(),
                _ => false,
            };
        if !attribute {
            continue;
        }
        let eq = skip_ws(end);
        if c.get(eq) != Some(&b'=') {
            continue;
        }
        found.push((start, literal_at(eq + 1), "#[path]"));
    }
    found.sort_by_key(|f| f.0);
    found
}

/// The `include!` / `#[path]` of `texts` that name a file this scan does not read (a computed path, a file outside every `src/`, a missing file).
fn unscanned_targets(texts: &[(String, String)]) -> Vec<String> {
    let mut problems = Vec::new();
    for (label, text) in texts {
        for (offset, literal, kind) in includes_of(text) {
            let line = text[..offset].bytes().filter(|&c| c == b'\n').count() + 1;
            let Some(literal) = literal else {
                problems.push(format!(
                    "{label}:{line}: {kind} with a path that is not a string literal"
                ));
                continue;
            };
            match resolve_label(label, &literal) {
                Some(target) if texts.iter().any(|(f, _)| *f == target) => {}
                Some(target) => problems.push(format!(
                    "{label}:{line}: {kind} names {literal}, {target} is not a file of the scan"
                )),
                None => problems.push(format!(
                    "{label}:{line}: {kind} names {literal}, outside the crates directory"
                )),
            }
        }
    }
    problems
}

/// The problems the whole guard finds in `texts`: one line per banned word in code, `file:line: ..`, and one per file pulled in that the scan
/// does not read.
fn problems_of(texts: &[(String, String)]) -> Vec<String> {
    let mut problems: Vec<String> = crate_sites(texts)
        .iter()
        .map(|s| {
            format!(
                "{}:{}: `{}` is a reader that takes one row of an answer and drops the stream (or hands the stream out): a COMMIT that fails \
                 afterwards is never read. Use `FirstRow::first_row` (the whole answer, its first row), `get_results` or `execute`",
                s.file, s.line, s.word
            )
        })
        .collect();
    problems.extend(unscanned_targets(texts));
    problems
}

/// A reader in a function that is a write: what the real test plants in EVERY crate to prove that the judgement reaches it.
const PLANTED_TRAP: &str = "async fn zz_planted(c: &mut Conn) { diesel::update(t::table).set(a).returning(i).get_result::<i64>(c).await; }";

#[test]
fn no_source_of_any_crate_names_a_reader_that_drops_the_stream() {
    // the scan's EYES: the integration tests of this crate are full of `get_result` calls; a scan that finds none of them has lost the ability
    // to see one (the production sources hold NONE since S-RAW-12c: the compiler guard pins them at zero)
    let seen = crate_sites(&texts_of("tests"));
    assert!(
        seen.len() > 100 && seen.iter().any(|s| s.word == "get_result"),
        "the scan found {} sites in the tests of this crate: it no longer sees a call",
        seen.len()
    );
    // the judgement: nothing in any crate's `src/` is named. ONE call judges the real sources and a trap planted in EVERY crate together (S-RAW-12d,
    // QF-3: M11 restricted the judgement to the adapter and the real test stayed green, because no source holds a site): the trap of each crate
    // must be named, and nothing else may be
    let texts = crate_texts();
    let mut judged = texts.clone();
    let labels = crates_with_sources();
    for label in &labels {
        judged.push((format!("{label}/zz_planted.rs"), PLANTED_TRAP.to_string()));
    }
    let problems = problems_of(&judged);
    for label in &labels {
        let planted = format!("{label}/zz_planted.rs:1: ");
        assert!(
            problems.iter().any(|p| p.starts_with(&planted)),
            "a trap planted in {label} is not named: the judgement does not reach that crate"
        );
    }
    let real: Vec<&String> = problems
        .iter()
        .filter(|p| !p.contains("/zz_planted.rs:"))
        .collect();
    assert!(
        real.is_empty(),
        "{}",
        real.iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn the_sources_hold_no_banned_word_in_code_and_every_include_is_a_file_of_the_scan() {
    // the unconditional rule costs nothing on the sources: no site, and the files that `#[path]` pulls in are files of the scan
    let texts = crate_texts();
    let sites = crate_sites(&texts);
    eprintln!(
        "{} file(s) scanned, {} banned word(s) in code, {} include!/#[path] target(s)",
        texts.len(),
        sites.len(),
        texts
            .iter()
            .map(|(_, t)| includes_of(t).len())
            .sum::<usize>()
    );
    assert!(sites.is_empty(), "{sites:?}");
    assert_eq!(unscanned_targets(&texts), Vec::<String>::new());
    // the include scan sees the real ones (a scan that finds none has lost its eyes)
    assert!(
        texts
            .iter()
            .map(|(_, t)| includes_of(t).len())
            .sum::<usize>()
            >= 5,
        "the sources hold #[path] attributes and one include!: the scan found fewer than five"
    );
}

// ---- the scan itself, on planted texts (a guard that cannot fail is no guard) ----

fn plant(src: &str) -> Vec<Site> {
    scan("plant.rs", src)
}

/// How many sites of `src` the guard names (every site is a problem).
fn exposed(src: &str) -> usize {
    plant(src).len()
}

#[test]
fn an_autocommit_insert_with_returning_read_by_get_result_is_named() {
    let src = r#"
async fn insert_row(conn: &mut Conn) -> Result<Uuid, RepoError> {
    Ok(diesel::insert_into(audit_log::table)
        .values(&row)
        .returning(audit_log::id)
        .get_result::<Uuid>(conn)
        .await?)
}
"#;
    let sites = plant(src);
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].word, "get_result");
    assert_eq!(sites[0].line, 6);
}

#[test]
fn an_update_and_a_delete_are_named_too() {
    assert_eq!(
        exposed(
            "async fn f(c: &mut C) { let v = diesel::update(t::table).set(x).returning(t::id).get_result::<i64>(c).await?; }"
        ),
        1
    );
    assert_eq!(
        exposed(
            "async fn f(c: &mut C) { let v = delete(t::table.filter(a)).returning(t::id).get_result::<i64>(c).await.optional()?; }"
        ),
        1
    );
    assert_eq!(
        exposed(
            "async fn f(c: &mut C) { let v: i64 = insert_into(t::table).values(x).on_conflict(t::id).do_nothing().get_result(c).await?; }"
        ),
        1
    );
}

#[test]
fn a_reader_inside_a_transaction_closure_is_named_too() {
    // S-RAW-12e: the rule is unconditional. S-RAW-12d excused a call inside `.transaction(..)` / `.build_transaction()..run(..)` by TEXT, and the
    // decoys `transaction(..)`, `.transaction(..)` and `build_transaction().run(..)` of a local type walked around it (QA n29 to n31); the
    // compiler pin has no such exemption either (the pin is zero), so neither has this
    let src = r#"
async fn f(conn: &mut Conn) -> Result<i64, RepoError> {
    conn.transaction::<i64, RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        Ok(diesel::insert_into(t::table).values(x).returning(t::id).get_result::<i64>(tx).await?)
    })
    .await
}
"#;
    assert_eq!(exposed(src), 1);
    let built = r#"
async fn f(conn: &mut Conn) {
    conn.build_transaction().read_only().repeatable_read().run(|tx| async move {
        insert_into(t::table).values(x).returning(t::id).get_result::<i64>(tx).await
    }.scope_boxed()).await
}
"#;
    assert_eq!(exposed(built), 1);
}

#[test]
fn a_read_is_named_too_the_text_does_not_judge_the_statement() {
    // a SELECT read by `get_result` is a false positive BY DESIGN (the compiler pin is zero for it as well): the statement is not judged
    let src = r#"
async fn f(conn: &mut Conn) {
    let n: i64 = t::table.filter(t::a.eq(1)).count().get_result(conn).await?;
    let at: OffsetDateTime = diesel::select(database_clock()).get_result(conn).await?;
    let one = t::table.select(t::id).get_result::<i64>(conn).await?;
}
"#;
    let sites = plant(src);
    assert_eq!(sites.len(), 3);
    assert_eq!(
        sites.iter().map(|s| s.line).collect::<Vec<_>>(),
        vec![3, 4, 5]
    );
}

#[test]
fn get_results_is_the_safe_form_and_is_not_a_site() {
    let src = "async fn f(c: &mut C) { insert_into(t::table).values(x).returning(t::id).get_results::<i64>(c).await?; }";
    assert!(plant(src).is_empty());
}

#[test]
fn comments_and_strings_are_blanked() {
    let src = r##"
// insert_into(t::table).returning(t::id).get_result(conn)
/// `update(t).returning(id).get_result::<i64>(conn)`
/* delete(t).returning(id).get_result(conn) */
fn f() {
    let text = "insert_into(t).returning(id).get_result(conn)";
    let raw = r#"update(t).returning(id).get_result(conn)"#;
    let c = '"';
    let life: &'static str = "x";
}
"##;
    assert!(plant(src).is_empty(), "{:?}", plant(src));
}

#[test]
fn a_write_hidden_in_a_macro_is_named() {
    let src = r#"
macro_rules! take_slot {
    ($day:expr) => {
        diesel::insert_into(t::table).values($day).on_conflict(t::day).do_update().set(t::n.eq(1))
    };
}
macro_rules! read_only {
    ($day:expr) => {
        t::table.filter(t::day.eq($day))
    };
}
async fn f(c: &mut C) {
    let a: i64 = take_slot!(1).returning(t::n).get_result(c).await?;
    let b: i64 = read_only!(1).select(t::n).get_result(c).await?;
}
"#;
    assert_eq!(plant(src).len(), 2);
}

#[test]
fn a_site_is_found_in_every_function_and_outside_every_function() {
    // no function span is needed: the word is the site (a macro body, an item initialiser, a trait default method, a closure)
    let src = "fn a() {}\nasync fn b(c: &mut C) {\n    insert_into(t).returning(i).get_result::<i64>(c).await?;\n}\nfn c() {}\nstatic GO: fn() = || { q.get_result::<i64>(c); };\nmacro_rules! m { ($q:expr) => { $q.load_stream::<i64>(c) } }\n";
    let sites = plant(src);
    assert_eq!(
        sites.iter().map(|s| (s.line, s.word)).collect::<Vec<_>>(),
        vec![(3, "get_result"), (6, "get_result"), (7, "load_stream")]
    );
}

#[test]
fn the_mcp_audit_row_is_not_read_by_get_result_any_more() {
    // the named case of the S-RAW-12 QA (F-1): the write-ahead audit row of an MCP call
    let text = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp_store.rs"))
        .expect("mcp_store.rs");
    let code = blank(&text);
    let at = code
        .find("async fn insert_call_row")
        .expect("insert_call_row");
    let body_end = code[at..]
        .find("\nasync fn ")
        .map_or(code.len(), |n| at + n);
    let body = &code[at..body_end];
    assert!(
        !has_word(body, "get_result", None),
        "insert_call_row reads an autocommit INSERT .. RETURNING with get_result"
    );
    assert!(
        has_word(body, "get_results", None),
        "insert_call_row reads the whole stream"
    );
}

#[test]
fn the_readers_are_the_class_of_the_compiler_guard() {
    // the text guard and the compiler guard name the SAME methods: every reader-class entry of ci/sql-lint/clippy.toml is either one of the
    // READERS (a method of its own name) or the connection's own `load` of a trait that READER_TRAITS bans; and the other way round
    // (read here as text; the compiler guard's own canary proves each path resolves)
    let toml = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../ci/sql-lint/clippy.toml"),
    );
    let Ok(toml) = toml else {
        // a tree without ci/ (the standalone export): nothing to compare with
        return;
    };
    let entries: Vec<&str> = toml
        .lines()
        .filter(|l| l.trim_start().starts_with("{ path = \"diesel"))
        .filter_map(|l| l.split("path = \"").nth(1)?.split('"').next())
        .collect();
    let class: Vec<&str> = entries
        .iter()
        .copied()
        .filter(|p| {
            [
                "RunQueryDsl::get_result",
                "RunQueryDsl::load_stream",
                "RunQueryDsl::load_iter",
                "SaveChangesDsl::save_changes",
                "UpdateAndFetchResults::update_and_fetch",
                "LoadQuery::internal_load",
                "AsyncConnectionCore::load",
                "LoadConnection::load",
            ]
            .iter()
            .any(|tail| p.ends_with(tail))
        })
        .collect();
    assert_eq!(class.len(), 12, "the reader class of the toml: {class:?}");
    let mut named_methods: Vec<&str> = class
        .iter()
        .filter_map(|p| p.rsplit("::").next())
        .filter(|m| *m != "load")
        .collect();
    named_methods.sort_unstable();
    named_methods.dedup();
    let mut readers: Vec<&str> = READERS.to_vec();
    readers.sort_unstable();
    assert_eq!(
        named_methods, readers,
        "READERS of this file and the reader entries of ci/sql-lint/clippy.toml must be the same methods"
    );
    let mut traits: Vec<&str> = class
        .iter()
        .filter(|p| p.ends_with("::load"))
        .filter_map(|p| p.rsplit("::").nth(1))
        .collect();
    traits.sort_unstable();
    traits.dedup();
    let mut banned_traits: Vec<&str> = READER_TRAITS.to_vec();
    banned_traits.sort_unstable();
    assert_eq!(
        traits, banned_traits,
        "READER_TRAITS of this file and the `load` entries of ci/sql-lint/clippy.toml must be the same traits"
    );
}

// ---- the evasion tables, as tests ----
//
// Three tables. `FLAGGED`: shapes that the scan MUST name (every shape that holds a reader word in code, whatever the statement, the function, the
// transaction or the cfg around it). `PASSING`: shapes that must NOT be named (the whole-stream readers, the words in comments and strings,
// identifiers that only contain a reader's name). `BLIND`: shapes of a real trap that hold NO banned word, so the text cannot see them: RECORDED
// here as what the scan does, not as what it should do; a stronger scan turns an entry of `BLIND` red, and the entry then moves to `FLAGGED`
// (the blind spots are a list, not a surprise). What stays in `BLIND` is seen by the compiler layer wherever a configuration compiles it.

const FLAGGED: &[(&str, &str)] = &[
    (
        "insert returning",
        "async fn f(c: &mut C) { let id = diesel::insert_into(t::table).values(&r).returning(t::id).get_result::<Uuid>(c).await?; }",
    ),
    (
        "update returning",
        "async fn f(c: &mut C) { let a = diesel::update(t::table.find(1)).set(t::a.eq(2)).returning(t::a).get_result::<i32>(c).await?; }",
    ),
    (
        "delete returning optional",
        "async fn f(c: &mut C) { let a = diesel::delete(t::table.find(1)).returning(t::a).get_result::<i32>(c).await.optional()?; }",
    ),
    (
        "upsert returning",
        "async fn f(c: &mut C) { insert_into(t::table).values(x).on_conflict(t::id).do_update().set(t::n.eq(t::n + 1)).returning(t::n).get_result::<i64>(c).await?; }",
    ),
    (
        "insert, the whole row (no returning)",
        "async fn f(c: &mut C) { let row = diesel::insert_into(t::table).values(&r).get_result::<Row>(c).await?; }",
    ),
    (
        "the base bound to a let, the returning in the chain",
        "async fn f(c: &mut C) { let upsert = insert_into(t::table).values(x).on_conflict(t::id).do_update().set(a);\n let n = FilterDsl::filter(upsert, t::n.lt(3)).returning(t::n).get_result::<i64>(c).await?; }",
    ),
    (
        "the whole statement in a macro body",
        "macro_rules! take { ($c:expr) => { diesel::insert_into(t::table).values(x).returning(t::id).get_result::<i64>($c).await } }",
    ),
    (
        "a macro that builds the write",
        "macro_rules! w { () => { update(t::table).set(a) } }\nasync fn f(c: &mut C) { w!().returning(t::a).get_result::<i64>(c).await?; }",
    ),
    (
        "build_transaction configured, never run",
        "async fn f(conn: &mut C) { let b = conn.build_transaction().read_only();\n update(t::table).set(a).returning(i).get_result::<i64>(conn).await?; }",
    ),
    (
        "a transaction AFTER the write",
        "async fn f(conn: &mut C) { insert_into(t::table).values(x).returning(i).get_result::<i64>(conn).await?;\n conn.transaction::<_, E, _>(async |tx| { Ok(()) }).await?; }",
    ),
    (
        "a transaction BEFORE the write (closed)",
        "async fn f(conn: &mut C) { conn.transaction::<_, E, _>(async |tx| { Ok(()) }).await?;\n update(t::table).set(a).returning(i).get_result::<i64>(conn).await?; }",
    ),
    (
        "a spawned task",
        "async fn f(c: C) { tokio::spawn(async move { update(t::table).set(a).returning(i).get_result::<i64>(&mut c).await }); }",
    ),
    (
        "a match arm",
        "async fn f(c: &mut C) { let r = match k { A => insert_into(t::table).values(x).returning(i).get_result::<i64>(c).await?, B => 0 }; }",
    ),
    (
        "an if let",
        "async fn f(c: &mut C) { if let Some(x) = update(t::table).set(a).returning(i).get_result::<i64>(c).await.optional()? { go(x); } }",
    ),
    (
        "an async block bound to a let",
        "async fn f(c: &mut C) { let fut = async { update(t::table).set(a).returning(i).get_result::<i64>(c).await }; fut.await; }",
    ),
    (
        "a line break before the turbofish",
        "async fn f(c: &mut C) { update(t::table)\n    .set(a)\n    .returning(i)\n    .get_result\n    ::<i64>(c).await?; }",
    ),
    (
        "`transaction(` only in a comment and a string",
        "async fn f(c: &mut C) {\n // conn.transaction(async |tx| {\n let s = \"conn.transaction(\";\n update(t::table).set(a).returning(i).get_result::<i64>(c).await?; }",
    ),
    (
        "inside #[cfg(test)] (informational for the compiler layer, named here)",
        "#[cfg(test)]\nmod tests { async fn t(c: &mut C) { insert_into(t::table).values(x).returning(i).get_result::<i64>(c).await.unwrap(); } }",
    ),
    (
        "the trait imported under another name (a method call is unaffected)",
        "use diesel_async::RunQueryDsl as R;\nasync fn f(c: &mut C) { update(t::table).set(a).returning(i).get_result::<i64>(c).await?; }",
    ),
    (
        "a write in a closure passed to a method called `run`",
        "async fn f(c: &mut C) { x.run(|c2| async { insert_into(t::table).values(v).returning(i).get_result::<i64>(c2).await }).await; }",
    ),
    (
        "a closure that is not a transaction does not excuse a write",
        "async fn f(conn: &mut Conn) { let go = async |c: &mut Conn| { insert_into(t::table).values(x).returning(t::id).get_result::<i64>(c).await }; pool.run(|c| async { 1 }).await; }",
    ),
    // S-RAW-12d, the S-RAW-12c QA's shapes (the chain rule did not see them)
    (
        "a write builder bound to a let, read on a later line (B01)",
        "async fn f(c: &mut C) { let q = diesel::insert_into(t::table).values(&r).returning(t::id);\n let id = q.get_result::<i64>(c).await?; }",
    ),
    (
        "the trait method called by path, no leading dot (B04)",
        "async fn f(c: &mut C) { let r = RunQueryDsl::get_result::<i64>(update(t::table).set(a).returning(i), c).await?; }",
    ),
    (
        "the builder constructor imported under another name (B05)",
        "use diesel::insert_into as ins;\nasync fn f(c: &mut C) { let r = ins(t::table).values(x).get_result::<Row>(c).await?; }",
    ),
    (
        "save_changes (diesel-async's `get_result` inside) (B07)",
        "async fn f(c: &mut C) { let r = row.save_changes::<Row>(c).await?; }",
    ),
    (
        "a raw statement (the raw-SQL gates are the guard of that too) (B08)",
        "async fn f(c: &mut C) { let r = sql_query(\"UPDATE t SET a = 1 RETURNING a\").get_result::<R>(c).await?; }",
    ),
    (
        "update_and_fetch by path, the engine of save_changes",
        "async fn f(c: &mut C) { let r = UpdateAndFetchResults::update_and_fetch(c, row).await?; }",
    ),
    (
        "load_stream on a write: the caller may stop at the first row and drop the stream",
        "async fn f(c: &mut C) { let s = update(t::table).set(a).returning(i).load_stream::<i64>(c).await?; }",
    ),
    (
        "load_iter on a write (the blocking cursor)",
        "fn f(c: &mut C) { let s = update(t::table).set(a).returning(i).load_iter::<i64, DefaultLoadingMode>(c)?; }",
    ),
    (
        "the take_day_slot trap re-planted: the statement in a let, `.returning` in it, the reader on a later line",
        "async fn take_day_slot(c: &mut C) { let upsert = diesel::insert_into(daily::table).values(x).on_conflict(daily::day).do_update().set(a).returning(daily::sent);\n let sent = FilterDsl::filter(upsert, daily::sent.lt(3)).get_result::<i64>(c).await.optional()?; }",
    ),
    (
        "insert_call_row re-planted: the let-bound insert read by get_result",
        "async fn insert_call_row(c: &mut C) { let stmt = diesel::insert_into(audit_log::table).values(&row).returning(audit_log::id);\n let id = stmt.get_result::<Uuid>(c).await?; }",
    ),
    (
        "LoadQuery::internal_load by path on a write, the first row taken and the stream dropped (QF-1)",
        "async fn f(c: &mut C) { let s = <_ as LoadQuery<'_, C, i64>>::internal_load(update(t::table).set(a).returning(i), c).await?; }",
    ),
    (
        "LoadQuery::internal_load, the method form of a let-bound write (QF-1)",
        "async fn f(c: &mut C) { let q = insert_into(t::table).values(x).returning(i);\n let s = q.internal_load(c).await?; }",
    ),
    (
        "a nested fn item between the write and the reader (QF-2, t01)",
        "async fn f(c: &mut C) { let q = delete(t::table.filter(a)).returning(i);\n fn nothing() {}\n q.get_result::<i64>(c).await?; }",
    ),
    (
        "a wrapper function that takes the builder as `impl LoadQuery` (QF-2, s06)",
        "async fn wrapper(q: impl LoadQuery<'static, C, i64> + RunQueryDsl<C> + Send + 'static, c: &mut C) -> QueryResult<i64> { q.get_result::<i64>(c).await }",
    ),
    (
        "a helper function that returns the builder, read at its caller (QF-2, s35)",
        "fn q() -> impl LoadQuery<'static, C, i64> + RunQueryDsl<C> { update(t::table).set(a).returning(i) }\nasync fn f(c: &mut C) { let r = q().get_result::<i64>(c).await?; }",
    ),
    (
        "a helper that returns the builder under #[cfg(windows)] (QF-6, c07)",
        "fn q() -> impl LoadQuery<'static, C, i64> { update(t::table).set(a).returning(i) }\n#[cfg(windows)]\nasync fn f(c: &mut C) { q().get_result::<i64>(c).await?; }",
    ),
    (
        "a macro that takes the builder as an argument: the reader stands in a macro body (the old B06)",
        "macro_rules! one { ($q:expr, $c:expr) => { $q.get_result::<i64>($c).await } }\nasync fn f(c: &mut C) { let r = one!(update(t::table).set(a).returning(i), c)?; }",
    ),
    (
        "a macro of another crate that reads (its body is judged where it is defined) (x01)",
        "#[macro_export]\nmacro_rules! ext_get { ($q:expr, $c:expr) => { diesel_async::RunQueryDsl::get_result::<uuid::Uuid>($q, $c) }; }",
    ),
    // S-RAW-12e: the shapes that the S-RAW-12d QA found the scan blind to (QF-1: n23 .. n34 and their copies under a cfg that no configuration compiles)
    (
        "QA n23: a turbofish on the constructor (`delete::<_>(`)",
        "async fn f(c: &mut C) { let r = diesel::delete::<_>(t::table.find(1)).get_result::<(i64, i64)>(c).await?; }",
    ),
    (
        "QA n24: an alias of the constructor imported at module level",
        "use diesel::delete as del;\nasync fn f(c: &mut C) { let r = del(t::table.find(1)).get_result::<(i64, i64)>(c).await?; }",
    ),
    (
        "QA n25: a helper that returns the builder under a TYPE ALIAS",
        "type Stmt = diesel::dsl::delete<diesel::dsl::Find<t::table, i64>>;\nfn mk() -> Stmt { diesel::delete(t::table.find(1)) }\nasync fn f(c: &mut C) { let r = mk().get_result::<(i64, i64)>(c).await?; }",
    ),
    (
        "QA n26: a user trait that carries the builder bounds, named in the signature (`Q: MyQuery`)",
        "async fn f<Q: MyQuery>(q: Q, c: &mut C) { let r = q.get_result::<(i64, i64)>(c).await?; }",
    ),
    (
        "QA n27: the builder bounds on the IMPL block, the method signature names nothing",
        "impl<Q> Ext for Q where Q: LoadQuery<'static, C, R> + RunQueryDsl<C> + Send { async fn go(self, c: &mut C) -> QueryResult<R> { self.get_result::<R>(c).await } }",
    ),
    (
        "QA n28: the reader's NAME passed to a macro as an `ident` (the call site has `get_result` after a comma)",
        "macro_rules! rd { ($q:expr, $c:expr, $m:ident) => { $q.$m::<R>($c) } }\nasync fn f(c: &mut C) { rd!(update(t::table).set(a).returning(i), c, get_result).await?; }",
    ),
    (
        "QA n29: a free function called `transaction` that is none",
        "async fn f(c: &mut C) { transaction(async |c2| { update(t::table).set(a).returning(i).get_result::<i64>(c2).await }).await?; }",
    ),
    (
        "QA n30: a method called `transaction` of something that is no connection",
        "async fn f(l: &mut Log, c: &mut C) { l.transaction(|c2| { update(t::table).set(a).returning(i).get_result::<i64>(c2) }); }",
    ),
    (
        "QA n31: `build_transaction().run(..)` of local types",
        "async fn f(c: &mut C) { N31Conn.build_transaction().run(async { update(t::table).set(a).returning(i).get_result::<i64>(c).await }).await; }",
    ),
    (
        "QA n32: a closure that builds the statement with the turbofish constructor",
        "async fn f(c: &mut C) { let build = || diesel::delete::<_>(t::table).returning(t::id); build().get_result::<i64>(c).await?; }",
    ),
    (
        "QA n33: a raw identifier (`.r#get_result(..)` is `.get_result(..)` to the compiler)",
        "async fn f(c: &mut C) { delete(t::table).returning(i).r#get_result::<i64>(c).await?; }",
    ),
    (
        "QA n34: a raw identifier, path form",
        "async fn f(c: &mut C) { let r: QueryResult<i64> = RunQueryDsl::r#get_result(w!(), c).await; }",
    ),
    (
        "QA w23: n23 under #[cfg(windows)], compiled by no configuration of the guard",
        "#[cfg(windows)]\nasync fn f(c: &mut C) { let r = diesel::delete::<_>(t::table.find(1)).get_result::<(i64, i64)>(c).await?; }",
    ),
    (
        "QA w26: n26 under #[cfg(windows)]",
        "#[cfg(windows)]\nasync fn f<Q: MyQuery>(q: Q, c: &mut C) { let r = q.get_result::<(i64, i64)>(c).await?; }",
    ),
    (
        "QA w28: n28 under #[cfg(windows)]",
        "#[cfg(windows)]\nmacro_rules! rd { ($q:expr, $c:expr, $m:ident) => { $q.$m::<R>($c) } }\n#[cfg(windows)]\nasync fn f(c: &mut C) { rd!(w!(), c, get_result).await?; }",
    ),
    (
        "QA w33: n23 under a target that is not one of the six configurations (aarch64 + gnu)",
        "#[cfg(all(target_arch = \"aarch64\", target_env = \"gnu\"))]\nasync fn f(c: &mut C) { diesel::delete::<_>(t::table).returning(t::id).get_result::<i64>(c).await?; }",
    ),
    (
        "QA w35: n33 under #[cfg(windows)]",
        "#[cfg(windows)]\nasync fn f(c: &mut C) { delete(t::table).returning(i).r#get_result::<i64>(c).await?; }",
    ),
    // S-RAW-12e: more shapes of the unconditional rule
    (
        "a SELECT read by get_result (the statement is not judged: a false positive by design)",
        "async fn f(c: &mut C) { let n = t::table.select(t::n).get_result::<i64>(c).await?; }",
    ),
    (
        "a SELECT by function read by get_result",
        "async fn f(c: &mut C) { let at = diesel::select(now()).get_result::<Ts>(c).await?; }",
    ),
    (
        "a write in a transaction (the compiler pin has no such exemption)",
        "async fn f(c: &mut C) { c.transaction::<_, E, _>(async |tx| { insert_into(t::table).values(x).returning(i).get_result::<i64>(tx).await }).await?; }",
    ),
    (
        "a write in a nested closure of a transaction",
        "async fn f(c: &mut C) { c.transaction::<_, E, _>(async |tx| { for _ in 0..2 { let g = || { update(t::table).set(a).returning(i).get_result::<i64>(tx) }; } Ok(()) }).await?; }",
    ),
    (
        "a write in build_transaction().run",
        "async fn f(c: &mut C) { c.build_transaction().serializable().run(|tx| async move { update(t::table).set(a).returning(i).get_result::<i64>(tx).await }.scope_boxed()).await?; }",
    ),
    (
        "an unrelated method named get_result (a false positive by design: the compiler layer is quiet on it)",
        "async fn f(job: Job) { let r = job.output().get_result(); }",
    ),
    (
        "the reader's NAME as a bare identifier (a function value, a use, a definition)",
        "use diesel_async::RunQueryDsl;\nfn f() { let g = get_result; }\nfn get_result() {}",
    ),
    (
        "the reader named in a `where` bound of a user trait through a path",
        "fn f<Q>(q: Q) where Q: diesel_async::RunQueryDsl<C> { let _ = <Q as diesel_async::RunQueryDsl<C>>::load_stream::<i64>; }",
    ),
    (
        "a raw identifier of another reader: `r#load_stream`",
        "async fn f(c: &mut C) { let s = w!().r#load_stream::<i64>(c).await?; }",
    ),
    (
        "a raw identifier of internal_load by UFCS",
        "async fn f(c: &mut C) { let s = LoadQuery::<'_, C, i64>::r#internal_load(w!(), c).await?; }",
    ),
    (
        "the connection's own `load`: the trait imported (the trait's name is banned)",
        "async fn f(c: &mut C) { use diesel_async::AsyncConnectionCore; let s = c.load(w!()).await; }",
    ),
    (
        "the connection's own `load` by UFCS",
        "async fn f(c: &mut C) { let s = <C as diesel_async::AsyncConnectionCore>::load(c, w!()).await; }",
    ),
    (
        "the blocking connection's own `load`: the trait imported",
        "fn f(c: &mut C) { use diesel::connection::LoadConnection; let it = c.load(w!()); }",
    ),
    (
        "the trait named in a bound only (`C: LoadConnection`)",
        "fn f<C: diesel::connection::LoadConnection>(c: &mut C) {}",
    ),
    (
        "a reader behind `Pin<Box<dyn Future>>`",
        "fn f(c: &mut C) -> Pin<Box<dyn Future<Output = QueryResult<i64>> + Send + '_>> { Box::pin(async move { w!().get_result::<i64>(c).await }) }",
    ),
    (
        "a reader as the argument of tokio::time::timeout",
        "async fn f(c: &mut C) { let r = tokio::time::timeout(d, w!().get_result::<i64>(c)).await; }",
    ),
    (
        "a reader in an #[async_trait] impl",
        "#[async_trait]\nimpl Repo for S { async fn go(&self, c: &mut C) -> QueryResult<i64> { w!().get_result::<i64>(c).await } }",
    ),
    (
        "a reader inside debug_assert!",
        "fn f(c: &mut C) { debug_assert!(w!().get_result::<i64>(c).is_ok()); }",
    ),
    (
        "a reader in a static non-capturing closure coerced to fn",
        "static F: fn(&mut C) = |c| { let _ = w!().load_iter::<i64, DefaultLoadingMode>(c); };",
    ),
    (
        "a reader in a nested async fn of an impl method",
        "impl S { async fn outer(&self, c: &mut C) { async fn inner(c: &mut C) { w!().get_result::<i64>(c).await; } inner(c).await } }",
    ),
    (
        "the attribute bundle: #[doc(hidden)] #[inline(always)] #[track_caller] #[cold] #[must_use]",
        "#[doc(hidden)] #[inline(always)] #[track_caller] #[cold] #[must_use]\nasync fn f(c: &mut C) -> QueryResult<i64> { w!().get_result::<i64>(c).await }",
    ),
    (
        "#[allow(clippy::disallowed_methods)] on a let statement",
        "async fn f(c: &mut C) { #[allow(clippy::disallowed_methods)] let r = w!().get_result::<i64>(c).await; }",
    ),
    (
        "a module-level #![allow(..)] of everything",
        "mod m { #![allow(clippy::all, clippy::pedantic, unknown_lints, warnings)] pub async fn f(c: &mut C) { w!().get_result::<i64>(c).await; } }",
    ),
    (
        "#[expect(clippy::disallowed_methods)] on a module",
        "#[expect(clippy::disallowed_methods, reason = \"x\")]\nmod m { pub async fn f(c: &mut C) { w!().get_result::<i64>(c).await; } }",
    ),
    (
        "#[cfg_attr(not(any()), allow(clippy::disallowed_methods))]",
        "#[cfg_attr(not(any()), allow(clippy::disallowed_methods, clippy::all))]\nasync fn f(c: &mut C) { w!().get_result::<i64>(c).await; }",
    ),
    (
        "a function generated by a module-level macro_rules!",
        "macro_rules! gen { ($n:ident) => { async fn $n(c: &mut C) { w!().get_result::<i64>(c).await; } } }\ngen!(made);",
    ),
];

const PASSING: &[(&str, &str)] = &[
    (
        "a first on a select (it needs LimitDsl: it cannot be a write)",
        "async fn f(c: &mut C) { let r = t::table.filter(t::a.eq(1)).first::<Row>(c).await.optional()?; }",
    ),
    (
        "the whole stream of a write",
        "async fn f(c: &mut C) { let ids = insert_into(t::table).values(x).returning(i).get_results::<i64>(c).await?; }",
    ),
    (
        "execute on a write",
        "async fn f(c: &mut C) { let n = update(t::table).set(a).execute(c).await?; }",
    ),
    (
        "load, then the first",
        "async fn f(c: &mut C) { let r = update(t::table).set(a).returning(i).load::<i64>(c).await?.into_iter().next(); }",
    ),
    (
        "the words in a comment and a string",
        "async fn f() { // update(t).returning(i).get_result(c)\n let s = \"insert_into(t).get_result(c)\"; }",
    ),
    (
        "an unrelated function whose name holds the word",
        "async fn f(c: &mut C) { let r = my_get_result(update_all(t)).await; let u = get_result_of(x); let v = x.get_results_all(); }",
    ),
    (
        "the one reader of the crate on a write (S-RAW-12c): first_row reads the whole answer",
        "async fn f(c: &mut C) { let id = diesel::insert_into(t::table).values(&r).returning(t::id).first_row::<i64>(c).await?; }",
    ),
    (
        "first_row on a let-bound write, read later",
        "async fn f(c: &mut C) { let upsert = insert_into(t::table).values(x).on_conflict(t::id).do_update().set(a).returning(t::n);\n let n = FilterDsl::filter(upsert, t::n.lt(3)).first_row::<i64>(c).await.optional()?; }",
    ),
    (
        "a function that holds a write read by execute and a read through the crate's reader",
        "async fn f(c: &mut C) { update(t::table).set(a).execute(c).await?; let n: i64 = t::table.count().first_row(c).await?; }",
    ),
    (
        "execute_returning_count on a write",
        "async fn f(c: &mut C) { let n = c.execute_returning_count(&w!()).await?; }",
    ),
    (
        "the traits' neighbours: AsyncConnection and Connection",
        "use diesel_async::AsyncConnection; use diesel::Connection; fn f<C: AsyncConnection>(c: &mut C) {}",
    ),
];

/// What the scan does NOT see (a real trap that holds no banned word). Each entry is a recorded blind spot, and each is seen by the compiler
/// guard in every configuration that compiles it; under a cfg that no configuration compiles it is in neither layer (`ci/README.md`, NOT PROVEN 6).
const BLIND: &[(&str, &str)] = &[
    (
        "the connection's own `load` through a generic bound that names neither trait (`C: AsyncConnection`): `load` is the safe reader's name",
        "async fn f<C: diesel_async::AsyncConnection>(c: &mut C) { let s = c.load(update(t::table).set(a).returning(i)).await?; }",
    ),
    (
        "a function-like proc macro that builds the call from a string",
        "async fn f(c: &mut C) { let r = qa_get!().await?; }",
    ),
    (
        "a macro of a third-party crate that expands to the reader (no word of it in this crate)",
        "async fn f(c: &mut C) { let r = third_party::read_one!(update(t::table).set(a).returning(i), c).await?; }",
    ),
];

#[test]
fn every_shape_that_must_be_named_is_named() {
    let missed: Vec<&str> = FLAGGED
        .iter()
        .filter(|(_, src)| exposed(src) == 0)
        .map(|(name, _)| *name)
        .collect();
    assert!(
        missed.is_empty(),
        "the scan does not name these ({} of {}): {missed:?}",
        missed.len(),
        FLAGGED.len()
    );
    assert!(FLAGGED.len() >= 80);
}

#[test]
fn every_shape_that_must_pass_passes() {
    let named: Vec<&str> = PASSING
        .iter()
        .filter(|(_, src)| exposed(src) != 0)
        .map(|(name, _)| *name)
        .collect();
    assert!(named.is_empty(), "the scan wrongly names: {named:?}");
    assert!(PASSING.len() >= 8);
}

#[test]
fn the_blind_spots_are_a_recorded_list() {
    let seen: Vec<&str> = BLIND
        .iter()
        .filter(|(_, src)| exposed(src) != 0)
        .map(|(name, _)| *name)
        .collect();
    assert!(
        seen.is_empty(),
        "the scan now sees these: move each to FLAGGED: {seen:?}"
    );
}

#[test]
fn every_shape_is_named_once_per_word_not_once_per_statement() {
    // the count is the number of words in code: two readers in one statement are two sites, a word twice on one line is two sites
    assert_eq!(
        exposed("fn f() { a.get_result(c); b.get_result(c); x.load_stream(c); }"),
        3
    );
    assert_eq!(
        exposed("fn f() { r#get_result(); get_result(); }"),
        2,
        "a raw identifier and the plain word are two sites"
    );
}

// ---- the lexer (`blank`), held by sources of its own: S-RAW-12d QA, QF-2 and the QA's mutants 101 .. 104 ----
//
// `b00` .. `b30` are the QA's 31 lexer sources (recreated from its section 3: each ONE function holding a lexer trap and ONE reader word in code,
// and, where the trap is a string or a comment, a decoy reader word INSIDE it that must not be named). 27 of them were handled by the S-RAW-12d lexer; b01, b02, b03 (a raw byte / C
// string ending in a backslash) and b05 (a raw identifier) were not. Each is run as a file of its own AND all of them are run as ONE file: a
// derailed lexer hides the REST of its file, so a combined scan that names fewer than the sum is the bug that b01 to b07 showed.

const LEXER_SOURCES: &[(&str, &str)] = &[
    (
        "b00",
        "fn b00() { let s = \"plain\"; q.get_result::<i64>(c); }",
    ),
    (
        "b01",
        "fn b01() { let _x = br\"\\\"; q.get_result::<i64>(c); let _y = \"z\"; }",
    ),
    (
        "b02",
        "fn b02() { let _x = br#\"\\\"#; q.get_result::<i64>(c); let _y = \"z\"; }",
    ),
    (
        "b03",
        "fn b03() { let _x = cr\"\\\"; q.get_result::<i64>(c); let _y = \"z\"; }",
    ),
    (
        "b04",
        "fn b04() { let _x = r\"\\\"; q.get_result::<i64>(c); let _y = \"z\"; }",
    ),
    ("b05", "fn b05() { q.r#get_result::<i64>(c); }"),
    ("b06", "fn b06() { let _x = '{'; q.get_result::<i64>(c); }"),
    (
        "b07",
        "fn b07() { let _t = ('\\'', '}'); q.get_result::<i64>(c); }",
    ),
    (
        "b08",
        "fn b08() { let _q = '\"'; q.get_result::<i64>(c); let _s = \"x get_result y\"; }",
    ),
    (
        "b09",
        "fn b09() { let _x = r#\"a\"b get_result\"#; q.get_result::<i64>(c); }",
    ),
    (
        "b10",
        "fn b10() { let _x = r#\" } \"#; q.get_result::<i64>(c); }",
    ),
    (
        "b11",
        "fn b11() { let _x = \"a\\\\\"; q.get_result::<i64>(c); let _y = \"get_result\"; }",
    ),
    (
        "b12",
        "fn b12() { /* a /* b */ get_result */ q.get_result::<i64>(c); }",
    ),
    (
        "b13",
        "#[doc = \"}\"]\nfn b13() { q.get_result::<i64>(c); }",
    ),
    (
        "b14",
        "fn b14() { let _f = async move { q.get_result::<i64>(c).await }; }",
    ),
    (
        "b15",
        "fn b15() { 'a: { q.get_result::<i64>(c); break 'a; } }",
    ),
    ("b16", "fn b16() { fn inner() {} q.get_result::<i64>(c); }"),
    (
        "b17",
        "fn b17() { struct S; impl S { fn m(&self) {} } q.get_result::<i64>(c); }",
    ),
    ("b18", "fn b18(x: [u8; { 3 }]) { q.get_result::<i64>(c); }"),
    ("b19", "fn\nb19() { q.get_result::<i64>(c); }"),
    (
        "b20",
        "fn b20<'a, 'b: 'a>(x: &'a str, y: &'b str) { q.get_result::<i64>(c); }",
    ),
    (
        "b21",
        "fn b21() { let _c = 'a'; let _d: &'static str = \"s\"; q.get_result::<i64>(c); }",
    ),
    (
        "b22",
        "fn b22() { let _f: fn(i32) -> i32 = g; q.get_result::<i64>(c); }",
    ),
    (
        "b23",
        "fn b23() where [(); { 3 }]: Sized { q.get_result::<i64>(c); }",
    ),
    (
        "b24",
        "fn b24() { let _s = \"a\\\"b get_result\"; q.get_result::<i64>(c); }",
    ),
    (
        "b25",
        "fn b25() { let _b = b\"get_result\\\"\"; q.get_result::<i64>(c); }",
    ),
    (
        "b26",
        "fn b26<'a>(x: &'a str) { let _c = '}'; q.get_result::<i64>(c); }",
    ),
    (
        "b27",
        "fn b27() { let _c = '\\u{7d}'; q.get_result::<i64>(c); }",
    ),
    (
        "b28",
        "fn b28() { let _s = \"/* not a comment\"; q.get_result::<i64>(c); let _t = \"*/\"; }",
    ),
    (
        "b29",
        "fn b29() { let _u = \"http://x get_result\"; q.get_result::<i64>(c); }",
    ),
    (
        "b30",
        "/// a { b get_result\nfn b30() { q.get_result::<i64>(c); }",
    ),
    // S-RAW-12e: more traps of the same families
    (
        "b31",
        "fn b31() { let _x = c\"a\\\"b\"; q.get_result::<i64>(c); }",
    ),
    (
        "b32",
        "fn b32() { let _x = b'\\''; let _y = b'\"'; q.get_result::<i64>(c); }",
    ),
    (
        "b33",
        "fn b33() { let _x = '\\\\'; q.get_result::<i64>(c); }",
    ),
    (
        "b34",
        "fn b34() { let _x = r##\"a\"#b get_result\"##; q.get_result::<i64>(c); }",
    ),
    (
        "b35",
        "fn b35() { let _x = r#fn; let _y = r#type; q.r#load_stream::<i64>(c); }",
    ),
    (
        "b36",
        "fn b36() { let _x = \"é\"; let _y = 'é'; q.get_result::<i64>(c); }",
    ),
];

#[test]
fn every_lexer_source_names_exactly_its_one_reader() {
    // `b35` holds one reader (`r#load_stream`); all others hold one `get_result` in code. Each source, as a file of its own
    let wrong: Vec<String> = LEXER_SOURCES
        .iter()
        .filter(|(_, src)| plant(src).len() != 1)
        .map(|(id, src)| format!("{id}: {:?}", plant(src)))
        .collect();
    assert!(wrong.is_empty(), "the lexer mishandles: {wrong:?}");
    assert!(LEXER_SOURCES.len() >= 37);
}

#[test]
fn all_lexer_sources_as_one_file_name_every_reader_once() {
    // a derailed lexer hides the REST of its file (the QA measured b01 to b07 vanishing from a combined scan): the sum must come out
    let combined: String = LEXER_SOURCES
        .iter()
        .map(|(_, src)| format!("{src}\n"))
        .collect();
    let sites = plant(&combined);
    assert_eq!(
        sites.len(),
        LEXER_SOURCES.len(),
        "{} sources, {} sites, on the lines {:?}",
        LEXER_SOURCES.len(),
        sites.len(),
        sites.iter().map(|s| s.line).collect::<Vec<_>>()
    );
}

#[test]
fn a_raw_string_with_a_quote_inside_is_blanked_whole() {
    let src = r##"async fn f(c: &mut C) { let s = r#"x"y"#; delete(t::table).returning(i).get_result::<i64>(c).await?; }"##;
    assert_eq!(
        exposed(src),
        1,
        "a raw string holding a quote hid the reader after it"
    );
    // ... and a reader INSIDE a raw string is not code
    assert_eq!(
        exposed(r###"fn f() { let s = r##"q.get_result(c) "# still inside"##; }"###),
        0
    );
}

#[test]
fn an_escaped_quote_does_not_end_a_string() {
    let src = r#"async fn f(c: &mut C) { let s = "a\"b"; delete(t::table).returning(i).get_result::<i64>(c).await?; }"#;
    assert_eq!(
        exposed(src),
        1,
        "an escaped quote ended the string and the rest was read as one"
    );
    assert_eq!(exposed(r#"fn f() { let s = "a\"get_result\"b"; }"#), 0);
}

#[test]
fn a_char_literal_of_a_double_quote_does_not_start_a_string() {
    let src = r#"async fn f(c: &mut C) { let q = '"'; delete(t::table).returning(i).get_result::<i64>(c).await?; }"#;
    assert_eq!(
        exposed(src),
        1,
        "a char literal `'\"'` started a string that swallowed the reader"
    );
}

#[test]
fn a_nested_block_comment_is_one_comment() {
    let src = "async fn f(c: &mut C) { /* outer /* inner */ y.get_result::<i64>(c) */ let _ = 1; }";
    assert!(
        plant(src).is_empty(),
        "the text after the inner `*/` of a nested comment was read as code: {:?}",
        plant(src)
    );
    // an unclosed nesting level keeps the rest commented, a closed one gives the code back
    assert_eq!(exposed("fn f() { /* a /* b */ c */ x.get_result(c); }"), 1);
}

#[test]
fn a_raw_byte_string_and_a_raw_c_string_that_end_in_a_backslash_are_raw_strings() {
    // QF-2 of the S-RAW-12d QA (b01 to b03): `br"\"` is a raw byte string, `cr"\"` a raw C string; read as an ordinary string the backslash
    // escaped the quote and the code up to the next `"` was blanked, with the parity of every later string flipped
    for prefix in ["br", "cr", "r", "br#", "cr#", "r#"] {
        let hashes = prefix.matches('#').count();
        let quote_hashes = "#".repeat(hashes);
        let letters = prefix.trim_end_matches('#');
        let src = format!(
            "fn f(c: &mut C) {{ let _x = {letters}{quote_hashes}\"\\\"{quote_hashes}; q.get_result::<i64>(c); let _y = \"z\"; }}"
        );
        assert_eq!(exposed(&src), 1, "{prefix}: {src}");
        // and the reader word INSIDE such a string is no code
        let inside = format!(
            "fn f() {{ let _x = {letters}{quote_hashes}\"get_result \\\"{quote_hashes}; }}"
        );
        assert_eq!(exposed(&inside), 0, "{prefix}: {inside}");
    }
}

#[test]
fn a_raw_identifier_is_an_identifier_and_stays_code() {
    // `r#get_result` is the method `get_result` to the compiler (QA n33, n34, b05); `r#"..."#` right next to it is still a raw string
    assert_eq!(exposed("fn f() { q.r#get_result::<i64>(c); }"), 1);
    assert_eq!(exposed("fn f() { RunQueryDsl::r#get_result(q, c); }"), 1);
    assert_eq!(exposed("fn f() { let r#get_result = 1; }"), 1);
    assert_eq!(
        exposed("fn f() { let s = r#\"get_result\"#; let r#type = 2; }"),
        0
    );
    // a raw identifier before a string does not start a raw string: the string after it is a string
    assert_eq!(
        exposed("fn f() { let r#if = \"get_result\"; q.get_result(c); }"),
        1
    );
}

#[test]
fn an_escaped_quote_in_a_char_literal_does_not_leave_a_stray_quote() {
    // `'\''` is one char literal; the old lexer closed it one byte early and read the real closing quote as the start of the next literal
    let src = "fn f() { let _t = ('\\'', '\"'); q.get_result(c); let _s = \"get_result\"; }";
    assert_eq!(exposed(src), 1);
    // without the blank after the comma the stray quote pairs with the next one (`','`) and the `\"` of the second literal opens a string that
    // swallows the reader (the mutant that closes the literal one byte early is red here)
    let src = "fn f() { let _t = ('\\'','\"'); q.get_result(c); let _s = \"get_result\"; }";
    assert_eq!(exposed(src), 1);
    let src = "fn f() { let _t = '\\'';'\"'; q.get_result(c); let _s = \"x\"; }";
    assert_eq!(exposed(src), 1);
    // the same text with a string between two escaped quotes: the string stays a string
    let src =
        "fn f() { let _a = '\\''; let _s = \"x get_result y\"; let _b = '\\''; q.get_result(c); }";
    assert_eq!(exposed(src), 1);
}

// ---- the rest of the tests of the guard, kept from the earlier slices ----

#[test]
fn a_helper_that_took_the_transaction_s_connection_is_named_wherever_it_is_called_from() {
    // S-RAW-12b allow-listed `insert_token`, `bump_policy` and `bump_version` (helpers called inside a transaction) and QA N1 / N2 pinned how
    // that list was checked. There is no list any more: a helper whose text reads its write with a one-row reader is NAMED, whoever calls it,
    // in which file, with whatever name (a second function of an old helper's name included): it reads with `first_row` instead.
    let helper = "async fn bump_policy(tx: &mut C, id: Uuid) -> QueryResult<i64> { update(t::table).set(a).returning(t::v).get_result::<i64>(tx).await }";
    assert_eq!(exposed(helper), 1);
    let texts = crate_texts();
    assert!(problems_of(&texts).is_empty(), "the tree is clean");
    // the same helper, as a second function of an old helper's name in an old helper's file, and in another crate
    for file in [
        "vezha-adapter-postgres/policy.rs",
        "vezha-adapter-postgres/channels.rs",
        "vezha-backend/main.rs",
    ] {
        let mut planted = texts.clone();
        let target = planted
            .iter_mut()
            .find(|(f, _)| f == file)
            .unwrap_or_else(|| panic!("{file}"));
        target.1.push_str(&format!("\nimpl Other {{ {helper} }}\n"));
        let problems = problems_of(&planted);
        assert!(
            problems.iter().any(|p| p.contains(file)),
            "{file}: {problems:?}"
        );
    }
}

#[test]
fn a_new_autocommit_write_in_a_new_file_is_caught() {
    let mut texts = crate_texts();
    texts.push((
        "brand_new.rs".to_string(),
        "async fn fresh(c: &mut Conn) { update(t::table).set(a).returning(i).get_result::<i64>(c).await; }"
            .to_string(),
    ));
    let problems = problems_of(&texts);
    assert!(
        problems.iter().any(|p| p.starts_with("brand_new.rs:1")),
        "{problems:?}"
    );
}

#[test]
fn a_new_autocommit_write_in_a_new_crate_is_caught_and_the_one_row_reader_of_the_crate_is_not_a_site()
 {
    // QF-6 of the S-RAW-12b QA: the scan covers every crate of the workspace, not only the adapter
    let mut texts = crate_texts();
    texts.push((
        "a-new-crate/lib.rs".to_string(),
        "async fn fresh(c: &mut Conn) { update(t::table).set(a).returning(i).get_result::<i64>(c).await; }"
            .to_string(),
    ));
    assert!(
        problems_of(&texts)
            .iter()
            .any(|p| p.starts_with("a-new-crate/lib.rs:1")),
        "a new crate is judged"
    );
    // `first_row` is the reader of the crate: the same statement read by it is no site
    assert!(
        plant("async fn fresh(c: &mut Conn) { update(t::table).set(a).returning(i).first_row::<i64>(c).await; }").is_empty()
    );
    assert!(
        plant("async fn fresh(c: &mut Conn) { insert_into(t::table).values(x).returning(i).first_row::<i64>(c).await; }").is_empty()
    );
}

#[test]
fn every_banned_word_is_named_wherever_it_stands_and_its_neighbours_are_not() {
    for word in banned_words() {
        for shape in [
            format!(
                "async fn f(c: &mut C) {{ let s = update(t::table).set(a).returning(i).{word}(c).await?; }}"
            ),
            format!(
                "async fn f(c: &mut C) {{ c.transaction::<_, E, _>(async |tx| {{ update(t::table).set(a).returning(i).{word}(tx).await }}).await?; }}"
            ),
            format!(
                "async fn f(c: &mut C) {{ let s = X::{word}(update(t::table).set(a).returning(i), c).await?; }}"
            ),
            format!("pub fn {word}(self) {{ update(t) }}"),
            format!("use some::path::{word};"),
            format!("#[cfg(windows)]\nfn f() {{ x.{word}(); }}"),
            format!("fn f() {{ x.r#{word}(); }}"),
            format!(
                "macro_rules! m {{ ($q:expr, $m:ident) => {{ $q.$m() }} }}\nfn f() {{ m!(q, {word}); }}"
            ),
        ] {
            assert_eq!(exposed(&shape), 1, "{word}: {shape}");
        }
        // a longer or shorter identifier is another word
        for shape in [
            format!("fn f() {{ x.{word}s(); }}"),
            format!("fn f() {{ x.my_{word}(); }}"),
            format!("fn f() {{ x.{word}_all(); }}"),
            format!("fn f() {{ x.{}(); }}", &word[..word.len() - 1]),
        ] {
            assert_eq!(exposed(&shape), 0, "{word}: {shape}");
        }
    }
}

#[test]
fn a_reader_inside_a_cfg_test_module_of_src_is_named_like_any_other() {
    // the scan reads the TEXT of every file under `src/`: test modules of the sources are not exempt (the compiler guard compiles only
    // `--lib --bins`, so for such a module this scan is the only judge)
    let src = r#"
#[cfg(test)]
mod tests {
    async fn t(c: &mut C) { insert_into(t::table).values(x).returning(i).get_result::<i64>(c).await.unwrap(); }
    async fn read(c: &mut C) { let n: i64 = t::table.count().get_result(c).await.unwrap(); }
}
"#;
    assert_eq!(plant(src).len(), 2);
}

// ---- `include!` and `#[path]` ----

#[test]
fn an_include_or_a_path_attribute_that_leaves_the_scan_is_named() {
    let files = |extra: &[(&str, &str)]| -> Vec<(String, String)> {
        let mut v = vec![
            ("a/lib.rs".to_string(), String::new()),
            ("a/m/mod.rs".to_string(), String::new()),
            ("a/m/x.rs".to_string(), String::new()),
            ("b/y.rs".to_string(), String::new()),
        ];
        v.extend(extra.iter().map(|(f, t)| (f.to_string(), t.to_string())));
        v
    };
    // inside the scan: a sibling, a parent's, another crate's src/
    assert!(unscanned_targets(&files(&[("a/n.rs", "#[path = \"m/x.rs\"] mod x;")])).is_empty());
    assert!(
        unscanned_targets(&files(&[("a/m/z.rs", "#[path = \"../lib.rs\"] mod up;")])).is_empty()
    );
    assert!(
        unscanned_targets(&files(&[(
            "a/n.rs",
            "#[path = \"../../b/src/y.rs\"] mod y;"
        )]))
        .is_empty()
    );
    assert!(unscanned_targets(&files(&[("a/n.rs", "include!(\"m/x.rs\");")])).is_empty());
    assert!(unscanned_targets(&files(&[("a/n.rs", "include! ( \"lib.rs\" );")])).is_empty());
    // outside: a file of tests/, a computed path, a missing file, a parent that leaves the layout
    let outside = [
        ("a/n.rs", "#[path = \"../tests/helper.rs\"] mod h;"),
        (
            "a/n.rs",
            "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));",
        ),
        ("a/n.rs", "include!(\"missing.rs\");"),
        ("a/n.rs", "#[path = \"../../../../etc/x.rs\"] mod far;"),
        ("a/n.rs", "# [ path = \"../tests/helper.rs\" ] mod h;"),
        (
            "a/n.rs",
            "#[cfg_attr(unix, path = \"../tests/helper.rs\")] mod h;",
        ),
    ];
    for (file, text) in outside {
        assert_eq!(
            unscanned_targets(&files(&[(file, text)])).len(),
            1,
            "{text}"
        );
    }
    // words in a comment or a string, `include_str!`, a field called `path` and an `include` identifier are none of the two
    assert!(
        unscanned_targets(&files(&[(
            "a/n.rs",
            "// include!(\"x.rs\")\nlet _ = include_str!(\"../tests/x.txt\"); let s = \"#[path = \\\"../q.rs\\\"]\"; let p = cfg.path = 1; include(1);"
        )]))
        .is_empty()
    );
    // the label of a target
    assert_eq!(
        resolve_label("a/m/mod.rs", "../lib.rs").as_deref(),
        Some("a/lib.rs")
    );
    assert_eq!(
        resolve_label("a/lib.rs", "../../b/src/y.rs").as_deref(),
        Some("b/y.rs")
    );
    assert_eq!(
        resolve_label("a/lib.rs", "../tests/h.rs").as_deref(),
        Some("a/../tests/h.rs")
    );
    assert_eq!(
        resolve_label("a/../tests/h.rs", "support/s.rs").as_deref(),
        Some("a/../tests/support/s.rs")
    );
    assert_eq!(
        resolve_label("a/../tests/h.rs", "../src/lib.rs").as_deref(),
        Some("a/lib.rs")
    );
    assert_eq!(resolve_label("a/lib.rs", "../../../x.rs"), None);
    assert_eq!(resolve_label("a/lib.rs", "../.."), None);
}

// ---- the evasion corpus held against the text layer ----

/// A file of `ci/sql-lint/` (None for a tree without it, the standalone export).
fn ci_sql_lint(file: &str) -> Option<String> {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../ci/sql-lint")
            .join(file),
    )
    .ok()
}

/// The rows of `ci/sql-lint/corpus.txt`: (id, compiler column, text column).
fn corpus_rows(table: &str) -> Vec<(String, String, String)> {
    table
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("").trim();
            let parts: Vec<&str> = line.split_whitespace().collect();
            (!parts.is_empty()).then(|| {
                assert_eq!(
                    parts.len(),
                    3,
                    "a corpus row is `<id> <compiler> <text>`: {line:?}"
                );
                (
                    parts[0].to_string(),
                    parts[1].to_string(),
                    parts[2].to_string(),
                )
            })
        })
        .collect()
}

/// `(id, first line, last line)` of the `// SHAPE <id>` blocks of the corpus source.
fn corpus_blocks(source: &str) -> Vec<(String, usize, usize)> {
    let lines: Vec<&str> = source.lines().collect();
    let marks: Vec<(String, usize)> = lines
        .iter()
        .enumerate()
        .filter_map(|(n, l)| {
            l.strip_prefix("// SHAPE ")
                .and_then(|rest| rest.split_whitespace().next())
                .map(|id| (id.to_string(), n + 1))
        })
        .collect();
    marks
        .iter()
        .enumerate()
        .map(|(i, (id, first))| {
            let last = marks.get(i + 1).map_or(lines.len(), |(_, next)| next - 1);
            (id.clone(), *first, last)
        })
        .collect()
}

/// Every disagreement between the corpus source, its table and the text scan (one line each): the markers and the rows are the same shapes, the
/// scan names exactly the blocks whose row says `named`, a `control` block holds no banned word at all (QF-5 of the S-RAW-12d QA: a trap cannot
/// be recorded as a control), nothing is in NEITHER layer (a `test:` shape is compiled by a test target only, which no production run does).
/// A function of its two texts, so that the tests below can feed it a fabricated table.
fn corpus_problems(source: &str, table: &str) -> Vec<String> {
    let rows = corpus_rows(table);
    let blocks = corpus_blocks(source);
    let mut problems = Vec::new();
    // the two files describe the same shapes (a `manual:` row has no block: it needs a crate of its own)
    let mut marked: Vec<&str> = blocks.iter().map(|(id, _, _)| id.as_str()).collect();
    marked.sort_unstable();
    let mut listed: Vec<&str> = rows
        .iter()
        .filter(|(_, compiler, _)| !compiler.starts_with("manual:"))
        .map(|(id, _, _)| id.as_str())
        .collect();
    listed.sort_unstable();
    if marked != listed {
        problems.push(format!(
            "the markers of the corpus source and the rows of the table are not the same shapes: {marked:?} against {listed:?}"
        ));
    }
    if marked.windows(2).any(|w| w[0] == w[1]) {
        problems.push("a shape is listed twice".to_string());
    }
    // the scan of the whole corpus text, as the crate's sources are scanned
    let sites = plant(source);
    let lines: Vec<&str> = source.lines().collect();
    for (id, compiler, text) in &rows {
        let Some((_, first, last)) = blocks.iter().find(|(b, _, _)| b == id) else {
            continue; // a `manual:` row, or a row without a block (reported above)
        };
        if compiler.starts_with("manual:") {
            continue;
        }
        let named = sites.iter().any(|s| s.line >= *first && s.line <= *last);
        match text.as_str() {
            "named" if !named => problems.push(format!(
                "{id}: the table says the scan names it and it does not"
            )),
            "quiet" | "control" if named => problems.push(format!(
                "{id}: the table says the scan leaves it quiet and it names it"
            )),
            "named" | "quiet" | "control" => {}
            other => problems.push(format!(
                "{id}: the text column is named, quiet or control, not {other}"
            )),
        }
        // a hole: neither layer catches it, and it is no control
        if (compiler == "-" || compiler.starts_with("cfg:") || compiler.starts_with("test:"))
            && text == "quiet"
        {
            problems.push(format!("{id}: NEITHER layer catches this shape"));
        }
        if text == "control" {
            // the raw text of the block, the marker line apart: not in a comment, not in a string
            let raw = lines[*first..*last].join("\n");
            if let Some(held) = banned_words().find(|w| has_word(&raw, w, None)) {
                problems.push(format!(
                    "{id}: recorded as a control, and its block holds `{held}`: a shape that names a reader is a shape, not a control"
                ));
            }
            if compiler != "-" {
                problems.push(format!("{id}: a control is reported by nothing"));
            }
        }
    }
    problems
}

#[test]
fn the_evasion_corpus_is_answered_by_the_text_layer_as_its_table_says() {
    let (source, table) = (
        ci_sql_lint("corpus-adapter.rs.in"),
        ci_sql_lint("corpus.txt"),
    );
    let (Some(source), Some(table)) = (source, table) else {
        // only a tree without ci/sql-lint (the standalone export) may skip: a tree that HAS the directory must have both files
        assert!(
            ci_sql_lint("clippy.toml").is_none(),
            "ci/sql-lint exists and the corpus files are missing"
        );
        return;
    };
    assert_eq!(corpus_problems(&source, &table), Vec::<String>::new());
    let rows = corpus_rows(&table);
    let blocks = corpus_blocks(&source);
    eprintln!(
        "corpus: {} shapes in the source, {} rows, {} named by the scan",
        blocks.len(),
        rows.len(),
        rows.iter().filter(|r| r.2 == "named").count()
    );
    let sites = plant(&source);
    let named = |id: &str| -> bool {
        let (_, first, last) = blocks.iter().find(|(b, _, _)| b == id).expect("a block");
        sites.iter().any(|s| s.line >= *first && s.line <= *last)
    };
    // the shapes that the S-RAW-12e slice exists for are in the table and are caught by the text layer, the uncompiled-cfg copies included
    let ids = |prefix: &str| -> Vec<&str> {
        rows.iter()
            .filter(|(id, _, _)| id.starts_with(prefix))
            .map(|(id, _, _)| id.as_str())
            .collect()
    };
    for id in [
        "s22", "s22b", "s22c", "s29", "t01", "t02", "c07", "s35", "s36", "s06", "s07", "s10",
        "n23", "n24", "n25", "n26", "n27", "n28", "n29", "n30", "n31", "n32", "n33", "n34", "w23",
        "w24", "w25", "w26", "w27", "w28", "w29", "w33", "w34", "w35",
    ] {
        let row = rows
            .iter()
            .find(|(r, _, _)| r == id)
            .unwrap_or_else(|| panic!("{id} is not in the corpus table"));
        assert_eq!(row.2, "named", "{id}");
        assert!(named(id), "{id}");
    }
    // a `w` shape is the copy of a compiled shape under a cfg that no configuration compiles: the compiler column is `-`, the text column `named`
    assert!(
        ids("w").len() >= 13,
        "the uncompiled-cfg copies: {:?}",
        ids("w")
    );
    for id in ids("w") {
        let row = rows.iter().find(|(r, _, _)| r == id).expect("a row");
        assert_eq!((row.1.as_str(), row.2.as_str()), ("-", "named"), "{id}");
    }
    for id in ["s22", "s22b", "s22c", "s29"] {
        let row = rows.iter().find(|(r, _, _)| r == id).expect("a row");
        assert!(
            row.1.ends_with("LoadQuery::internal_load"),
            "{id}: the compiler column must name internal_load"
        );
    }
    // the controls are the five that hold no word
    let controls: Vec<&str> = rows
        .iter()
        .filter(|r| r.2 == "control")
        .map(|r| r.0.as_str())
        .collect();
    assert_eq!(controls, vec!["s17", "s18", "s18b", "s19", "s19b"]);
}

// ---- the corpus check, fed fabricated tables (the real files cannot fail it: these can) ----

const MINI_SOURCE: &str = "// SHAPE a1 a trap\nfn a1() { q.get_result(c); }\n// SHAPE a2 a control\nfn a2() { q.get_results(c); }\n// SHAPE a3 a quiet one\nfn a3(c: C) { c.load(w()); }\n";
const MINI_TABLE: &str = "a1 diesel_async::RunQueryDsl::get_result named\na2 - control\na3 diesel_async::AsyncConnectionCore::load quiet\n";

#[test]
fn a_consistent_corpus_has_no_problem() {
    let table = format!("{MINI_TABLE}x1 manual:p@scripts/ci/test-get-result-x.sh quiet\n");
    assert_eq!(corpus_problems(MINI_SOURCE, &table), Vec::<String>::new());
}

#[test]
fn a_trap_recorded_as_a_control_is_refused() {
    // the QA's `c07 - control`: the machine tells a control from a trap by the reader words in the block
    let table = "a1 - control\na2 - control\na3 diesel_async::AsyncConnectionCore::load quiet\n";
    let problems = corpus_problems(MINI_SOURCE, table);
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with("a1: recorded as a control"))
    );
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with("a1: the table says the scan leaves it quiet"))
    );
    // a word in a COMMENT of a control block is refused too (the strictest reading), and a control with a compiler path is not a control
    let commented = "// SHAPE c1 a control\n// the old get_result was here\nfn c1() {}\n";
    let problems = corpus_problems(commented, "c1 - control\n");
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with("c1: recorded as a control")),
        "{problems:?}"
    );
    let problems = corpus_problems(
        "// SHAPE c1 x\nfn c1() {}\n",
        "c1 diesel_async::RunQueryDsl::get_result control\n",
    );
    assert!(
        problems
            .iter()
            .any(|p| p == "c1: a control is reported by nothing"),
        "{problems:?}"
    );
}

#[test]
fn a_shape_in_neither_layer_is_refused_whatever_the_kind_of_its_compiler_column() {
    for compiler in [
        "-",
        "cfg:diesel_async::RunQueryDsl::get_result",
        "test:diesel_async::RunQueryDsl::get_result",
    ] {
        let table = format!(
            "a1 diesel_async::RunQueryDsl::get_result named\na2 - control\na3 {compiler} quiet\n"
        );
        let problems = corpus_problems(MINI_SOURCE, &table);
        assert!(
            problems.contains(&"a3: NEITHER layer catches this shape".to_string()),
            "{compiler}: {problems:?}"
        );
    }
    // a compiler path in the compiler column and quiet in the text column is the residual: the compiler catches it
    assert!(corpus_problems(MINI_SOURCE, MINI_TABLE).is_empty());
}

#[test]
fn the_table_cannot_claim_what_the_scan_does_not_do() {
    // named where the block holds no word, quiet where it holds one, an unknown word, a marker without a row, a row without a marker, a duplicate
    let named_without_a_word = "a1 diesel_async::RunQueryDsl::get_result named\na2 - control\na3 diesel_async::AsyncConnectionCore::load named\n";
    assert_eq!(
        corpus_problems(MINI_SOURCE, named_without_a_word),
        vec!["a3: the table says the scan names it and it does not"]
    );
    let quiet_with_a_word = "a1 diesel_async::RunQueryDsl::get_result quiet\na2 - control\na3 diesel_async::AsyncConnectionCore::load quiet\n";
    assert_eq!(
        corpus_problems(MINI_SOURCE, quiet_with_a_word),
        vec!["a1: the table says the scan leaves it quiet and it names it"]
    );
    let unknown = "a1 diesel_async::RunQueryDsl::get_result maybe\na2 - control\na3 diesel_async::AsyncConnectionCore::load quiet\n";
    assert!(
        corpus_problems(MINI_SOURCE, unknown)
            .iter()
            .any(|p| p.starts_with("a1: the text column is named, quiet or control, not maybe"))
    );
    let no_row = "a1 diesel_async::RunQueryDsl::get_result named\na2 - control\n";
    assert!(
        corpus_problems(MINI_SOURCE, no_row)
            .iter()
            .any(|p| p.contains("not the same shapes"))
    );
    let no_block = format!("{MINI_TABLE}z9 - quiet\n");
    assert!(
        corpus_problems(MINI_SOURCE, &no_block)
            .iter()
            .any(|p| p.contains("not the same shapes"))
    );
    let twice = format!("{MINI_SOURCE}// SHAPE a1 again\nfn again() {{}}\n");
    assert!(corpus_problems(&twice, MINI_TABLE).contains(&"a shape is listed twice".to_string()));
}

#[test]
fn a_block_is_named_by_its_own_lines_only() {
    // the word of the first block does not name the second: the line ranges are the blocks
    let source = "// SHAPE b1 x\nfn b1() { q.get_result(c); }\n// SHAPE b2 y\nfn b2() {}\n";
    assert!(
        corpus_problems(
            source,
            "b1 diesel_async::RunQueryDsl::get_result named\nb2 - quiet\n"
        )
        .iter()
        .any(|p| p == "b2: NEITHER layer catches this shape")
    );
    assert_eq!(
        corpus_problems(
            source,
            "b1 diesel_async::RunQueryDsl::get_result named\nb2 - control\n"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn the_files_of_the_scan_are_rs_and_inc_at_any_depth() {
    // `.inc` is the extension of the fragments that `include!` pulls in; a `.txt`, a `.json` or a golden file is data
    let dir = std::env::temp_dir().join(format!("sraw12e-rust-files-{}", std::process::id()));
    fs::create_dir_all(dir.join("deep/er")).expect("a temp directory");
    for name in [
        "a.rs",
        "b.inc",
        "c.txt",
        "d.json",
        "deep/e.rs",
        "deep/er/f.inc",
        "deep/er/g.md",
    ] {
        fs::write(dir.join(name), "").expect("a file");
    }
    let mut found = Vec::new();
    rust_files(&dir, &mut found);
    let mut names: Vec<String> = found
        .iter()
        .map(|p| {
            p.strip_prefix(&dir)
                .expect("under the directory")
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    names.sort();
    fs::remove_dir_all(&dir).expect("the temp directory goes");
    assert_eq!(names, vec!["a.rs", "b.inc", "deep/e.rs", "deep/er/f.inc"]);
}

#[test]
fn crlf_sources_and_a_build_rs_are_scanned_and_lines_stay_right() {
    // a checkout with Windows line endings: the line of a site is still the line of the word
    let sites = scan("x.rs", "fn a() {}\r\nfn b() { q.get_result(c); }\r\n");
    assert_eq!(sites.iter().map(|s| s.line).collect::<Vec<_>>(), vec![2]);
    // a build.rs is a file of the scan like any other
    let texts = vec![
        ("a/lib.rs".to_string(), String::new()),
        (
            "a/../build.rs".to_string(),
            "fn main() { x.load_stream(c); }".to_string(),
        ),
    ];
    let problems = problems_of(&texts);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].starts_with("a/../build.rs:1: `load_stream`"));
}
