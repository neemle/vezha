use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    unsafe {
        std::env::set_var("PROTOC", protoc);
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_root = manifest_dir.join("../../../proto");
    let proto_files = [
        "vezha/v1/common.proto",
        "vezha/v1/events.proto",
        "vezha/v1/agent_control.proto",
        "vezha/v1/enrollment.proto",
    ];

    let files: Vec<PathBuf> = proto_files
        .iter()
        .map(|relative| proto_root.join(relative))
        .collect();

    for file in &files {
        println!("cargo:rerun-if-changed={}", file.display());
    }
    println!("cargo:rerun-if-changed={}", proto_root.display());

    source_corpus(&manifest_dir)?;
    module_tree_corpus(
        &manifest_dir.join("src"),
        "grpc_modes",
        &PathBuf::from(std::env::var("OUT_DIR")?),
    )?;

    tonic_prost_build::configure()
        .build_server(true)
        .build_client(false)
        .compile_protos(&files, std::slice::from_ref(&proto_root))?;

    Ok(())
}

/// VEZHA-37 S0: the source corpus of the source-scanning tests. Many tests read the production source of the
/// business API as one text (`crate::source_corpus::MAIN`) and look for the code shape of a handler; the main.rs split
/// moves that code into `app_state.rs`, `bootstrap/`, `http/`, `integration/` and `mcp/`. The corpus is the
/// concatenation of those files in a fixed order with `main.rs` LAST (the tests that cut the text at the inline test
/// module of main.rs keep every other file), so a file that a slice adds is picked up without a list to maintain.
/// The file is only rewritten when its content changes. The `pub(crate)` the mover adds is left out of the text (see
/// below).
fn source_corpus(manifest_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let src = manifest_dir.join("src");
    println!("cargo:rerun-if-changed={}", src.display());

    let mut files: Vec<PathBuf> = Vec::new();
    for single in ["app_state.rs", "compat.rs"] {
        let path = src.join(single);
        if path.is_file() {
            files.push(path);
        }
    }
    for dir in ["bootstrap", "http", "integration", "mcp"] {
        collect_rs_files(&src.join(dir), &mut files)?;
    }
    files.push(src.join("main.rs"));

    let main_rs = src.join("main.rs");
    let mut corpus = String::new();
    for file in &files {
        // LF whatever the checkout holds (`core.autocrlf=true` writes CRLF): the scans cut this text at `\n}\n` and at
        // `\nasync fn name(`, as the gRPC corpus below already does
        let text = std::fs::read_to_string(file)?.replace("\r\n", "\n");
        if *file == main_rs {
            corpus.push_str(&text);
        } else {
            // The mover adds `pub(crate)` to the items, fields and methods it moves (siblings and tests are no
            // longer descendants of the module that defined them). The scans were written against the text main.rs
            // had (they find `\nasync fn name(` at the start of a line), so the corpus shows the moved code
            // without that visibility.
            for line in text.split_inclusive('\n') {
                let body = line.trim_start_matches(' ');
                let indent = &line[..line.len() - body.len()];
                corpus.push_str(indent);
                corpus.push_str(body.strip_prefix("pub(crate) ").unwrap_or(body));
            }
        }
        if !corpus.ends_with('\n') {
            corpus.push('\n');
        }
    }

    // The list of the files the corpus holds (paths below `src/`, `/` separated, one per line, the same order,
    // `main.rs` last): the single source of truth for a test that has to walk the production files of the main
    // family one by one (`crate::source_corpus::FILES`), so that it cannot go blind to a directory the corpus has.
    let mut listing = String::new();
    for file in &files {
        let relative = file.strip_prefix(&src)?;
        listing.push_str(&relative.to_string_lossy().replace('\\', "/"));
        listing.push('\n');
    }

    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);
    write_if_changed(&out_dir.join("source_corpus_main.txt"), &corpus)?;
    write_if_changed(&out_dir.join("source_corpus_files.txt"), &listing)?;
    Ok(())
}

/// Writes `content` to `path` unless the file already holds exactly that (no needless rebuild of the crate).
fn write_if_changed(path: &Path, content: &str) -> Result<(), Box<dyn std::error::Error>> {
    if std::fs::read_to_string(path).ok().as_deref() != Some(content) {
        std::fs::write(path, content)?;
    }
    Ok(())
}

/// Every `.rs` file below `dir` (when it exists), sorted by path, appended to `files`.
fn collect_rs_files(
    dir: &Path,
    files: &mut Vec<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<_, _>>()?;
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, files)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
    Ok(())
}

/// What a file of a module tree is to the scanning tests (VEZHA-37 G1a).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The module's own file (`grpc_modes.rs`).
    Root,
    /// A child file reached by `mod x;` declarations that are not `#[cfg(test)]` all the way down.
    Production,
    /// A child file only a `#[cfg(test)]` declaration reaches (the unit tests, their helpers and probes).
    Test,
    /// A `.rs` file below the module's directory that no declaration reaches (the compiler never reads it).
    Orphan,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Kind::Root => "root",
            Kind::Production => "production",
            Kind::Test => "test",
            Kind::Orphan => "orphan",
        }
    }
}

/// VEZHA-37 G1a: the source corpus of ONE module tree (`grpc_modes.rs` and the child modules below `grpc_modes/`,
/// recursively), so that the scanning tests do not read a single file: the cut of a cluster out of the root file
/// into a child module (VEZHA-37 G1) must not blind them. The child files are found the way the compiler finds
/// them: from the `mod x;` declarations of the root (and, recursively, of each child), with a `#[cfg(test)]`
/// above a declaration making the file a TEST file; no list to maintain, a new child file is picked up. Three
/// generated files, all written only when their content changes (no needless rebuild) and all deterministic (the
/// root first, then the other files sorted by path, line endings normalised to `\n`, no timestamps):
///
/// * `source_corpus_<name>.txt`: the text of the root and of every production child, whole files, in that order,
///   each file ending in a newline, nothing added or removed (`crate::source_corpus::GRPC_MODES`);
/// * `source_corpus_<name>_production.txt`: the same files, each cut at ITS first `#[cfg(test)]` module (the line
///   `#[cfg(test)]` directly followed by a `mod` line, at the start of a line: the rule of `production_code_only`),
///   so that a test module declared early in one file cannot hide the production code of the others
///   (`GRPC_MODES_PRODUCTION`);
/// * `source_corpus_<name>_files.txt`: one line per file of the tree, test files and orphans included, `kind path`
///   and, for the root and the production children, the byte offsets `start end production_start production_end`
///   of the file in the two texts above (`GRPC_MODES_FILES`); `-` where a file has no text in the corpus.
///
/// Test files are listed but their text is not in the corpus: a scan that says "the production code does not
/// contain X" must not find X in the tests that say so.
fn module_tree_corpus(
    src: &Path,
    name: &str,
    out_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let root_rel = format!("{name}.rs");
    for watched in [src.join(&root_rel), src.join(name)] {
        if watched.exists() {
            println!("cargo:rerun-if-changed={}", watched.display());
        }
    }

    let mut files: Vec<(String, Kind)> = vec![(root_rel.clone(), Kind::Root)];
    let mut queue: Vec<(String, Kind)> = vec![(root_rel, Kind::Root)];
    while let Some((rel, kind)) = queue.pop() {
        let text = std::fs::read_to_string(src.join(&rel))?.replace("\r\n", "\n");
        let children_dir = match rel.strip_suffix("/mod.rs") {
            Some(parent) => parent.to_string(),
            None => rel.trim_end_matches(".rs").to_string(),
        };
        for (child, test_only) in declared_modules(&text) {
            let found = [
                format!("{children_dir}/{child}.rs"),
                format!("{children_dir}/{child}/mod.rs"),
            ]
            .into_iter()
            .find(|candidate| src.join(candidate).is_file());
            let Some(found) = found else { continue };
            if files.iter().any(|(known, _)| *known == found) {
                continue;
            }
            let child_kind = if kind == Kind::Test || test_only {
                Kind::Test
            } else {
                Kind::Production
            };
            files.push((found.clone(), child_kind));
            queue.push((found, child_kind));
        }
    }
    let mut on_disk: Vec<PathBuf> = Vec::new();
    collect_rs_files(&src.join(name), &mut on_disk)?;
    for path in on_disk {
        let rel = path.strip_prefix(src)?.to_string_lossy().replace('\\', "/");
        if !files.iter().any(|(known, _)| *known == rel) {
            files.push((rel, Kind::Orphan));
        }
    }
    // the root first, then every other file sorted by its path
    files.sort_by(|a, b| (a.1 != Kind::Root, &a.0).cmp(&(b.1 != Kind::Root, &b.0)));

    let mut whole = String::new();
    let mut production = String::new();
    let mut listing = String::new();
    for (rel, kind) in &files {
        if matches!(kind, Kind::Test | Kind::Orphan) {
            listing.push_str(&format!("{} {rel} - - - -\n", kind.word()));
            continue;
        }
        let mut text = std::fs::read_to_string(src.join(rel))?.replace("\r\n", "\n");
        if !text.ends_with('\n') {
            text.push('\n');
        }
        let cut = production_end(&text);
        let (start, production_start) = (whole.len(), production.len());
        whole.push_str(&text);
        production.push_str(&text[..cut]);
        listing.push_str(&format!(
            "{} {rel} {start} {} {production_start} {}\n",
            kind.word(),
            whole.len(),
            production.len()
        ));
    }

    write_if_changed(&out_dir.join(format!("source_corpus_{name}.txt")), &whole)?;
    write_if_changed(
        &out_dir.join(format!("source_corpus_{name}_production.txt")),
        &production,
    )?;
    write_if_changed(
        &out_dir.join(format!("source_corpus_{name}_files.txt")),
        &listing,
    )?;
    Ok(())
}

/// The end of the production code of `text` (LF line endings): the start of the first line that is `#[cfg(test)]`
/// directly followed by a `mod` line (the cut of `production_code_only`), or the end of the text. The same rule is
/// written again in `source_corpus.rs` (`production_end`); a test there compares the two on the real files.
fn production_end(text: &str) -> usize {
    if text.starts_with("#[cfg(test)]\nmod ") {
        return 0;
    }
    text.find("\n#[cfg(test)]\nmod ")
        .map_or(text.len(), |at| at + 1)
}

/// The `mod name;` declarations at the start of a line of `text` (the module's own, not those inside an inline
/// module), each with whether a `#[cfg(test)]` attribute stands above it (blank lines, comments and other
/// attributes in between do not matter; any other line, an item, ends the attribute's reach). `#[cfg(any(test, ..))]`
/// and `#[cfg(not(test))]` are production, as in the architecture checker.
fn declared_modules(text: &str) -> Vec<(String, bool)> {
    let mut found = Vec::new();
    let mut test_only = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if trimmed == "#[cfg(test)]" {
            test_only = true;
            continue;
        }
        if trimmed.starts_with("#[") || trimmed.starts_with("#![") {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            let rest = ["pub(crate) mod ", "pub(super) mod ", "pub mod ", "mod "]
                .iter()
                .find_map(|prefix| line.strip_prefix(prefix));
            if let Some(name) = rest.and_then(|rest| rest.strip_suffix(';'))
                && !name.is_empty()
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                found.push((name.to_string(), test_only));
            }
        }
        test_only = false;
    }
    found
}
