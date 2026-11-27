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
        let text = std::fs::read_to_string(file)?;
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
