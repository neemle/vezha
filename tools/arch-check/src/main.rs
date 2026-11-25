//! arch-check: the architecture checker of the Vezha backend (VEZHA-39, slice A1).
//!
//!   arch-check --root <repo> --config <architecture.toml> [--baseline <file>] [--emit <file>]
//!              [--mode report|ratchet|strict] [--verbose]
//!
//! It reads the committed layer map (see ci/arch/architecture.toml), scans the Rust sources of the configured
//! crates with syn and reports per rule. `--emit` writes the counted findings as `<count> <rule> <file>` lines
//! (the grammar of ci/baselines/clippy-backend.txt, read by scripts/ci/baseline.py); `--baseline` is a file in
//! that grammar.
//!
//!   report   print everything, exit 0 (a config or I/O error still exits 2)
//!   ratchet  exit 1 when a (rule, file) group is new or has MORE findings than the baseline
//!   strict   exit 1 on any finding (the baseline is ignored)
//!
//! Exit codes: 0 ok, 1 findings fail the mode, 2 usage / configuration / I/O error.

mod config;
mod glob;
mod sqlshape;
mod tree;
mod visit;

use config::Config;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use visit::{CrateInfo, FileCtx, Visitor, World, norm};

pub mod rules {
    pub const CRATE_EDGE: &str = "crate-edge";
    pub const CRATE_CYCLE: &str = "crate-cycle";
    pub const FORBIDDEN_CRATE: &str = "forbidden-crate";
    pub const FORBIDDEN_USE: &str = "forbidden-crate-use";
    pub const BANNED_CRATE: &str = "banned-crate";
    pub const BANNED_USE: &str = "banned-crate-use";
    pub const LAYER_EDGE: &str = "layer-edge";
    pub const UNMAPPED: &str = "unmapped-file";
    pub const AMBIGUOUS: &str = "ambiguous-layer";
    pub const RAW_SQL_LITERAL: &str = "raw-sql-literal";
    pub const RAW_SQL_CALL: &str = "raw-sql-call";
    pub const RAW_SQL_LITERAL_TEST: &str = "raw-sql-literal-test";
    pub const RAW_SQL_CALL_TEST: &str = "raw-sql-call-test";
    pub const RAW_SQL_IN_ADAPTER: &str = "raw-sql-in-adapter";
    pub const SQL_INTERPOLATED: &str = "sql-interpolated";
    pub const DB_HANDLE: &str = "db-handle-outside-adapter";
    pub const ORM_ESCAPE: &str = "orm-escape-hatch";
    pub const INFRA_NATS: &str = "infra-literal-nats";
    pub const INFRA_REDIS: &str = "infra-literal-redis";
    pub const INFRA_URL: &str = "infra-literal-url";
    pub const FILE_SIZE: &str = "file-size";
    pub const PARSE_ERROR: &str = "parse-error";
}

/// Every rule id with its one-line meaning (the report prints this order).
pub const RULES: &[(&str, &str)] = &[
    (
        rules::CRATE_EDGE,
        "Cargo dependency between workspace crates that the edge list does not allow",
    ),
    (
        rules::CRATE_CYCLE,
        "workspace crates that depend on each other in a cycle",
    ),
    (
        rules::FORBIDDEN_CRATE,
        "Cargo dependency on a crate forbidden for the layer of the crate",
    ),
    (
        rules::BANNED_CRATE,
        "Cargo dependency on a crate of ci/baselines/banned-crates.txt",
    ),
    (
        rules::UNMAPPED,
        "production file with no layer in the map (fail closed)",
    ),
    (
        rules::AMBIGUOUS,
        "production file matched by more than one [[module]] entry",
    ),
    (
        rules::LAYER_EDGE,
        "use / path from a file to a module or crate of a layer the edge list does not allow",
    ),
    (
        rules::FORBIDDEN_USE,
        "source path into a crate forbidden for the layer of the file",
    ),
    (
        rules::BANNED_USE,
        "source path into a banned crate (production and test code)",
    ),
    (
        rules::RAW_SQL_LITERAL,
        "SQL-shaped string literal in production code outside the Postgres adapter",
    ),
    (
        rules::RAW_SQL_CALL,
        "database call site (query/execute/batch_execute/..) in production code outside the adapter",
    ),
    (
        rules::SQL_INTERPOLATED,
        "SQL literal that is built with format!/concat!/+ (subset of raw-sql-literal)",
    ),
    (
        rules::RAW_SQL_IN_ADAPTER,
        "raw SQL inside the Postgres adapter (the interim debt counter, rulebook 202.10)",
    ),
    (
        rules::DB_HANDLE,
        "PgPool / PgConn / tokio_postgres::Client / sqlx:: outside the adapter",
    ),
    (
        rules::ORM_ESCAPE,
        "ORM escape hatch: Statement::from_string, Expr::cust, sea_query:: outside the adapter",
    ),
    (
        rules::INFRA_NATS,
        "NATS subject literal (\"vezha.\") outside an integration adapter",
    ),
    (
        rules::INFRA_REDIS,
        "Redis key literal (\"vezha:\") outside an integration adapter",
    ),
    (
        rules::INFRA_URL,
        "HTTP URL literal outside an integration adapter",
    ),
    (
        rules::FILE_SIZE,
        "production file over the size limit (count = its number of lines)",
    ),
    (
        rules::PARSE_ERROR,
        "a file syn cannot parse (nothing in it was checked)",
    ),
    (
        rules::RAW_SQL_LITERAL_TEST,
        "SQL-shaped literal in test code (informational)",
    ),
    (
        rules::RAW_SQL_CALL_TEST,
        "database call site in test code (informational)",
    ),
];

pub struct Finding {
    pub rule: &'static str,
    pub file: String,
    pub line: usize,
    pub message: String,
}

#[derive(PartialEq, Clone, Copy)]
enum Mode {
    Report,
    Ratchet,
    Strict,
}

struct Args {
    root: PathBuf,
    config: PathBuf,
    baseline: Option<PathBuf>,
    emit: Option<PathBuf>,
    mode: Mode,
    verbose: bool,
}

fn die(message: &str) -> ! {
    eprintln!("arch-check: {message}");
    std::process::exit(2);
}

fn parse_args() -> Args {
    let mut args = std::env::args().skip(1);
    let (mut root, mut config, mut baseline, mut emit) = (None, None, None, None);
    let mut mode = Mode::Report;
    let mut verbose = false;
    while let Some(arg) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .unwrap_or_else(|| die(&format!("{name} needs a value")))
        };
        match arg.as_str() {
            "--root" => root = Some(PathBuf::from(value("--root"))),
            "--config" => config = Some(PathBuf::from(value("--config"))),
            "--baseline" => baseline = Some(PathBuf::from(value("--baseline"))),
            "--emit" => emit = Some(PathBuf::from(value("--emit"))),
            "--mode" => {
                mode = match value("--mode").as_str() {
                    "report" => Mode::Report,
                    "ratchet" => Mode::Ratchet,
                    "strict" => Mode::Strict,
                    other => die(&format!("unknown mode '{other}' (report|ratchet|strict)")),
                }
            }
            "--verbose" => verbose = true,
            other => die(&format!(
                "unknown argument '{other}'; see the header of tools/arch-check/src/main.rs"
            )),
        }
    }
    let root = root.unwrap_or_else(|| die("--root is required"));
    let config = config.unwrap_or_else(|| die("--config is required"));
    if mode == Mode::Ratchet && baseline.is_none() {
        die("--mode ratchet needs --baseline");
    }
    Args {
        root,
        config,
        baseline,
        emit,
        mode,
        verbose,
    }
}

fn read_banned(root: &Path, file: &Option<String>) -> HashSet<String> {
    let Some(file) = file else {
        return HashSet::new();
    };
    let text = std::fs::read_to_string(root.join(file))
        .unwrap_or_else(|e| die(&format!("banned crates file {file}: {e}")));
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(norm)
        .collect()
}

fn rel_of(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                collect_rs(&path, out);
            }
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// Dependencies of one Cargo.toml: (name, section) with `package = ".."` renames resolved.
fn manifest_deps(path: &Path) -> Vec<(String, &'static str)> {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    let value: toml::Value = text
        .parse()
        .unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    let mut out = Vec::new();
    for (section, label) in [
        ("dependencies", "dependencies"),
        ("build-dependencies", "build-dependencies"),
        ("dev-dependencies", "dev-dependencies"),
    ] {
        let Some(table) = value.get(section).and_then(|v| v.as_table()) else {
            continue;
        };
        for (key, dep) in table {
            let name = dep.get("package").and_then(|p| p.as_str()).unwrap_or(key);
            out.push((norm(name), label));
        }
    }
    out
}

struct Scan {
    findings: Vec<Finding>,
    files_total: usize,
    files_test: usize,
    ignored: usize,
}

fn scan(root: &Path, config: &Config) -> Scan {
    let banned = read_banned(root, &config.settings.banned_crates_file);
    let edges = config.edges();
    let crate_layers: BTreeMap<String, String> = config
        .krate
        .iter()
        .map(|c| (norm(&c.name), c.layer.clone()))
        .collect();
    let world = World {
        edges: edges.clone(),
        crate_layers: crate_layers.clone(),
    };
    let mut findings: Vec<Finding> = Vec::new();
    let mut files_total = 0;
    let mut files_test = 0;

    let forbidden_for = |layer: &str| -> HashSet<String> {
        config
            .forbid
            .iter()
            .filter(|f| f.layers.iter().any(|l| l == layer))
            .flat_map(|f| f.crates.iter().map(|c| norm(c)))
            .collect()
    };

    // ---- Cargo.toml level: crate edges, cycles, forbidden and banned crates
    let mut crate_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for def in &config.krate {
        let manifest = root.join(&def.path).join("Cargo.toml");
        let rel = rel_of(root, &manifest);
        let forbidden = forbidden_for(&def.layer);
        for (dep, section) in manifest_deps(&manifest) {
            if banned.contains(&dep) {
                findings.push(Finding {
                    rule: rules::BANNED_CRATE,
                    file: rel.clone(),
                    line: 0,
                    message: format!("{dep} in [{section}]"),
                });
            }
            if section == "dev-dependencies" {
                continue;
            }
            if forbidden.contains(&dep) {
                findings.push(Finding {
                    rule: rules::FORBIDDEN_CRATE,
                    file: rel.clone(),
                    line: 0,
                    message: format!("{dep} in [{section}] of a {} crate", def.layer),
                });
            }
            if let Some(to) = crate_layers.get(&dep) {
                crate_edges
                    .entry(norm(&def.name))
                    .or_default()
                    .insert(dep.clone());
                if *to != def.layer && !edges.contains(&(def.layer.clone(), to.clone())) {
                    findings.push(Finding {
                        rule: rules::CRATE_EDGE,
                        file: rel.clone(),
                        line: 0,
                        message: format!(
                            "{} ({}) -> {dep} ({to}) is not an allowed edge",
                            def.name, def.layer
                        ),
                    });
                }
            }
        }
    }
    // a cycle = a group of crates that reach each other; one finding per group, at its smallest name
    let reach = |from: &str| -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![from.to_string()];
        while let Some(n) = stack.pop() {
            for next in crate_edges.get(&n).into_iter().flatten() {
                if seen.insert(next.clone()) {
                    stack.push(next.clone());
                }
            }
        }
        seen
    };
    let mut in_group: BTreeSet<String> = BTreeSet::new();
    for def in &config.krate {
        let name = norm(&def.name);
        if in_group.contains(&name) || !reach(&name).contains(&name) {
            continue;
        }
        let group: BTreeSet<String> = reach(&name)
            .into_iter()
            .filter(|other| reach(other).contains(&name))
            .collect();
        in_group.extend(group.iter().cloned());
        let first = group.iter().next().cloned().unwrap_or(name);
        if let Some(def) = config.krate.iter().find(|c| norm(&c.name) == first) {
            let rel = rel_of(root, &root.join(&def.path).join("Cargo.toml"));
            findings.push(Finding {
                rule: rules::CRATE_CYCLE,
                file: rel,
                line: 0,
                message: format!(
                    "cycle through {}",
                    group.iter().cloned().collect::<Vec<_>>().join(", ")
                ),
            });
        }
    }

    // ---- source level
    for def in &config.krate {
        let crate_dir = root.join(&def.path);
        let mut files = Vec::new();
        collect_rs(&crate_dir, &mut files);
        // Phase 1: parse every file once, keep only its `mod` declarations (and its text), drop the syntax tree.
        let mut skeletons: HashMap<PathBuf, Vec<tree::ModDecl>> = HashMap::new();
        let mut texts: HashMap<PathBuf, String> = HashMap::new();
        for path in &files {
            let rel = rel_of(root, path);
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t.replace("\r\n", "\n"),
                Err(e) => die(&format!("{rel}: {e}")),
            };
            match syn::parse_file(&text) {
                Ok(ast) => {
                    skeletons.insert(path.clone(), tree::skeleton(&ast.items));
                }
                Err(e) => findings.push(Finding {
                    rule: rules::PARSE_ERROR,
                    file: rel,
                    line: e.span().start().line,
                    message: e.to_string(),
                }),
            }
            texts.insert(path.clone(), text);
        }
        let root_file = ["src/main.rs", "src/lib.rs"]
            .iter()
            .map(|f| crate_dir.join(f))
            .find(|p| skeletons.contains_key(p));
        let tree = match &root_file {
            Some(file) => tree::build(file, &skeletons),
            None => tree::Tree {
                files: HashMap::new(),
                top_files: BTreeMap::new(),
                top_names: BTreeSet::new(),
            },
        };

        let layer_of = |rel: &str| -> Result<Option<String>, usize> {
            let hits: Vec<&config::Module> = config
                .module
                .iter()
                .filter(|m| glob::matches(&m.glob, rel))
                .collect();
            match hits.len() {
                0 => Ok(None),
                1 => Ok(Some(hits[0].layer.clone())),
                n => Err(n),
            }
        };
        let rel_root = root_file.as_ref().map(|p| rel_of(root, p));
        let top_layer: BTreeMap<String, Option<String>> = tree
            .top_files
            .iter()
            .map(|(name, path)| (name.clone(), layer_of(&rel_of(root, path)).ok().flatten()))
            .collect();
        let ci = CrateInfo {
            name_norm: norm(&def.name),
            root_layer: rel_root.as_deref().and_then(|r| layer_of(r).ok().flatten()),
            top_names: tree.top_names.clone(),
            top_layer,
        };
        let forbidden_cache: HashMap<String, HashSet<String>> = config
            .layer
            .iter()
            .map(|l| (l.name.clone(), forbidden_for(&l.name)))
            .collect();
        let none: HashSet<String> = HashSet::new();

        let mut sorted: Vec<&PathBuf> = files.iter().collect();
        sorted.sort();
        for path in sorted {
            let rel = rel_of(root, path);
            let in_crate = rel_of(&crate_dir, path);
            let info = tree.files.get(path);
            let file_is_test =
                info.map(|i| i.test).unwrap_or(false) || tree::test_by_name(&in_crate);
            files_total += 1;
            if file_is_test {
                files_test += 1;
            }
            let text = &texts[path];
            let layer = if file_is_test {
                None
            } else {
                match layer_of(&rel) {
                    Ok(Some(l)) => Some(l),
                    Ok(None) => {
                        findings.push(Finding {
                            rule: rules::UNMAPPED,
                            file: rel.clone(),
                            line: 0,
                            message: "no [[module]] glob matches this file".into(),
                        });
                        None
                    }
                    Err(n) => {
                        findings.push(Finding {
                            rule: rules::AMBIGUOUS,
                            file: rel.clone(),
                            line: 0,
                            message: format!("{n} [[module]] globs match this file"),
                        });
                        None
                    }
                }
            };
            if !file_is_test {
                let lines = text.lines().count();
                if lines > config.settings.size_limit_lines {
                    findings.push(Finding {
                        rule: rules::FILE_SIZE,
                        file: rel.clone(),
                        line: lines,
                        message: format!(
                            "{lines} lines, limit {}",
                            config.settings.size_limit_lines
                        ),
                    });
                }
            }
            if !skeletons.contains_key(path) {
                continue; // parse error, already reported
            }
            // Phase 2: parse again and visit; the syntax tree lives for this file only.
            let Ok(ast) = syn::parse_file(text) else {
                continue;
            };
            let modpath = match info {
                Some(i) => i.modpath.clone(),
                None => derive_modpath(&in_crate),
            };
            let cx = FileCtx {
                rel: &rel,
                layer: layer.as_deref(),
                file_is_test,
                in_adapter_sql: config
                    .settings
                    .sql_adapter_globs
                    .iter()
                    .any(|g| glob::matches(g, &rel)),
                sql_allowed: config
                    .allow_sql
                    .iter()
                    .any(|a| glob::matches(&a.file, &rel)),
                infra_ok: layer
                    .as_deref()
                    .is_some_and(|l| config.settings.infra_allowed_layers.iter().any(|x| x == l)),
                forbidden: layer
                    .as_deref()
                    .and_then(|l| forbidden_cache.get(l))
                    .unwrap_or(&none),
                banned: &banned,
                modpath,
                is_root: root_file.as_ref() == Some(path),
            };
            let mut visitor = Visitor::new(&cx, &ci, &world);
            syn::visit::Visit::visit_file(&mut visitor, &ast);
            findings.extend(visitor.out);
            drop(ast);
        }
    }

    let before = findings.len();
    findings.retain(|f| {
        !config
            .ignore
            .iter()
            .any(|i| i.rule == f.rule && glob::matches(&i.file, &f.file))
    });
    let ignored = before - findings.len();
    findings.sort_by(|a, b| (a.rule, &a.file, a.line).cmp(&(b.rule, &b.file, b.line)));
    Scan {
        findings,
        files_total,
        files_test,
        ignored,
    }
}

fn derive_modpath(in_crate: &str) -> Vec<String> {
    let trimmed = in_crate
        .strip_prefix("src/")
        .unwrap_or(in_crate)
        .trim_end_matches(".rs");
    let mut parts: Vec<String> = trimmed.split('/').map(str::to_string).collect();
    if parts.last().is_some_and(|p| p == "mod") {
        parts.pop();
    }
    if parts == ["main"] || parts == ["lib"] {
        parts.clear();
    }
    parts
}

type Counts = BTreeMap<(String, String), usize>;

fn count(findings: &[Finding], informational: &HashSet<&str>, want_informational: bool) -> Counts {
    let mut counts = Counts::new();
    for f in findings {
        if informational.contains(f.rule) != want_informational {
            continue;
        }
        // file-size counts lines, everything else counts occurrences
        let n = if f.rule == rules::FILE_SIZE {
            f.line
        } else {
            1
        };
        *counts
            .entry((f.rule.to_string(), f.file.clone()))
            .or_default() += n;
    }
    counts
}

fn read_baseline(path: &Path) -> Counts {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        die(&format!("baseline file {} cannot be read ({e}); create it with scripts/ci/arch-gate.sh --refresh", path.display()))
    });
    let mut counts = Counts::new();
    for (number, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.splitn(3, char::is_whitespace).collect();
        let valid = parts.len() == 3
            && parts[0].chars().all(|c| c.is_ascii_digit())
            && !parts[0].is_empty();
        if !valid {
            die(&format!(
                "{}:{}: expected '<count> <rule> <file>', got: {line}",
                path.display(),
                number + 1
            ));
        }
        let key = (parts[1].to_string(), parts[2].trim().to_string());
        if counts.insert(key, parts[0].parse().unwrap_or(0)).is_some() {
            die(&format!(
                "{}:{}: duplicate entry for '{} {}'",
                path.display(),
                number + 1,
                parts[1],
                parts[2]
            ));
        }
    }
    counts
}

/// The comparison of scripts/ci/baseline.py `compare-counted`: new or larger groups fail, smaller are reported.
fn compare(baseline: &Counts, current: &Counts) -> bool {
    let mut worse = Vec::new();
    let mut better = Vec::new();
    for (key, now) in current {
        let was = baseline.get(key).copied().unwrap_or(0);
        if *now > was {
            worse.push((key, was, *now));
        } else if *now < was {
            better.push((key, was, *now));
        }
    }
    for (key, was) in baseline {
        if !current.contains_key(key) {
            better.push((key, *was, 0));
        }
    }
    println!(
        "ratchet: {} in {} (rule, file) groups now; baseline {} in {}",
        current.values().sum::<usize>(),
        current.len(),
        baseline.values().sum::<usize>(),
        baseline.len()
    );
    if !better.is_empty() {
        println!(
            "{} group(s) improved on the baseline (tolerated):",
            better.len()
        );
        for ((rule, file), was, now) in better.iter().take(20) {
            println!("  -{}  {rule}  {file}  ({was} -> {now})", was - now);
        }
        if better.len() > 20 {
            println!("  ... and {} more", better.len() - 20);
        }
        println!(
            "  Lock the improvement in: scripts/ci/arch-gate.sh --refresh   # then review 'git diff ci/arch' and commit"
        );
    }
    if !worse.is_empty() {
        println!(
            "FAIL: {} group(s) are new or got worse than the baseline:",
            worse.len()
        );
        for ((rule, file), was, now) in &worse {
            println!("  +{}  {rule}  {file}  ({was} -> {now})", now - was);
        }
        println!(
            "Fix them. Only if the owner accepts the new finding(s), refresh the baseline and commit it:"
        );
        println!(
            "  scripts/ci/arch-gate.sh --refresh   # then review 'git diff ci/arch' and commit"
        );
        return false;
    }
    println!("OK: nothing new relative to the baseline.");
    true
}

fn main() {
    // syn recurses on nested expressions: a 25k-line main.rs needs more than the default 2 MiB stack.
    let child = std::thread::Builder::new()
        .stack_size(128 * 1024 * 1024)
        .spawn(run)
        .unwrap_or_else(|e| die(&e.to_string()));
    std::process::exit(child.join().unwrap_or(2));
}

fn run() -> i32 {
    let args = parse_args();
    let text = std::fs::read_to_string(&args.config)
        .unwrap_or_else(|e| die(&format!("config {}: {e}", args.config.display())));
    let config = Config::parse(&text)
        .unwrap_or_else(|e| die(&format!("config {}: {e}", args.config.display())));
    let scan = scan(&args.root, &config);
    let informational: HashSet<&str> = config
        .settings
        .informational_rules
        .iter()
        .map(String::as_str)
        .collect();
    let counted = count(&scan.findings, &informational, false);
    let info_counts = count(&scan.findings, &informational, true);

    println!(
        "arch-check: mode={} config={}",
        match args.mode {
            Mode::Report => "report",
            Mode::Ratchet => "ratchet",
            Mode::Strict => "strict",
        },
        args.config.display()
    );
    println!(
        "files scanned: {} ({} production, {} test) in {} crate(s); {} finding(s) dropped by [[ignore]]",
        scan.files_total,
        scan.files_total - scan.files_test,
        scan.files_test,
        config.krate.len(),
        scan.ignored
    );
    println!();
    println!("{:<28} {:>7} {:>6}  meaning", "rule", "count", "files");
    for (rule, meaning) in RULES {
        let (map, tag) = if informational.contains(rule) {
            (&info_counts, " [informational]")
        } else {
            (&counted, "")
        };
        let (total, files) = map
            .iter()
            .filter(|((r, _), _)| r == rule)
            .fold((0, 0), |(t, f), (_, n)| (t + n, f + 1));
        println!("{rule:<28} {total:>7} {files:>6}  {meaning}{tag}");
    }
    println!();
    for (rule, _) in RULES {
        let map = if informational.contains(rule) {
            &info_counts
        } else {
            &counted
        };
        let mut rows: Vec<(&String, &usize)> = map
            .iter()
            .filter(|((r, _), _)| r == rule)
            .map(|((_, f), n)| (f, n))
            .collect();
        if rows.is_empty() {
            continue;
        }
        rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let limit = if args.verbose { rows.len() } else { 8 };
        println!(
            "{rule}: top {} of {} file(s)",
            limit.min(rows.len()),
            rows.len()
        );
        for (file, n) in rows.iter().take(limit) {
            println!("  {n:>6}  {file}");
        }
        if args.verbose {
            for f in scan.findings.iter().filter(|f| f.rule == *rule) {
                println!("      {}:{}  {}", f.file, f.line, f.message);
            }
        }
    }

    if let Some(path) = &args.emit {
        let mut lines: Vec<String> = counted
            .iter()
            .map(|((rule, file), n)| format!("{n} {rule} {file}"))
            .collect();
        lines.sort_by(|a, b| {
            let key = |s: &str| {
                let mut p = s.splitn(3, ' ');
                let (_, rule, file) = (p.next(), p.next().unwrap_or(""), p.next().unwrap_or(""));
                (file.to_string(), rule.to_string())
            };
            key(a).cmp(&key(b))
        });
        let mut body = lines.join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        std::fs::write(path, body).unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    }

    println!();
    match args.mode {
        Mode::Report => {
            if let Some(baseline) = &args.baseline {
                // shown, never failing in report mode
                compare(&read_baseline(baseline), &counted);
            }
            println!("report mode: exit 0 whatever was found.");
            0
        }
        Mode::Ratchet => {
            let baseline = args
                .baseline
                .as_deref()
                .unwrap_or_else(|| die("--mode ratchet needs --baseline"));
            if compare(&read_baseline(baseline), &counted) {
                0
            } else {
                1
            }
        }
        Mode::Strict => {
            if counted.is_empty() {
                println!("OK: strict mode, no finding.");
                0
            } else {
                println!(
                    "FAIL: strict mode, {} group(s) with findings.",
                    counted.len()
                );
                1
            }
        }
    }
}
