//! S-RAW-0c, rule `db-dependency-not-allowed` over the RESOLVED dependency graph.
//!
//! The text rule of S-RAW-0b (`dbdeps.rs`) reads the manifests: the NAME in the manifest, `package = ".."` renames in the three TOML
//! spellings, `[workspace.dependencies]`. Its QA found what a manifest text cannot say: `neutral = { workspace = true }` inherits a
//! renamed database crate from the workspace table, a driver that is only TRANSITIVE (a neutral-named crate that pulls in `rusqlite`),
//! and a database crate whose name has none of the parts of the heuristic. This module judges what cargo RESOLVED:
//!
//! * the graph comes from `cargo metadata --format-version 1 --offline --locked` of each manifest of `settings.db_graph_manifests`
//!   (package names after `package =` renames, `workspace = true` inheritance, target-specific / dev / build dependency kinds, git and
//!   path dependencies, optional dependencies that are not enabled are absent, exactly as cargo resolves them for `--all-targets`).
//!   When `cargo metadata` cannot run (no cargo, a registry that is not downloaded offline) the SAME judgement is made on
//!   `Cargo.lock`, which holds every package of every platform and every dependency kind (a superset: it can only add findings), and
//!   the report says so. When neither is readable the run stops (exit 2): a graph that cannot be read is not a pass;
//! * every workspace MEMBER is a root. A package of the closure of a member is database-capable when its normalised name is on
//!   `settings.db_crate_names` or contains one of `db_crate_name_parts`, or its `links` value is on `settings.db_links`, or its
//!   description contains a part of `settings.db_description_parts` (metadata only);
//! * a database-capable package in the closure of a member needs that member in a `[[db_graph_allow]]` entry which names the package. The
//!   list is the CLOSURE, not only the direct edges, so a new transitive driver (a version bump of a neutral crate) is a finding. An
//!   entry for a package that is no longer in the closure stops the run, so the list shrinks with the graph.
//!
//! Cannot see: a database reached over HTTP or a queue, a vendored copy with a neutral name (the description and `links` heuristics may
//! catch it, a vendored driver with neither is invisible), features a build enables only for another platform than the one cargo
//! resolved for (`Cargo.lock` mode covers every platform), and any crate whose name, `links` and description give nothing away.

use crate::config::Config;
use crate::{Finding, rules};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::process::Command;

struct Pkg {
    name: String,
    version: String,
    links: Option<String>,
    description: String,
    /// the `source` of Cargo.lock / cargo metadata (`registry+https://..`, `git+..`); None for a path package
    source: Option<String>,
    /// indices of the packages this one depends on (any kind)
    deps: Vec<usize>,
}

struct Graph {
    pkgs: Vec<Pkg>,
    members: Vec<usize>,
    source: &'static str,
}

fn normalise(name: &str) -> String {
    name.replace('-', "_").to_ascii_lowercase()
}

fn from_metadata(dir: &Path) -> Result<Graph, String> {
    let out = Command::new("cargo")
        .args([
            "metadata",
            "--format-version",
            "1",
            "--offline",
            "--locked",
            "--manifest-path",
        ])
        .arg(dir.join("Cargo.toml"))
        .output()
        .map_err(|e| format!("cargo cannot be run: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr)
            .lines()
            .next()
            .unwrap_or("cargo metadata failed")
            .to_string());
    }
    let doc: Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("cargo metadata output is not JSON: {e}"))?;
    let packages = doc["packages"].as_array().ok_or("no `packages`")?;
    let mut index = BTreeMap::new();
    let mut pkgs = Vec::new();
    for p in packages {
        let id = p["id"].as_str().ok_or("a package without an id")?;
        index.insert(id.to_string(), pkgs.len());
        pkgs.push(Pkg {
            name: p["name"].as_str().unwrap_or_default().to_string(),
            version: p["version"].as_str().unwrap_or_default().to_string(),
            links: p["links"].as_str().map(str::to_string),
            description: p["description"].as_str().unwrap_or_default().to_string(),
            source: p["source"].as_str().map(str::to_string),
            deps: Vec::new(),
        });
    }
    let nodes = doc["resolve"]["nodes"]
        .as_array()
        .ok_or("no `resolve` (cargo metadata was run without a resolution)")?;
    for n in nodes {
        let Some(&from) = n["id"].as_str().and_then(|i| index.get(i)) else {
            continue;
        };
        for d in n["deps"].as_array().into_iter().flatten() {
            if let Some(&to) = d["pkg"].as_str().and_then(|i| index.get(i)) {
                pkgs[from].deps.push(to);
            }
        }
    }
    let members = doc["workspace_members"]
        .as_array()
        .ok_or("no `workspace_members`")?
        .iter()
        .filter_map(|m| m.as_str().and_then(|i| index.get(i)).copied())
        .collect();
    Ok(Graph {
        pkgs,
        members,
        source: "cargo metadata --offline --locked",
    })
}

fn from_lock(dir: &Path) -> Result<Graph, String> {
    let text = std::fs::read_to_string(dir.join("Cargo.lock"))
        .map_err(|e| format!("{}: {e}", dir.join("Cargo.lock").display()))?;
    let doc: toml::Table = text
        .parse()
        .map_err(|e| format!("Cargo.lock is not TOML: {e}"))?;
    let list = doc
        .get("package")
        .and_then(|p| p.as_array())
        .ok_or("Cargo.lock has no [[package]]")?;
    let mut pkgs = Vec::new();
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut members = Vec::new();
    for p in list {
        let name = p.get("name").and_then(|v| v.as_str()).unwrap_or_default();
        let version = p
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        by_name
            .entry(name.to_string())
            .or_default()
            .push(pkgs.len());
        if p.get("source").is_none() {
            members.push(pkgs.len());
        }
        pkgs.push(Pkg {
            name: name.to_string(),
            version: version.to_string(),
            links: None,
            description: String::new(),
            source: p.get("source").and_then(|v| v.as_str()).map(str::to_string),
            deps: Vec::new(),
        });
    }
    for (i, p) in list.iter().enumerate() {
        for d in p
            .get("dependencies")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            // `name`, `name version` or `name version (source)`
            let text = d.as_str().unwrap_or_default();
            let mut parts = text.split(' ');
            let name = parts.next().unwrap_or_default();
            let version = parts.next();
            if let Some(cands) = by_name.get(name) {
                for &c in cands {
                    if version.is_none_or(|v| pkgs[c].version == v) {
                        pkgs[i].deps.push(c);
                    }
                }
            }
        }
    }
    Ok(Graph {
        pkgs,
        members,
        source: "Cargo.lock (cargo metadata could not run; every platform and every dependency kind)",
    })
}

fn db_reason(config: &Config, p: &Pkg) -> Option<String> {
    if let Some(why) = crate::dbdeps::db_reason(config, &p.name) {
        return Some(why);
    }
    let s = &config.settings;
    if let Some(l) = &p.links
        && s.db_links.iter().any(|x| normalise(x) == normalise(l))
    {
        return Some(format!(
            "it links the native library `{l}` (settings.db_links)"
        ));
    }
    let desc = p.description.to_ascii_lowercase();
    s.db_description_parts
        .iter()
        .find(|part| has_word(&desc, &part.to_ascii_lowercase()))
        .map(|part| format!("its description mentions `{part}` (settings.db_description_parts)"))
}

/// Does `text` hold `word` as a WHOLE word (not inside another: `orm` is not in `format`)?
fn has_word(text: &str, word: &str) -> bool {
    let bytes = text.as_bytes();
    text.match_indices(word).any(|(i, _)| {
        let before = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let end = i + word.len();
        let after = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
        before && after
    })
}

/// Shortest dependency chain `from -> .. -> to` (indices), by breadth first search.
fn chain(g: &Graph, from: usize, to: usize) -> Vec<usize> {
    let mut prev: BTreeMap<usize, usize> = BTreeMap::new();
    let mut queue = VecDeque::from([from]);
    let mut seen = BTreeSet::from([from]);
    while let Some(n) = queue.pop_front() {
        if n == to {
            break;
        }
        for &d in &g.pkgs[n].deps {
            if seen.insert(d) {
                prev.insert(d, n);
                queue.push_back(d);
            }
        }
    }
    let mut path = vec![to];
    let mut cur = to;
    while let Some(&p) = prev.get(&cur) {
        path.push(p);
        cur = p;
    }
    path.reverse();
    path
}

pub fn check(root: &Path, config: &Config, findings: &mut Vec<Finding>) {
    let manifests = &config.settings.db_graph_manifests;
    if manifests.is_empty() {
        if let Some(a) = config.db_graph_allow.first() {
            crate::die(&format!(
                "[[db_graph_allow]] {} / {}: settings.db_graph_manifests is empty, so no graph is judged and the entry allows nothing",
                a.manifest,
                a.members.join(",")
            ));
        }
        return;
    }
    for manifest in manifests {
        let dir = root.join(manifest.strip_suffix("Cargo.toml").unwrap_or(manifest));
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".").to_path_buf()
        } else {
            dir
        };
        let graph = match from_metadata(&dir) {
            Ok(g) => g,
            Err(why) => match from_lock(&dir) {
                Ok(g) => {
                    eprintln!(
                        "arch-check: note: {manifest}: cargo metadata is unavailable ({why}); the dependency graph is read from Cargo.lock"
                    );
                    g
                }
                Err(lock) => crate::die(&format!(
                    "{manifest}: the dependency graph cannot be read (cargo metadata: {why}; Cargo.lock: {lock}): a graph that cannot be read is not a pass"
                )),
            },
        };
        if graph.members.is_empty() {
            crate::die(&format!(
                "{manifest}: the resolved graph has no workspace member"
            ));
        }
        eprintln!(
            "arch-check: dependency graph of {manifest}: {} packages, {} workspace member(s), from {}",
            graph.pkgs.len(),
            graph.members.len(),
            graph.source
        );
        // S-RAW-0e (QA finding 3 of round 3): where every package comes from, and who may depend on a database package AT ALL
        judge_sources(config, &graph, manifest, findings);
        judge_dependents(config, &graph, manifest, root, findings);
        let entries: Vec<(usize, &crate::config::DbGraphAllow)> = config
            .db_graph_allow
            .iter()
            .enumerate()
            .filter(|(_, a)| a.manifest == *manifest)
            .collect();
        // an entry for a member that is not in the graph
        for (_, a) in &entries {
            for m in &a.members {
                if !graph.members.iter().any(|&i| graph.pkgs[i].name == *m) {
                    crate::die(&format!(
                        "[[db_graph_allow]] {manifest}: member '{m}' is not a workspace member of the resolved graph: remove it from the entry"
                    ));
                }
            }
        }
        let mut found_in_entry: BTreeSet<(usize, String)> = BTreeSet::new();
        for &m in &graph.members {
            // the closure of the member
            let mut seen = BTreeSet::from([m]);
            let mut queue = VecDeque::from([m]);
            while let Some(n) = queue.pop_front() {
                for &d in &graph.pkgs[n].deps {
                    if seen.insert(d) {
                        queue.push_back(d);
                    }
                }
            }
            let member_name = graph.pkgs[m].name.clone();
            let entry = entries
                .iter()
                .find(|(_, a)| a.members.contains(&member_name));
            let allowed: BTreeSet<String> = entry
                .map(|(_, a)| a.packages.iter().map(|p| normalise(p)).collect())
                .unwrap_or_default();
            for &p in &seen {
                if p == m || graph.members.contains(&p) {
                    continue;
                }
                let Some(why) = db_reason(config, &graph.pkgs[p]) else {
                    continue;
                };
                let pname = normalise(&graph.pkgs[p].name);
                if allowed.contains(&pname) {
                    if let Some((idx, _)) = entry {
                        found_in_entry.insert((*idx, pname));
                    }
                    continue;
                }
                let path: Vec<String> = chain(&graph, m, p)
                    .iter()
                    .map(|&i| format!("{} {}", graph.pkgs[i].name, graph.pkgs[i].version))
                    .collect();
                findings.push(Finding {
                    rule: rules::DB_DEPENDENCY,
                    file: manifest_of_member(root, manifest, &member_name),
                    line: 0,
                    message: format!(
                        "{} {} is a database crate ({why}) in the resolved dependency graph of {member_name} ({}), and no [[db_graph_allow]] entry of {manifest} allows it for that member",
                        graph.pkgs[p].name,
                        graph.pkgs[p].version,
                        path.join(" -> ")
                    ),
                });
            }
        }
        for (idx, a) in &entries {
            for pkg in &a.packages {
                if !found_in_entry.contains(&(*idx, normalise(pkg))) {
                    crate::die(&format!(
                        "[[db_graph_allow]] {manifest} / {}: allows '{pkg}', which is not a database package in the resolved graph of any of its members: remove it from the entry (an allowance for a dependency that is gone would admit it again unseen)",
                        a.members.join(",")
                    ));
                }
            }
        }
    }
    for a in &config.db_graph_allow {
        if !manifests.contains(&a.manifest) {
            crate::die(&format!(
                "[[db_graph_allow]] {}: not a manifest of settings.db_graph_manifests",
                a.manifest
            ));
        }
    }
}

/// The manifest file of a workspace member, for the finding's `file` (the workspace manifest when it cannot be told).
fn manifest_of_member(root: &Path, workspace_manifest: &str, member: &str) -> String {
    let dir = workspace_manifest.strip_suffix("Cargo.toml").unwrap_or("");
    for candidate in [
        format!("{dir}crates/{member}/Cargo.toml"),
        format!("{dir}{member}/Cargo.toml"),
    ] {
        if root.join(&candidate).is_file() {
            return candidate;
        }
    }
    workspace_manifest.to_string()
}

/// `settings.cargo_allowed_sources`: a package of the resolved graph that comes from a git repository or a registry that the list does not
/// name is a finding (the registry-less twin of cargo-deny's `[sources]`: `unknown-git`, `unknown-registry`), and so is a package without
/// a source that is not a workspace member (a path dependency outside the workspace). In the `Cargo.lock` reading every package without
/// a source counts as a member (the lock cannot tell them apart; `unmapped-crate` judges the members themselves).
fn judge_sources(config: &Config, graph: &Graph, manifest: &str, findings: &mut Vec<Finding>) {
    let allowed = &config.settings.cargo_allowed_sources;
    if allowed.is_empty() {
        return;
    }
    for (i, p) in graph.pkgs.iter().enumerate() {
        let bad = match &p.source {
            Some(s) if allowed.iter().any(|a| s == a) => continue,
            Some(s) => format!("comes from `{s}`, which is not in settings.cargo_allowed_sources"),
            None if graph.members.contains(&i) => continue,
            None => "is a path package that is not a workspace member".to_string(),
        };
        findings.push(Finding {
            rule: rules::DEPENDENCY_SOURCE,
            file: format!("{}Cargo.lock", manifest.strip_suffix("Cargo.toml").unwrap_or("")),
            line: 0,
            message: format!(
                "{} {} {bad}: only crates.io (and the workspace itself) may supply a package of the graph of {manifest} (a git or private-registry source is code that no scan of this repository reads; the owner decides, with the label on the PR guard)",
                p.name, p.version
            ),
        });
    }
}

/// `[[db_dependents_allow]]`: every package (member or external) that depends DIRECTLY on a database-capable package is on the list of
/// its manifest. `db_graph_allow` judges the database packages in a member's closure and so cannot see a neutral-name crate that wraps a
/// driver the member already names; this list is the closed set of the packages that may touch a driver at all. An entry for a package
/// that no longer depends on one stops the run, like the other lists.
fn judge_dependents(
    config: &Config,
    graph: &Graph,
    manifest: &str,
    root: &Path,
    findings: &mut Vec<Finding>,
) {
    let allowed: BTreeSet<String> = config
        .db_dependents_allow
        .iter()
        .filter(|a| a.manifest == manifest)
        .flat_map(|a| a.packages.iter().map(|p| normalise(p)))
        .collect();
    let mut seen = BTreeSet::new();
    for (i, p) in graph.pkgs.iter().enumerate() {
        let Some(&driver) = p
            .deps
            .iter()
            .find(|&&d| db_reason(config, &graph.pkgs[d]).is_some())
        else {
            continue;
        };
        let name = normalise(&p.name);
        if allowed.contains(&name) {
            seen.insert(name);
            continue;
        }
        let member = graph.members.contains(&i);
        findings.push(Finding {
            rule: rules::DB_DEPENDENCY,
            file: if member {
                manifest_of_member(root, manifest, &p.name)
            } else {
                manifest.to_string()
            },
            line: 0,
            message: format!(
                "{} {} depends directly on the database package {} {} and no [[db_dependents_allow]] entry of {manifest} names it (a neutral-name package that wraps a driver is a database access that no name heuristic sees; the list is closed)",
                p.name, p.version, graph.pkgs[driver].name, graph.pkgs[driver].version
            ),
        });
    }
    for pkg in &allowed {
        if !seen.contains(pkg) {
            crate::die(&format!(
                "[[db_dependents_allow]] {manifest}: names '{pkg}', which depends on no database package in the resolved graph: remove it from the entry (an allowance for a package that does not need it would admit it again unseen)"
            ));
        }
    }
}
