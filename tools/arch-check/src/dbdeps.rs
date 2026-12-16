//! S-RAW-0b (QA finding 5d), rule `db-dependency-not-allowed`: the database-capable crates a manifest may depend on, as an
//! ALLOW-list per manifest. The old `[[forbid]]` is a deny-list of the names someone thought of (`sqlx`, `sea-orm`, ..), and the
//! backend crate had no closed list: `rusqlite`, `postgres`, `libpq`, `pq-sys`, `mysql`, `tiberius`, `bb8-postgres`, `odbc-api`,
//! `scylla` were all green.
//!
//! A dependency is database-capable when its normalised name (`-` and `_` alike, lower case; the `package = ".."` of a renamed
//! dependency, not the key) is in `settings.db_crate_names` or CONTAINS one of `settings.db_crate_name_parts` (`postgres`, `sql`,
//! `pq`, `odbc`, ..), so a driver that did not exist when the list was written is caught by what it is called. EVERY manifest of the
//! repository is judged (the workspace's, the host agent's, the checker's own), in every dependency table including
//! `[workspace.dependencies]`; a database-capable dependency needs an exact `[[db_crate_allow]]` entry of that manifest, and an
//! entry for a crate the manifest does not name is an error (exit 2), so the list shrinks with the dependency.
//!
//! Not caught: a database reached through a crate whose name has none of the parts and is not on the list (an HTTP client
//! talking to a database's REST interface, a message queue that persists SQL), and a driver pulled in only TRANSITIVELY by a crate
//! that is not itself database-named (the lock file is not read).

use crate::config::Config;
use crate::{Finding, rules};
use std::collections::BTreeSet;
use std::path::Path;

fn normalise(name: &str) -> String {
    name.replace('-', "_").to_ascii_lowercase()
}

/// Why a crate name is a database crate: the exact entry or the part it contains.
pub fn db_reason(config: &Config, name: &str) -> Option<String> {
    let n = normalise(name);
    let s = &config.settings;
    if s.db_crate_names.iter().any(|c| normalise(c) == n) {
        return Some("it is on settings.db_crate_names".into());
    }
    s.db_crate_name_parts
        .iter()
        .find(|p| n.contains(&normalise(p)))
        .map(|p| format!("its name contains `{p}` (settings.db_crate_name_parts)"))
}

/// Every manifest of the file universe, judged.
pub fn check(root: &Path, config: &Config, universe: &[String], findings: &mut Vec<Finding>) {
    if config.settings.db_crate_names.is_empty() && config.settings.db_crate_name_parts.is_empty() {
        if let Some(a) = config.db_crate_allow.first() {
            crate::die(&format!(
                "[[db_crate_allow]] {}: settings.db_crate_names and db_crate_name_parts are both empty, so no dependency is judged and the entry allows nothing",
                a.manifest
            ));
        }
        return;
    }
    let manifests: BTreeSet<&str> = universe
        .iter()
        .map(String::as_str)
        .filter(|f| f.rsplit('/').next() == Some("Cargo.toml"))
        .collect();
    for allow in &config.db_crate_allow {
        if !manifests.contains(allow.manifest.as_str()) {
            crate::die(&format!(
                "[[db_crate_allow]] {} names no Cargo.toml of the tree: remove the entry",
                allow.manifest
            ));
        }
    }
    // S-RAW-0c: a proc-macro crate is a macro that leaves its crate (rule `exported-macro`)
    for manifest in &manifests {
        let text = std::fs::read_to_string(root.join(manifest)).unwrap_or_default();
        if let Ok(doc) = text.parse::<toml::Table>()
            && let Some(lib) = doc.get("lib").and_then(|l| l.as_table())
            && lib
                .get("proc-macro")
                .or_else(|| lib.get("proc_macro"))
                .and_then(|v| v.as_bool())
                == Some(true)
        {
            findings.push(Finding {
                rule: rules::EXPORTED_MACRO,
                file: (*manifest).to_string(),
                line: 0,
                message: "`[lib] proc-macro = true`: a proc-macro crate expands inside other crates: the compiler-resolved raw-SQL guard reports a banned call that its expansion makes at the call site (measured, S-RAW-12d), but a call built from text inside the macro is not a path the compiler can resolve, so no macro of the workspace may leave its crate".into(),
            });
        }
    }
    for manifest in &manifests {
        let deps = crate::manifest_deps_all(&root.join(manifest));
        let deps: Vec<&crate::RawDep> = deps.iter().collect();
        let allow: BTreeSet<String> = config
            .db_crate_allow
            .iter()
            .filter(|a| a.manifest == *manifest)
            .flat_map(|a| a.crates.iter().map(|c| normalise(c)))
            .collect();
        let declared: BTreeSet<String> = deps.iter().map(|d| normalise(&d.name)).collect();
        for name in &allow {
            if !declared.contains(name) {
                crate::die(&format!(
                    "[[db_crate_allow]] {manifest} allows '{name}', which the manifest does not name: remove it from the entry (an allowance for a dependency that is gone would admit it again unseen)"
                ));
            }
        }
        for dep in &deps {
            let name = normalise(&dep.name);
            let Some(why) = db_reason(config, &dep.name) else {
                continue;
            };
            if allow.contains(&name) {
                continue;
            }
            findings.push(Finding {
                rule: rules::DB_DEPENDENCY,
                file: (*manifest).to_string(),
                line: 0,
                message: format!(
                    "{} in [{}] is a database crate ({why}) and {manifest} has no [[db_crate_allow]] entry for it",
                    dep.name, dep.section
                ),
            });
        }
    }
}
