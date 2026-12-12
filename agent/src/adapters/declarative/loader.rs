//! Loading the declarative collectors (VEZHA-208 S2): the definitions of `collectors/`, the
//! `[collectors.<id>]` tables of `agent.toml` and of `conf.d/*.toml`, and their registration, all
//! through the `ConfigStore` port.
//!
//! DEFAULT DENY. Nothing runs unless the operator wrote `enabled = true` in a `[collectors.<id>]`
//! table, and no definition runs by itself: with no such table the agent runs exactly what it ran
//! before this slice. A table with `enabled = false` (or without the key) is registered switched off
//! (it can be switched on through the registry, nothing more).
//!
//! FAIL-SAFE. Optional configuration must never stop the agent. Every problem is a rejection of ONE
//! thing, logged at ERROR with the file (a name, never a path's contents), the id and the class of
//! the problem (a key name, a sentence of this module's vocabulary), and never a value of the file:
//! a definition that does not parse, a table with an unknown key, a table without a definition, an id
//! that exists twice, a bad target, a file that is too big, a directory that cannot be read. The
//! rest loads. Bounds: at most 1000 definition files of at most 64 KiB, 256 `conf.d` files of at
//! most 256 KiB, `agent.toml` read up to 1 MiB, 256 collector tables, and the budgets of the enabled
//! collectors together at most 9000 points (the backend keeps 10 000 a sample).
//!
//! ORDER. `agent.toml` first, then the files of `conf.d/` by name; the first table of an id wins, a
//! later one with the same id is rejected. Definitions: by file name; the first of an id wins.
//!
//! WHERE DEFINITIONS COME FROM (S3), in this order, the first of an id winning: the operator's own
//! `collectors/*.toml`; the active signed pack of the data directory (verified again here, after the
//! drop-box `packs/incoming/` is processed; the first thing the loader does with a pack is verify its
//! signature, see `pack/`); the built-in catalog compiled into the agent. None of them can enable
//! anything: a definition has no field for it, so a collector exists only through an operator's table.
//! The `[discovery]` table (off by default) registers the local discovery.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use super::binding::{Binding, Plan};
use super::catalog;
use super::collector::{DeclarativeCollector, OWN_POINTS};
use super::definition::Definition;
use super::discovery::{DiscoveryCollector, DiscoveryConfig, LocalSources};
use super::naming::valid_id;
use super::pack::{self, format::PackKeys};
use super::sources::log_parse::{HandleBudget, MAX_OPEN_HANDLES};
use crate::ports::collector::Collector;
use crate::ports::config::ConfigStore;
use crate::ports::registry::{CollectorRegistry, Registered};

pub const MAX_DEFINITION_FILES: usize = 1000;
pub const MAX_CONF_FILES: usize = 256;
pub const MAX_CONF_FILE_BYTES: usize = 256 * 1024;
pub const MAX_AGENT_TOML_BYTES: usize = 1024 * 1024;
pub const MAX_COLLECTORS: usize = 256;
/// The budgets of the enabled collectors together (the backend keeps the first 10 000 points of a
/// sample; the native collectors take about a hundred of them).
pub const TOTAL_BUDGET_CAP: usize = 9000;

/// One thing that was not taken, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// A file name, a collector id or both.
    pub subject: String,
    pub reason: String,
}

/// Where a definition came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Local,
    Pack,
    Builtin,
}

#[derive(Default)]
pub struct Loaded {
    /// The collectors built, in the order of their tables, with whether the operator enabled them.
    pub collectors: Vec<(String, Arc<DeclarativeCollector>, bool)>,
    pub rejected: Vec<Rejection>,
    /// The definitions of the operator's own `collectors/` directory (as in S2).
    pub definitions: usize,
    /// Every definition known to the loader, by id, and where it came from (S3).
    pub origins: BTreeMap<String, Origin>,
    /// The name and version of the active signed pack that was loaded.
    pub pack_active: Option<(String, u64)>,
    /// The packs installed from `packs/incoming/` by this load: `(name, version)`.
    pub pack_installed: Vec<(String, u64)>,
    /// The local discovery, when the operator has a `[discovery]` table: the collector and whether the
    /// table switches it on.
    pub discovery: Option<(Arc<DiscoveryCollector>, bool)>,
    /// How many definitions were parsed in all: the operator's own files, the pack's, and the built-in
    /// ones that a table or the discovery asked for (an agent with no table parses none of the catalog).
    pub parsed: usize,
}

/// Read a text file of at most `max` bytes (a regular file, not a link).
fn read_bounded(path: &Path, max: usize, follow_links: bool) -> Result<String, String> {
    let meta = if follow_links {
        std::fs::metadata(path)
    } else {
        std::fs::symlink_metadata(path)
    }
    .map_err(|e| format!("cannot be read ({})", e.kind()))?;
    if !meta.is_file() {
        return Err("is not a regular file".into());
    }
    if meta.len() > max as u64 {
        return Err(format!("is larger than {} KiB", max / 1024));
    }
    let file = std::fs::File::open(path).map_err(|e| format!("cannot be read ({})", e.kind()))?;
    let mut bytes = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot be read ({})", e.kind()))?;
    if bytes.len() > max {
        return Err(format!("is larger than {} KiB", max / 1024));
    }
    String::from_utf8(bytes).map_err(|_| "is not UTF-8 text".to_string())
}

/// The `*.toml` files of a directory, by name; none for a directory that is not there.
fn toml_files(
    dir: &Path,
    limit: usize,
    rejected: &mut Vec<Rejection>,
) -> Vec<(String, std::path::PathBuf)> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            rejected.push(Rejection {
                subject: dir_label(dir),
                reason: format!("the directory cannot be read ({})", e.kind()),
            });
            return Vec::new();
        }
    };
    let mut files: Vec<(String, std::path::PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            (name.ends_with(".toml") && !name.starts_with('.')).then(|| (name, e.path()))
        })
        .collect();
    files.sort();
    if files.len() > limit {
        rejected.push(Rejection {
            subject: dir_label(dir),
            reason: format!("more than {limit} files: the rest are ignored"),
        });
        files.truncate(limit);
    }
    files
}

fn dir_label(dir: &Path) -> String {
    dir.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn line_of(text: &str, at: usize) -> usize {
    text.as_bytes()[..at.min(text.len())]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

/// The class of a binding's serde error: the key, never a value.
fn describe(message: &str) -> String {
    let key = || {
        let start = message.find('`')? + 1;
        let end = start + message[start..].find('`')?;
        Some(
            message[start..end]
                .chars()
                .take(40)
                .filter(|c| !c.is_control())
                .collect::<String>(),
        )
    };
    if message.starts_with("unknown field") {
        format!("an unknown key `{}`", key().unwrap_or_default())
    } else if message.starts_with("missing field") {
        format!("a required key is missing: `{}`", key().unwrap_or_default())
    } else {
        "a value of the wrong type or range".to_string()
    }
}

/// Read everything the operator configured and build the collectors, under the pack keys of this build.
pub fn load(store: &dyn ConfigStore) -> Loaded {
    load_with(store, PackKeys::embedded())
}

/// [`load`] with the pack key list given (the tests give their own).
pub fn load_with(
    store: &dyn ConfigStore,
    pack_keys: Result<PackKeys, pack::format::PackError>,
) -> Loaded {
    load_with_handles(store, pack_keys, HandleBudget::new(MAX_OPEN_HANDLES))
}

/// [`load_with`] with the books of the file handles given (S4c-3): the log collectors of this load all draw on
/// `handles`, so that together they hold at most its ceiling. The tests give a small one.
pub fn load_with_handles(
    store: &dyn ConfigStore,
    pack_keys: Result<PackKeys, pack::format::PackError>,
    handles: Arc<HandleBudget>,
) -> Loaded {
    let mut out = Loaded::default();

    // 1. the definitions: the operator's own directory first
    let mut definitions: HashMap<String, Arc<Definition>> = HashMap::new();
    let def_dir = store.collector_definitions_dir();
    for (name, path) in toml_files(&def_dir, MAX_DEFINITION_FILES, &mut out.rejected) {
        let parsed = read_bounded(&path, super::definition::MAX_DEFINITION_BYTES, false)
            .map_err(|e| format!("the definition file {e}"))
            .and_then(|text| Definition::from_toml(&text).map_err(|e| e.to_string()));
        match parsed {
            Ok(def) => {
                if definitions.contains_key(&def.id) {
                    out.rejected.push(Rejection {
                        subject: name,
                        reason: format!("a definition with the id `{}` was already loaded", def.id),
                    });
                } else {
                    out.origins.insert(def.id.clone(), Origin::Local);
                    definitions.insert(def.id.clone(), Arc::new(def));
                }
            }
            Err(reason) => out.rejected.push(Rejection {
                subject: name,
                reason,
            }),
        }
    }
    out.definitions = definitions.len();

    // 1b. the signed pack: verified FIRST (pack::format::verify_pack: the signature before any parsing),
    // then policed; a rejected pack leaves nothing of itself here
    let packs = pack::load_with_keys(&store.pack_dir(), pack_keys);
    for incoming in packs.incoming {
        let subject = format!(
            "packs/incoming/{}",
            incoming
                .file
                .chars()
                .take(48)
                .filter(|c| !c.is_control())
                .collect::<String>()
        );
        match incoming.result {
            Ok(installed) if !installed.unchanged => out
                .pack_installed
                .push((installed.name, installed.pack_version)),
            Ok(_) => {}
            Err(e) => out.rejected.push(Rejection {
                subject,
                reason: e.class().to_string(),
            }),
        }
    }
    if let Some(e) = &packs.error {
        out.rejected.push(Rejection {
            subject: "packs".into(),
            reason: e.class().to_string(),
        });
    }
    out.pack_active = packs.active;
    for def in packs.definitions {
        if !definitions.contains_key(&def.id) {
            out.origins.insert(def.id.clone(), Origin::Pack);
            definitions.insert(def.id.clone(), Arc::new(def));
        }
    }

    // 1c. the built-in catalog: known by id, never started, and PARSED only when something asks for a
    // definition (an operator's table, the discovery): an agent with no table parses none of it
    for (id, _) in catalog::BUILTIN {
        if !definitions.contains_key(*id) {
            out.origins.insert((*id).to_string(), Origin::Builtin);
        }
    }

    // 2. the tables: agent.toml, then conf.d/*.toml
    let mut sources: Vec<(String, String)> = Vec::new();
    let agent_toml = store.config_path();
    let agent_label = agent_toml
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "agent.toml".into());
    // a missing agent.toml is not this module's business (the agent has its own start-up checks)
    if agent_toml.exists() {
        match read_bounded(&agent_toml, MAX_AGENT_TOML_BYTES, true) {
            Ok(text) => sources.push((agent_label, text)),
            Err(reason) => out.rejected.push(Rejection {
                subject: agent_label,
                reason,
            }),
        }
    }
    for (name, path) in toml_files(&store.conf_dir(), MAX_CONF_FILES, &mut out.rejected) {
        match read_bounded(&path, MAX_CONF_FILE_BYTES, false) {
            Ok(text) => sources.push((format!("conf.d/{name}"), text)),
            Err(reason) => out.rejected.push(Rejection {
                subject: format!("conf.d/{name}"),
                reason,
            }),
        }
    }

    let mut tables: Vec<(String, String, toml::Value)> = Vec::new();
    let mut discovery_table: Option<(String, toml::Value)> = None;
    for (label, text) in &sources {
        let root: toml::Table = match text.parse() {
            Ok(t) => t,
            Err(e) => {
                // a syntax error in agent.toml is reported by the agent's own loader; here it only
                // means that no collector can be read from this file
                let line = e.span().map(|s| line_of(text, s.start));
                out.rejected.push(Rejection {
                    subject: label.clone(),
                    reason: match line {
                        Some(l) => format!("not valid TOML: a syntax error at line {l}"),
                        None => "not valid TOML".to_string(),
                    },
                });
                continue;
            }
        };
        match root.get("collectors") {
            None => {}
            Some(toml::Value::Table(t)) => {
                for (id, value) in t {
                    tables.push((label.clone(), id.clone(), value.clone()));
                }
            }
            Some(_) => out.rejected.push(Rejection {
                subject: label.clone(),
                reason: "`collectors` is not a table of [collectors.<id>] tables".into(),
            }),
        }
        // the first [discovery] table wins, like the first table of an id
        if discovery_table.is_none() {
            if let Some(value) = root.get("discovery") {
                discovery_table = Some((label.clone(), value.clone()));
            }
        }
    }

    // 3. build
    let mut seen: HashSet<String> = HashSet::new();
    let mut enabled_budget = 0usize;
    for (label, id, value) in tables {
        let subject = format!(
            "{label} [collectors.{}]",
            id.chars()
                .take(48)
                .filter(|c| !c.is_control())
                .collect::<String>()
        );
        if out.collectors.len() >= MAX_COLLECTORS {
            out.rejected.push(Rejection {
                subject,
                reason: "more than 256 collector tables".into(),
            });
            continue;
        }
        if !valid_id(&id) {
            out.rejected.push(Rejection {
                subject,
                reason: "the id must be [a-z][a-z0-9_]{0,47}".into(),
            });
            continue;
        }
        if !seen.insert(id.clone()) {
            out.rejected.push(Rejection {
                subject,
                reason: "the id was already defined by an earlier table".into(),
            });
            continue;
        }
        let binding: Binding = match value.try_into() {
            Ok(b) => b,
            Err(e) => {
                out.rejected.push(Rejection {
                    subject,
                    reason: describe(e.message()),
                });
                continue;
            }
        };
        let definition_id = binding.definition.clone().unwrap_or_else(|| id.clone());
        let found = match definitions.get(&definition_id) {
            Some(d) => Some(Arc::clone(d)),
            None if out.origins.get(&definition_id) == Some(&Origin::Builtin) => {
                match catalog::parse_one(&definition_id) {
                    Ok(def) => {
                        let def = Arc::new(def);
                        definitions.insert(definition_id.clone(), Arc::clone(&def));
                        Some(def)
                    }
                    Err(reason) => {
                        out.rejected.push(Rejection {
                            subject,
                            reason: format!("the built-in definition does not load: {reason}"),
                        });
                        continue;
                    }
                }
            }
            None => None,
        };
        let Some(definition) = found else {
            out.rejected.push(Rejection {
                subject,
                reason: format!(
                    "no definition with the id `{}` (not in collectors/, a pack or the built-in catalog)",
                    definition_id
                        .chars()
                        .take(48)
                        .filter(|c| !c.is_control())
                        .collect::<String>()
                ),
            });
            continue;
        };
        let enabled = binding.enabled;
        let built = Plan::new(&id, Arc::clone(&definition), binding).and_then(|mut plan| {
            plan.handles = Arc::clone(&handles);
            let budget = plan.series_budget + OWN_POINTS;
            if enabled && enabled_budget + budget > TOTAL_BUDGET_CAP {
                return Err(
                    "the budgets of the enabled collectors together are over 9000 points"
                        .to_string(),
                );
            }
            DeclarativeCollector::new(&plan).map(|c| (c, budget))
        });
        match built {
            Ok((collector, budget)) => {
                if enabled {
                    enabled_budget += budget;
                }
                out.collectors.push((id, Arc::new(collector), enabled));
            }
            Err(reason) => out.rejected.push(Rejection { subject, reason }),
        }
    }

    // 4. the local discovery: only with a [discovery] table, registered switched off unless it says so
    if let Some((label, value)) = discovery_table {
        let subject = format!("{label} [discovery]");
        match value
            .try_into::<DiscoveryConfig>()
            .map_err(|e| describe(e.message()))
            .and_then(|c| c.validate().map(|()| c))
        {
            Ok(config) => {
                // the discovery looks at the hints of every definition: parse the rest of the catalog now
                for (id, _) in catalog::BUILTIN {
                    if out.origins.get(*id) == Some(&Origin::Builtin)
                        && !definitions.contains_key(*id)
                    {
                        match catalog::parse_one(id) {
                            Ok(def) => {
                                definitions.insert((*id).to_string(), Arc::new(def));
                            }
                            Err(reason) => out.rejected.push(Rejection {
                                subject: format!("catalog/{id}"),
                                reason,
                            }),
                        }
                    }
                }
                let hinted: Vec<Definition> = definitions
                    .values()
                    .filter(|d| d.discovery.is_some())
                    .map(|d| (**d).clone())
                    .collect();
                let collector = DiscoveryCollector::new(
                    &config,
                    hinted,
                    Box::new(LocalSources::host(config.docker)),
                    Some(store.suggestions_path()),
                );
                out.discovery = Some((Arc::new(collector), config.enabled));
            }
            Err(reason) => out.rejected.push(Rejection { subject, reason }),
        }
    }
    out.parsed = definitions.len();
    out
}

/// Load, log and register: every collector that fits this platform goes into `registry` switched off,
/// and those the operator enabled are then switched on.
pub fn register(registry: &CollectorRegistry, store: &dyn ConfigStore) -> Loaded {
    let mut loaded = load(store);
    for rejection in &loaded.rejected {
        tracing::error!(
            subject = %rejection.subject,
            "declarative collector configuration rejected: {}",
            rejection.reason
        );
    }
    for (name, version) in &loaded.pack_installed {
        tracing::info!(pack = %name, version, "definition pack installed");
    }
    if let Some((name, version)) = &loaded.pack_active {
        tracing::info!(pack = %name, version, "definition pack loaded");
    }
    if let Some((collector, enabled)) = &loaded.discovery {
        let spec = collector.describe();
        let handle: Arc<dyn Collector> = collector.clone();
        if registry.register(handle) == Registered::Added {
            if *enabled {
                registry.set_enabled(&spec.id, true);
            }
            tracing::info!(collector = %spec.id, enabled = *enabled, "local discovery registered");
        }
    }
    let mut accepted = Vec::new();
    for (id, collector, enabled) in std::mem::take(&mut loaded.collectors) {
        let spec = collector.describe();
        let handle: Arc<dyn Collector> = collector.clone();
        match registry.register(handle) {
            Registered::Added => {
                if enabled {
                    registry.set_enabled(&spec.id, true);
                }
                tracing::info!(collector = %spec.id, enabled, "declarative collector registered");
                accepted.push((id, collector, enabled));
            }
            Registered::WrongPlatform => {
                tracing::info!(collector = %spec.id, "declarative collector is not for this platform: left out");
            }
            Registered::DuplicateId => {
                tracing::error!(collector = %spec.id, "declarative collector rejected: another collector has the id");
                loaded.rejected.push(Rejection {
                    subject: id,
                    reason: "another collector of the registry has the id".into(),
                });
            }
        }
    }
    loaded.collectors = accepted;
    loaded
}
