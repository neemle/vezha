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

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use super::binding::{Binding, Plan};
use super::collector::{DeclarativeCollector, OWN_POINTS};
use super::definition::Definition;
use super::naming::valid_id;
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

#[derive(Default)]
pub struct Loaded {
    /// The collectors built, in the order of their tables, with whether the operator enabled them.
    pub collectors: Vec<(String, Arc<DeclarativeCollector>, bool)>,
    pub rejected: Vec<Rejection>,
    pub definitions: usize,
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

/// Read everything the operator configured and build the collectors.
pub fn load(store: &dyn ConfigStore) -> Loaded {
    let mut out = Loaded::default();

    // 1. the definitions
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
        let Some(definition) = definitions.get(&definition_id) else {
            out.rejected.push(Rejection {
                subject,
                reason: format!(
                    "no definition with the id `{}` in the collectors directory",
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
        let built = Plan::new(&id, Arc::clone(definition), binding).and_then(|plan| {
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
