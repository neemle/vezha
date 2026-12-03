//! The operator's choice of opt-in host metrics (VEZHA-208 S1c): the `[host_metrics]` table of
//! `agent.toml` and of the files of `conf.d/`, read through the `ConfigStore` port.
//!
//! ```toml
//! [host_metrics]
//! extra = ["psi_full", "hugepages", "disk_io_detail"]   # groups, single keys ("psi.full_pct") or "all"
//! ```
//!
//! About 19 keys of the host-metric breadth are OFF by default (`default = opt_in` in `descriptors.rs`:
//! series that are flat on most hosts, counters few machines keep, details of details); a name in `extra`
//! switches a group of them, or one of them, on at their own period (ten seconds). Nothing else is
//! configurable here: not the period of a key and not a key that is collected by default.
//!
//! LOCAL ONLY. The choice is read once, when the registry of a stream is built (a change of the file
//! takes effect at the next connection), from the operator's files. The backend's `ConfigUpdate` carries
//! a list of `CollectionFeature`s that switches whole collectors; it has no way to name a key here, so it
//! can neither switch an opt-in key on nor off (the selection is fixed inside the collectors it builds).
//!
//! FAIL-SAFE and lenient, like the declarative collector tables of S2: optional configuration must never
//! stop the agent. A problem rejects ONE thing and is logged at WARN with the file label and a sentence
//! (a name is quoted cut to 40 characters, control characters dropped; nothing else of the file is ever
//! logged): a file that does not parse, `host_metrics` that is not a table, a key of the table other
//! than `extra`, an `extra` that is not a list, an entry that is not text, a name that is too long, a name
//! the agent does not know, a key that is collected by default anyway. The rest is used. Bounds: at most 256
//! names are read in all (the rest is ignored), a name of at most 64 characters, `agent.toml` up to 1 MiB,
//! at most 256 `conf.d` files of at most 256 KiB (the bounds of S2). Duplicates are one. Names are not case
//! sensitive and are trimmed.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

use super::descriptors::{DefaultClass, EXTRA_SETS, HOST_METRICS};
use crate::ports::config::ConfigStore;

pub const MAX_NAMES: usize = 256;
pub const MAX_NAME_CHARS: usize = 64;
const MAX_AGENT_TOML_BYTES: usize = 1024 * 1024;
const MAX_CONF_FILES: usize = 256;
const MAX_CONF_FILE_BYTES: usize = 256 * 1024;

/// The name that switches every opt-in key on.
pub const ALL: &str = "all";

/// Which opt-in keys the operator switched on (none by default).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostMetricsConfig {
    keys: BTreeSet<&'static str>,
}

impl HostMetricsConfig {
    /// The default: no opt-in key.
    pub fn none() -> Self {
        Self::default()
    }

    /// Every opt-in key (what `extra = ["all"]` gives).
    #[allow(dead_code)] // tests
    pub fn all() -> Self {
        Self {
            keys: HOST_METRICS
                .iter()
                .filter(|d| d.default == DefaultClass::OptIn)
                .map(|d| d.key)
                .collect(),
        }
    }

    pub fn enables(&self, key: &str) -> bool {
        self.keys.contains(key)
    }

    /// The opt-in keys that are on, in name order.
    pub fn keys(&self) -> Vec<&'static str> {
        self.keys.iter().copied().collect()
    }

    /// The configuration the names in `names` give, and a sentence for each name that was not taken.
    pub fn from_names<S: AsRef<str>>(names: &[S]) -> (Self, Vec<String>) {
        let mut config = Self::none();
        let mut notes = Vec::new();
        let mut unknown = 0usize;
        for name in names.iter().take(MAX_NAMES) {
            match config.take(name.as_ref()) {
                Ok(()) => {}
                Err(note) => {
                    unknown += 1;
                    // one sentence for each of the first few, then a count (a list of hundreds of bad
                    // names must not be hundreds of log lines)
                    if unknown <= 8 {
                        notes.push(note);
                    }
                }
            }
        }
        if unknown > 8 {
            notes.push(format!("{} more names were not taken", unknown - 8));
        }
        if names.len() > MAX_NAMES {
            notes.push(format!(
                "`extra` holds more than {MAX_NAMES} names: the rest are ignored"
            ));
        }
        (config, notes)
    }

    /// One name: a group, a key or `all`.
    fn take(&mut self, raw: &str) -> Result<(), String> {
        if raw.chars().count() > MAX_NAME_CHARS {
            return Err(format!(
                "a name of more than {MAX_NAME_CHARS} characters is ignored"
            ));
        }
        let name = raw.trim().to_ascii_lowercase();
        if name == ALL {
            self.keys.extend(
                HOST_METRICS
                    .iter()
                    .filter(|d| d.default == DefaultClass::OptIn)
                    .map(|d| d.key),
            );
            return Ok(());
        }
        if EXTRA_SETS.iter().any(|(set, _)| *set == name) {
            self.keys.extend(
                HOST_METRICS
                    .iter()
                    .filter(|d| d.extra_set == Some(name.as_str()))
                    .map(|d| d.key),
            );
            return Ok(());
        }
        match HOST_METRICS.iter().find(|d| d.key == name) {
            Some(d) if d.default == DefaultClass::OptIn => {
                self.keys.insert(d.key);
                Ok(())
            }
            Some(_) => Err(format!(
                "`{}` is collected by default: there is nothing to switch on",
                quoted(&name)
            )),
            None => Err(format!(
                "unknown name `{}` is ignored (a group: {}; a key of one of them; or `all`)",
                quoted(&name),
                EXTRA_SETS
                    .iter()
                    .map(|(s, _)| *s)
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
}

/// `text` cut to 40 characters with the control characters dropped, for a log line.
fn quoted(text: &str) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control()).take(41).collect();
    if clean.chars().count() > 40 {
        let mut cut: String = clean.chars().take(40).collect();
        cut.push('…');
        cut
    } else {
        clean
    }
}

/// What one file said: the names in `extra` (text entries only) and what was wrong with it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    pub names: Vec<String>,
    pub notes: Vec<String>,
}

/// The `[host_metrics]` table of one file's text.
pub fn parse_table(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let root: toml::Table = match text.parse() {
        Ok(t) => t,
        Err(e) => {
            let line = e.span().map(|s| {
                text.as_bytes()[..s.start.min(text.len())]
                    .iter()
                    .filter(|b| **b == b'\n')
                    .count()
                    + 1
            });
            out.notes.push(match line {
                Some(l) => format!("not valid TOML: a syntax error at line {l}"),
                None => "not valid TOML".to_string(),
            });
            return out;
        }
    };
    let table = match root.get("host_metrics") {
        None => return out,
        Some(toml::Value::Table(t)) => t,
        Some(_) => {
            out.notes
                .push("`host_metrics` is not a table: ignored".to_string());
            return out;
        }
    };
    for (key, value) in table {
        if key != "extra" {
            out.notes.push(format!(
                "an unknown key `{}` in [host_metrics] is ignored",
                quoted(key)
            ));
            continue;
        }
        match value {
            toml::Value::Array(entries) => {
                let mut not_text = 0usize;
                for entry in entries.iter().take(MAX_NAMES + 1) {
                    match entry {
                        toml::Value::String(s) => out.names.push(s.clone()),
                        _ => not_text += 1,
                    }
                }
                if not_text > 0 {
                    out.notes.push(format!(
                        "{not_text} entries of `extra` are not text: ignored"
                    ));
                }
            }
            _ => out
                .notes
                .push("`extra` must be a list of names: ignored".to_string()),
        }
    }
    out
}

/// A text file of at most `max` bytes (a regular file; `follow_links` says whether a link to one counts).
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

/// The configuration of the operator's files and what was wrong with them, as (file label, sentence).
/// `agent.toml` first, then the files of `conf.d/` by name; the names of all of them together.
pub fn read(store: &dyn ConfigStore) -> (HostMetricsConfig, Vec<(String, String)>) {
    let mut problems: Vec<(String, String)> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut take = |label: &str, text: &str, problems: &mut Vec<(String, String)>| {
        let parsed = parse_table(text);
        names.extend(parsed.names);
        problems.extend(parsed.notes.into_iter().map(|n| (label.to_string(), n)));
    };

    let agent_toml = store.config_path();
    // a missing agent.toml is not this module's business (the agent has its own start-up checks)
    if agent_toml.exists() {
        let label = agent_toml
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "agent.toml".into());
        match read_bounded(&agent_toml, MAX_AGENT_TOML_BYTES, true) {
            Ok(text) => take(&label, &text, &mut problems),
            Err(reason) => problems.push((label, reason)),
        }
    }
    let conf_dir = store.conf_dir();
    match std::fs::read_dir(&conf_dir) {
        Ok(entries) => {
            let mut files: Vec<(String, std::path::PathBuf)> = entries
                .filter_map(Result::ok)
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    (name.ends_with(".toml") && !name.starts_with('.')).then(|| (name, e.path()))
                })
                .collect();
            files.sort();
            if files.len() > MAX_CONF_FILES {
                problems.push((
                    "conf.d".into(),
                    format!("more than {MAX_CONF_FILES} files: the rest are ignored"),
                ));
                files.truncate(MAX_CONF_FILES);
            }
            for (name, path) in files {
                let label = format!("conf.d/{name}");
                match read_bounded(&path, MAX_CONF_FILE_BYTES, false) {
                    Ok(text) => take(&label, &text, &mut problems),
                    Err(reason) => problems.push((label, reason)),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => problems.push((
            "conf.d".into(),
            format!("the directory cannot be read ({})", e.kind()),
        )),
    }

    let (config, notes) = HostMetricsConfig::from_names(&names);
    problems.extend(notes.into_iter().map(|n| ("[host_metrics]".to_string(), n)));
    (config, problems)
}

/// [`read`], logged: every problem at WARN, and the keys that are on at INFO.
pub fn load(store: &dyn ConfigStore) -> HostMetricsConfig {
    let (config, problems) = read(store);
    for (subject, problem) in &problems {
        tracing::warn!(subject = %quoted(subject), "host metrics configuration: {problem}");
    }
    if !config.keys.is_empty() {
        tracing::info!(
            keys = ?config.keys(),
            "opt-in host metrics switched on by the operator"
        );
    }
    config
}
