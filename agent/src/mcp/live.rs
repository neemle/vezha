//! Narrowing is live (VEZHA-25 A2, TL requirement R3, review finding F9): the host operator who removes
//! a root or switches `[mcp_fs]` off in `agent.toml` expects it to hold NOW, not at the next restart.
//!
//! The configuration the agent started with is the CEILING. Before each file command the effective
//! configuration is the startup one NARROWED by the file as it is now:
//!
//! * the file's `[mcp_fs]` must still be enabled and valid (a missing, unreadable, unparseable file or an
//!   invalid table is FAIL CLOSED: the feature is off until the file is good again);
//! * its roots are intersected with the startup roots (a root that widens the startup set is dropped:
//!   widening, and turning the feature on, need a restart). The intersection is by spelling AND by real
//!   path: a live root that is a symlink below a startup root, pointing outside it, is dropped (TL
//!   review F3). The engine checks every root again against the PINS of the startup roots (real path
//!   and identity), which nothing but a restart of the agent takes again;
//! * its limits can only be lower.
//!
//! The file is looked at on every command (one `stat`) and parsed again only when its modification
//! time, size or inode changed. A change of the file pins nothing again.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use super::config::{assess_on, McpFsConfig, OS};

/// The file whose live content narrows the startup configuration (set by the running agent; unset in
/// tests of other modules, where the startup configuration is used as it is).
static FOLLOWED: Mutex<Option<PathBuf>> = Mutex::new(None);

type Stamp = (Option<SystemTime>, u64, u64);
type Cache = Mutex<HashMap<PathBuf, (Stamp, Option<McpFsConfig>)>>;

fn cache() -> &'static Cache {
    static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Makes the agent follow `path` (its `agent.toml`); `None` stops following.
pub fn follow(path: Option<PathBuf>) {
    *FOLLOWED.lock().unwrap_or_else(|e| e.into_inner()) = path;
}

/// The configuration to use for a command: `startup` narrowed by the followed file, if any.
pub fn effective(startup: &McpFsConfig) -> McpFsConfig {
    let followed = FOLLOWED.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match followed {
        Some(path) => effective_at(&path, startup),
        None => startup.clone(),
    }
}

/// [`effective`] for an explicit file.
pub fn effective_at(path: &Path, startup: &McpFsConfig) -> McpFsConfig {
    match live_config(path) {
        Some(live) => narrow(startup, &live),
        None => McpFsConfig::default(), // fail closed
    }
}

fn stamp(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let ino = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let ino = 0u64;
    Some((meta.modified().ok(), meta.len(), ino))
}

/// The file's `[mcp_fs]` as it is now (`None` = cannot be trusted: fail closed).
fn live_config(path: &Path) -> Option<McpFsConfig> {
    let now = stamp(path)?;
    let mut cache = cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some((seen, config)) = cache.get(path) {
        if *seen == now {
            return config.clone();
        }
    }
    let parsed = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok())
        .and_then(|table| {
            let assessment = assess_on(table.get("mcp_fs"), OS);
            // an invalid table is the disabled default with errors: not trusted either
            if assessment.errors.is_empty() {
                Some(assessment.config)
            } else {
                None
            }
        });
    // A change of the file does NOT pin anything again (TL review F3): the startup roots were pinned
    // when the stream started and every request is checked against those pins, by real path.
    cache.insert(path.to_path_buf(), (now, parsed.clone()));
    parsed
}

/// A live root `inner` below the startup root `outer` (by spelling) really lies inside it: the real
/// path of the one is equal to or below the real path of the other, symlinks resolved. A path that
/// cannot be resolved NOW (it does not exist yet) is accepted by spelling: the engine drops it until it
/// exists and compares its real path with the PIN of the startup root when it does, so this check is
/// the first filter, the engine's check (against the pins) the authoritative one.
fn really_inside(inner: &str, outer: &str) -> bool {
    match (std::fs::canonicalize(inner), std::fs::canonicalize(outer)) {
        (Ok(i), Ok(o)) => i.starts_with(o),
        _ => true,
    }
}

/// `startup` narrowed by `live`: the rule (by spelling, then by real path; it reads the file system to
/// resolve symlinks, and it runs at every use). Narrowing can only narrow: a live root that is a
/// symlink below a startup root, pointing outside it, is dropped (TL review F3).
pub fn narrow(startup: &McpFsConfig, live: &McpFsConfig) -> McpFsConfig {
    if !startup.enabled || !live.enabled {
        return McpFsConfig::default();
    }
    let mut roots: Vec<String> = Vec::new();
    for s in &startup.roots {
        for l in &live.roots {
            let inner = if Path::new(l).starts_with(s) {
                if !really_inside(l, s) {
                    continue;
                }
                l
            } else if Path::new(s).starts_with(l) {
                s
            } else {
                continue;
            };
            if !roots.contains(inner) {
                roots.push(inner.clone());
            }
        }
    }
    McpFsConfig {
        enabled: true,
        roots,
        max_read_bytes: startup.max_read_bytes.min(live.max_read_bytes),
        max_list_entries: startup.max_list_entries.min(live.max_list_entries),
    }
}
