//! The `[mcp_fs]` table of `agent.toml` (VEZHA-25 wave A, slice A1): the host operator's policy for
//! the read-only file access an MCP client may get through the cloud.
//!
//! ```toml
//! [mcp_fs]
//! enabled = true
//! roots = ["/var/log", "/etc/nginx"]
//! max_read_bytes = 262144
//! max_list_entries = 1000
//! ```
//!
//! Default deny: an absent table, `enabled = false` and an empty `roots` list all mean "off". The
//! feature is active only when `enabled` is true AND at least one valid root is configured AND the
//! platform can offer it ([`McpFsConfig::is_active`]). A root that is relative, not normalised,
//! empty, or a filesystem root (`/`, a drive root) is a configuration error: the agent refuses to
//! start with it ([`McpFsConfig::validate`], called by `AgentConfig::load`), it is never silently
//! dropped or widened.

use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

/// The hard cap of one `FS_READ` chunk (256 KiB): `max_read_bytes` may not exceed it.
pub const MAX_READ_BYTES_CAP: u32 = 256 * 1024;
/// The hard cap of one `FS_LIST` page: `max_list_entries` may not exceed it.
pub const MAX_LIST_ENTRIES_CAP: u32 = 1000;
/// At most this many roots in `agent.toml` (the cloud side narrows the same way, at most 64).
pub const MAX_ROOTS: usize = 64;
/// The longest path accepted anywhere on the wire and in `roots`.
pub const MAX_PATH_BYTES: usize = 4096;

fn default_max_read_bytes() -> u32 {
    MAX_READ_BYTES_CAP
}

fn default_max_list_entries() -> u32 {
    MAX_LIST_ENTRIES_CAP
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpFsConfig {
    /// Master switch. Absent = false.
    #[serde(default)]
    pub enabled: bool,
    /// Host-side allow-list of absolute directories. EMPTY = the feature is off (the opposite of
    /// `integrity_allowed_paths`, where empty means "any"). Roots should be minimal.
    #[serde(default)]
    pub roots: Vec<String>,
    /// Largest `FS_READ` chunk, 1..=262144.
    #[serde(default = "default_max_read_bytes")]
    pub max_read_bytes: u32,
    /// Largest `FS_LIST` page, 1..=1000.
    #[serde(default = "default_max_list_entries")]
    pub max_list_entries: u32,
}

impl Default for McpFsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            roots: Vec::new(),
            max_read_bytes: default_max_read_bytes(),
            max_list_entries: default_max_list_entries(),
        }
    }
}

/// True when this operating system can offer the file commands (Unix only in wave A).
pub const fn platform_supported() -> bool {
    cfg!(unix)
}

impl McpFsConfig {
    /// True for the untouched default: the table is then left out when the file is written, so a
    /// re-saved legacy `agent.toml` stays without it.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The configuration is valid. The messages name the key and the index, never a path (they end
    /// up in logs, and `agent.toml` is treated as private).
    pub fn validate(&self) -> Result<(), String> {
        if self.roots.len() > MAX_ROOTS {
            return Err(format!(
                "mcp_fs.roots has {} entries, at most {MAX_ROOTS} are allowed",
                self.roots.len()
            ));
        }
        for (index, root) in self.roots.iter().enumerate() {
            validate_root(root).map_err(|why| format!("mcp_fs.roots[{index}] {why}"))?;
        }
        if !(1..=MAX_READ_BYTES_CAP).contains(&self.max_read_bytes) {
            return Err(format!(
                "mcp_fs.max_read_bytes must be between 1 and {MAX_READ_BYTES_CAP}"
            ));
        }
        if !(1..=MAX_LIST_ENTRIES_CAP).contains(&self.max_list_entries) {
            return Err(format!(
                "mcp_fs.max_list_entries must be between 1 and {MAX_LIST_ENTRIES_CAP}"
            ));
        }
        Ok(())
    }

    /// The feature answers file commands with content: enabled, at least one root, a valid
    /// configuration (re-checked here, so a value built in code or changed after the load cannot
    /// open `/`), and a platform that supports it.
    pub fn is_active(&self) -> bool {
        self.enabled && !self.roots.is_empty() && platform_supported() && self.validate().is_ok()
    }
}

/// The reason a root is refused, as the tail of "mcp_fs.roots[N] ...".
fn validate_root(root: &str) -> Result<(), String> {
    if root.trim().is_empty() {
        return Err("is empty".to_string());
    }
    if root.contains('\0') {
        return Err("contains a NUL byte".to_string());
    }
    if root.len() > MAX_PATH_BYTES {
        return Err(format!("is longer than {MAX_PATH_BYTES} bytes"));
    }
    let path = Path::new(root);
    if !path.is_absolute() {
        return Err("is not an absolute path".to_string());
    }
    let mut normal_components = 0usize;
    let mut rebuilt = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => return Err("has a '..' component".to_string()),
            Component::CurDir => return Err("has a '.' component".to_string()),
            Component::Normal(_) => normal_components += 1,
            Component::Prefix(_) | Component::RootDir => {}
        }
        rebuilt.push(component.as_os_str());
    }
    if normal_components == 0 || is_drive_root(root) {
        return Err(
            "is a filesystem root (/ or a drive root); name the directories you mean".to_string(),
        );
    }
    if rebuilt.as_os_str() != path.as_os_str() {
        return Err(
            "is not normalised (a trailing or doubled separator, or a '.' component)".to_string(),
        );
    }
    Ok(())
}

/// `C:`, `C:\`, `C:/` and the like, on every platform (a Windows path in a file read on Linux is
/// refused as relative anyway; this keeps the rule one sentence long on both).
fn is_drive_root(root: &str) -> bool {
    let bytes = root.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2..].iter().all(|b| *b == b'\\' || *b == b'/')
}

#[cfg(test)]
mod tests;
