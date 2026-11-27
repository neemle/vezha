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
//! platform can offer it ([`McpFsConfig::gate_on`]). Wave A is LINUX ONLY (the read engine of slice
//! A2 is built on `openat2` and `/proc/self/fd`): on macOS, the BSDs, Windows and every other
//! platform an enabled table with a valid root is `UnsupportedPlatform`: the file commands answer
//! `mcp_fs_unsupported_platform` and the probe says `platform_supported = false`.
//!
//! FAIL-SAFE (an optional feature must never take a managed host offline): a bad `[mcp_fs]` (a
//! relative root, `/`, a drive root, a limit out of range, a value of the wrong type, a table that
//! is not a table) does NOT stop the agent. [`assess_on`] (called once by `AgentConfig::load`, at
//! start) forces the feature OFF and reports one ERROR per problem, naming the key and the index
//! (`mcp_fs.roots[1] ...`), never the path or any root content. `enabled = true` without a root
//! and a key this agent does not know (a typo such as `root`) are reported as one WARN each; the
//! unknown key is ignored, the rest of the table applies. A root is never silently dropped or
//! widened: any error switches the whole feature off.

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

/// The operating system of this build, as `std::env::consts::OS` names it (`"linux"`, `"macos"`,
/// `"windows"`, `"freebsd"`, ...). A constant of the build; every decision takes the OS as a
/// parameter so that the behaviour of each platform is testable on any host.
pub const OS: &str = std::env::consts::OS;

/// True when the operating system can offer the file commands: LINUX ONLY in wave A (architect
/// decision D4: `openat2`, `/proc/self/fd`; TL review F4). Any other name, known or not, is
/// unsupported until that platform is implemented and tested.
pub fn platform_supported_on(os: &str) -> bool {
    os == "linux"
}

/// What the file commands do on this host (see [`McpFsConfig::gate_on`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Off: the operator did not enable it or gave no valid root. `mcp_fs_disabled`.
    Disabled,
    /// The operator enabled it with a valid root but this operating system cannot offer it
    /// (anything but Linux in wave A): `mcp_fs_unsupported_platform`, the probe says so.
    UnsupportedPlatform,
    /// The file commands answer with content.
    Active,
}

/// The keys of the table (for the unknown-key warning).
const KNOWN_KEYS: [&str; 4] = ["enabled", "roots", "max_read_bytes", "max_list_entries"];

/// The `deserialize_with` of `AgentConfig.mcp_fs`: a value that does not fit the table (a wrong
/// type, a table that is not one) becomes the DISABLED default instead of an error, so no loader of
/// the file can fail on this optional feature. [`assess_on`] says why, once, at start.
pub fn lenient<'de, D>(deserializer: D) -> Result<McpFsConfig, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = <toml::Value as Deserialize>::deserialize(deserializer)?;
    Ok(value.try_into().unwrap_or_default())
}

/// The outcome of reading `[mcp_fs]`: the configuration to run with and what to tell the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// The configuration to run with: as written when it is valid, the DISABLED default after an
    /// error.
    pub config: McpFsConfig,
    /// Logged at ERROR, once each. Key names and indexes only.
    pub errors: Vec<String>,
    /// Logged at WARN, once each.
    pub warnings: Vec<String>,
}

/// Reads the `[mcp_fs]` value of the parsed `agent.toml` (`None` = no table) on the given operating
/// system (`std::env::consts::OS` names). Never fails; see the module comment for the semantics.
pub fn assess_on(value: Option<&toml::Value>, os: &str) -> Assessment {
    let mut out = Assessment {
        config: McpFsConfig::default(),
        errors: Vec::new(),
        warnings: Vec::new(),
    };
    let Some(value) = value else {
        return out;
    };
    let Some(table) = value.as_table() else {
        out.errors.push(
            "mcp_fs is not a table ([mcp_fs] with enabled, roots, max_read_bytes, \
             max_list_entries): the file access is OFF"
                .to_string(),
        );
        return out;
    };
    for key in table.keys() {
        if !KNOWN_KEYS.contains(&key.as_str()) {
            // the key name only, escaped and cut: it is operator text and ends up in a log
            let shown: String = key.chars().take(40).collect();
            out.warnings.push(format!(
                "mcp_fs has an unknown key {shown:?}, it is ignored (known keys: {})",
                KNOWN_KEYS.join(", ")
            ));
        }
    }
    if let Some(v) = table.get("enabled") {
        wrong_type_if(!v.is_bool(), "enabled", &mut out.errors);
    }
    if let Some(v) = table.get("roots") {
        let strings = v
            .as_array()
            .is_some_and(|a| a.iter().all(toml::Value::is_str));
        wrong_type_if(!strings, "roots", &mut out.errors);
    }
    for key in ["max_read_bytes", "max_list_entries"] {
        if let Some(v) = table.get(key) {
            let fits = v.clone().try_into::<u32>().is_ok();
            wrong_type_if(!fits, key, &mut out.errors);
        }
    }
    if !out.errors.is_empty() {
        return out;
    }
    let Ok(config) = value.clone().try_into::<McpFsConfig>() else {
        out.errors
            .push("mcp_fs is not valid: the file access is OFF".to_string());
        return out;
    };
    if let Err(why) = config.validate() {
        out.errors.push(format!("{why}: the file access is OFF"));
        return out;
    }
    if config.enabled && config.roots.is_empty() {
        out.warnings.push(
            "mcp_fs.enabled is true but mcp_fs.roots is empty: the file access stays OFF"
                .to_string(),
        );
    }
    if config.gate_on(os) == Gate::UnsupportedPlatform {
        out.warnings.push(
            "mcp_fs is enabled but this platform does not offer file access in this release: \
             the commands answer mcp_fs_unsupported_platform"
                .to_string(),
        );
    }
    out.config = config;
    out
}

fn wrong_type_if(wrong: bool, key: &str, errors: &mut Vec<String>) {
    if wrong {
        errors.push(format!(
            "mcp_fs.{key} has a value of the wrong type or out of range: the file access is OFF"
        ));
    }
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

    /// What the file commands do: enabled with at least one valid root (re-checked here, so a value
    /// built in code or changed after the load cannot open `/`) is `Active`, or
    /// `UnsupportedPlatform` where the platform cannot offer it; anything else is `Disabled` (an
    /// operator who did not switch it on, or gave no usable root, gets the plain "off").
    pub fn gate_on(&self, os: &str) -> Gate {
        if !self.enabled || self.roots.is_empty() || self.validate().is_err() {
            Gate::Disabled
        } else if !platform_supported_on(os) {
            Gate::UnsupportedPlatform
        } else {
            Gate::Active
        }
    }

    /// The file commands answer with content on this build.
    #[cfg(test)]
    pub fn is_active(&self) -> bool {
        self.gate_on(OS) == Gate::Active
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
