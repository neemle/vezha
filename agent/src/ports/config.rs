//! The configuration store port (VEZHA-208 S1): where the agent keeps its files, as the rest of the
//! agent asks for it. The adapter (`adapters::config::FileConfigStore`) answers from the platform
//! paths of `crate::config`; a test gives a store over a directory of its own.

use std::path::{Path, PathBuf};

pub trait ConfigStore: Send + Sync {
    /// The directory of the agent's state: the credentials, the pending secret, the snapshots.
    fn data_dir(&self) -> PathBuf;

    /// The `agent.toml` this process runs with (the path of `run --config`, else the platform's).
    fn config_path(&self) -> PathBuf;

    /// (S2) The directory of the operator's drop-in files, `conf.d/` next to `agent.toml`: each
    /// `*.toml` in it may hold `[collectors.<id>]` tables, read as if they stood in `agent.toml`.
    fn conf_dir(&self) -> PathBuf {
        sibling(&self.config_path(), "conf.d")
    }

    /// (S2) The directory of the collector definitions, `collectors/` next to `agent.toml`: each
    /// `*.toml` in it is one definition (`schema = 1`). Empty or absent: no definitions, nothing runs.
    fn collector_definitions_dir(&self) -> PathBuf {
        sibling(&self.config_path(), "collectors")
    }
}

/// `name` in the directory of `file`.
fn sibling(file: &Path, name: &str) -> PathBuf {
    match file.parent() {
        Some(dir) => dir.join(name),
        None => PathBuf::from(name),
    }
}
