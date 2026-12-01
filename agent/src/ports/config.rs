//! The configuration store port (VEZHA-208 S1): where the agent keeps its files, as the rest of the
//! agent asks for it. The adapter (`adapters::config::FileConfigStore`) answers from the platform
//! paths of `crate::config`; a test gives a store over a directory of its own.

use std::path::PathBuf;

pub trait ConfigStore: Send + Sync {
    /// The directory of the agent's state: the credentials, the pending secret, the snapshots.
    fn data_dir(&self) -> PathBuf;

    /// The `agent.toml` this process runs with (the path of `run --config`, else the platform's).
    fn config_path(&self) -> PathBuf;
}
