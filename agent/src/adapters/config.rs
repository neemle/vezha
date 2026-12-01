//! The `ConfigStore` of the agent (VEZHA-208 S1): the platform paths of `crate::config`.

use std::path::PathBuf;

use crate::config::AgentConfig;
use crate::ports::config::ConfigStore;

#[derive(Clone, Copy)]
pub struct FileConfigStore;

impl ConfigStore for FileConfigStore {
    fn data_dir(&self) -> PathBuf {
        AgentConfig::data_dir()
    }

    fn config_path(&self) -> PathBuf {
        AgentConfig::active_config_path()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The store is the paths of `crate::config`, as the stream used to ask for them directly (the
    /// configuration path is the process's `--config` and other tests move it, so only its kind is
    /// pinned here).
    #[test]
    fn the_file_store_answers_the_platform_paths_of_the_config_module() {
        let store = FileConfigStore;
        assert_eq!(store.data_dir(), AgentConfig::data_dir());
        assert_eq!(
            store.config_path().extension().and_then(|e| e.to_str()),
            Some("toml")
        );
    }
}
