use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub server_id: String,
    pub endpoint: String,
    #[serde(default)]
    pub ingress_endpoint: String,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default = "default_topn")]
    pub topn_size: usize,
    /// TASK-040-I — operator-side allowlist for `DirWatchSet` paths.
    /// If non-empty, every cloud-supplied watch path must lie under one
    /// of these prefixes (after canonicalisation). Empty (the default)
    /// preserves the old behaviour: any absolute directory the agent
    /// can read is acceptable. Operators can lock the agent down to,
    /// say, `["/var/www", "/etc/nginx"]` to prevent a compromised
    /// cloud from baselining `/root/.ssh` and using the SHA-256 hashes
    /// as an offline-cracking oracle.
    #[serde(default)]
    pub integrity_allowed_paths: Vec<String>,
    /// TASK-038-C — when true, the agent kills the *whole process group*
    /// of a terminal/docker-exec session on shutdown rather than just
    /// the shell parent. This stops backgrounded jobs (`nohup ... &`,
    /// `disown`-ed processes) from outliving the session and becoming
    /// init-orphans. Off by default because some workflows rely on
    /// background jobs surviving SSH-style logout. Linux/macOS only;
    /// Windows already cleans up via the existing exit path.
    #[serde(default)]
    pub kill_terminal_process_group: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub enabled: bool,
    #[serde(default)]
    pub proxy_type: String,
    #[serde(default)]
    pub proxy_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    #[serde(default)]
    pub custom_ca_path: String,
    #[serde(default)]
    pub cert_path: String,
    #[serde(default)]
    pub key_path: String,
}

fn default_topn() -> usize {
    50
}

#[cfg(unix)]
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
fn is_root() -> bool {
    false
}

impl AgentConfig {
    pub fn load(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let content = std::fs::read_to_string(path)?;
        let config: AgentConfig = toml::from_str(&content)?;
        Ok(config)
    }

    /// Load from the platform-default config path. Used by code that
    /// needs to read operator policy (e.g. `integrity_allowed_paths`)
    /// without plumbing the AgentConfig through every call site.
    pub fn load_default() -> Result<Self, Box<dyn std::error::Error>> {
        let path = Self::config_dir().join("agent.toml");
        let content = std::fs::read_to_string(&path)?;
        let config: AgentConfig = toml::from_str(&content)?;
        Ok(config)
    }

    pub fn new_for_join(endpoint: &str) -> Self {
        Self {
            server_id: String::new(),
            endpoint: endpoint.to_string(),
            ingress_endpoint: String::new(),
            proxy: ProxyConfig::default(),
            tls: TlsConfig::default(),
            topn_size: default_topn(),
            integrity_allowed_paths: Vec::new(),
            kill_terminal_process_group: false,
        }
    }

    pub fn save_default(&self) -> Result<(), Box<dyn std::error::Error>> {
        let config_dir = Self::config_dir();
        std::fs::create_dir_all(&config_dir)?;
        // TASK-040-F — chmod 0700 on the config dir so a local non-root
        // user can't enumerate it. Best-effort; we ignore the error
        // because non-Linux installs use $XDG_CONFIG_HOME/vezha which
        // the user already owns.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700));
        }
        let path = config_dir.join("agent.toml");
        let content = toml::to_string_pretty(self)?;
        std::fs::write(&path, content)?;
        // Config holds server_id (long-lived agent identity bearer for
        // the gRPC stream session). 0600 keeps it root-only.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        tracing::info!("Config saved to {:?}", path);
        Ok(())
    }

    pub fn config_dir() -> PathBuf {
        if cfg!(target_os = "linux") {
            if is_root() {
                PathBuf::from("/etc/vezha")
            } else {
                dirs::config_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join("vezha")
            }
        } else {
            dirs::config_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join("Vezha")
        }
    }

    pub fn data_dir() -> PathBuf {
        if cfg!(target_os = "linux") {
            if is_root() {
                PathBuf::from("/var/lib/vezha")
            } else {
                dirs::data_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join("vezha")
            }
        } else {
            dirs::data_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join("Vezha")
        }
    }
}
