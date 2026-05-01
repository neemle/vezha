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

    pub fn new_for_join(endpoint: &str) -> Self {
        Self {
            server_id: String::new(),
            endpoint: endpoint.to_string(),
            ingress_endpoint: String::new(),
            proxy: ProxyConfig::default(),
            tls: TlsConfig::default(),
            topn_size: default_topn(),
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
