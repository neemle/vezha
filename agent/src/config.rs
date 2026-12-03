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
    /// Windows only: while the agent runs, tell the OS the system is
    /// required (`ES_SYSTEM_REQUIRED`) so idle-timeout sleep does not
    /// suspend the host and drop the monitoring stream. On by default;
    /// set to `false` to let the machine sleep normally between
    /// interactive sessions. Ignored on Linux/macOS.
    #[serde(default = "default_prevent_sleep")]
    pub prevent_sleep: bool,
    /// Windows only: let the RDP bridge turn the host's Remote Desktop
    /// service on while a viewer session is open (and off again after) if
    /// it is disabled. No firewall rule is added; the agent connects over
    /// loopback only. Set to `false` to require RDP to be enabled by hand.
    #[serde(default = "default_rdp_auto_enable")]
    pub rdp_auto_enable: bool,
    /// VEZHA-61 slice B — explicit opt-in to a plaintext `http://` server URL. Three states:
    /// `Some(true)` runs an `http://` `endpoint` / `ingress_endpoint` with a WARN at every start;
    /// `Some(false)` makes `run` refuse it (any host, loopback included); `None` = the key is
    /// ABSENT, a legacy config written before the key existed: the `http://` endpoint runs with a
    /// loud WARN at every start for ONE release (the grace is removed in the next release, absent
    /// then means `false`). `join` / `reconnect` always write the key (`Some(..)`); the agent
    /// writes it only when set, so a re-saved legacy file stays without it. The key must be at the
    /// top level of the file, before the first `[section]` ([`insecure_key_misplaced`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_insecure_transport: Option<bool>,
    /// VEZHA-25 wave A: the operator policy of the read-only file access for MCP clients, the
    /// `[mcp_fs]` table. Absent = disabled (default deny); left out of a re-saved file while it is
    /// the untouched default. FAIL-SAFE: a bad table never stops the agent, the feature is forced
    /// off and [`AgentConfig::load`] logs why (see `mcp::config`).
    #[serde(
        default,
        deserialize_with = "crate::mcp::config::lenient",
        skip_serializing_if = "crate::mcp::McpFsConfig::is_default"
    )]
    pub mcp_fs: crate::mcp::McpFsConfig,
}

/// Every top-level key [`AgentConfig`] owns (what a rewrite writes from the struct). KEEP IN STEP with
/// the fields above: a test pins that each of them is written by `save_to` or is one of the two that are
/// left out while they are at their default.
const OWN_KEYS: [&str; 12] = [
    "server_id",
    "endpoint",
    "ingress_endpoint",
    "proxy",
    "tls",
    "topn_size",
    "integrity_allowed_paths",
    "kill_terminal_process_group",
    "prevent_sleep",
    "rdp_auto_enable",
    "allow_insecure_transport",
    "mcp_fs",
];

/// The existing `agent.toml` as a table: a regular file of at most 1 MiB that parses; `None` for anything
/// else (the rewrite then writes the plain text, as it always did).
fn read_existing_table(path: &std::path::Path) -> Option<toml::Table> {
    const MAX: u64 = 1024 * 1024;
    // links are followed, as the loader of the collector tables follows them for this one file
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    match text.parse::<toml::Table>() {
        Ok(table) => Some(table),
        Err(_) => {
            tracing::warn!(
                "the existing agent.toml is not valid TOML: nothing of it is carried over"
            );
            None
        }
    }
}

/// The key of [`AgentConfig::allow_insecure_transport`], for the misplacement check.
const INSECURE_KEY: &str = "allow_insecure_transport";

/// Logged (WARN, not an error) when `allow_insecure_transport` sits inside a table such as `[tls]`
/// or `[proxy]`: serde ignores it there, so the file does not opt in although it looks like it.
pub const MISPLACED_KEY_WARNING: &str = "allow_insecure_transport appears inside a [section] of \
    agent.toml and is IGNORED there; it must be at the top level, BEFORE the first [section] \
    header (a line appended at the end of the file lands inside [tls] or [proxy]).";

/// True when `content` (a TOML document) has `allow_insecure_transport` inside any table (nested
/// or an array of tables), not at the top level. An unparseable document is `false` (the real
/// parse reports it).
pub fn insecure_key_misplaced(content: &str) -> bool {
    fn nested(v: &toml::Value) -> bool {
        match v {
            toml::Value::Table(t) => t.contains_key(INSECURE_KEY) || t.values().any(nested),
            toml::Value::Array(a) => a.iter().any(nested),
            _ => false,
        }
    }
    match content.parse::<toml::Table>() {
        Ok(top) => top.values().any(nested),
        Err(_) => false,
    }
}

/// Parses `agent.toml` text and WARNs about a misplaced `allow_insecure_transport`.
fn parse_with_placement_check(content: &str) -> Result<AgentConfig, toml::de::Error> {
    let config: AgentConfig = toml::from_str(content)?;
    if insecure_key_misplaced(content) {
        tracing::warn!("{MISPLACED_KEY_WARNING}");
    }
    Ok(config)
}

fn default_rdp_auto_enable() -> bool {
    true
}

fn default_prevent_sleep() -> bool {
    true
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

/// The configuration path of this process, set by `run` (see [`AgentConfig::set_active_path`]).
fn active_path_slot() -> &'static std::sync::Mutex<Option<PathBuf>> {
    static SLOT: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
    &SLOT
}

/// What is said about a configuration file that does not parse: the line number and the class of
/// the problem, from a fixed vocabulary. Nothing of the file, and nothing of the parser's message
/// (it quotes the line and, for a type error, the value) is repeated.
pub(crate) fn redacted_parse_error(content: &str, e: &toml::de::Error) -> String {
    let m = e.message();
    let class = if m.starts_with("missing field") {
        "a required key is missing"
    } else if m.starts_with("unknown field") {
        "an unknown key"
    } else if m.contains("duplicate key") {
        "a duplicate key"
    } else if m.starts_with("invalid type")
        || m.starts_with("invalid value")
        || m.starts_with("invalid length")
    {
        "a value of the wrong type or range"
    } else {
        "a syntax error"
    };
    match e.span() {
        Some(span) => {
            let upto = span.start.min(content.len());
            let line = content.as_bytes()[..upto]
                .iter()
                .filter(|b| **b == b'\n')
                .count()
                + 1;
            format!("agent.toml is not valid: {class} at line {line}")
        }
        None => format!("agent.toml is not valid: {class}"),
    }
}

#[cfg(unix)]
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

impl AgentConfig {
    pub fn load(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let content = std::fs::read_to_string(path)?;
        let mut config = parse_with_placement_check(&content)?;
        // A bad `[mcp_fs]` (a relative root, `/`, a drive root, a limit out of range, a wrong
        // type) must not take the host offline: the feature is forced OFF and ONE ERROR per
        // problem is logged here, at the run path, naming the key and never a path.
        let table = content.parse::<toml::Table>().unwrap_or_default();
        let assessment = crate::mcp::config::assess_on(table.get("mcp_fs"), crate::mcp::config::OS);
        for error in &assessment.errors {
            tracing::error!("{error}");
        }
        for warning in &assessment.warnings {
            tracing::warn!("{warning}");
        }
        config.mcp_fs = assessment.config;
        // a kernel without openat2(2) cannot serve the file access: one ERROR, once per process
        crate::mcp::startup_error(&config.mcp_fs);
        Ok(config)
    }

    /// Load the configuration file this agent process runs with: the path given to
    /// [`AgentConfig::set_active_path`] (`run --config <path>`), else the platform default. For
    /// policy that must follow the file the agent was really started with (the integrity
    /// allowlist, VEZHA-23 item 4), unlike [`AgentConfig::load_default`], which always reads the
    /// default path. A missing or unparseable file is an error here, never "no policy".
    #[cfg(test)]
    pub fn load_active() -> Result<Self, Box<dyn std::error::Error>> {
        let path = Self::active_config_path();
        let content = std::fs::read_to_string(&path)?;
        let config: AgentConfig = toml::from_str(&content)?;
        Ok(config)
    }

    pub(crate) fn active_config_path() -> PathBuf {
        active_path_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| Self::config_dir().join("agent.toml"))
    }

    /// [`AgentConfig::load_active`] whose error is safe to LOG (VEZHA-23 QA-fix batch 2, F5): the
    /// `toml` parser quotes the offending line of the file in its message, and `agent.toml` holds
    /// `server_id`. The error here is a fixed sentence: the line number and a coarse class of the
    /// problem (see [`redacted_parse_error`]), never a byte of the file; a read failure names the
    /// error kind only.
    pub fn load_active_redacted() -> Result<Self, String> {
        let path = Self::active_config_path();
        let content = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read agent.toml: {}", e.kind()))?;
        toml::from_str(&content).map_err(|e| redacted_parse_error(&content, &e))
    }

    /// Records the configuration path of this process (`None` = the platform default again).
    pub fn set_active_path(path: Option<PathBuf>) {
        *active_path_slot().lock().unwrap_or_else(|e| e.into_inner()) = path;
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
            prevent_sleep: default_prevent_sleep(),
            rdp_auto_enable: default_rdp_auto_enable(),
            // enrolment always writes the key explicitly: only a pre-existing file lacks it
            allow_insecure_transport: Some(false),
            mcp_fs: crate::mcp::McpFsConfig::default(),
        }
    }

    /// The per-dial guard of `run` (VEZHA-61 slice B): every channel the running agent builds
    /// calls this first, so that no code path dials a plaintext endpoint without the persisted
    /// opt-in even if the start-up gate were bypassed. Pure: no log (the WARN is the start-up
    /// gate's, once per start).
    pub fn check_run_transport(&self) -> Result<(), String> {
        crate::enrol::check_run_endpoints(
            &self.endpoint,
            &self.ingress_endpoint,
            // an absent key is the legacy grace (see `enrol`): only an explicit `false` refuses
            self.allow_insecure_transport != Some(false),
        )
        .map(|_| ())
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
        self.save_to(&path)?;
        tracing::info!("Config saved to {:?}", path);
        Ok(())
    }

    /// Writes this config to `path` through [`crate::tls::write_atomic`]: a private temporary
    /// file (mode 0600 on Unix from its first byte, never create-then-chmod), flushed, renamed
    /// over `path`. The config holds the server id (the identity of the gRPC stream session) and
    /// the integrity allowlist. Windows: the ACL the file inherits; none is set here.
    pub fn save_to(&self, path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
        let content = self.render_keeping_operator_tables(path)?;
        crate::tls::write_atomic(path, content.as_bytes())?;
        Ok(())
    }

    /// The text of this config for `path`, with what the operator wrote there that this struct does not
    /// own carried over (VEZHA-208 S2 QA F-2, fixed in S3). `join` and `reconnect` build a new config
    /// and rewrite `agent.toml`; before this, every `[collectors.<id>]` and `[discovery]` table the
    /// operator had written in it, and a customised `[mcp_fs]`, was dropped by the rewrite without a
    /// word. The rule: a top-level key of the existing file that is NOT a field of [`AgentConfig`] is
    /// kept as it is (any table of a later feature), and so is `[mcp_fs]` when the new config holds
    /// the untouched default (which is not written). Everything the struct owns is written from the
    /// struct, so an enrolment still resets what it always reset (the endpoints, the identity, the
    /// opt-in flags: a stale `allow_insecure_transport` is never carried). Comments and the order of
    /// the file are not kept (the file is parsed and written again); a file that cannot be read or
    /// parsed gives the plain text, as before.
    fn render_keeping_operator_tables(
        &self,
        path: &std::path::Path,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let fresh = toml::to_string_pretty(self)?;
        let Some(existing) = read_existing_table(path) else {
            return Ok(fresh);
        };
        let mut carried: Vec<(String, toml::Value)> = Vec::new();
        for (key, value) in existing {
            let own = OWN_KEYS.contains(&key.as_str());
            if !own || (key == "mcp_fs" && self.mcp_fs.is_default()) {
                carried.push((key, value));
            }
        }
        if carried.is_empty() {
            return Ok(fresh);
        }
        let mut document: toml::Table = fresh.parse()?;
        let mut kept = 0usize;
        for (key, value) in carried {
            if !document.contains_key(&key) {
                document.insert(key, value);
                kept += 1;
            }
        }
        tracing::info!("{kept} operator table(s) of the existing agent.toml carried over");
        Ok(toml::to_string_pretty(&document)?)
    }

    /// Windows: the agent runs as a LocalSystem service, whose profile
    /// (`C:\Windows\System32\config\systemprofile\AppData\Roaming`) is
    /// not where `join` — run by an interactive admin — stored the
    /// config and certificates. The machine-wide location is
    /// `%ProgramData%\Vezha`. `vezha-agent install` migrates the
    /// per-user files there; until it has, fall back to the per-user
    /// directory so a foreground `run` keeps working on old installs.
    #[cfg(windows)]
    pub fn program_data_dir() -> PathBuf {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("Vezha")
    }

    #[cfg(windows)]
    pub fn legacy_user_dir() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Vezha")
    }

    #[cfg(windows)]
    fn windows_dir() -> PathBuf {
        let machine = Self::program_data_dir();
        if machine.join("agent.toml").exists() {
            machine
        } else {
            Self::legacy_user_dir()
        }
    }

    pub fn config_dir() -> PathBuf {
        #[cfg(windows)]
        {
            return Self::windows_dir();
        }
        #[cfg(not(windows))]
        Self::unix_config_dir()
    }

    pub fn data_dir() -> PathBuf {
        #[cfg(windows)]
        {
            return Self::windows_dir();
        }
        #[cfg(not(windows))]
        Self::unix_data_dir()
    }

    #[cfg(not(windows))]
    fn unix_config_dir() -> PathBuf {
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

    #[cfg(not(windows))]
    fn unix_data_dir() -> PathBuf {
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

/// Test support (VEZHA-208 S2): the one global log subscriber of the test process
/// (`grpc::renewal::tests::install_global_capture`), reachable from a test of an adapter, which must not
/// name `crate::grpc` (`scripts/ci/check-agent-ports.sh`, rule 3).
#[cfg(test)]
pub(crate) fn install_global_log_capture() {
    crate::grpc::renewal::tests::install_global_capture();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> AgentConfig {
        let mut cfg = AgentConfig::new_for_join("https://enrol.test");
        cfg.server_id = "srv-1".to_string();
        cfg.integrity_allowed_paths = vec!["/var/www".to_string()];
        cfg
    }

    /// `save_to` round-trips and the file is 0600 (VEZHA-23 item 1), also when it replaces a file
    /// that was world-readable. Planted failure: `std::fs::write` instead of the private writer
    /// leaves the old 0644 mode: red.
    #[cfg(unix)]
    #[test]
    fn agent_toml_is_0600_and_replaces_a_world_readable_one() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        sample().save_to(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let back = AgentConfig::load(path.to_str().unwrap()).unwrap();
        assert_eq!(back.server_id, "srv-1");
        assert_eq!(back.integrity_allowed_paths, vec!["/var/www".to_string()]);
        // no temporary file stays
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
    }

    /// F10 / item 1: `agent.toml` (the server id, the allowlist) is private BEFORE its first byte
    /// is written: the child writes under `RLIMIT_FSIZE` = 0 (see `integrity/qa23_tests.rs`), the
    /// write fails and what is left must be 0600. Planted failure: `fs::write` + chmod: 0644, red.
    #[cfg(unix)]
    #[test]
    fn agent_toml_is_private_from_the_first_byte() {
        use crate::integrity::qa23_tests::{run_in_child, CHILD_DIR_ENV};
        use std::os::unix::fs::PermissionsExt;
        if let Some(dir) = std::env::var_os(CHILD_DIR_ENV) {
            let path = std::path::Path::new(&dir).join("agent.toml");
            let err = sample().save_to(&path).expect_err("the write must fail");
            assert!(!err.to_string().is_empty());
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        run_in_child(
            "config::tests::agent_toml_is_private_from_the_first_byte",
            dir.path(),
        );
        let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert!(!left.is_empty(), "the experiment did not observe the file");
        for e in left {
            let mode = std::fs::metadata(e.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", e.path().display());
        }
        assert!(!dir.path().join("agent.toml").exists());
    }

    /// The active path: `load_active` follows `set_active_path` and a missing or broken file is an
    /// error, never an empty configuration.
    #[test]
    fn load_active_follows_the_active_path_and_never_defaults_to_empty() {
        let _serial = crate::integrity::test_root::TestRoot::new(); // owns the process-wide slot
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("other.toml");
        AgentConfig::set_active_path(Some(path.clone()));
        assert!(AgentConfig::load_active().is_err(), "missing file");
        std::fs::write(&path, "not toml at all = = =").unwrap();
        assert!(AgentConfig::load_active().is_err(), "broken file");
        sample().save_to(&path).unwrap();
        assert_eq!(AgentConfig::load_active().unwrap().server_id, "srv-1");
    }

    // -- VEZHA-61 slice B: `allow_insecure_transport` ------------------------------------------
    //
    // Planted failures: `#[serde(default = "...true")]` on the field (the old-config test is red);
    // `check_run_transport` passing `false` instead of the field (the flag-on test is red);
    // `new_for_join` setting it true (the default test is red).

    /// A configuration as an agent installed before this change has it: no such key.
    const OLD_HTTP: &str = "server_id = \"srv-1\"\nendpoint = \"http://203.0.113.5:50051\"\n";
    const OLD_HTTPS: &str = "server_id = \"srv-1\"\nendpoint = \"https://grpc.app.vezha.io\"\n\
         ingress_endpoint = \"https://grpc.app.vezha.io\"\n";

    fn parse(toml_text: &str) -> AgentConfig {
        toml::from_str(toml_text).unwrap()
    }

    /// QA-fix finding 1: an old config WITHOUT the key is `None` (absent, the legacy grace), not
    /// `false`; the config `join` / `reconnect` build always carries the key.
    #[test]
    fn an_old_config_without_the_key_is_absent_and_a_new_enrolment_always_writes_it() {
        assert_eq!(parse(OLD_HTTP).allow_insecure_transport, None);
        assert_eq!(parse(OLD_HTTPS).allow_insecure_transport, None);
        assert_eq!(
            AgentConfig::new_for_join("https://enrol.test").allow_insecure_transport,
            Some(false)
        );
        // every other setting keeps its own default next to it
        let old = parse(OLD_HTTPS);
        assert!(old.prevent_sleep && old.rdp_auto_enable && old.topn_size == 50);
    }

    /// An old config that points at http:// RUNS (legacy grace: the WARN is the start gate's); an
    /// explicit `false` stops at `run`; one that points at https:// is unaffected; `true` opts in.
    #[test]
    fn the_old_http_config_runs_on_grace_false_refuses_true_opts_in() {
        assert_eq!(parse(OLD_HTTP).check_run_transport(), Ok(()));
        assert_eq!(parse(OLD_HTTPS).check_run_transport(), Ok(()));
        let opted = format!("allow_insecure_transport = true\n{OLD_HTTP}");
        assert_eq!(parse(&opted).check_run_transport(), Ok(()));
        let off = format!("allow_insecure_transport = false\n{OLD_HTTP}");
        let err = parse(&off).check_run_transport().unwrap_err();
        assert!(err.contains("allow_insecure_transport"), "{err}");
        assert!(err.contains("BEFORE the first [section] header"), "{err}");
        // the ingress endpoint is judged too (the grace covers it, `false` refuses it)
        let ingress = "server_id = \"s\"\nendpoint = \"https://e.example\"\n\
             ingress_endpoint = \"http://i.example\"\n";
        assert_eq!(parse(ingress).check_run_transport(), Ok(()));
        let ingress_off = format!("allow_insecure_transport = false\n{ingress}");
        assert!(parse(&ingress_off).check_run_transport().is_err());
        // a malformed scheme is refused whatever the key says
        let bad = "server_id = \"s\"\nendpoint = \"ws://e.example\"\n";
        assert!(parse(bad).check_run_transport().is_err());
    }

    /// An agent that re-saves its config keeps the key absent (not written when `None`).
    #[test]
    fn a_saved_legacy_config_keeps_the_key_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        parse(OLD_HTTP).save_to(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("allow_insecure_transport"), "{text}");
        let back = AgentConfig::load(path.to_str().unwrap()).unwrap();
        assert_eq!(back.allow_insecure_transport, None);
        assert_eq!(back.check_run_transport(), Ok(()));
    }

    #[derive(Clone)]
    struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// QA-fix finding 3: the key inside a table (what `echo ... >> agent.toml` does: the file ends
    /// with `[proxy]` / `[tls]`) is ignored by serde; the loader WARNs about it, it does not fail,
    /// and the effective value stays what the top level says (here: absent).
    /// Planted failure: remove the WARN from `parse_with_placement_check`.
    #[test]
    fn a_key_inside_a_table_is_warned_about_not_rejected() {
        // The process-wide capture first (the one global subscriber of the test process, shared with
        // the renewal test): without a global subscriber a call site first reached by a test with no
        // subscriber of its own is cached as "disabled" and the thread-local capture below loses
        // its WARN. A global of this test's own would be installed BEFORE the renewal test's
        // (`config::` sorts before `grpc::`), and that test then captures nothing.
        crate::grpc::renewal::tests::install_global_capture();
        let buf = LogBuf(Default::default());
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        let appended = format!(
            "{OLD_HTTP}\n[proxy]\nenabled = false\n\n[tls]\ncustom_ca_path = \"\"\n\
             allow_insecure_transport = true\n"
        );
        std::fs::write(&path, &appended).unwrap();
        let cfg = AgentConfig::load(path.to_str().unwrap()).expect("a WARN, not an error");
        // the misplaced key did not opt in: still the legacy absent state
        assert_eq!(cfg.allow_insecure_transport, None);
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains("WARN"), "{text}");
        assert!(text.contains("IGNORED"), "{text}");
        assert!(text.contains("BEFORE the first [section] header"), "{text}");
        // a correctly placed key: no WARN
        let before = text.len();
        let good =
            format!("allow_insecure_transport = true\n{OLD_HTTP}\n[proxy]\nenabled = false\n");
        std::fs::write(&path, &good).unwrap();
        let cfg = AgentConfig::load(path.to_str().unwrap()).unwrap();
        assert_eq!(cfg.allow_insecure_transport, Some(true));
        let after = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert_eq!(after.len(), before, "no WARN for a top-level key: {after}");
    }

    #[test]
    fn the_misplacement_detector_looks_in_every_table_and_only_there() {
        for yes in [
            "endpoint = \"x\"\n[tls]\nallow_insecure_transport = true\n",
            "endpoint = \"x\"\n[proxy]\nallow_insecure_transport = false\n",
            "endpoint = \"x\"\n[a.b.c]\nallow_insecure_transport = true\n",
            "endpoint = \"x\"\n[[arr]]\nallow_insecure_transport = true\n",
            "endpoint = \"x\"\n[tls]\nsub = { allow_insecure_transport = true }\n",
        ] {
            assert!(insecure_key_misplaced(yes), "{yes}");
        }
        for no in [
            "allow_insecure_transport = true\nendpoint = \"x\"\n[tls]\nx = 1\n",
            "endpoint = \"x\"\n",
            "[tls]\nother_allow_insecure_transport = true\n",
            "this is not toml [[[",
            "",
        ] {
            assert!(!insecure_key_misplaced(no), "{no}");
        }
    }

    /// A value that is not a boolean is a parse error, never a silent `false` that would later
    /// look like an opt-out or an opt-in.
    #[test]
    fn a_non_boolean_value_is_a_parse_error() {
        for bad in ["\"yes\"", "1", "\"true\"", "[]"] {
            let text = format!("{OLD_HTTPS}allow_insecure_transport = {bad}\n");
            assert!(toml::from_str::<AgentConfig>(&text).is_err(), "{bad}");
        }
    }

    /// VEZHA-208 S2: the `[collectors.<id>]` tables of the declarative collectors live in `agent.toml`
    /// but are read by their own loader (`adapters::declarative`), not by this struct: a file with them,
    /// good or bad, still loads here, so an optional table can never stop the agent from starting.
    #[test]
    fn collector_tables_do_not_stop_agent_toml_from_loading() {
        for tables in [
            "[collectors.web]\nenabled = true\ntarget = \"http://127.0.0.1:9\"\n",
            "[collectors.web]\nenable = true\nbogus = [1, 2, 3]\n",
            "[collectors]\nweb = 5\n",
        ] {
            let text = format!("{OLD_HTTPS}\n{tables}");
            let cfg = parse(&text);
            assert_eq!(cfg.server_id, "srv-1", "{tables}");
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        let text = format!("{OLD_HTTPS}\n[collectors.web]\nenabled = true\n");
        std::fs::write(&path, text).unwrap();
        assert!(AgentConfig::load(path.to_str().unwrap()).is_ok());
    }

    /// VEZHA-208 S1c: the `[host_metrics]` table is read by `adapters::collectors::host_config`, not by this
    /// struct: a file with it, good or bad, still loads here, so an optional table can never stop the agent.
    #[test]
    fn the_host_metrics_table_does_not_stop_agent_toml_from_loading() {
        for table in [
            "[host_metrics]\nextra = [\"psi_full\", \"hugepages\"]\n",
            "[host_metrics]\nextra = \"psi_full\"\nbogus = [1, 2, 3]\n",
            "[host_metrics]\nextra = [1, true, [2]]\n",
            "host_metrics = 5\n",
        ] {
            let text = format!("{OLD_HTTPS}\n{table}");
            let cfg = parse(&text);
            assert_eq!(cfg.server_id, "srv-1", "{table}");
        }
    }

    #[test]
    fn the_flag_round_trips_through_the_file() {
        let dir = tempfile::tempdir().unwrap();
        for flag in [false, true] {
            let path = dir.path().join(format!("agent-{flag}.toml"));
            let mut cfg = sample();
            cfg.allow_insecure_transport = Some(flag);
            cfg.save_to(&path).unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                text.contains(&format!("allow_insecure_transport = {flag}")),
                "{text}"
            );
            let back = AgentConfig::load(path.to_str().unwrap()).unwrap();
            assert_eq!(back.allow_insecure_transport, Some(flag));
        }
    }

    // ── VEZHA-208 S2 QA F-2 (fixed in S3): the rewrite keeps what the operator wrote ───────────

    /// What an operator's `agent.toml` looks like after the S2 and S3 features were used.
    const OPERATOR_FILE: &str = "\
server_id = \"old-server\"
endpoint = \"https://old.example\"
ingress_endpoint = \"\"
allow_insecure_transport = true
custom_top_level_key = 7

[collectors.cache]
definition = \"redis\"
enabled = true
target = \"http://127.0.0.1:9121\"
auth = { kind = \"bearer\", token_file = \"/etc/vezha/secrets/cache.token\" }

[collectors.web]
definition = \"nginx\"
enabled = false
target = \"http://127.0.0.1:9113\"

[discovery]
enabled = true
interval_secs = 600

[mcp_fs]
enabled = true
roots = [\"/srv/files\"]
max_read_bytes = 4096
max_list_entries = 50

[future_feature]
anything = [1, 2, 3]
";

    fn write(dir: &std::path::Path, text: &str) -> std::path::PathBuf {
        let path = dir.join("agent.toml");
        std::fs::write(&path, text).unwrap();
        path
    }

    /// BEFORE the fix the rewrite of `join` and `reconnect` was exactly `toml::to_string_pretty` of the new
    /// config: this pins what that text lacks, so that the test below is not vacuous.
    #[test]
    fn the_plain_text_of_a_new_config_has_none_of_the_operators_tables() {
        let plain =
            toml::to_string_pretty(&AgentConfig::new_for_join("https://new.example")).unwrap();
        let table: toml::Table = plain.parse().unwrap();
        for key in [
            "collectors",
            "discovery",
            "mcp_fs",
            "future_feature",
            "custom_top_level_key",
        ] {
            assert!(!table.contains_key(key), "{key}");
        }
    }

    #[test]
    fn a_rewrite_by_join_or_reconnect_keeps_the_collector_tables_the_discovery_table_and_mcp_fs() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), OPERATOR_FILE);
        // what `join` does: a new config from the endpoint, the identity of the new enrolment
        let mut joined = AgentConfig::new_for_join("https://new.example");
        joined.server_id = "new-server".to_string();
        joined.allow_insecure_transport = Some(false);
        joined.save_to(&path).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        let after: toml::Table = text.parse().unwrap();
        let before: toml::Table = OPERATOR_FILE.parse().unwrap();
        // every table of the operator is there, equal to what it was
        for key in [
            "collectors",
            "discovery",
            "mcp_fs",
            "future_feature",
            "custom_top_level_key",
        ] {
            assert_eq!(
                after.get(key),
                before.get(key),
                "{key} after the rewrite:\n{text}"
            );
        }
        // what the enrolment owns is the new enrolment's, nothing stale: the identity, the endpoint, and an
        // opt-in the operator had made for the OLD endpoint is not carried (it was `true`)
        assert_eq!(after["server_id"].as_str(), Some("new-server"));
        assert_eq!(after["endpoint"].as_str(), Some("https://new.example"));
        assert_eq!(after["allow_insecure_transport"].as_bool(), Some(false));
        // the file is still one the agent loads, and the placement rule of the flag still holds
        let back = AgentConfig::load(path.to_str().unwrap()).unwrap();
        assert_eq!(back.server_id, "new-server");
        assert_eq!(back.mcp_fs.roots, vec!["/srv/files".to_string()]);
        assert!(!insecure_key_misplaced(&text), "{text}");
        // and the file is still private and has no temporary file beside it
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn the_carried_tables_survive_a_second_rewrite_and_the_collector_loader_still_reads_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), OPERATOR_FILE);
        let cfg = AgentConfig::new_for_join("https://new.example");
        cfg.save_to(&path).unwrap();
        cfg.save_to(&path).unwrap();
        let after: toml::Table = std::fs::read_to_string(&path).unwrap().parse().unwrap();
        let before: toml::Table = OPERATOR_FILE.parse().unwrap();
        assert_eq!(after.get("collectors"), before.get("collectors"));
        assert_eq!(after.get("discovery"), before.get("discovery"));
    }

    /// A custom `[mcp_fs]` of the NEW config is the new config's: only the untouched default is "not written"
    /// and left to the file.
    #[test]
    fn an_mcp_fs_the_new_config_sets_replaces_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), OPERATOR_FILE);
        let mut cfg = AgentConfig::new_for_join("https://new.example");
        cfg.mcp_fs.enabled = true;
        cfg.mcp_fs.roots = vec!["/data".to_string()];
        cfg.save_to(&path).unwrap();
        let after: toml::Table = std::fs::read_to_string(&path).unwrap().parse().unwrap();
        assert_eq!(after["mcp_fs"]["roots"].as_array().unwrap().len(), 1);
        assert_eq!(after["mcp_fs"]["roots"][0].as_str(), Some("/data"));
        assert!(after.contains_key("collectors"));
    }

    /// The opt-in to plain http is the enrolment's: a config that does not set it (a legacy one) never inherits
    /// the `true` an old file had for an old endpoint.
    #[test]
    fn a_stale_insecure_opt_in_is_never_carried_to_a_config_that_does_not_set_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), OPERATOR_FILE);
        let mut cfg = AgentConfig::new_for_join("https://new.example");
        cfg.allow_insecure_transport = None;
        cfg.save_to(&path).unwrap();
        let after: toml::Table = std::fs::read_to_string(&path).unwrap().parse().unwrap();
        assert!(!after.contains_key("allow_insecure_transport"), "{after:?}");
        assert!(after.contains_key("collectors"));
    }

    #[test]
    fn with_no_usable_old_file_the_rewrite_is_the_plain_text_as_before() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AgentConfig::new_for_join("https://new.example");
        let plain = toml::to_string_pretty(&cfg).unwrap();
        // no file
        let path = dir.path().join("agent.toml");
        cfg.save_to(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), plain);
        // a file that is not TOML
        write(dir.path(), "this is [not toml");
        cfg.save_to(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), plain);
        // a file over the bound (1 MiB)
        write(
            dir.path(),
            &format!(
                "[collectors.x]\nenabled = true\n# {}\n",
                "a".repeat(1024 * 1024)
            ),
        );
        cfg.save_to(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), plain);
        // a directory where the file should be is the writer's own error, as before
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(cfg.save_to(&path).is_err());
    }

    /// The keys the struct writes and the list of keys it owns are the same list: a field added to
    /// `AgentConfig` without being added to `OWN_KEYS` would be carried over from an old file next to the new
    /// value, so this test fails first.
    #[test]
    fn the_struct_and_its_list_of_own_keys_agree() {
        let mut cfg = AgentConfig::new_for_join("https://x.example");
        cfg.server_id = "s".into();
        cfg.mcp_fs.enabled = true;
        cfg.mcp_fs.roots = vec!["/r".into()];
        cfg.allow_insecure_transport = Some(true);
        let written: toml::Table = toml::to_string_pretty(&cfg).unwrap().parse().unwrap();
        let mut keys: Vec<&str> = written.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut own: Vec<&str> = OWN_KEYS.to_vec();
        own.sort_unstable();
        assert_eq!(keys, own);
    }
}
