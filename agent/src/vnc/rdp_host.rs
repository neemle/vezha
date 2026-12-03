//! Keeps the host's own Remote Desktop service available for the RDP
//! bridge, and puts it back the way it was afterwards.
//!
//! If RDP is already enabled the guard changes nothing. If it is disabled
//! (the Windows default) the agent — which runs as SYSTEM — turns it on
//! for the lifetime of the bridge sessions and flips it back when the
//! last one ends. No firewall rule is ever added: the agent only talks to
//! 127.0.0.1, which the Windows firewall does not filter, so port 3389
//! stays closed to the network.
//!
//! Opt out with `rdp_auto_enable = false` in agent.toml.
//!
//! # Test seam (VEZHA-26 R1)
//!
//! The guard's logic (read the setting, flip it, count the sessions, restore
//! after the last one) is portable; only the five host calls are Windows
//! specific. They sit behind [`HostOps`], so the logic runs in the unit tests
//! on any platform against a recording fake, and the Windows implementation
//! (`WindowsHost`, `cfg(windows)`) is the one the agent uses. Behaviour on
//! Windows is unchanged.
//!
//! # Providers and the restore marker (VEZHA-26 R4a)
//!
//! Nothing in the bridge names the real machine any more. The bridge asks a [`HostProvider`] for
//! a guard; the provider the agent uses on Windows is [`LocalHostProvider::real`], and a test
//! hands the manager a fake one (`vnc::platform`), so no production function needs to know it is
//! being tested and no test-only branch sits in this file.
//!
//! The guard's flip of `fDenyTSConnections` lived in memory only (G1): an agent that crashed, was
//! killed or restarted for an upgrade in the middle of a session left Remote Desktop ENABLED. The
//! agent now writes a small marker file (owner-only, atomic: [`FileMarkerStore`]) BEFORE it
//! flips the setting, removes it after the setting is restored, and [`restore_on_start`] reads it
//! as the first thing the agent does after a start and puts the setting back. If the marker
//! cannot be written the setting is NOT flipped (fail closed: an exposure nobody could undo is
//! worse than a refused login). TermService is not stopped on restore, as before: with
//! `fDenyTSConnections` back at 1 the service does not accept connections.

// Off Windows this module is compiled for the tests only; the Windows
// implementation and its entry point are cfg(windows).
#![cfg_attr(not(windows), allow(dead_code))]

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(windows)]
use std::time::Duration;

const TS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server";
const TCP_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// What the guard needs from the host. All calls are blocking.
pub trait HostOps: Send + Sync {
    /// The REG_DWORD `name` under `key`, if present.
    fn read_dword(&self, key: &str, name: &str) -> Option<u32>;
    /// Set `fDenyTSConnections` (1 = Remote Desktop refused, 0 = allowed).
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String>;
    /// Ask the service manager to start TermService (best effort).
    fn start_term_service(&self);
    /// Wait until 127.0.0.1:`port` accepts connections; false when it never does.
    fn wait_listening(&self, port: u16) -> bool;
    /// `rdp_auto_enable` of agent.toml (true when the file cannot be read).
    fn rdp_auto_enable(&self) -> bool;
}

/// What the agent keeps on disk about a Remote Desktop setting it changed: the value to put
/// back. Written before the flip, removed after the restore, read once at the next start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Marker {
    /// `fDenyTSConnections` as it was (1 = Remote Desktop refused, the only value the guard
    /// ever flips from).
    pub deny_ts_connections: u32,
}

impl Marker {
    /// The marker the guard writes: the host had Remote Desktop refused.
    const ORIGINALLY_DENIED: Marker = Marker {
        deny_ts_connections: 1,
    };

    fn to_json(self) -> String {
        format!(
            r#"{{"version":1,"deny_ts_connections":{}}}"#,
            self.deny_ts_connections
        )
    }

    /// The marker in `text`. A file that does not parse, or names a value other than 0 or 1, is
    /// still a marker of the guard (nothing else writes the file): it restores to the safe
    /// value, refused.
    fn parse(text: &str) -> Marker {
        let value = serde_json::from_str::<serde_json::Value>(text)
            .ok()
            .and_then(|v| v.get("deny_ts_connections")?.as_u64());
        Marker {
            deny_ts_connections: match value {
                Some(0) => 0,
                _ => 1,
            },
        }
    }
}

/// Where the marker lives. All calls are blocking.
pub trait MarkerStore: Send + Sync {
    /// Record `marker`, replacing any earlier one. Atomic: a crash leaves the old file or the new.
    fn save(&self, marker: Marker) -> Result<(), String>;
    /// The recorded marker; `Ok(None)` when there is none, `Err` when it cannot be read.
    fn load(&self) -> Result<Option<Marker>, String>;
    /// Remove the marker (no marker is not an error).
    fn clear(&self) -> Result<(), String>;
}

/// The name of the marker file in the agent's data directory.
const MARKER_FILE: &str = "rdp-restore.json";

/// The marker as a file, written through the agent's one private-file writer
/// (`tls::write_atomic`: a private temporary file, flushed, renamed over the target; mode 0600
/// where the platform has modes; on Windows the file inherits the ACL of the data directory,
/// which the service installer locks down).
pub struct FileMarkerStore {
    path: PathBuf,
}

impl FileMarkerStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl MarkerStore for FileMarkerStore {
    fn save(&self, marker: Marker) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        crate::tls::write_atomic(&self.path, marker.to_json().as_bytes()).map_err(|e| e.to_string())
    }

    fn load(&self) -> Result<Option<Marker>, String> {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => Ok(Some(Marker::parse(&text))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn clear(&self) -> Result<(), String> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// (active guards, whether *we* flipped fDenyTSConnections and must undo it), and the marker
/// store that survives the process (none: nothing is persisted, the in-memory behaviour of
/// before R4a, which the tests of the guard's logic use).
#[derive(Default)]
pub struct HostState {
    counts: Mutex<(usize, bool)>,
    store: Option<Arc<dyn MarkerStore>>,
}

impl HostState {
    pub fn with_store(store: Arc<dyn MarkerStore>) -> Self {
        Self {
            counts: Mutex::new((0, false)),
            store: Some(store),
        }
    }

    #[cfg(test)]
    fn snapshot(&self) -> (usize, bool) {
        *self.counts.lock().expect("state")
    }
}

pub struct HostGuard {
    port: u16,
    ops: Arc<dyn HostOps>,
    state: Arc<HostState>,
}

/// What the bridge needs to get a guard on SOME host: the one seam between the bridge and the
/// machine. The agent's provider is [`LocalHostProvider::real`]; a test gives the manager a fake
/// (`vnc::platform`), and nothing reaches the registry or the service manager except through
/// this call.
pub trait HostProvider: Send + Sync {
    /// A guard that keeps Remote Desktop available until it is dropped, or why it cannot.
    fn acquire(&self) -> Pin<Box<dyn Future<Output = Result<HostGuard, String>> + Send>>;
}

/// The provider over a [`HostOps`] and the guard state of the process.
pub struct LocalHostProvider {
    ops: Arc<dyn HostOps>,
    state: Arc<HostState>,
}

impl LocalHostProvider {
    pub fn new(ops: Arc<dyn HostOps>, state: Arc<HostState>) -> Self {
        Self { ops, state }
    }

    /// A Windows host over `system`, sharing the process-wide guard state ([`process_state`]):
    /// every manager of the process (a new one per gRPC connection) refcounts the SAME flip, so
    /// the first bridge to leave never restores the setting under another one.
    pub fn process_wide<S: System + 'static>(system: S) -> Self {
        Self::new(Arc::new(WindowsHost(system)), process_state())
    }

    /// The agent's provider on a Windows host: the real registry and service manager.
    #[cfg(windows)]
    pub fn real() -> Self {
        Self::process_wide(RealSystem)
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> &Arc<HostState> {
        &self.state
    }
}

impl HostProvider for LocalHostProvider {
    fn acquire(&self) -> Pin<Box<dyn Future<Output = Result<HostGuard, String>> + Send>> {
        Box::pin(HostGuard::acquire_on(self.ops.clone(), self.state.clone()))
    }
}

impl HostGuard {
    pub fn port(&self) -> u16 {
        self.port
    }

    /// [`HostGuard::acquire_with`] on the blocking pool (the calls it makes block).
    pub async fn acquire_on(
        ops: Arc<dyn HostOps>,
        state: Arc<HostState>,
    ) -> Result<HostGuard, String> {
        tokio::task::spawn_blocking(move || Self::acquire_with(ops, state))
            .await
            .map_err(|e| e.to_string())?
    }

    /// The guard's logic against any host. Blocking.
    pub fn acquire_with(ops: Arc<dyn HostOps>, state: Arc<HostState>) -> Result<HostGuard, String> {
        let port = ops.read_dword(TCP_KEY, "PortNumber").unwrap_or(3389) as u16;
        let denied = ops.read_dword(TS_KEY, "fDenyTSConnections").unwrap_or(1) != 0;

        let mut st = state
            .counts
            .lock()
            .map_err(|_| "state poisoned".to_owned())?;
        if denied {
            if !ops.rdp_auto_enable() {
                return Err(
                    "Remote Desktop is disabled on this host (rdp_auto_enable = false)".to_owned(),
                );
            }
            // The marker first, the flip second: a crash between the two leaves a marker that
            // restores a setting nobody changed (harmless); the other order leaves an enabled
            // host nobody knows to restore (G1).
            if let Some(store) = &state.store {
                store.save(Marker::ORIGINALLY_DENIED).map_err(|e| {
                    format!(
                        "Remote Desktop was not enabled: the restore marker could not be written ({e})"
                    )
                })?;
            }
            if let Err(e) = ops.set_deny_ts_connections(0) {
                clear_marker(&state, "the enable failed");
                return Err(format!("Could not enable Remote Desktop: {e}"));
            }
            st.1 = true;
            tracing::info!(
                "RDP bridge: enabled Remote Desktop on the host (will restore afterwards)"
            );
        }
        st.0 += 1;
        drop(st);

        // The service is start-on-demand by default; make sure it runs and
        // is listening before the client connects.
        ops.start_term_service();
        let up = ops.wait_listening(port);
        let guard = HostGuard { port, ops, state };
        if !up {
            // Dropping `guard` restores the setting we just changed.
            return Err(format!("Remote Desktop is not listening on port {port}"));
        }
        Ok(guard)
    }
}

impl Drop for HostGuard {
    fn drop(&mut self) {
        let Ok(mut st) = self.state.counts.lock() else {
            return;
        };
        st.0 = st.0.saturating_sub(1);
        if st.0 == 0 && st.1 {
            st.1 = false;
            match self.ops.set_deny_ts_connections(1) {
                Ok(()) => {
                    tracing::info!("RDP bridge: restored Remote Desktop to disabled");
                    clear_marker(&self.state, "the setting is restored");
                }
                // The marker stays: the next start of the agent retries the restore.
                Err(e) => {
                    tracing::warn!("RDP bridge: could not restore Remote Desktop setting: {e}")
                }
            }
        }
    }
}

/// Remove the marker of `state` (best effort: a marker that stays only makes the next start
/// look at a setting that is already right).
fn clear_marker(state: &HostState, why: &str) {
    if let Some(store) = &state.store {
        if let Err(e) = store.clear() {
            tracing::warn!("RDP bridge: could not remove the restore marker ({why}): {e}");
        }
    }
}

/// What [`restore_pending`] found and did.
#[derive(Debug, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// No marker: the last run left nothing to undo.
    NoMarker,
    /// The marker was there and the setting was put back (the marker is gone).
    PutBack,
    /// The marker was there and the setting was already at its value (the marker is gone).
    AlreadyRight,
    /// The marker could not be read, or the setting could not be written: nothing was changed
    /// and the marker, if any, stays for the next start.
    Failed,
}

/// The start-up half of G1: if a marker exists, a previous run enabled Remote Desktop and did
/// not get to put it back (crash, kill, restart for an upgrade). Put the setting back to the
/// value in the marker and consume the marker. Blocking; touches the host only through `ops`.
pub fn restore_pending(ops: &dyn HostOps, store: &dyn MarkerStore) -> RestoreOutcome {
    let marker = match store.load() {
        Ok(None) => return RestoreOutcome::NoMarker,
        Ok(Some(marker)) => marker,
        Err(e) => {
            tracing::warn!("RDP restore marker could not be read, host setting not touched: {e}");
            return RestoreOutcome::Failed;
        }
    };
    let want = marker.deny_ts_connections;
    let already = ops.read_dword(TS_KEY, DENY_VALUE) == Some(want);
    if !already {
        if let Err(e) = ops.set_deny_ts_connections(want) {
            tracing::warn!(
                "RDP restore after an unclean stop failed (will retry at the next start): {e}"
            );
            return RestoreOutcome::Failed;
        }
        tracing::warn!(
            "RDP restore: the previous run left Remote Desktop enabled; set it back to {}",
            if want == 0 { "enabled" } else { "disabled" }
        );
    }
    if let Err(e) = store.clear() {
        tracing::warn!("RDP restore marker could not be removed: {e}");
    }
    if already {
        RestoreOutcome::AlreadyRight
    } else {
        RestoreOutcome::PutBack
    }
}

/// The agent's start-up restore on a Windows host: the real registry, the marker file in the
/// data directory. Called once, first thing after the process starts (`main`, the `run` and `service` arms).
#[cfg(windows)]
pub fn restore_on_start() {
    let store = FileMarkerStore::new(marker_path());
    restore_pending(&WindowsHost(RealSystem), &store);
}

/// The marker file of this host: in the agent's data directory.
fn marker_path() -> PathBuf {
    crate::config::AgentConfig::data_dir().join(MARKER_FILE)
}

/// `reg query KEY /v NAME` output → the REG_DWORD value, if present.
fn parse_reg_dword(text: &str) -> Option<u32> {
    let token = text
        .split_whitespace()
        .skip_while(|t| *t != "REG_DWORD")
        .nth(1)?;
    u32::from_str_radix(token.trim_start_matches("0x"), 16).ok()
}

// ---------------------------------------------------------------------------
// The Windows host, split so that everything but the last syscall is portable
// (VEZHA-26 R1 QA-fix): the exact command lines and the wait loop are pure
// functions, `WindowsHost` is generic over a `System` (process spawn, TCP
// probe, sleep, agent.toml), and only `RealSystem` is cfg(windows).
// ---------------------------------------------------------------------------

/// Registry value written to allow or refuse Remote Desktop.
const DENY_VALUE: &str = "fDenyTSConnections";
/// The service the guard starts.
const TERM_SERVICE: &str = "TermService";
/// The wait for the RDP port: this many probes, a pause after each failed one.
const WAIT_ATTEMPTS: usize = 40;
/// Connect timeout of one probe, and the pause after a failed probe (milliseconds).
#[cfg(windows)]
const PROBE_TIMEOUT_MS: u64 = 250;
#[cfg(windows)]
const RETRY_PAUSE_MS: u64 = 250;

fn owned(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| (*a).to_owned()).collect()
}

/// Arguments of `reg query KEY /v NAME`.
fn reg_query_args(key: &str, name: &str) -> Vec<String> {
    owned(&["query", key, "/v", name])
}

/// Arguments of `reg add ... fDenyTSConnections /t REG_DWORD /d VALUE /f`.
fn reg_set_deny_args(value: u32) -> Vec<String> {
    owned(&[
        "add",
        TS_KEY,
        "/v",
        DENY_VALUE,
        "/t",
        "REG_DWORD",
        "/d",
        &value.to_string(),
        "/f",
    ])
}

/// Arguments of `sc start TermService`.
fn sc_start_args() -> Vec<String> {
    owned(&["start", TERM_SERVICE])
}

/// The address probed while waiting for the RDP port: loopback only.
fn probe_addr(port: u16) -> std::net::SocketAddr {
    std::net::SocketAddr::from(([127, 0, 0, 1], port))
}

/// The wait loop: up to `attempts` probes, `pause` after each probe that failed
/// (the last failed one included), true as soon as a probe succeeds.
fn wait_until(attempts: usize, mut probe: impl FnMut() -> bool, mut pause: impl FnMut()) -> bool {
    (0..attempts).any(|_| {
        if probe() {
            true
        } else {
            pause();
            false
        }
    })
}

/// What `WindowsHost` needs from the machine.
pub trait System: Send + Sync {
    /// Run `program args...` without a window; stdout on success, a message on failure.
    fn run(&self, program: &str, args: &[String]) -> Result<String, String>;
    /// One TCP connect to 127.0.0.1:`port` (bounded by `PROBE_TIMEOUT_MS`).
    fn probe(&self, port: u16) -> bool;
    /// Sleep `RETRY_PAUSE_MS`.
    fn pause(&self);
    /// `rdp_auto_enable` of agent.toml (true when the file cannot be read).
    fn rdp_auto_enable(&self) -> bool;
}

/// The Windows host: `reg.exe`, `sc.exe` and a TCP probe of the loopback port.
pub struct WindowsHost<S: System>(pub S);

impl<S: System> HostOps for WindowsHost<S> {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        let text = self.0.run("reg", &reg_query_args(key, name)).ok()?;
        parse_reg_dword(&text)
    }

    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        self.0.run("reg", &reg_set_deny_args(value)).map(|_| ())
    }

    fn start_term_service(&self) {
        let _ = self.0.run("sc", &sc_start_args());
    }

    fn wait_listening(&self, port: u16) -> bool {
        wait_until(WAIT_ATTEMPTS, || self.0.probe(port), || self.0.pause())
    }

    fn rdp_auto_enable(&self) -> bool {
        self.0.rdp_auto_enable()
    }
}

/// The process-wide guard state of the agent: ONE state, with the marker file of this host.
/// Building it touches nothing (the file is only written when a guard flips the setting).
pub(crate) fn process_state() -> Arc<HostState> {
    static STATE: OnceLock<Arc<HostState>> = OnceLock::new();
    shared_state(&STATE, || {
        Arc::new(HostState::with_store(Arc::new(FileMarkerStore::new(
            marker_path(),
        ))))
    })
}

/// The state in `cell`, created by `init` the first time and the same one every time after.
fn shared_state(
    cell: &OnceLock<Arc<HostState>>,
    init: impl FnOnce() -> Arc<HostState>,
) -> Arc<HostState> {
    cell.get_or_init(init).clone()
}

/// The real machine.
#[cfg(windows)]
pub struct RealSystem;

#[cfg(windows)]
impl System for RealSystem {
    fn run(&self, program: &str, args: &[String]) -> Result<String, String> {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new(program)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "{} {}: {}",
                program,
                out.status,
                String::from_utf8_lossy(&out.stdout).trim()
            ))
        }
    }

    fn probe(&self, port: u16) -> bool {
        std::net::TcpStream::connect_timeout(
            &probe_addr(port),
            Duration::from_millis(PROBE_TIMEOUT_MS),
        )
        .is_ok()
    }

    fn pause(&self) {
        std::thread::sleep(Duration::from_millis(RETRY_PAUSE_MS));
    }

    fn rdp_auto_enable(&self) -> bool {
        crate::config::AgentConfig::load_default()
            .map(|c| c.rdp_auto_enable)
            .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recording fake host: registry values in memory, every call logged.
    struct Fake {
        deny: Mutex<Option<u32>>,
        port_value: Option<u32>,
        auto: bool,
        listening: bool,
        set_fails: bool,
        log: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(deny: Option<u32>) -> Fake {
            Fake {
                deny: Mutex::new(deny),
                port_value: None,
                auto: true,
                listening: true,
                set_fails: false,
                log: Mutex::new(Vec::new()),
            }
        }
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
        fn deny(&self) -> Option<u32> {
            *self.deny.lock().unwrap()
        }
    }

    impl HostOps for Fake {
        fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
            self.log.lock().unwrap().push(format!("read {name}"));
            match (key, name) {
                (TS_KEY, "fDenyTSConnections") => self.deny(),
                (TCP_KEY, "PortNumber") => self.port_value,
                _ => None,
            }
        }
        fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
            self.log.lock().unwrap().push(format!("set {value}"));
            if self.set_fails {
                return Err("access denied".to_owned());
            }
            *self.deny.lock().unwrap() = Some(value);
            Ok(())
        }
        fn start_term_service(&self) {
            self.log
                .lock()
                .unwrap()
                .push("start TermService".to_owned());
        }
        fn wait_listening(&self, port: u16) -> bool {
            self.log.lock().unwrap().push(format!("wait {port}"));
            self.listening
        }
        fn rdp_auto_enable(&self) -> bool {
            self.log.lock().unwrap().push("auto?".to_owned());
            self.auto
        }
    }

    fn acquire(fake: &Arc<Fake>, state: &Arc<HostState>) -> Result<HostGuard, String> {
        HostGuard::acquire_with(fake.clone(), state.clone())
    }

    #[test]
    fn parses_reg_query_output() {
        let deny = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\r\n    fDenyTSConnections    REG_DWORD    0x1\r\n\r\n";
        assert_eq!(parse_reg_dword(deny), Some(1));
        let port = "\nHKEY_LOCAL_MACHINE\\...\\RDP-Tcp\n    PortNumber    REG_DWORD    0xd3d\n";
        assert_eq!(parse_reg_dword(port), Some(3389));
        assert_eq!(
            parse_reg_dword("    fDenyTSConnections    REG_DWORD    0x0"),
            Some(0)
        );
        // The value name comes before the type, so a name is never mistaken for the value.
        assert_eq!(
            parse_reg_dword("    REG_DWORD_COUNT    REG_DWORD    0x10"),
            Some(16)
        );
    }

    #[test]
    fn reg_query_output_without_a_dword_is_none() {
        assert_eq!(parse_reg_dword(""), None);
        assert_eq!(
            parse_reg_dword(
                "ERROR: The system was unable to find the specified registry key or value."
            ),
            None
        );
        assert_eq!(parse_reg_dword("    Name    REG_SZ    hello"), None);
        // The type without a value, and a value that is not hex.
        assert_eq!(parse_reg_dword("    x    REG_DWORD"), None);
        assert_eq!(parse_reg_dword("    x    REG_DWORD    0xZZ"), None);
        assert_eq!(parse_reg_dword("    x    REG_DWORD    0x"), None);
    }

    #[test]
    fn enabled_host_is_left_alone() {
        let fake = Arc::new(Fake::new(Some(0)));
        let state = Arc::new(HostState::default());
        let guard = acquire(&fake, &state).expect("guard");
        assert_eq!(guard.port(), 3389, "no PortNumber value: the default port");
        assert_eq!(fake.deny(), Some(0));
        drop(guard);
        assert_eq!(fake.deny(), Some(0), "an enabled host is never switched");
        assert!(
            !fake.log().iter().any(|l| l.starts_with("set ")),
            "{:?}",
            fake.log()
        );
        assert_eq!(state.snapshot(), (0, false));
    }

    #[test]
    fn disabled_host_is_enabled_then_restored_after_the_last_guard() {
        let fake = Arc::new(Fake::new(Some(1)));
        let state = Arc::new(HostState::default());
        let first = acquire(&fake, &state).expect("first");
        assert_eq!(fake.deny(), Some(0), "enabled for the session");
        let second = acquire(&fake, &state).expect("second");
        assert_eq!(state.snapshot(), (2, true));
        drop(first);
        assert_eq!(fake.deny(), Some(0), "still in use by the second guard");
        drop(second);
        assert_eq!(fake.deny(), Some(1), "restored after the last session");
        assert_eq!(state.snapshot(), (0, false));
        // The flip happened exactly once each way.
        let sets: Vec<String> = fake
            .log()
            .into_iter()
            .filter(|l| l.starts_with("set "))
            .collect();
        assert_eq!(sets, vec!["set 0", "set 1"]);
    }

    #[test]
    fn a_missing_setting_counts_as_disabled() {
        let fake = Arc::new(Fake::new(None));
        let state = Arc::new(HostState::default());
        let guard = acquire(&fake, &state).expect("guard");
        assert_eq!(fake.deny(), Some(0));
        drop(guard);
        assert_eq!(fake.deny(), Some(1));
    }

    #[test]
    fn the_configured_port_is_used() {
        let mut f = Fake::new(Some(0));
        f.port_value = Some(3390);
        let f = Arc::new(f);
        let state = Arc::new(HostState::default());
        let guard = acquire(&f, &state).expect("guard");
        assert_eq!(guard.port(), 3390);
        assert!(f.log().contains(&"wait 3390".to_owned()), "{:?}", f.log());
    }

    #[test]
    fn rdp_auto_enable_false_refuses_and_changes_nothing() {
        let mut f = Fake::new(Some(1));
        f.auto = false;
        let f = Arc::new(f);
        let state = Arc::new(HostState::default());
        let err = acquire(&f, &state).err().expect("refused");
        assert!(err.contains("rdp_auto_enable = false"), "{err}");
        assert_eq!(f.deny(), Some(1));
        assert_eq!(
            state.snapshot(),
            (0, false),
            "a refused acquire holds no guard"
        );
        assert!(!f.log().contains(&"start TermService".to_owned()));
    }

    #[test]
    fn rdp_auto_enable_is_not_asked_when_rdp_is_already_on() {
        let fake = Arc::new(Fake::new(Some(0)));
        let state = Arc::new(HostState::default());
        drop(acquire(&fake, &state).expect("guard"));
        assert!(
            !fake.log().contains(&"auto?".to_owned()),
            "{:?}",
            fake.log()
        );
    }

    #[test]
    fn a_failed_enable_is_reported_and_leaves_no_state() {
        let mut f = Fake::new(Some(1));
        f.set_fails = true;
        let f = Arc::new(f);
        let state = Arc::new(HostState::default());
        let err = acquire(&f, &state).err().expect("error");
        assert!(err.starts_with("Could not enable Remote Desktop:"), "{err}");
        assert!(err.contains("access denied"), "{err}");
        assert_eq!(state.snapshot(), (0, false));
    }

    #[test]
    fn a_service_that_never_listens_restores_the_setting() {
        let mut f = Fake::new(Some(1));
        f.listening = false;
        let f = Arc::new(f);
        let state = Arc::new(HostState::default());
        let err = acquire(&f, &state).err().expect("error");
        assert_eq!(err, "Remote Desktop is not listening on port 3389");
        assert_eq!(
            f.deny(),
            Some(1),
            "the flip we made is undone when the guard is dropped"
        );
        assert_eq!(state.snapshot(), (0, false));
    }

    #[test]
    fn a_restore_that_fails_does_not_panic_and_forgets_the_flip() {
        // The registry write at the end fails: the guard still ends and the next
        // acquire starts from a clean state (the failure is logged, not raised).
        let fake = Arc::new(Fake::new(Some(1)));
        let state = Arc::new(HostState::default());
        let mut guard = acquire(&fake, &state).expect("guard");
        let mut failing = Fake::new(Some(0));
        failing.set_fails = true;
        let failing = Arc::new(failing);
        guard.ops = failing.clone();
        drop(guard);
        assert_eq!(state.snapshot(), (0, false));
        assert!(failing.log().contains(&"set 1".to_owned()));
    }
}

// VEZHA-26 R1 QA (run8-r1-qa): call order of the host guard, in its own file.
#[cfg(test)]
#[path = "rdp_host_qa_tests.rs"]
mod qa_r1_tests;

// VEZHA-26 R1 QA-fix (run8-r1-fix): the command lines, the wait loop and `WindowsHost`.
#[cfg(test)]
#[path = "rdp_host_fix_tests.rs"]
mod fix_r1_tests;

// VEZHA-26 R4a: the restore marker (G1), the provider seam and the process-wide state.
#[cfg(test)]
#[path = "rdp_host_marker_tests.rs"]
mod marker_tests;

// VEZHA-26 R4a QA: forged and stale markers, two processes, the guard under attack.
#[cfg(test)]
#[path = "rdp_host_r4aqa_tests.rs"]
mod r4aqa_tests;
