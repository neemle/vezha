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

// Off Windows this module is compiled for the tests only; the Windows
// implementation and its entry point are cfg(windows).
#![cfg_attr(not(windows), allow(dead_code))]

use std::sync::{Arc, Mutex};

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

/// (active guards, whether *we* flipped fDenyTSConnections and must undo it)
#[derive(Default)]
pub struct HostState(Mutex<(usize, bool)>);

impl HostState {
    #[cfg(test)]
    fn snapshot(&self) -> (usize, bool) {
        *self.0.lock().expect("state")
    }
}

pub struct HostGuard {
    port: u16,
    ops: Arc<dyn HostOps>,
    state: Arc<HostState>,
}

impl HostGuard {
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The agent's guard on a Windows host: the real registry and service
    /// manager, one process-wide state.
    #[cfg(windows)]
    pub async fn acquire() -> Result<HostGuard, String> {
        // A unit test that reaches the bridge (an `rdp_login` sent to a `VncManager`) must never touch
        // the real registry, TermService or loopback RDP port of the machine that runs it (VEZHA-26
        // native Windows run: `idle_tests` sends a real login). Tests of the guard build it with
        // `acquire_on` / `acquire_with` and a fake host.
        if cfg!(test) {
            return Err("the real host is not available in unit tests".to_owned());
        }
        Self::acquire_on(Arc::new(WindowsHost(RealSystem)), process_state()).await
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

        let mut st = state.0.lock().map_err(|_| "state poisoned".to_owned())?;
        if denied {
            if !ops.rdp_auto_enable() {
                return Err(
                    "Remote Desktop is disabled on this host (rdp_auto_enable = false)".to_owned(),
                );
            }
            ops.set_deny_ts_connections(0)
                .map_err(|e| format!("Could not enable Remote Desktop: {e}"))?;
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
        let Ok(mut st) = self.state.0.lock() else {
            return;
        };
        st.0 = st.0.saturating_sub(1);
        if st.0 == 0 && st.1 {
            st.1 = false;
            match self.ops.set_deny_ts_connections(1) {
                Ok(()) => tracing::info!("RDP bridge: restored Remote Desktop to disabled"),
                Err(e) => {
                    tracing::warn!("RDP bridge: could not restore Remote Desktop setting: {e}")
                }
            }
        }
    }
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

/// The process-wide guard state of the agent.
#[cfg(windows)]
fn process_state() -> Arc<HostState> {
    static STATE: std::sync::OnceLock<Arc<HostState>> = std::sync::OnceLock::new();
    STATE.get_or_init(|| Arc::new(HostState::default())).clone()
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
