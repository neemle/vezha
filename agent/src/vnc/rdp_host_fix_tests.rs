//! VEZHA-26 R1 QA-fix (run8-r1-fix), finding 1: the Windows-only half of the host guard is tested.
//! The exact `reg` / `sc` command lines, the wait loop and `WindowsHost` itself (generic over a
//! `System`, so a recording fake stands in for the process spawn, the TCP probe and the sleep).
//! Expected strings are written out here in full, not built from the constants under test.

use super::*;

const TS: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server";
const TCP: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";

fn v(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

// ----- the pure builders ----------------------------------------------------------------------

#[test]
fn the_reg_query_command_line_is_exact() {
    assert_eq!(
        reg_query_args(TS, "fDenyTSConnections"),
        v(&[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
            "/v",
            "fDenyTSConnections"
        ])
    );
    assert_eq!(
        reg_query_args(TCP, "PortNumber"),
        v(&[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "/v",
            "PortNumber"
        ])
    );
}

#[test]
fn the_reg_add_command_line_is_exact_for_enable_and_restore() {
    for (value, d) in [(0u32, "0"), (1, "1")] {
        assert_eq!(
            reg_set_deny_args(value),
            v(&[
                "add",
                r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
                "/v",
                "fDenyTSConnections",
                "/t",
                "REG_DWORD",
                "/d",
                d,
                "/f"
            ]),
            "value {value}"
        );
    }
}

#[test]
fn the_sc_start_command_line_is_exact() {
    assert_eq!(sc_start_args(), v(&["start", "TermService"]));
}

#[test]
fn the_command_lines_equal_the_code_before_the_refactor() {
    // The slices below are copied from vnc/rdp_host.rs at ebfd9738 (`read_dword`, `reg_set_dword`
    // called with "fDenyTSConnections", `acquire_blocking`), not built from this module's constants.
    let key = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server";
    let name = "fDenyTSConnections";
    let old_query: Vec<&str> = vec!["query", key, "/v", name];
    for value in [0u32, 1] {
        let old_add: Vec<String> = [
            "add",
            key,
            "/v",
            name,
            "/t",
            "REG_DWORD",
            "/d",
            &value.to_string(),
            "/f",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(reg_set_deny_args(value), old_add);
    }
    assert_eq!(reg_query_args(key, name), v(&old_query));
    assert_eq!(sc_start_args(), v(&["start", "TermService"]));
}

#[test]
fn the_probe_address_is_loopback_only() {
    assert_eq!(probe_addr(3389).to_string(), "127.0.0.1:3389");
    assert_eq!(probe_addr(3390).to_string(), "127.0.0.1:3390");
    assert!(probe_addr(1).ip().is_loopback());
}

#[test]
fn the_wait_budget_is_40_probes_of_250_ms_with_a_250_ms_pause() {
    // 40 x (250 ms probe + 250 ms pause) = at most 20 s, as before the refactor.
    assert_eq!(WAIT_ATTEMPTS, 40);
    #[cfg(windows)]
    assert_eq!((PROBE_TIMEOUT_MS, RETRY_PAUSE_MS), (250, 250));
}

// ----- the wait loop ----------------------------------------------------------------------------

/// Run `wait_until` with a probe that succeeds on its `ok_at`-th call (1-based; 0 = never).
fn wait(attempts: usize, ok_at: usize) -> (bool, usize, usize) {
    let (mut probes, mut pauses) = (0usize, 0usize);
    let up = wait_until(
        attempts,
        || {
            probes += 1;
            probes == ok_at
        },
        || pauses += 1,
    );
    (up, probes, pauses)
}

#[test]
fn the_wait_loop_stops_at_the_first_successful_probe_without_a_pause_after_it() {
    assert_eq!(wait(40, 1), (true, 1, 0), "up at once: no pause at all");
    assert_eq!(wait(40, 2), (true, 2, 1));
    assert_eq!(wait(40, 17), (true, 17, 16));
    assert_eq!(
        wait(40, 40),
        (true, 40, 39),
        "the last attempt still counts"
    );
}

#[test]
fn the_wait_loop_gives_up_after_exactly_the_attempt_budget() {
    assert_eq!(
        wait(40, 0),
        (false, 40, 40),
        "never up: 40 probes, a pause after each failed one (the last included)"
    );
    assert_eq!(
        wait(40, 41),
        (false, 40, 40),
        "the 41st probe is never made"
    );
    assert_eq!(wait(0, 1), (false, 0, 0));
}

// ----- WindowsHost against a recording System ---------------------------------------------------

/// A fake machine: a registry that understands the `reg query` / `reg add` command lines it is given
/// (so a wrong key, value name or type is a failure, not a silent pass), a service manager, a port
/// that opens after `open_after` probes, and a log of everything in call order.
struct Machine {
    deny: Mutex<Option<u32>>,
    port: Option<u32>,
    open_after: usize,
    auto: bool,
    fail_add: bool,
    probes: Mutex<usize>,
    log: Mutex<Vec<String>>,
}

impl Machine {
    fn new(deny: Option<u32>) -> Arc<Machine> {
        Arc::new(Machine {
            deny: Mutex::new(deny),
            port: None,
            open_after: 1,
            auto: true,
            fail_add: false,
            probes: Mutex::new(0),
            log: Mutex::new(Vec::new()),
        })
    }
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    fn deny(&self) -> Option<u32> {
        *self.deny.lock().unwrap()
    }
}

/// `System` for an `Arc<Machine>` (the machine stays inspectable by the test).
struct Sys(Arc<Machine>);

impl System for Sys {
    fn run(&self, program: &str, args: &[String]) -> Result<String, String> {
        let m = &self.0;
        m.log
            .lock()
            .unwrap()
            .push(format!("{program} {}", args.join(" ")));
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        match (program, a.as_slice()) {
            ("reg", ["query", key, "/v", name]) => {
                let value = match (*key, *name) {
                    (TS, "fDenyTSConnections") => m.deny(),
                    (TCP, "PortNumber") => m.port,
                    _ => None,
                };
                match value {
                    Some(n) => Ok(format!(
                        "\r\n{key}\r\n    {name}    REG_DWORD    0x{n:x}\r\n\r\n"
                    )),
                    None => Err("reg exit code: 1: ERROR: not found".to_owned()),
                }
            }
            ("reg", ["add", TS, "/v", "fDenyTSConnections", "/t", "REG_DWORD", "/d", d, "/f"]) => {
                if m.fail_add {
                    return Err("reg exit code: 1: ERROR: Access is denied.".to_owned());
                }
                *m.deny.lock().unwrap() = Some(d.parse().expect("a number"));
                Ok("The operation completed successfully.\r\n".to_owned())
            }
            ("sc", ["start", "TermService"]) => {
                Err("sc exit code: 1056: already running".to_owned())
            }
            other => panic!("a command line the Windows host must never run: {other:?}"),
        }
    }
    fn probe(&self, port: u16) -> bool {
        let mut n = self.0.probes.lock().unwrap();
        *n += 1;
        self.0.log.lock().unwrap().push(format!("probe {port}"));
        *n >= self.0.open_after
    }
    fn pause(&self) {
        self.0.log.lock().unwrap().push("pause".to_owned());
    }
    fn rdp_auto_enable(&self) -> bool {
        self.0.log.lock().unwrap().push("auto?".to_owned());
        self.0.auto
    }
}

fn host(m: &Arc<Machine>) -> WindowsHost<Sys> {
    WindowsHost(Sys(m.clone()))
}

#[test]
fn windows_host_reads_a_dword_through_reg_query_and_parses_it() {
    let mut m = Machine::new(Some(1));
    Arc::get_mut(&mut m).unwrap().port = Some(3390);
    let h = host(&m);
    assert_eq!(h.read_dword(TS, "fDenyTSConnections"), Some(1));
    assert_eq!(h.read_dword(TCP, "PortNumber"), Some(3390));
    assert_eq!(
        m.log(),
        vec![
            r"reg query HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server /v fDenyTSConnections",
            r"reg query HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp /v PortNumber",
        ]
    );
}

#[test]
fn windows_host_reads_none_when_reg_fails_or_the_value_is_missing() {
    let m = Machine::new(None);
    let h = host(&m);
    assert_eq!(
        h.read_dword(TS, "fDenyTSConnections"),
        None,
        "reg exits non-zero"
    );
    assert_eq!(h.read_dword(TS, "SomethingElse"), None);
}

#[test]
fn windows_host_sets_the_setting_with_reg_add_and_reports_a_failure() {
    let m = Machine::new(Some(1));
    let h = host(&m);
    h.set_deny_ts_connections(0).expect("reg add 0");
    assert_eq!(m.deny(), Some(0));
    h.set_deny_ts_connections(1).expect("reg add 1");
    assert_eq!(m.deny(), Some(1));
    assert_eq!(
        m.log(),
        vec![
            r"reg add HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server /v fDenyTSConnections /t REG_DWORD /d 0 /f",
            r"reg add HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server /v fDenyTSConnections /t REG_DWORD /d 1 /f",
        ]
    );

    let mut m = Machine::new(Some(1));
    Arc::get_mut(&mut m).unwrap().fail_add = true;
    let err = host(&m).set_deny_ts_connections(0).expect_err("denied");
    assert!(err.contains("Access is denied"), "{err}");
}

#[test]
fn windows_host_starts_the_service_and_ignores_a_failure() {
    let m = Machine::new(Some(0));
    host(&m).start_term_service(); // the fake answers "already running" (an Err): best effort
    assert_eq!(m.log(), vec!["sc start TermService"]);
}

#[test]
fn windows_host_waits_through_the_probe_and_the_pause_of_its_system() {
    let mut m = Machine::new(Some(0));
    Arc::get_mut(&mut m).unwrap().open_after = 3;
    assert!(host(&m).wait_listening(3391));
    assert_eq!(
        m.log(),
        vec!["probe 3391", "pause", "probe 3391", "pause", "probe 3391"]
    );

    let mut m = Machine::new(Some(0));
    Arc::get_mut(&mut m).unwrap().open_after = usize::MAX;
    assert!(!host(&m).wait_listening(3389));
    let log = m.log();
    assert_eq!(log.iter().filter(|l| *l == "probe 3389").count(), 40);
    assert_eq!(log.iter().filter(|l| *l == "pause").count(), 40);
    assert_eq!(log.len(), 80, "nothing else happens while waiting");
}

#[test]
fn windows_host_asks_the_system_for_rdp_auto_enable() {
    let mut m = Machine::new(Some(1));
    Arc::get_mut(&mut m).unwrap().auto = false;
    assert!(!host(&m).rdp_auto_enable());
    let m = Machine::new(Some(1));
    assert!(host(&m).rdp_auto_enable());
}

// ----- the guard on top of WindowsHost: the whole command sequence ------------------------------

fn guard_on(m: &Arc<Machine>, state: &Arc<HostState>) -> Result<HostGuard, String> {
    HostGuard::acquire_with(Arc::new(host(m)), state.clone())
}

#[test]
fn a_disabled_host_sees_the_exact_command_sequence_and_the_restore() {
    let m = Machine::new(Some(1));
    let state = Arc::new(HostState::default());
    let guard = guard_on(&m, &state).expect("guard");
    assert_eq!(guard.port(), 3389);
    assert_eq!(
        m.log(),
        vec![
            r"reg query HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp /v PortNumber",
            r"reg query HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server /v fDenyTSConnections",
            "auto?",
            r"reg add HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server /v fDenyTSConnections /t REG_DWORD /d 0 /f",
            "sc start TermService",
            "probe 3389",
        ]
    );
    drop(guard);
    assert_eq!(m.deny(), Some(1), "the registry is back to disabled");
    assert_eq!(
        m.log().last().unwrap(),
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server /v fDenyTSConnections /t REG_DWORD /d 1 /f"
    );
}

#[test]
fn an_enabled_host_sees_no_reg_add_at_all() {
    let m = Machine::new(Some(0));
    let state = Arc::new(HostState::default());
    drop(guard_on(&m, &state).expect("guard"));
    assert!(
        !m.log().iter().any(|l| l.starts_with("reg add")),
        "{:?}",
        m.log()
    );
    assert_eq!(m.deny(), Some(0));
}

#[test]
fn a_service_that_never_opens_the_port_gives_up_after_40_probes_and_restores() {
    let mut m = Machine::new(Some(1));
    Arc::get_mut(&mut m).unwrap().open_after = usize::MAX;
    let state = Arc::new(HostState::default());
    let err = guard_on(&m, &state).err().expect("error");
    assert_eq!(err, "Remote Desktop is not listening on port 3389");
    let log = m.log();
    assert_eq!(log.iter().filter(|l| l.starts_with("probe")).count(), 40);
    assert_eq!(
        m.deny(),
        Some(1),
        "the flip was undone when the guard dropped"
    );
    assert!(log.last().unwrap().ends_with("/d 1 /f"), "{log:?}");
}

#[tokio::test]
async fn acquire_on_runs_the_same_logic_on_the_blocking_pool() {
    // `HostGuard::acquire()` on Windows is `acquire_on(WindowsHost(RealSystem), process_state())`.
    let m = Machine::new(Some(1));
    let state = Arc::new(HostState::default());
    let ops: Arc<dyn HostOps> = Arc::new(host(&m));
    let guard = HostGuard::acquire_on(ops, state.clone())
        .await
        .expect("guard");
    assert_eq!(m.deny(), Some(0));
    assert_eq!(state.snapshot(), (1, true));
    drop(guard);
    assert_eq!(m.deny(), Some(1));
    assert_eq!(state.snapshot(), (0, false));
}
