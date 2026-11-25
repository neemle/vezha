//! QA tests for VEZHA-26 R1 (independent reviewer, run8-r1-qa): the ORDER and the exact set of host
//! calls the guard makes. The pre-refactor code (ebfd9738) did, in this order: read PortNumber, read
//! fDenyTSConnections, [only when denied: read rdp_auto_enable, reg add 0], `sc start TermService`,
//! wait for the port, and on the last guard's drop (only when we flipped it) reg add 1.
//! The developer's tests assert the `set` calls but never the position of `start TermService` / `wait`.

use super::*;

struct Rec {
    deny: Mutex<Option<u32>>,
    listening: bool,
    log: Mutex<Vec<String>>,
}

impl Rec {
    fn new(deny: Option<u32>, listening: bool) -> Arc<Rec> {
        Arc::new(Rec {
            deny: Mutex::new(deny),
            listening,
            log: Mutex::new(Vec::new()),
        })
    }
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    fn push(&self, s: String) {
        self.log.lock().unwrap().push(s);
    }
}

impl HostOps for Rec {
    fn read_dword(&self, key: &str, name: &str) -> Option<u32> {
        self.push(format!("read {name}"));
        match (key, name) {
            (TS_KEY, "fDenyTSConnections") => *self.deny.lock().unwrap(),
            _ => None,
        }
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        self.push(format!("set {value}"));
        *self.deny.lock().unwrap() = Some(value);
        Ok(())
    }
    fn start_term_service(&self) {
        self.push("start TermService".to_owned());
    }
    fn wait_listening(&self, port: u16) -> bool {
        self.push(format!("wait {port}"));
        self.listening
    }
    fn rdp_auto_enable(&self) -> bool {
        self.push("auto?".to_owned());
        true
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

#[test]
fn qa_a_disabled_host_sees_the_calls_in_the_pre_refactor_order() {
    let rec = Rec::new(Some(1), true);
    let state = Arc::new(HostState::default());
    let guard = HostGuard::acquire_with(rec.clone(), state).expect("guard");
    assert_eq!(
        rec.log(),
        s(&[
            "read PortNumber",
            "read fDenyTSConnections",
            "auto?",
            "set 0",
            "start TermService",
            "wait 3389"
        ])
    );
    drop(guard);
    assert_eq!(rec.log().last().map(String::as_str), Some("set 1"));
    assert_eq!(rec.log().len(), 7);
}

#[test]
fn qa_an_enabled_host_only_reads_starts_and_waits() {
    let rec = Rec::new(Some(0), true);
    let state = Arc::new(HostState::default());
    drop(HostGuard::acquire_with(rec.clone(), state).expect("guard"));
    assert_eq!(
        rec.log(),
        s(&[
            "read PortNumber",
            "read fDenyTSConnections",
            "start TermService",
            "wait 3389"
        ]),
        "nothing is written to the registry of a host that already allows Remote Desktop"
    );
}

#[test]
fn qa_a_host_that_never_listens_is_restored_after_the_wait() {
    let rec = Rec::new(Some(1), false);
    let state = Arc::new(HostState::default());
    let err = HostGuard::acquire_with(rec.clone(), state.clone())
        .err()
        .expect("error");
    assert_eq!(err, "Remote Desktop is not listening on port 3389");
    assert_eq!(
        rec.log(),
        s(&[
            "read PortNumber",
            "read fDenyTSConnections",
            "auto?",
            "set 0",
            "start TermService",
            "wait 3389",
            "set 1"
        ])
    );
}

#[test]
fn qa_a_native_enabled_host_is_not_touched_by_a_stale_flip_flag() {
    // Disabled host: guard 1 flips and restores. Then the admin enables RDP by hand. A later guard
    // must leave the admin's setting alone (a flag that survived the restore would switch it off).
    let rec = Rec::new(Some(1), true);
    let state = Arc::new(HostState::default());
    drop(HostGuard::acquire_with(rec.clone(), state.clone()).expect("first"));
    *rec.deny.lock().unwrap() = Some(0);
    let before = rec.log().len();
    drop(HostGuard::acquire_with(rec.clone(), state).expect("second"));
    assert_eq!(*rec.deny.lock().unwrap(), Some(0));
    assert!(
        !rec.log()[before..].iter().any(|l| l.starts_with("set ")),
        "{:?}",
        rec.log()
    );
}
