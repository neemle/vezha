//! VEZHA-26 E-VIEW-2 (QA F3, F6): the capture loop around a bridge, as the agent does it. The
//! simulator mirrors the agent's state machine (a login stops the stream, the end of the bridge
//! starts it again on a machine with a screen); the table in
//! `agent/tests/fixtures/rdp_inband/bridge_lifecycle.json` is read by the agent's tests too
//! (`agent/src/vnc/bridge_resume_tests.rs`), so the simulator cannot say something the agent does
//! not do.

use super::*;

/// The table both readers follow.
const LIFECYCLE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../agent/tests/fixtures/rdp_inband/bridge_lifecycle.json"
));

fn login_json(user: &str, pass: &str) -> Vec<u8> {
    json!({"type": "rdp_login", "username": user, "password": pass, "width": 1280, "height": 720})
        .to_string()
        .into_bytes()
}

/// The status messages (`[0x03] + JSON`) among the actions.
fn status_of(actions: &[Action]) -> Vec<Value> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(b) if b.first() == Some(&TAG_STATUS) => {
                serde_json::from_slice(&b[1..]).ok()
            }
            _ => None,
        })
        .collect()
}

fn session_of(screen: bool) -> SimSession {
    SimSession::new(false).with_interactive(screen)
}

#[test]
fn the_simulator_follows_the_agents_lifecycle_table() {
    let table: Value = serde_json::from_str(LIFECYCLE).expect("the lifecycle table");
    let cases = table["cases"].as_array().expect("cases");
    assert!(cases.len() >= 4, "the four rows of the table");
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let screen = match case["machine"].as_str().unwrap() {
            "screen" => true,
            "none" => false,
            other => panic!("unknown machine {other}"),
        };
        let connects = match case["bridge_end"].as_str().unwrap() {
            "never_connected" => false,
            "connected_then_ended" => true,
            other => panic!("unknown bridge_end {other}"),
        };
        let during = case["capture_during_bridge"].as_bool().unwrap();
        let after = case["capture_after_bridge"].as_bool().unwrap();

        let mut s = session_of(screen);
        assert_eq!(
            s.captures(),
            screen,
            "{name}: the session starts with its capture"
        );
        if connects {
            // a login that connects: the loop stops while the bridge is up, then the server
            // closes the connection
            s.on_input(&login_json("alice", "x"));
            assert!(s.is_connected(), "{name}");
            assert_eq!(
                s.captures(),
                during,
                "{name}: the capture during the bridge"
            );
            let a = s.on_command("close");
            let st = status_of(&a);
            assert_eq!(st.len(), 1, "{name}");
            assert_eq!(st[0]["type"], "rdp_error", "{name}");
            assert_eq!(
                st[0]["message"], "Remote Desktop connection closed",
                "{name}"
            );
        } else {
            // a login that fails: the bridge never connects
            let (a, _) = s.on_input(&login_json("baduser", "x"));
            let st = status_of(&a);
            assert_eq!(st.last().unwrap()["type"], "rdp_error", "{name}");
            assert!(
                !st.iter().any(|j| j["type"] == "rdp_connected"),
                "{name}: never connected"
            );
        }
        assert!(!s.is_connected(), "{name}");
        assert!(!s.is_bridge_live(), "{name}: the viewer may log in again");
        assert_eq!(s.captures(), after, "{name}: the capture after the bridge");
    }
}

#[test]
fn every_failing_login_gives_the_desktop_back_to_a_user_session() {
    for (user, pass) in [
        ("baduser", "x"),
        ("alice", WRONG_PASSWORD),
        ("nlafail", "x"),
        ("hostoff", "x"),
        ("timeout", "x"),
        ("dropper", "x"),
    ] {
        let mut s = session_of(true);
        s.on_input(&login_json(user, pass));
        assert!(s.captures(), "{user}: the capture loop is back");
        assert!(s.legacy_frame().first() == Some(&0xFF), "{user}");
    }
}

#[test]
fn a_bridge_that_never_ends_keeps_the_capture_stopped() {
    // `mute` and `stuck` are a hung bridge: it neither answers nor ends, so no loop is restarted
    for user in ["mute", "stuck"] {
        let mut s = session_of(true);
        s.on_input(&login_json(user, "x"));
        assert!(s.is_bridge_live(), "{user}");
        assert!(!s.captures(), "{user}");
    }
}

#[test]
fn a_service_never_gets_a_capture_loop() {
    for (user, pass) in [
        ("baduser", "x"),
        ("alice", WRONG_PASSWORD),
        ("dropper", "x"),
    ] {
        let mut s = session_of(false);
        s.on_input(&login_json(user, pass));
        assert!(!s.captures(), "{user}");
    }
}

#[test]
fn an_agent_from_before_the_restart_never_gets_the_desktop_back() {
    // `--rdp-no-resume`: what the agent did before E-VIEW-2, for testing the viewer's defence
    let mut s = SimSession::new(false)
        .with_interactive(true)
        .with_resume(false);
    assert!(s.captures());
    s.on_input(&login_json("baduser", "x"));
    assert!(!s.captures());
    assert!(!s.is_bridge_live());
    // and a login after the failure still works
    let (a, _) = s.on_input(&login_json("alice", "x"));
    assert_eq!(status_of(&a)[0]["type"], "rdp_connecting");
}

#[test]
fn a_second_login_stops_the_capture_that_came_back() {
    let mut s = session_of(true);
    s.on_input(&login_json("baduser", "x"));
    assert!(s.captures());
    s.on_input(&login_json("alice", "x"));
    assert!(!s.captures());
    assert!(s.is_connected());
}

#[test]
fn a_login_that_is_not_one_leaves_the_capture_alone() {
    // `parse_login` refuses it, the agent starts no bridge and stops nothing
    let mut s = session_of(true);
    s.on_input(br#"{"type":"rdp_login","username":"  ","password":"x"}"#);
    assert!(s.captures());
}

#[test]
fn close_only_ends_a_connected_bridge() {
    let mut s = session_of(true);
    assert!(s.on_command("close").is_empty(), "nothing to close");
    assert!(s.captures());
}
