//! VEZHA-26 E-VIEW QA: attacks on the capability hello that `hello_tests` does not make: a probe
//! into a backed-up uplink (the command loop must not wait for room), a flood, a probe that races a
//! restart or a stop of its session, two sessions, a probe that is almost a login, and the
//! two answers of one agent that must agree.

use super::hello;
use super::testing::{platform, service_platform};
use super::*;

const PROBE: &[u8] = br#"{"type":"vnc_probe","v":1}"#;

fn frames(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<(String, i32, Vec<u8>)> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            out.push((v.session_id, v.action, v.data));
        }
    }
    out
}

/// A probe into a stream whose outbound channel is full must come back at once. The input handler
/// runs inside the agent's command loop: waiting there for room would hold up every other command
/// (a stop, a terminal keystroke) behind a hello nobody can deliver, and a viewer that floods
/// probes while the uplink is slow would park the loop. The heartbeat does `try_send` for the same
/// reason; the module docs of `hello.rs` say a full stream "loses the hello and the viewer asks
/// again".
#[tokio::test]
async fn a_probe_into_a_full_uplink_returns_at_once_and_the_hello_is_lost() {
    let (tx, mut rx) = mpsc::channel(1);
    let (platform, _doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("s", 50, 10).await; // the `Started` frame fills the one slot
    let done = tokio::time::timeout(Duration::from_millis(500), mgr.handle_input("s", PROBE)).await;
    assert!(
        done.is_ok(),
        "handle_input waits for room in a full uplink for a probe it could simply drop"
    );
    // the slot still holds only the Started notice: the hello was lost, not queued
    assert_eq!(frames(&mut rx).len(), 1);
}

/// The same flood into a channel with room: every probe is answered, nothing else changes.
#[tokio::test]
async fn a_probe_flood_is_answered_one_for_one_and_leaves_the_session_alone() {
    let (tx, mut rx) = mpsc::channel(20_000);
    let (platform, doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("s", 50, 10).await;
    frames(&mut rx);
    for _ in 0..10_000 {
        mgr.handle_input("s", PROBE).await;
    }
    let seen = frames(&mut rx);
    assert_eq!(seen.len(), 10_000);
    assert!(seen.iter().all(|(sid, action, data)| sid == "s"
        && *action == i32::from(VncAction::Frame)
        && data[0] == 0x03));
    // the capture was started once, by the session, and by no probe
    assert_eq!(doubles.capture.starts(), 1);
    assert!(mgr.sessions.read().await.contains_key("s"));
    assert_eq!(doubles.host.asked(), 0);
}

/// A probe for the id of a session that was stopped, or restarted under the same id (the viewer
/// reconnected), is answered by the session that is registered NOW and by nobody else.
#[tokio::test]
async fn a_probe_racing_a_stop_or_a_restart_of_its_session() {
    let (tx, mut rx) = mpsc::channel(64);
    let (platform, _doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("s", 50, 10).await;
    frames(&mut rx);
    mgr.stop_session("s").await;
    frames(&mut rx);
    mgr.handle_input("s", PROBE).await;
    assert!(frames(&mut rx).is_empty(), "no hello for a stopped session");
    // restarted under the same id: the first probe after the restart is answered, once
    mgr.start_session("s", 50, 10).await;
    frames(&mut rx);
    mgr.handle_input("s", PROBE).await;
    mgr.start_session("s", 50, 10).await; // replaced again, mid-flight
    frames(&mut rx);
    mgr.handle_input("s", PROBE).await;
    let seen = frames(&mut rx);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "s");
}

/// Two viewers, two sessions: a probe storm on one never touches the other's bridge route, its
/// activity stamp or its heartbeat flag.
#[tokio::test]
async fn a_probe_storm_on_one_session_does_not_disturb_the_other() {
    let (tx, mut rx) = mpsc::channel(10_000);
    let (platform, doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("first", 50, 10).await;
    mgr.start_session("second", 50, 10).await;
    let (route_tx, mut route_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    mgr.sessions
        .write()
        .await
        .get_mut("first")
        .unwrap()
        .rdp_input = Some(route_tx);
    let stamp = mgr
        .sessions
        .read()
        .await
        .get("first")
        .unwrap()
        .last_activity;
    frames(&mut rx);
    for _ in 0..1_000 {
        mgr.handle_input("second", PROBE).await;
    }
    let seen = frames(&mut rx);
    assert_eq!(seen.len(), 1_000);
    assert!(seen.iter().all(|(sid, ..)| sid == "second"));
    let sessions = mgr.sessions.read().await;
    assert_eq!(
        sessions.get("first").unwrap().last_activity,
        stamp,
        "the other viewer is not kept alive by it"
    );
    assert!(sessions.get("first").unwrap().rdp_input.is_some());
    assert!(route_rx.try_recv().is_err());
    assert_eq!(doubles.host.asked(), 0);
}

/// Messages that are one byte away from a probe are input, not a probe, and an `rdp_login` keeps
/// its way to the bridge even when it carries a probe-looking field.
#[tokio::test]
async fn near_probes_go_where_every_other_message_goes() {
    let (tx, mut rx) = mpsc::channel(64);
    let (platform, _doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("s", 50, 10).await;
    frames(&mut rx);
    let (route_tx, mut route_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    mgr.sessions.write().await.get_mut("s").unwrap().rdp_input = Some(route_tx);
    let near: [&[u8]; 6] = [
        b" {\"type\":\"vnc_probe\"}", // a leading space: not a JSON object start
        b"{\"type\":\"vnc_probe\"} ", // trailing space is still JSON
        b"{\"type\":\"vnc_probe\"}x", // trailing garbage: not JSON
        b"{\"type\":[\"vnc_probe\"]}", // type as an array
        b"{\"type\":\"vnc_probe\\u0000\"}", // an embedded NUL changes the string
        b"\xef\xbb\xbf{\"type\":\"vnc_probe\"}", // a byte order mark
    ];
    for msg in near {
        mgr.handle_input("s", msg).await;
    }
    // only the one with trailing whitespace is a probe (serde_json accepts it); the others reached the bridge
    let hellos = frames(&mut rx);
    assert_eq!(
        hellos.len(),
        1,
        "exactly one near-probe is a probe (trailing space)"
    );
    let mut routed = 0;
    while route_rx.try_recv().is_ok() {
        routed += 1;
    }
    assert_eq!(routed, 5);
}

/// The hello and the capture gate are one question: for every platform double the answer in the
/// hello is the answer `start` gives.
#[tokio::test]
async fn the_hello_capture_field_is_the_answer_the_capture_start_gave() {
    for service in [false, true] {
        let (tx, mut rx) = mpsc::channel(64);
        let (platform, doubles) = if service {
            service_platform()
        } else {
            platform()
        };
        let mgr =
            VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
        mgr.start_session("s", 50, 10).await;
        frames(&mut rx);
        mgr.handle_input("s", PROBE).await;
        let (_, _, data) = frames(&mut rx).remove(0);
        let v: serde_json::Value = serde_json::from_slice(&data[1..]).unwrap();
        // a service starts no loop (`start` says false) and says `none`; a machine with a screen starts one
        assert_eq!(v["capture"], if service { "none" } else { "legacy" });
        assert_eq!(doubles.capture.starts(), 1);
    }
}

/// The hello is only ever the documented keys (a new key would be a new promise to the viewer).
#[test]
fn the_hello_carries_exactly_the_documented_keys_and_no_secret() {
    let frame = hello::hello_frame(hello::Capabilities {
        capture: true,
        rdp_bridge: true,
    });
    let v: serde_json::Value = serde_json::from_slice(&frame[1..]).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["agent_version", "capture", "os", "rdp_bridge", "type", "v"]
    );
    // a short frame: an unsolicited-size amplification of the probe is at most a few hundred bytes
    assert!(frame.len() < 200, "{}", frame.len());
}

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;

/// QA F3 (repro, ignored). The hello says `capture: legacy` for the agent of a user session and the
/// viewer then offers "Sign in" beside the desktop and "Back to the screen" from the form. But
/// `start_rdp` cancels the capture loop of the session BEFORE the host is asked (and so before the
/// login can fail), and nothing starts it again when the bridge ends: after a refused or failed
/// sign-in the session has no picture to go back to, only the heartbeat that keeps the viewer's
/// 120 s stall watchdog fed, so the viewer shows the last frame frozen until the page is reloaded.
/// (`mod.rs`, `start_rdp`: "the session sits at the login form with no capture loop to come back".)
#[tokio::test]
#[ignore = "QA F3: a failed sign-in of a user-session agent ends its desktop stream for good"]
async fn after_a_failed_sign_in_the_desktop_stream_of_a_user_session_comes_back() {
    let (tx, mut rx) = mpsc::channel(64);
    let (platform, doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("s", 50, 10).await;
    assert_eq!(doubles.capture.starts(), 1);
    mgr.handle_input("s", LOGIN).await;
    // the refusing host ends the bridge at once; wait until its input route is cleared
    for _ in 0..200 {
        if mgr
            .sessions
            .read()
            .await
            .get("s")
            .unwrap()
            .rdp_input
            .is_none()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        mgr.sessions
            .read()
            .await
            .get("s")
            .unwrap()
            .rdp_input
            .is_none(),
        "the bridge ended"
    );
    let told: Vec<String> = frames(&mut rx)
        .into_iter()
        .filter(|(_, _, d)| d.first() == Some(&0x03))
        .map(|(_, _, d)| String::from_utf8_lossy(&d[1..]).into_owned())
        .collect();
    assert!(told.iter().any(|t| t.contains("rdp_error")), "{told:?}");
    // the desktop stream: the viewer is told it can go back to the screen, so there must be one
    let resumed = doubles.capture.starts() == 2 || !doubles.capture.token(0).is_cancelled();
    assert!(resumed, "no capture loop runs for the session any more");
}
