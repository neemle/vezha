//! VEZHA-26 E-VIEW: the capability hello. The viewer sends `{"type":"vnc_probe"}` when its socket
//! opens; the agent answers `[0x03] + {"type":"vnc_hello", ...}` saying whether its session
//! streams a captured desktop (`capture`) and whether a Windows login is understood
//! (`rdp_bridge`). These tests drive the REAL `VncManager` on the doubles of `vnc::testing` for
//! both capture modes (a machine with a screen, a service with none), and pin the bytes.

use super::hello::{self, Capabilities};
use super::testing::{platform, service_platform};
use super::*;

fn channel() -> (mpsc::Sender<AgentToServer>, mpsc::Receiver<AgentToServer>) {
    mpsc::channel(64)
}

/// The frames of `rx` as (action, bytes), in order.
fn frames(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<(i32, Vec<u8>)> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            out.push((v.action, v.data));
        }
    }
    out
}

/// The hellos among the frames of `rx`, parsed (the frame must be a `[0x03]` status).
fn hellos(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<serde_json::Value> {
    frames(rx)
        .into_iter()
        .filter(|(_, data)| data.first() == Some(&0x03))
        .map(|(_, data)| serde_json::from_slice(&data[1..]).expect("hello JSON"))
        .collect()
}

const PROBE: &[u8] = br#"{"type":"vnc_probe","v":1}"#;

#[test]
fn only_the_probe_is_a_probe() {
    assert!(hello::is_probe(PROBE));
    assert!(hello::is_probe(br#"{"type":"vnc_probe"}"#));
    assert!(hello::is_probe(
        br#"{"v":1,"type":"vnc_probe","extra":[1,2]}"#
    ));
    for not in [
        &b""[..],
        b"{",
        b"[]",
        b"vnc_probe",
        br#"{"type":"vnc_hello"}"#,
        br#"{"type":"rdp_login","username":"u","password":"p"}"#,
        br#"{"type":"mousemove","x":1,"y":2}"#,
        br#"{"type":7}"#,
        br#"{"type":null}"#,
        br#"{"kind":"vnc_probe"}"#,
        br#"{"type":"VNC_PROBE"}"#,
        b"\x03{\"type\":\"vnc_probe\"}",
    ] {
        assert!(!hello::is_probe(not), "{:?}", String::from_utf8_lossy(not));
    }
}

#[test]
fn a_probe_is_never_parsed_beyond_its_size_bound() {
    // a real probe is ~30 bytes: a long message that merely starts like one is not one
    let mut long = br#"{"type":"vnc_probe","pad":""#.to_vec();
    long.extend(std::iter::repeat_n(b'x', 4096));
    long.extend_from_slice(br#""}"#);
    assert!(!hello::is_probe(&long));
    // the bound is sharp: the longest accepted message is 256 bytes
    let head = br#"{"type":"vnc_probe","p":""#;
    let tail = br#""}"#;
    let mut at_bound = head.to_vec();
    at_bound.extend(std::iter::repeat_n(b'x', 256 - head.len() - tail.len()));
    at_bound.extend_from_slice(tail);
    assert_eq!(at_bound.len(), 256);
    assert!(hello::is_probe(&at_bound));
    let mut over = at_bound.clone();
    over.insert(over.len() - 2, b'x');
    assert_eq!(over.len(), 257);
    assert!(!hello::is_probe(&over));
}

#[test]
fn the_hello_frame_is_a_status_with_the_documented_fields() {
    let want = |capture: &str, bridge: &str| {
        serde_json::json!({
            "type": "vnc_hello",
            "v": 1,
            "capture": capture,
            "rdp_bridge": bridge,
            "agent_version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
        })
    };
    for (caps, capture, bridge) in [
        (
            Capabilities {
                capture: true,
                rdp_bridge: true,
            },
            "legacy",
            "available",
        ),
        (
            Capabilities {
                capture: false,
                rdp_bridge: true,
            },
            "none",
            "available",
        ),
        (
            Capabilities {
                capture: true,
                rdp_bridge: false,
            },
            "legacy",
            "unavailable",
        ),
        (
            Capabilities {
                capture: false,
                rdp_bridge: false,
            },
            "none",
            "unavailable",
        ),
    ] {
        let frame = hello::hello_frame(caps);
        assert_eq!(
            frame[0], 0x03,
            "a status frame: it can never be mistaken for a raw JPEG (0xFF)"
        );
        let json: serde_json::Value = serde_json::from_slice(&frame[1..]).unwrap();
        assert_eq!(json, want(capture, bridge), "{caps:?}");
    }
}

#[test]
fn the_hello_wire_is_pinned_against_the_golden_fixtures() {
    // the fixtures are shared with the viewer's end-to-end tests (`tests/e2e`): they hold the JSON of
    // the status, the tag is implied; the version and the OS are the only parts that move
    macro_rules! fixture {
        ($name:literal) => {
            serde_json::from_str::<serde_json::Value>(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/rdp_inband/",
                $name
            )))
            .expect("fixture JSON")
        };
    }
    for (caps, fixture) in [
        (
            Capabilities {
                capture: true,
                rdp_bridge: true,
            },
            fixture!("status_vnc_hello_interactive.json"),
        ),
        (
            Capabilities {
                capture: false,
                rdp_bridge: true,
            },
            fixture!("status_vnc_hello_service.json"),
        ),
        (
            Capabilities {
                capture: true,
                rdp_bridge: false,
            },
            fixture!("status_vnc_hello_no_bridge.json"),
        ),
    ] {
        let frame = hello::hello_frame(caps);
        let mut json: serde_json::Value = serde_json::from_slice(&frame[1..]).unwrap();
        // the two fields of the build and the host are placeholders in the fixture
        json["agent_version"] = serde_json::json!("<version>");
        json["os"] = serde_json::json!("<os>");
        assert_eq!(json, fixture, "{caps:?}");
    }
    // and the probe, byte for byte as the viewer sends it
    let probe = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/rdp_inband/input_vnc_probe.json"
    ));
    assert!(hello::is_probe(probe.trim().as_bytes()));
}

#[tokio::test]
async fn a_machine_with_a_screen_says_capture_legacy() {
    let (tx, mut rx) = channel();
    let (platform, doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("s", 50, 10).await;
    assert_eq!(doubles.capture.starts(), 1);
    frames(&mut rx); // the Started notice
    mgr.handle_input("s", PROBE).await;
    let seen = hellos(&mut rx);
    assert_eq!(seen.len(), 1, "one probe, one hello");
    assert_eq!(seen[0]["type"], "vnc_hello");
    assert_eq!(seen[0]["capture"], "legacy");
    assert_eq!(seen[0]["rdp_bridge"], "available");
}

#[tokio::test]
async fn a_service_with_no_screen_says_capture_none() {
    let (tx, mut rx) = channel();
    let (platform, doubles) = service_platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("s", 50, 10).await;
    assert_eq!(
        doubles.capture.starts(),
        1,
        "the capture was asked and said no"
    );
    frames(&mut rx);
    mgr.handle_input("s", PROBE).await;
    let seen = hellos(&mut rx);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0]["capture"], "none");
    assert_eq!(seen[0]["rdp_bridge"], "available");
}

#[tokio::test]
async fn a_build_without_the_bridge_says_so() {
    let (tx, mut rx) = channel();
    let (platform, _doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(false));
    mgr.start_session("s", 50, 10).await;
    frames(&mut rx);
    mgr.handle_input("s", PROBE).await;
    let seen = hellos(&mut rx);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0]["capture"], "legacy");
    assert_eq!(seen[0]["rdp_bridge"], "unavailable");
}

#[test]
fn the_default_platform_has_the_bridge_where_the_bridge_is_built() {
    // the bridge is part of a Windows build and of nothing else: the platform of the agent says so
    // without anybody setting it
    let (platform, _doubles) = platform();
    let built = VncPlatform::new(platform.capture.clone(), platform.host.clone());
    assert_eq!(built.capabilities().rdp_bridge, cfg!(windows));
}

#[tokio::test]
async fn the_hello_goes_to_the_session_that_asked_and_to_no_other() {
    let (tx, mut rx) = channel();
    let (platform, _doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("a", 50, 10).await;
    mgr.start_session("b", 50, 10).await;
    frames(&mut rx);
    mgr.handle_input("b", PROBE).await;
    let mut answered = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            answered.push((v.session_id, v.action));
        }
    }
    assert_eq!(answered, [("b".to_owned(), i32::from(VncAction::Frame))]);
}

#[tokio::test]
async fn a_probe_for_a_session_that_is_not_registered_is_dropped() {
    // the first probe of a viewer can overtake the start of its session: nothing is sent for an
    // id the agent does not know (the backend would drop it), and the viewer asks again
    let (tx, mut rx) = channel();
    let (platform, _doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.handle_input("nobody", PROBE).await;
    assert!(frames(&mut rx).is_empty());
    mgr.start_session("nobody", 50, 10).await;
    frames(&mut rx);
    mgr.handle_input("nobody", PROBE).await;
    assert_eq!(hellos(&mut rx).len(), 1, "the second probe is answered");
}

#[tokio::test]
async fn every_probe_is_answered() {
    let (tx, mut rx) = channel();
    let (platform, _doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("s", 50, 10).await;
    frames(&mut rx);
    for _ in 0..3 {
        mgr.handle_input("s", PROBE).await;
    }
    assert_eq!(
        hellos(&mut rx).len(),
        3,
        "the viewer re-asks until it hears: each ask is answered"
    );
}

#[tokio::test]
async fn a_probe_is_not_a_login_not_input_and_not_forwarded_to_a_running_bridge() {
    let (tx, mut rx) = channel();
    let (platform, doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("s", 50, 10).await;
    frames(&mut rx);
    // a bridge is running: its input route is open
    let (route_tx, mut route_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    mgr.sessions.write().await.get_mut("s").unwrap().rdp_input = Some(route_tx);
    mgr.handle_input("s", PROBE).await;
    assert_eq!(hellos(&mut rx).len(), 1, "answered while a bridge runs");
    assert!(
        route_rx.try_recv().is_err(),
        "the bridge never sees the probe"
    );
    assert_eq!(
        doubles.host.asked(),
        0,
        "and a probe asks nothing of the host"
    );
}

#[tokio::test]
async fn a_probe_counts_as_liveness_like_every_inbound_message() {
    let (tx, _rx) = channel();
    let (platform, _doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("s", 50, 10).await;
    let before = mgr.sessions.read().await.get("s").unwrap().last_activity;
    tokio::time::sleep(Duration::from_millis(5)).await;
    mgr.handle_input("s", PROBE).await;
    let after = mgr.sessions.read().await.get("s").unwrap().last_activity;
    assert!(
        after > before,
        "the idle reaper must see the viewer that probes"
    );
}

#[tokio::test]
async fn a_message_that_only_looks_like_a_probe_is_still_input() {
    // `rdp_login` must keep reaching the bridge path, and an unknown JSON type stays what it was
    // before this change: not answered
    let (tx, mut rx) = channel();
    let (platform, _doubles) = platform();
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), platform.with_rdp_bridge(true));
    mgr.start_session("s", 50, 10).await;
    frames(&mut rx);
    mgr.handle_input("s", br#"{"type":"vnc_hello"}"#).await;
    mgr.handle_input("s", br#"{"type":"mousemove","x":1,"y":1}"#)
        .await;
    assert!(hellos(&mut rx).is_empty());
}

// (the tests of the live capture's `available()` are in `platform_tests.rs`, the one test file that
// may name the live capture: `r4aqa_tests` pins the doors to the real machine)
