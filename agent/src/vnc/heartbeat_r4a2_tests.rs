//! VEZHA-26 R4a-2 (F4): WHICH sessions get the heartbeat. Only the RDP-bridge sessions: one with no
//! capture loop on the machine (a Windows service) from its start, any other from the moment an
//! `rdp_login` takes it over. A session with a running legacy capture loop gets none, so the
//! viewer's 15 s stall watchdog still sees a dead or wedged loop. Paused clock only (`start_paused`),
//! no sleeping; the manager is built on the doubles of `vnc::testing`.

use super::testing::{platform, service_platform};
use super::*;

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;

async fn settle() {
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
}

async fn pass(d: Duration) {
    tokio::time::advance(d).await;
    settle().await;
}

type Seen = (String, i32, usize);

fn drain(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<Seen> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            out.push((v.session_id, v.action, v.data.len()));
        }
    }
    out
}

fn is_beat(m: &Seen) -> bool {
    m.1 == i32::from(VncAction::Frame) && m.2 == 0
}

fn beats_of(msgs: &[Seen], sid: &str) -> usize {
    msgs.iter().filter(|m| is_beat(m) && m.0 == sid).count()
}

/// Wait until the bridge of `id` has ended and freed its input route. The bridge runs on a REAL
/// thread of its own, so this waits in real time (a tokio sleep would only move the paused clock and
/// return at once, and the loop would end before the thread had run).
async fn wait_route_freed(mgr: &VncManager, id: &str) {
    for _ in 0..5000 {
        let routed = mgr
            .sessions
            .read()
            .await
            .get(id)
            .is_some_and(|e| e.rdp_input.is_some());
        if !routed {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("the bridge of {id} never ended");
}

/// A capture that answers per session: a loop was started for every id except `svc`.
struct PerSession;

impl platform::Capture for PerSession {
    fn start(
        &self,
        sid: String,
        _tx: mpsc::Sender<AgentToServer>,
        _quality: u8,
        _fps: u32,
        _cancel: CancellationToken,
    ) -> bool {
        sid != "svc"
    }
}

use super::platform;

#[tokio::test(start_paused = true)]
async fn a_session_with_a_capture_loop_is_never_given_a_heartbeat() {
    // The viewer's 15 s stall watchdog is the detector of a dead capture loop: nothing may speak
    // for it. A day of silence from a loop that produces nothing, 20 sessions of it.
    let (tx, mut rx) = mpsc::channel(256);
    let (platform, doubles) = platform();
    // the production heartbeat, and an idle bound longer than the day (the reaper would end these
    // sessions after 30 minutes with a `Stopped`, which is not what is looked for here)
    let policy = IdlePolicy {
        evict_after: Duration::from_secs(48 * 3600),
        sweep_every: Duration::from_secs(3600),
    };
    let mgr = VncManager::with_platform(tx, policy, platform);
    assert!(mgr.heartbeat_every.is_some());
    for i in 0..20 {
        mgr.start_session(&format!("s{i}"), 50, 10).await;
    }
    settle().await;
    assert_eq!(doubles.capture.starts(), 20);
    let started = drain(&mut rx);
    assert!(started.iter().all(|m| m.1 == i32::from(VncAction::Started)));
    for _ in 0..(24 * 6) {
        pass(Duration::from_secs(600)).await;
    }
    assert!(
        drain(&mut rx).is_empty(),
        "a legacy capture session heard from the heartbeat"
    );
}

#[tokio::test(start_paused = true)]
async fn a_session_with_no_capture_loop_beats_from_its_start() {
    let (tx, mut rx) = mpsc::channel(64);
    let (platform, doubles) = service_platform();
    let mgr = VncManager::on_platform(tx, platform);
    mgr.start_session("svc", 50, 10).await;
    settle().await;
    assert_eq!(
        doubles.capture.starts(),
        1,
        "the capture was asked and said no"
    );
    drain(&mut rx);
    pass(Duration::from_secs(14)).await;
    assert!(drain(&mut rx).is_empty(), "not before the first period");
    pass(Duration::from_secs(1)).await;
    assert_eq!(beats_of(&drain(&mut rx), "svc"), 1);
}

#[tokio::test(start_paused = true)]
async fn the_answer_of_the_capture_decides_per_session() {
    let (tx, mut rx) = mpsc::channel(64);
    let (platform, _doubles) = platform();
    let platform = VncPlatform::new(Arc::new(PerSession), platform.host.clone());
    let mgr = VncManager::on_platform(tx, platform);
    mgr.start_session("legacy", 50, 10).await;
    mgr.start_session("svc", 50, 10).await;
    settle().await;
    drain(&mut rx);
    pass(Duration::from_secs(15)).await;
    let got = drain(&mut rx);
    assert_eq!(beats_of(&got, "svc"), 1);
    assert_eq!(beats_of(&got, "legacy"), 0);
    assert_eq!(got.len(), 1, "{got:?}");
}

#[tokio::test(start_paused = true)]
async fn the_rdp_takeover_of_a_capture_session_starts_the_heartbeat_and_it_outlives_the_bridge() {
    let (tx, mut rx) = mpsc::channel(256);
    let (platform, doubles) = platform();
    let mgr = VncManager::on_platform(tx, platform);
    mgr.start_session("s", 50, 10).await;
    settle().await;
    drain(&mut rx);
    pass(Duration::from_secs(120)).await;
    assert!(
        drain(&mut rx).is_empty(),
        "no beat while the capture loop runs"
    );

    mgr.handle_input("s", LOGIN).await; // the login: the bridge takes the session over
    assert!(doubles.capture.token(0).is_cancelled());
    wait_route_freed(&mgr, "s").await; // the bridge ended on the fake host's refusal
    drain(&mut rx);
    // the session has no capture loop and no bridge now: it sits at the login form, and beats
    let mut seen = 0;
    for _ in 0..60 {
        pass(Duration::from_secs(1)).await;
        seen += beats_of(&drain(&mut rx), "s");
    }
    assert!(
        (3..=5).contains(&seen),
        "one heartbeat of the session after the takeover (saw {seen} in a minute)"
    );
    // and it ends with the session
    mgr.stop_session("s").await;
    drain(&mut rx);
    pass(Duration::from_secs(300)).await;
    assert!(drain(&mut rx).is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_service_session_that_then_logs_in_has_one_heartbeat_not_two() {
    let (tx, mut rx) = mpsc::channel(256);
    let (platform, _doubles) = service_platform();
    let mgr = VncManager::on_platform(tx, platform);
    mgr.start_session("svc", 50, 10).await;
    settle().await;
    mgr.handle_input("svc", LOGIN).await;
    wait_route_freed(&mgr, "svc").await;
    drain(&mut rx);
    let mut seen = 0;
    for _ in 0..60 {
        pass(Duration::from_secs(1)).await;
        seen += beats_of(&drain(&mut rx), "svc");
    }
    assert!(
        (3..=5).contains(&seen),
        "a second login must not start a second beat task (saw {seen} in a minute)"
    );
    // a second login on the same session: still one
    mgr.handle_input("svc", LOGIN).await;
    wait_route_freed(&mgr, "svc").await;
    drain(&mut rx);
    let mut seen = 0;
    for _ in 0..60 {
        pass(Duration::from_secs(1)).await;
        seen += beats_of(&drain(&mut rx), "svc");
    }
    assert!((3..=5).contains(&seen), "after the second login: {seen}");
}

#[tokio::test(start_paused = true)]
async fn a_manager_without_a_heartbeat_gives_none_even_to_a_bridge_session() {
    let (tx, mut rx) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(tx, IdlePolicy::default(), service_platform().0);
    mgr.start_session("svc", 50, 10).await;
    settle().await;
    mgr.handle_input("svc", LOGIN).await;
    wait_route_freed(&mgr, "svc").await;
    drain(&mut rx);
    for _ in 0..10 {
        pass(Duration::from_secs(30)).await;
    }
    assert!(drain(&mut rx).iter().all(|m| !is_beat(m)));
}

#[tokio::test(start_paused = true)]
async fn a_replaced_session_does_not_inherit_the_heartbeat_of_the_old_one() {
    // The flag lives in the registry entry: a start for the same id is a NEW session, and a
    // service-mode one gets its own heartbeat (the old one ended with the old token).
    let (tx, mut rx) = mpsc::channel(256);
    let (platform, _doubles) = service_platform();
    let mgr = VncManager::on_platform(tx, platform);
    mgr.start_session("svc", 50, 10).await;
    settle().await;
    pass(Duration::from_secs(5)).await;
    mgr.start_session("svc", 50, 10).await;
    settle().await;
    drain(&mut rx);
    let mut seen = 0;
    for _ in 0..30 {
        pass(Duration::from_secs(1)).await;
        seen += beats_of(&drain(&mut rx), "svc");
    }
    assert_eq!(seen, 2, "exactly one heartbeat task after the replacement");
}
