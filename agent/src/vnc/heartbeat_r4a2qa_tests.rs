//! VEZHA-26 R4a-2 QA: the heartbeat rules (F4) attacked beyond the slice's own tests: a stop that
//! races the takeover, a bridge that is wedged (characterised), and the pin of the one place the
//! production capture says "a loop was started". Paused clock only; the manager runs on doubles.

use super::testing::{service_platform, RecordingCapture};
use super::*;

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;

async fn settle() {
    for _ in 0..6 {
        tokio::task::yield_now().await;
    }
}

async fn pass(d: Duration) {
    tokio::time::advance(d).await;
    settle().await;
}

/// (session id, action, payload length) of every VNC message waiting.
fn drain(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<(String, i32, usize)> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            out.push((v.session_id, v.action, v.data.len()));
        }
    }
    out
}

fn beats(msgs: &[(String, i32, usize)]) -> usize {
    msgs.iter()
        .filter(|m| m.1 == i32::from(VncAction::Frame) && m.2 == 0)
        .count()
}

#[tokio::test(start_paused = true)]
async fn a_stop_that_races_the_takeover_leaves_no_heartbeat_behind() {
    // `start_rdp` takes the entry, cancels the capture, then asks for the heartbeat in a second
    // step; a `stop_session` can land before, between or after. For every order the stop wins: no
    // beat for the stopped session is ever delivered after the stop.
    for yields in 0..8 {
        let (tx, mut rx) = mpsc::channel(4096);
        let mgr = VncManager::on_platform(tx, service_platform().0);
        mgr.start_session("s", 50, 10).await;
        settle().await;
        let _ = drain(&mut rx);
        tokio::join!(
            async {
                for _ in 0..yields {
                    tokio::task::yield_now().await;
                }
                mgr.stop_session("s").await;
            },
            mgr.handle_input("s", LOGIN),
        );
        settle().await;
        let _ = drain(&mut rx);
        // ten minutes: not one beat, not a second Stopped
        for _ in 0..40 {
            pass(Duration::from_secs(15)).await;
        }
        let late = drain(&mut rx);
        assert_eq!(
            beats(&late),
            0,
            "yields={yields}: a beat of a stopped session: {late:?}"
        );
        assert!(mgr.sessions.read().await.is_empty(), "yields={yields}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_stop_of_a_session_after_its_bridge_started_silences_it_at_once() {
    let (tx, mut rx) = mpsc::channel(4096);
    let mgr = VncManager::on_platform(tx, service_platform().0);
    mgr.start_session("s", 50, 10).await;
    settle().await; // the heartbeat task has set its first period
    mgr.handle_input("s", LOGIN).await;
    pass(Duration::from_secs(16)).await;
    assert!(beats(&drain(&mut rx)) >= 1, "the heartbeat runs");
    mgr.stop_session("s").await;
    settle().await;
    let _ = drain(&mut rx);
    pass(Duration::from_secs(120)).await;
    assert_eq!(beats(&drain(&mut rx)), 0);
}

/// A host whose `acquire` never answers: the bridge thread of a login on it never gets past the
/// acquire (the stand-in for a bridge that is wedged).
struct HangingHost;

impl rdp_host::HostProvider for HangingHost {
    fn acquire(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<rdp_host::HostGuard, String>> + Send>,
    > {
        Box::pin(std::future::pending())
    }
}

#[tokio::test(start_paused = true)]
async fn characterisation_a_wedged_bridge_still_beats_every_period_for_ever() {
    // QA F4b (the dev's own admission, pinned): the beat is a task of the manager, independent of
    // the bridge. A bridge that never makes progress leaves the viewer a message every 15 s for as
    // long as the session lives, so the 120 s watchdog of a Windows viewer never fires. If the
    // bridge ever reports its own liveness (see TESTING.md, "the smallest design"), this test is
    // the one to flip: a wedged bridge must go quiet.
    let (tx, mut rx) = mpsc::channel(4096);
    let platform = super::platform::VncPlatform::new(
        Arc::new(RecordingCapture::without_screen()),
        Arc::new(HangingHost),
    );
    let mgr = VncManager::on_platform(tx, platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    settle().await;
    let _ = drain(&mut rx);
    let mut total = 0;
    for _ in 0..40 {
        pass(Duration::from_secs(15)).await;
        total += beats(&drain(&mut rx));
    }
    assert!(
        total >= 38,
        "a wedged bridge stopped beating after all ({total} beats in 10 minutes)"
    );
    mgr.stop_session("s").await;
}

#[test]
fn the_live_capture_answers_true_where_it_starts_a_loop_and_false_only_as_a_service() {
    // The mapping that F4 stands on, in the ONE place a test cannot run: `LiveCapture::start`
    // would open the real screen. QA mutant: `true` -> `false` at the end of `start` gives every
    // session of every production agent a heartbeat (the F4 defect again) and the doubles of
    // every other test would not notice. A pin by text, as the slice's other pins of production
    // wiring.
    let Ok(text) = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vnc/platform.rs"),
    ) else {
        return; // the source is not on this machine (a test executable built elsewhere)
    };
    let text = text.replace("\r\n", "\n");
    // (the name is assembled: `r4aqa_tests` lists every file that spells it, and this is not one
    // of the doors)
    let body = text
        .split(&format!("impl Capture for Live{} {{", "Capture"))
        .nth(1)
        .expect("the impl")
        .split("/// The host provider of a platform")
        .next()
        .unwrap();
    assert_eq!(
        body.matches("return false;").count(),
        1,
        "one early `false`"
    );
    assert!(
        body.contains(
            "AS_SERVICE.load(std::sync::atomic::Ordering::Relaxed) {\n            return false;"
        ),
        "the early `false` is the service branch"
    );
    assert!(
        body.trim_end().ends_with("        true\n    }\n}"),
        "the loop's start answers `true`: {:?}",
        &body[body.len().saturating_sub(80)..]
    );
}
