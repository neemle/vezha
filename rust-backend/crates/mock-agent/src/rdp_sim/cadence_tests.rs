//! VEZHA-26 E-VIEW-3 (QA F-QA-4): the simulator's capture loop at the cadence of a static desktop,
//! through the real driver (`run_session`) on paused time. The cadence itself is unit-tested in
//! `frame_cadence.rs`; this pins that the driver uses it, also after a sign-in.
//!
//! Paused time (tokio's `test-util`): the clock is virtual, so the 5 s gaps are exact and no test
//! waits for a wall clock.

use super::*;

const FIRST_STEP: Duration = Duration::from_millis(250);
const STEP: Duration = Duration::from_millis(500);

fn login(user: &str) -> Vec<u8> {
    json!({"type": "rdp_login", "username": user, "password": "x", "width": 1280, "height": 720})
        .to_string()
        .into_bytes()
}

fn viewer_sends(sid: &str, data: Vec<u8>) -> ServerToAgent {
    ServerToAgent {
        payload: Some(server_to_agent::Payload::VncData(VncData {
            session_id: sid.to_owned(),
            data,
            action: VncAction::Input as i32,
        })),
    }
}

/// A simulator with one open session `s` and the receiving end of its stream.
async fn open(opts: SimOptions) -> (Arc<Sim>, mpsc::Receiver<AgentToServer>) {
    let (tx, rx) = mpsc::channel(4096);
    let sim = Sim::new(opts, tx, None).expect("the simulator");
    sim.start_session("s".to_owned(), 10).await;
    (sim, rx)
}

fn interactive(static_desktop: bool) -> SimOptions {
    SimOptions {
        interactive: true,
        static_desktop,
        ..SimOptions::default()
    }
}

/// Raw desktop frames (first byte 0xFF) that arrived, by the virtual time of the poll that saw them.
struct Watch {
    began: tokio::time::Instant,
    frames: Vec<Duration>,
}

impl Watch {
    fn new() -> Self {
        Self {
            began: tokio::time::Instant::now(),
            frames: Vec::new(),
        }
    }

    /// Advance the virtual clock to `until` (since `began`) in steps, collecting frames.
    async fn run_until(&mut self, rx: &mut mpsc::Receiver<AgentToServer>, until: Duration) {
        loop {
            let elapsed = self.began.elapsed();
            if elapsed >= until {
                return;
            }
            let step = if elapsed.is_zero() { FIRST_STEP } else { STEP };
            tokio::time::sleep(step).await;
            while let Ok(msg) = rx.try_recv() {
                if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
                    if v.data.first() == Some(&0xFF) {
                        self.frames.push(self.began.elapsed());
                    }
                }
            }
        }
    }

    fn gaps(&self) -> Vec<Duration> {
        self.frames.windows(2).map(|w| w[1] - w[0]).collect()
    }
}

#[tokio::test(start_paused = true)]
async fn a_static_desktop_goes_through_the_driver_at_one_frame_every_five_seconds() {
    let (_sim, mut rx) = open(interactive(true)).await;
    let mut w = Watch::new();
    // the last poll before 59.75 s is at 59.5 s: frames at 0, 5, ... 55 s
    w.run_until(&mut rx, Duration::from_millis(59_750)).await;
    assert_eq!(w.frames.len(), 12, "{:?}", w.frames);
    assert!(
        w.frames[0] <= STEP,
        "the first frame is not delayed: {:?}",
        w.frames[0]
    );
    assert!(
        w.gaps().iter().all(|g| *g == Duration::from_secs(5)),
        "{:?}",
        w.gaps()
    );
}

#[tokio::test(start_paused = true)]
async fn the_default_desktop_still_sends_a_frame_at_every_poll() {
    let (_sim, mut rx) = open(interactive(false)).await;
    let mut w = Watch::new();
    w.run_until(&mut rx, Duration::from_millis(9_750)).await;
    assert_eq!(w.frames.len(), 20, "{:?}", w.frames);
    assert!(w.gaps().iter().all(|g| *g == STEP), "{:?}", w.gaps());
}

#[tokio::test(start_paused = true)]
async fn after_a_failed_sign_in_the_loop_that_comes_back_sends_a_frame_at_once_then_keeps_the_rhythm()
 {
    let (sim, mut rx) = open(interactive(true)).await;
    let mut w = Watch::new();
    // frames at about 0, 5 and 10 s; the sign-in comes at 12.25 s, two seconds into the gap
    w.run_until(&mut rx, Duration::from_millis(12_250)).await;
    assert_eq!(w.frames.len(), 3, "{:?}", w.frames);
    let asked_at = w.began.elapsed();
    sim.on_server_message(viewer_sends("s", login("baduser")))
        .await;
    w.run_until(&mut rx, Duration::from_secs(40)).await;
    let after: Vec<Duration> = w.frames.iter().copied().filter(|t| *t > asked_at).collect();
    assert!(
        after[0] - asked_at <= Duration::from_secs(1),
        "the loop that came back sends its first frame at once, not at the old loop's next keep-frame (15 s): {after:?}"
    );
    let gaps: Vec<Duration> = after.windows(2).map(|p| p[1] - p[0]).collect();
    assert!(
        gaps.iter().all(|g| *g == Duration::from_secs(5)),
        "then the keep-frame rhythm: {gaps:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_agent_that_does_not_resume_sends_no_frame_after_a_sign_in() {
    let (sim, mut rx) = open(SimOptions {
        no_resume: true,
        ..interactive(true)
    })
    .await;
    let mut w = Watch::new();
    w.run_until(&mut rx, Duration::from_millis(7_250)).await;
    assert_eq!(w.frames.len(), 2, "{:?}", w.frames);
    let asked_at = w.began.elapsed();
    sim.on_server_message(viewer_sends("s", login("baduser")))
        .await;
    w.run_until(&mut rx, Duration::from_secs(40)).await;
    assert!(
        w.frames.iter().all(|t| *t <= asked_at),
        "the loop never came back: {:?}",
        w.frames
    );
}
