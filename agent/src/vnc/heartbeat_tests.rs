//! VEZHA-26 R4a: the heartbeat of a VNC session. Every test runs on tokio's paused clock
//! (`start_paused`): time moves only by `advance`, so the 15 s period, the 120 s watchdog of the
//! viewer and an hour of idleness are exercised with no sleeping and no timing bound a loaded
//! machine could miss. The manager is built on the doubles of `vnc::testing`.

use prost::Message;

use super::heartbeat::{self, empty_frame, VNC_HEARTBEAT_INTERVAL};
use super::testing::service_platform;
use super::*;

/// The viewer's watchdog (`staleThresholdMs` of a Windows viewer): a socket that delivered
/// nothing for this long is closed. The heartbeat must keep an idle session far inside it.
const VIEWER_STALE: Duration = Duration::from_secs(120);

/// A session id of the shape the backend issues (a UUID): the size of a beat depends on it.
const UUID_SID: &str = "3f2b8c1e-5d47-4a90-9b1c-0e6d7a8f4c21";

/// A manager with the PRODUCTION heartbeat on doubles of a machine with NO screen (the agent as a
/// Windows service): its sessions have no capture loop, so they are RDP-bridge sessions from the
/// start and are given the heartbeat (VEZHA-26 R4a-2, F4). A session with a capture loop has none:
/// see `heartbeat_r4a2_tests`.
fn manager(capacity: usize) -> (VncManager, mpsc::Receiver<AgentToServer>) {
    let (tx, rx) = mpsc::channel(capacity);
    let (platform, _doubles) = service_platform();
    (VncManager::on_platform(tx, platform), rx)
}

/// Let every task that is ready run (a spawned task is first polled here, which is when its timer
/// is set: the clock must not be moved before that, or the period starts late).
async fn settle() {
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
}

/// Move the clock by `d` and let every task that became ready run.
async fn pass(d: Duration) {
    tokio::time::advance(d).await;
    settle().await;
}

/// Start session `id` and let its heartbeat task set its timer.
async fn start(mgr: &VncManager, id: &str) {
    mgr.start_session(id, 50, 10).await;
    settle().await;
}

type Seen = (String, i32, usize);

/// (session id, action, payload length) of every VNC message waiting in the channel.
fn drain(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<Seen> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        match msg.payload {
            Some(agent_to_server::Payload::VncData(v)) => {
                out.push((v.session_id, v.action, v.data.len()))
            }
            other => panic!("not a VNC message: {other:?}"),
        }
    }
    out
}

fn beat_of(sid: &str) -> Seen {
    (sid.to_owned(), i32::from(VncAction::Frame), 0)
}

/// How many of `msgs` are heartbeats: an empty `Frame`.
fn beats(msgs: &[Seen]) -> usize {
    msgs.iter()
        .filter(|(_, action, len)| *action == i32::from(VncAction::Frame) && *len == 0)
        .count()
}

#[test]
fn the_period_is_fifteen_seconds_and_fits_the_viewers_watchdog_many_times() {
    assert_eq!(VNC_HEARTBEAT_INTERVAL, Duration::from_secs(15));
    assert!(
        VNC_HEARTBEAT_INTERVAL * 4 <= VIEWER_STALE,
        "at least four beats fit in the viewer's watchdog, so one lost beat never trips it"
    );
}

#[tokio::test(start_paused = true)]
async fn a_production_manager_carries_the_fifteen_second_heartbeat_and_a_test_one_none() {
    let (mgr, _rx) = manager(8);
    assert_eq!(mgr.heartbeat_every, Some(Duration::from_secs(15)));
    let (tx, _rx) = mpsc::channel(8);
    assert_eq!(VncManager::for_test(tx).heartbeat_every, None);
}

#[test]
fn the_heartbeat_is_an_empty_frame_of_the_session() {
    let msg = empty_frame("sess-7");
    let Some(agent_to_server::Payload::VncData(v)) = msg.payload else {
        panic!("not a VNC message");
    };
    assert_eq!(v.session_id, "sess-7");
    assert_eq!(v.action, i32::from(VncAction::Frame));
    assert!(
        v.data.is_empty(),
        "no tag byte, no payload: the viewer ignores an empty message"
    );
}

#[tokio::test(start_paused = true)]
async fn no_beat_before_the_first_period_then_one_every_fifteen_seconds() {
    let (mgr, mut rx) = manager(64);
    start(&mgr, "s").await;
    assert_eq!(
        drain(&mut rx),
        [("s".to_owned(), i32::from(VncAction::Started), 0)],
        "the start announces itself; no heartbeat yet"
    );
    pass(Duration::from_millis(14_900)).await;
    assert_eq!(beats(&drain(&mut rx)), 0, "14.9 s: not yet");
    pass(Duration::from_millis(100)).await;
    assert_eq!(drain(&mut rx), [beat_of("s")], "15 s: one beat");
    pass(Duration::from_secs(14)).await;
    assert_eq!(beats(&drain(&mut rx)), 0, "29 s: still one");
    pass(Duration::from_secs(1)).await;
    assert_eq!(beats(&drain(&mut rx)), 1, "30 s: the second");
    // ten minutes in all: 40 beats, no more, no fewer
    let mut total = 2;
    for _ in 0..(10 * 60 - 30) {
        pass(Duration::from_secs(1)).await;
        total += beats(&drain(&mut rx));
    }
    assert_eq!(total, 40);
}

#[tokio::test(start_paused = true)]
async fn an_idle_session_never_goes_quiet_for_the_viewers_watchdog() {
    // The bug: an idle desktop sends nothing, and after 120 s the viewer closed the socket (a new
    // login each time). With the heartbeat the longest silence over half an hour is one period.
    let (mgr, mut rx) = manager(64);
    start(&mgr, "s").await;
    drain(&mut rx);
    let mut last = Instant::now();
    let mut longest = Duration::ZERO;
    for second in 0..(30 * 60) {
        if second % 20 == 0 {
            // the viewer's keepalive: inbound, so the reaper leaves the session alone
            mgr.handle_input("s", b"").await;
        }
        pass(Duration::from_secs(1)).await;
        if beats(&drain(&mut rx)) > 0 {
            let now = Instant::now();
            longest = longest.max(now - last);
            last = now;
        }
    }
    longest = longest.max(Instant::now() - last);
    assert!(
        longest <= VNC_HEARTBEAT_INTERVAL + Duration::from_secs(1),
        "longest silence {longest:?}"
    );
    assert!(
        longest * 4 < VIEWER_STALE,
        "far inside the viewer's watchdog"
    );
}

#[tokio::test(start_paused = true)]
async fn the_idle_bandwidth_is_negligible() {
    let (mgr, mut rx) = manager(512);
    start(&mgr, UUID_SID).await;
    drain(&mut rx);
    let (mut bytes, mut count) = (0usize, 0usize);
    for second in 0..3600 {
        // the viewer's own keepalive (an empty frame every 20 s) keeps the session from being
        // reaped as an orphan after 30 minutes; it is inbound, so it is not in the count below
        if second % 20 == 0 {
            mgr.handle_input(UUID_SID, b"").await;
        }
        pass(Duration::from_secs(1)).await;
        while let Ok(msg) = rx.try_recv() {
            bytes += msg.encoded_len();
            count += 1;
        }
    }
    assert_eq!(count, 240, "one hour of idleness is 240 beats");
    let per_beat = empty_frame(UUID_SID).encoded_len();
    assert!(
        per_beat <= 48,
        "a beat of a UUID session is {per_beat} bytes"
    );
    assert_eq!(bytes, 240 * per_beat);
    // under 4 bytes per second per session, before the transport's framing (about 14 bytes a message)
    assert!(bytes < 3600 * 4, "{bytes} bytes in an hour");
}

#[tokio::test(start_paused = true)]
async fn the_heartbeat_ends_with_the_session_and_sends_nothing_after_the_stop() {
    let (mgr, mut rx) = manager(64);
    start(&mgr, "s").await;
    pass(Duration::from_secs(40)).await;
    mgr.stop_session("s").await;
    drain(&mut rx);
    pass(Duration::from_secs(300)).await;
    assert!(drain(&mut rx).is_empty(), "nothing after the stop");
}

#[tokio::test(start_paused = true)]
async fn the_reaper_ending_an_orphan_ends_its_heartbeat_too() {
    let (tx, mut rx) = mpsc::channel(256);
    let (platform, _d) = service_platform();
    let mgr = VncManager::with_platform(
        tx,
        IdlePolicy {
            evict_after: Duration::from_secs(60),
            sweep_every: Duration::from_secs(10),
        },
        platform,
    );
    start(&mgr, "orphan").await;
    pass(Duration::from_secs(120)).await;
    drain(&mut rx);
    assert_eq!(mgr.sessions.read().await.len(), 0, "reaped");
    pass(Duration::from_secs(300)).await;
    assert!(
        drain(&mut rx).is_empty(),
        "a reaped session's heartbeat is gone"
    );
}

#[tokio::test(start_paused = true)]
async fn each_session_beats_for_itself() {
    let (mgr, mut rx) = manager(64);
    start(&mgr, "a").await;
    start(&mgr, "b").await;
    drain(&mut rx);
    pass(Duration::from_secs(15)).await;
    let mut got = drain(&mut rx);
    got.sort();
    assert_eq!(got, [beat_of("a"), beat_of("b")]);
    mgr.stop_session("a").await;
    drain(&mut rx);
    pass(Duration::from_secs(15)).await;
    assert_eq!(
        drain(&mut rx),
        [beat_of("b")],
        "the other session keeps beating"
    );
}

#[tokio::test(start_paused = true)]
async fn a_replaced_session_has_one_heartbeat_not_two() {
    let (mgr, mut rx) = manager(64);
    start(&mgr, "s").await;
    pass(Duration::from_secs(5)).await;
    start(&mgr, "s").await;
    drain(&mut rx);
    pass(Duration::from_secs(15)).await;
    assert_eq!(
        beats(&drain(&mut rx)),
        1,
        "the old session's beat was cancelled with it"
    );
}

#[tokio::test(start_paused = true)]
async fn the_rdp_takeover_does_not_stop_the_heartbeat() {
    // The bridge cancels the LEGACY capture when it takes a session over; the session (and its
    // heartbeat) goes on. A heartbeat tied to the capture token would die with the first login.
    // (A service-mode session: it has the heartbeat from its start; the takeover of a session with
    // a capture loop STARTS it: `heartbeat_r4a2_tests`.)
    let (tx, mut rx) = mpsc::channel(64);
    let (platform, doubles) = service_platform();
    let mgr = VncManager::on_platform(tx, platform);
    start(&mgr, "s").await;
    let capture = doubles.capture.token(0);
    mgr.handle_input(
        "s",
        br#"{"type":"rdp_login","username":"u","password":"p"}"#,
    )
    .await;
    assert!(capture.is_cancelled(), "the bridge took the capture over");
    // the bridge thread ends on the fake host's refusal and frees its route
    for _ in 0..400 {
        let routed = mgr
            .sessions
            .read()
            .await
            .get("s")
            .is_some_and(|e| e.rdp_input.is_some());
        if !routed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drain(&mut rx);
    let mut seen = 0;
    for _ in 0..60 {
        pass(Duration::from_secs(1)).await;
        seen += beats(&drain(&mut rx));
    }
    assert!(
        seen >= 3,
        "the session still beats every 15 s after the takeover (saw {seen} in a minute)"
    );
}

#[tokio::test(start_paused = true)]
async fn a_full_channel_skips_the_beat_without_waiting_and_the_next_one_goes_through() {
    let (mgr, mut rx) = manager(1);
    start(&mgr, "s").await;
    // the channel holds the `Started` frame: it is full
    pass(Duration::from_secs(60)).await;
    assert_eq!(
        drain(&mut rx),
        [("s".to_owned(), i32::from(VncAction::Started), 0)],
        "four beats were due, none was queued, nothing blocked"
    );
    pass(Duration::from_secs(15)).await;
    assert_eq!(
        beats(&drain(&mut rx)),
        1,
        "the stream is free again: the beat goes"
    );
}

#[tokio::test(start_paused = true)]
async fn the_heartbeat_task_ends_when_the_channel_is_gone() {
    let (tx, rx) = mpsc::channel(4);
    let task = heartbeat::spawn(
        tx,
        "s".to_owned(),
        Duration::from_secs(15),
        CancellationToken::new(),
    );
    settle().await;
    drop(rx);
    pass(Duration::from_secs(15)).await;
    assert!(
        task.is_finished(),
        "a beat into a closed channel ends the task"
    );
}

#[tokio::test(start_paused = true)]
async fn the_heartbeat_task_ends_when_its_token_fires_even_before_the_first_beat() {
    let (tx, mut rx) = mpsc::channel(4);
    let cancel = CancellationToken::new();
    let task = heartbeat::spawn(tx, "s".to_owned(), Duration::from_secs(15), cancel.clone());
    cancel.cancel();
    pass(Duration::from_secs(60)).await;
    assert!(task.is_finished());
    assert!(drain(&mut rx).is_empty(), "a cancelled session never beats");
}

#[tokio::test(start_paused = true)]
async fn a_stalled_clock_is_followed_by_one_beat_not_a_burst() {
    let (tx, mut rx) = mpsc::channel(64);
    let _task = heartbeat::spawn(
        tx,
        "s".to_owned(),
        Duration::from_secs(15),
        CancellationToken::new(),
    );
    settle().await;
    // the whole runtime "stalls" for ten minutes: the clock jumps, no task ran in between
    tokio::time::advance(Duration::from_secs(600)).await;
    settle().await;
    assert_eq!(
        beats(&drain(&mut rx)),
        1,
        "Delay: one beat, then the period starts over"
    );
}
