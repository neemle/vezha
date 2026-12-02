//! VEZHA-36 O5c: the RELAY's tunnel on its own (`agent_relay::tunnel`), over the in-memory bus, with the agent's node played by the test: what
//! it publishes on `tunnel-out` / `tunnel-mode`, what it sees on the to-agent subjects. No hub (the owner gate is a scripted trait object), so
//! each rule is the relay's. The clock is PAUSED where time matters: the silence watchdog (25 s, checked every 5 s), the backoff of the
//! attempts to take the subscription again (0 / 250 ms / 500 ms / 1 s / 2 s / 4 s) and the three minutes of the ingress-refused start (F-10 of
//! the O5a QA) are virtual seconds.
//!
//! These restate, as tests of the REAL adapter, the rules of the O5a QA's table that only the double's unit tests killed (plants B1 B2 B4 B8
//! B11 B12 B18 B19 B20 C1 C2 C3 C4 C5 C6 C9 C11 C16 D5 D6 D10 E7 E9 E10 F4 F8 ...: each test names what it pins), and the rules of the relay that
//! the contract cannot ask: the owner gate's verdicts, the size limit at the sender, the watchdog and the lost end, the cancel safety of `recv`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;
use vezha_application::testing::InMemoryBus;
use vezha_application::{
    AgentGateway, BusError, EventBus, FrameKind, GatewayErrorKind, InputMode, SessionId, Subject,
    SubjectPattern, Subscription, TUNNEL_FRAME_MAX_BYTES, Tunnel, TunnelEnd, TunnelFrame,
    TunnelKind,
};

use super::{OutVerdict, RESUB_MAX_ATTEMPTS, RelayAgentLink, SILENCE_THRESHOLD, TunnelOutGate};
use crate::nats_calls;

/// The owner gate of the tests: the verdict is a function of the LAST token of the subject (`closed`, `ended`, `refused`, anything else is a
/// payload), the way the hub's gate reads the kind word; and it counts what it was asked.
struct WordGate(AtomicUsize);

impl TunnelOutGate for WordGate {
    fn classify(&self, subject: &str, _session: &str, _server: Uuid, _len: usize) -> OutVerdict {
        self.0.fetch_add(1, Ordering::SeqCst);
        // `vezha.tunnel-out.<session>.<kind>.<owner>`: the kind is the second token from the end
        let mut tokens = subject.rsplit('.');
        let _owner = tokens.next();
        match tokens.next() {
            Some("closed") => OutVerdict::Closed,
            Some("ended") => OutVerdict::Ended,
            Some("refused") => OutVerdict::Refused,
            _ => OutVerdict::Payload,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ev {
    Sub(String),
    Pub(String, Vec<u8>),
}

/// The bus under test: the in-memory bus behind a decorator that logs every subscribe and publish IN ORDER, can refuse subscribes (a number of
/// them, or all) and counts the attempts.
struct RecBus {
    inner: Arc<InMemoryBus>,
    events: Mutex<Vec<Ev>>,
    refuse_subscribes: AtomicUsize,
    refuse_all_subscribes: std::sync::atomic::AtomicBool,
    subscribe_attempts: AtomicUsize,
}

impl RecBus {
    fn new() -> Arc<RecBus> {
        Arc::new(RecBus {
            inner: Arc::new(InMemoryBus::new()),
            events: Mutex::new(Vec::new()),
            refuse_subscribes: AtomicUsize::new(0),
            refuse_all_subscribes: std::sync::atomic::AtomicBool::new(false),
            subscribe_attempts: AtomicUsize::new(0),
        })
    }
    fn events(&self) -> Vec<Ev> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// The publishes whose subject ends with `.suffix` (the word of a to-agent message), as (word, payload).
    fn words(&self, suffix: &str) -> Vec<Vec<u8>> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Pub(s, p) if s.ends_with(&format!(".{suffix}")) => Some(p),
                _ => None,
            })
            .collect()
    }
    fn subs(&self, needle: &str) -> usize {
        self.events()
            .iter()
            .filter(|e| matches!(e, Ev::Sub(s) if s.contains(needle)))
            .count()
    }
}

#[async_trait]
impl EventBus for RecBus {
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Ev::Pub(subject.as_str().to_string(), payload.to_vec()));
        self.inner.publish(subject, payload).await
    }
    async fn request(
        &self,
        subject: &Subject,
        payload: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, BusError> {
        self.inner.request(subject, payload, timeout).await
    }
    async fn subscribe(&self, pattern: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError> {
        self.subscribe_attempts.fetch_add(1, Ordering::SeqCst);
        let refused = self.refuse_all_subscribes.load(Ordering::SeqCst)
            || self
                .refuse_subscribes
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
        if refused {
            return Err(BusError::SubscribeFailed("refused by the test".to_string()));
        }
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Ev::Sub(pattern.as_str().to_string()));
        self.inner.subscribe(pattern).await
    }
}

struct Rig {
    bus: Arc<RecBus>,
    link: RelayAgentLink,
    gate: Arc<WordGate>,
    server: Uuid,
}

fn make_rig() -> Rig {
    let bus = RecBus::new();
    let gate = Arc::new(WordGate(AtomicUsize::new(0)));
    let shared: crate::SharedBus = bus.clone();
    Rig {
        link: RelayAgentLink::new(shared, gate.clone()),
        bus,
        gate,
        server: Uuid::new_v4(),
    }
}

fn frame(kind: FrameKind, payload: &'static [u8]) -> TunnelFrame {
    TunnelFrame {
        kind,
        payload: Bytes::from_static(payload),
    }
}

impl Rig {
    async fn open(&self, session: &str, kind: TunnelKind, start: &'static [u8]) -> Tunnel {
        self.link
            .open_tunnel(
                self.server,
                SessionId(session.to_string()),
                kind,
                Bytes::from_static(start),
            )
            .await
            .map_err(|e| e.to_string())
            .expect("the relay opens a tunnel")
    }

    /// The agent's node: one message of `kind` for `session`, naming the server as its owner.
    async fn agent(&self, session: &str, kind: &str, payload: &'static [u8]) {
        nats_calls::publish_tunnel_out(&*self.bus.inner, session, kind, self.server, payload)
            .await
            .expect("publish on tunnel-out");
    }

    async fn mode(&self, session: &str, owner: Uuid, payload: &[u8]) {
        nats_calls::publish_tunnel_mode(&*self.bus.inner, session, owner, payload.to_vec())
            .await
            .expect("publish on tunnel-mode");
    }

    async fn counts(&self) -> (i64, i64, i64) {
        let c = self.link.live_session_counts(None).await;
        (c.terminals, c.vnc, c.docker_exec)
    }
}

// ---------------------------------------------------------------------------------------------------------------- the open

/// The subscriptions BEFORE the start (a frame the agent sends at once must find them), a terminal also listens for its mode, and nothing else is
/// subscribed or published; the start carries the kind's word and the payload asked.
#[tokio::test]
async fn the_open_subscribes_first_then_starts_and_only_a_terminal_listens_for_the_mode() {
    for (kind, start_word, payload, subs) in [
        (TunnelKind::Terminal, "start-terminal", &b""[..], 2),
        (TunnelKind::Vnc, "start-vnc", &b""[..], 1),
        (
            TunnelKind::DockerExec,
            "start-docker-exec",
            &b"c0ffee"[..],
            1,
        ),
    ] {
        let rig = make_rig();
        let session = "open-order";
        let _tunnel = rig
            .link
            .open_tunnel(
                rig.server,
                SessionId(session.to_string()),
                kind,
                Bytes::copy_from_slice(payload),
            )
            .await
            .map_err(|e| e.to_string())
            .expect("open");
        let events = rig.bus.events();
        assert_eq!(events.len(), subs + 1, "{kind:?}: {events:?}");
        assert_eq!(
            events[0],
            Ev::Sub(format!("vezha.tunnel-out.{session}.>")),
            "{kind:?}: the frames of the agent first"
        );
        if subs == 2 {
            assert_eq!(
                events[1],
                Ev::Sub(format!("vezha.tunnel-mode.{session}.>")),
                "the echo mode of the PTY, on its own subject family"
            );
        }
        assert_eq!(
            events[subs],
            Ev::Pub(
                format!(
                    "vezha.tunnel.{}.to-agent.{session}.{start_word}",
                    rig.server
                ),
                payload.to_vec()
            ),
            "{kind:?}: the start, after the subscriptions, with its kind's word and payload"
        );
    }
}

/// A subscribe or the start refused: the open fails with the relay's own kinds, the subscriptions made are given back and nothing is counted.
#[tokio::test]
async fn a_refused_subscribe_or_start_fails_the_open_and_leaves_nothing_behind() {
    let rig = make_rig();
    rig.bus.refuse_subscribes.store(1, Ordering::SeqCst);
    let err = rig
        .link
        .open_tunnel(
            rig.server,
            SessionId("refused-1".into()),
            TunnelKind::Terminal,
            Bytes::new(),
        )
        .await
        .err()
        .expect("the first subscribe is refused");
    assert_eq!(err.kind, GatewayErrorKind::RelaySubscribeFailed);
    // the mode subscribe refused: the frames' subscription made before it is given back
    rig.bus.refuse_subscribes.store(0, Ordering::SeqCst);
    let before = rig.bus.inner.subscriber_count();
    let shared: crate::SharedBus = Arc::new(SecondRefusedBus {
        bus: rig.bus.clone(),
        calls: AtomicUsize::new(0),
    });
    let link = RelayAgentLink::for_tests(shared);
    let err = link
        .open_tunnel(
            rig.server,
            SessionId("refused-2".into()),
            TunnelKind::Terminal,
            Bytes::new(),
        )
        .await
        .err()
        .expect("the second subscribe is refused");
    assert_eq!(err.kind, GatewayErrorKind::RelaySubscribeFailed);
    assert_eq!(rig.bus.inner.subscriber_count(), before, "given back");
    // the start refused: both subscriptions given back
    struct StartRefused(Arc<RecBus>);
    #[async_trait]
    impl EventBus for StartRefused {
        async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
            if subject.as_str().contains(".start-") {
                return Err(BusError::PublishFailed("refused by the test".into()));
            }
            self.0.publish(subject, payload).await
        }
        async fn request(&self, s: &Subject, p: Bytes, t: Duration) -> Result<Bytes, BusError> {
            self.0.request(s, p, t).await
        }
        async fn subscribe(&self, p: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError> {
            self.0.subscribe(p).await
        }
    }
    let link = RelayAgentLink::for_tests(Arc::new(StartRefused(rig.bus.clone())));
    let err = link
        .open_tunnel(
            rig.server,
            SessionId("refused-3".into()),
            TunnelKind::Terminal,
            Bytes::new(),
        )
        .await
        .err()
        .expect("the start is refused");
    assert_eq!(err.kind, GatewayErrorKind::RelayPublishFailed);
    assert_eq!(rig.bus.inner.subscriber_count(), before, "both given back");
    assert_eq!(link.live_session_counts(None).await, Default::default());
}

/// A bus that refuses the SECOND subscribe it is asked for.
struct SecondRefusedBus {
    bus: Arc<RecBus>,
    calls: AtomicUsize,
}

#[async_trait]
impl EventBus for SecondRefusedBus {
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
        self.bus.publish(subject, payload).await
    }
    async fn request(&self, s: &Subject, p: Bytes, t: Duration) -> Result<Bytes, BusError> {
        self.bus.request(s, p, t).await
    }
    async fn subscribe(&self, p: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 1 {
            return Err(BusError::SubscribeFailed("refused by the test".into()));
        }
        self.bus.subscribe(p).await
    }
}

// ---------------------------------------------------------------------------------------------------------------- frames and ends

/// The frames of the agent reach the browser in order, as the tunnel's own kind of frame whatever kind word the agent used, a message the owner
/// gate refuses is skipped (and is no traffic), and the gate is asked about every message.
#[tokio::test(start_paused = true)]
async fn the_frames_of_the_agent_come_in_order_as_the_tunnels_kind_and_a_refused_one_is_skipped() {
    for (kind, expected) in [
        (TunnelKind::Terminal, FrameKind::TerminalData),
        (TunnelKind::DockerExec, FrameKind::TerminalData),
        (TunnelKind::Vnc, FrameKind::Vnc),
    ] {
        let rig = make_rig();
        let mut tunnel = rig.open("frames", kind, b"").await;
        rig.agent("frames", "terminal-data", b"one").await;
        rig.agent("frames", "refused", b"skipped").await;
        rig.agent("frames", "vnc", b"two").await;
        assert_eq!(
            tunnel.rx.recv().await,
            Ok(TunnelFrame {
                kind: expected,
                payload: Bytes::from_static(b"one")
            }),
            "{kind:?}"
        );
        assert_eq!(
            tunnel.rx.recv().await,
            Ok(TunnelFrame {
                kind: expected,
                payload: Bytes::from_static(b"two")
            }),
            "{kind:?}: the refused one was skipped, the kind word of the subject is not read"
        );
        assert_eq!(
            rig.gate.0.load(Ordering::SeqCst),
            3,
            "the gate saw all three"
        );
    }
}

/// Plants B4 / B11 / B5 (the first reason wins and stays): the `closed` marker is the agent's STREAM ending, the `ended` marker the agent ending
/// the SESSION; what was queued before the marker is delivered first; every later call, and a second marker, answer the first reason; after it
/// a send fails (B19).
#[tokio::test(start_paused = true)]
async fn the_markers_end_the_tunnel_the_first_reason_stays_and_queued_frames_come_first() {
    for (marker, reason, other) in [
        ("closed", TunnelEnd::AgentStreamEnded, "ended"),
        ("ended", TunnelEnd::AgentEndedSession, "closed"),
    ] {
        let rig = make_rig();
        let mut tunnel = rig.open("markers", TunnelKind::Terminal, b"").await;
        rig.agent("markers", "terminal-data", b"before").await;
        rig.agent("markers", marker, b"").await;
        rig.agent("markers", other, b"").await;
        assert_eq!(
            tunnel.rx.recv().await,
            Ok(frame(FrameKind::TerminalData, b"before"))
        );
        assert_eq!(tunnel.rx.recv().await, Err(reason), "{marker}");
        assert_eq!(tunnel.rx.recv().await, Err(reason), "sticky: {marker}");
        let err = tunnel
            .tx
            .send(frame(FrameKind::TerminalData, b"late"))
            .await
            .expect_err("no send after the end");
        assert_eq!(err.kind, GatewayErrorKind::SendFailed);
        // an ended tunnel is not counted any more, though the browser's half is still held
        assert_eq!(rig.counts().await, (0, 0, 0), "{marker}");
    }
}

/// Plants B1 / B2 / B8 / B12 (the stop rule of the RELAY, decision Q6): ONE stop after EVERY end, the agent's markers and the lost way
/// included, none added by a second close or by the drop that follows a close; the stop is the word of the tunnel's kind, empty.
#[tokio::test(start_paused = true)]
async fn one_stop_follows_every_end_and_a_second_close_or_the_drop_after_it_adds_none() {
    for (kind, word) in [
        (TunnelKind::Terminal, "stop-terminal"),
        (TunnelKind::Vnc, "stop-vnc"),
        (TunnelKind::DockerExec, "stop-docker-exec"),
    ] {
        // this side closes
        let rig = make_rig();
        let tunnel = rig.open("stop-close", kind, b"").await;
        assert!(rig.bus.words(word).is_empty(), "no stop while it is open");
        tunnel.tx.close().await.expect("close");
        tunnel.tx.close().await.expect("a second close is no error");
        drop(tunnel);
        tokio::task::yield_now().await;
        assert_eq!(
            rig.bus.words(word),
            vec![Vec::<u8>::new()],
            "{kind:?}: one, empty"
        );

        // every end of the agent's side: the stop is still sent, once, when this side lets go
        for end in ["closed", "ended"] {
            let rig = make_rig();
            let mut tunnel = rig.open("stop-ends", kind, b"").await;
            rig.agent("stop-ends", end, b"").await;
            assert!(tunnel.rx.recv().await.is_err());
            assert!(
                rig.bus.words(word).is_empty(),
                "not before this side lets go"
            );
            tunnel.tx.close().await.expect("close");
            drop(tunnel);
            tokio::task::yield_now().await;
            assert_eq!(rig.bus.words(word).len(), 1, "{kind:?} after {end}");
        }

        // the way is lost: the same
        let rig = make_rig();
        let mut tunnel = rig.open("stop-lost", kind, b"").await;
        rig.bus.refuse_all_subscribes.store(true, Ordering::SeqCst);
        rig.bus.inner.set_down(Some("the test"));
        rig.bus.inner.set_down(None);
        assert_eq!(tunnel.rx.recv().await, Err(TunnelEnd::Lost));
        tunnel.tx.close().await.expect("close");
        assert_eq!(rig.bus.words(word).len(), 1, "{kind:?} after the lost way");
    }
}

/// Plant B18 (and `AgentStopOnDrop`): the sending half dropped without a close ends the session: ONE stop is published from the drop, the
/// session is not counted, and the receiving half reads `Closed`.
#[tokio::test(start_paused = true)]
async fn dropping_the_sending_half_ends_the_session_with_one_stop_and_uncounts_it() {
    let rig = make_rig();
    let Tunnel {
        tx, mut rx, watch, ..
    } = rig.open("dropped", TunnelKind::Vnc, b"").await;
    assert_eq!(rig.counts().await, (0, 1, 0));
    drop(tx);
    tokio::task::yield_now().await;
    assert_eq!(rig.counts().await, (0, 0, 0));
    assert_eq!(rig.bus.words("stop-vnc").len(), 1);
    assert_eq!(rx.recv().await, Err(TunnelEnd::Closed));
    drop(watch);
}

// ---------------------------------------------------------------------------------------------------------------- the size limit and the kinds

/// The limit of the port is the sender's (Q7, F-4 of the O5b QA): the largest frame is published, one byte more is refused as `Other` with the
/// text `Tunnel frame too large`, nothing is published for it and the tunnel stays open; every kind has its own subject word.
#[tokio::test(start_paused = true)]
async fn a_frame_over_the_limit_is_refused_at_the_sender_and_each_kind_has_its_word() {
    let rig = make_rig();
    let tunnel = rig.open("limit", TunnelKind::Terminal, b"").await;
    for (kind, word) in [
        (FrameKind::TerminalData, "terminal-data"),
        (FrameKind::TerminalResize, "terminal-resize"),
        (FrameKind::Vnc, "vnc"),
    ] {
        tunnel
            .tx
            .send(frame(kind, b"x"))
            .await
            .expect("a frame is published");
        assert_eq!(rig.bus.words(word), vec![b"x".to_vec()], "{word}");
    }
    tunnel
        .tx
        .send(TunnelFrame {
            kind: FrameKind::TerminalData,
            payload: Bytes::from(vec![1u8; TUNNEL_FRAME_MAX_BYTES]),
        })
        .await
        .expect("the largest frame is taken");
    let published = rig.bus.words("terminal-data").len();
    let err = tunnel
        .tx
        .send(TunnelFrame {
            kind: FrameKind::TerminalData,
            payload: Bytes::from(vec![1u8; TUNNEL_FRAME_MAX_BYTES + 1]),
        })
        .await
        .expect_err("one byte over the limit");
    assert_eq!(err.kind, GatewayErrorKind::Other);
    assert!(
        err.message.starts_with("Tunnel frame too large"),
        "{}",
        err.message
    );
    assert_eq!(
        rig.bus.words("terminal-data").len(),
        published,
        "nothing published"
    );
    tunnel
        .tx
        .send(frame(FrameKind::TerminalData, b"after"))
        .await
        .expect("the refusal is of the frame: the tunnel stays open");
}

// ---------------------------------------------------------------------------------------------------------------- the counts

/// Plants C6 / C7 / C9 / D5 / E9 and the F-1 of the O5b QA: the relay counts the sessions it opened, per server and per kind, from the open until
/// the tunnel ends on EITHER side (a close, the drop, an end read from the receiving half), never negative.
#[tokio::test(start_paused = true)]
async fn the_relay_counts_its_own_sessions_per_kind_and_server_until_they_end_on_either_side() {
    let rig = make_rig();
    let other = Uuid::new_v4();
    let mut a = rig.open("count-a", TunnelKind::Terminal, b"").await;
    let b = rig.open("count-b", TunnelKind::Vnc, b"").await;
    let c = rig.open("count-c", TunnelKind::DockerExec, b"").await;
    let d = rig
        .link
        .open_tunnel(
            other,
            SessionId("count-d".into()),
            TunnelKind::Terminal,
            Bytes::new(),
        )
        .await
        .map_err(|e| e.to_string())
        .expect("open");
    assert_eq!(rig.counts().await, (2, 1, 1));
    let of = |c: vezha_application::LiveSessionCounts| (c.terminals, c.vnc, c.docker_exec);
    assert_eq!(
        of(rig.link.live_session_counts(Some(rig.server)).await),
        (1, 1, 1)
    );
    assert_eq!(
        of(rig.link.live_session_counts(Some(other)).await),
        (1, 0, 0)
    );
    assert_eq!(
        of(rig.link.live_session_counts(Some(Uuid::new_v4())).await),
        (0, 0, 0)
    );
    // an end read from the receiving half uncounts it (the agent's side ended it)
    rig.agent("count-a", "closed", b"").await;
    assert_eq!(a.rx.recv().await, Err(TunnelEnd::AgentStreamEnded));
    assert_eq!(rig.counts().await, (1, 1, 1));
    b.tx.close().await.expect("close");
    assert_eq!(rig.counts().await, (1, 0, 1));
    drop(c);
    assert_eq!(rig.counts().await, (1, 0, 0));
    drop(d);
    assert_eq!(rig.counts().await, (0, 0, 0));
}

/// A tunnel to a server nobody holds (the ingress node never acts on the start): it opens, it is counted, it stays silent and accepts the
/// browser's frames: a relay cannot know (G2 of the O5a record).
#[tokio::test(start_paused = true)]
async fn a_tunnel_to_an_agent_nobody_holds_opens_counts_and_stays_silent() {
    let rig = make_rig();
    let mut tunnel = rig.open("void", TunnelKind::Terminal, b"").await;
    assert_eq!(rig.counts().await, (1, 0, 0));
    tunnel
        .tx
        .send(frame(FrameKind::TerminalData, b"into the void"))
        .await
        .expect("published");
    assert!(
        tokio::time::timeout(Duration::from_secs(20), tunnel.rx.recv())
            .await
            .is_err(),
        "nothing comes back, and nothing ends it within 20 s"
    );
}

// ---------------------------------------------------------------------------------------------------------------- the echo mode

/// Plants C3 / C4 / C5 / D6 / D10 / E7 (VEZHA-205): the mode is the agent's report ONLY: a message for this session from this server's agent sets
/// it, one for another session or from another server or with a body that is not one byte of 0 to 2 does not, the browser's frames do not
/// change it, it is per session, and it is read on demand (without anybody polling `recv`). A subscription that ends makes it unknown.
#[tokio::test(start_paused = true)]
async fn the_echo_mode_is_the_agents_report_only_per_session_and_read_on_demand() {
    let rig = make_rig();
    let typing = rig.open("mode-a", TunnelKind::Terminal, b"").await;
    let other = rig.open("mode-b", TunnelKind::Terminal, b"").await;
    assert_eq!(typing.watch.input_mode(), InputMode::Unknown);
    rig.mode("mode-a", rig.server, &[1]).await;
    assert_eq!(
        typing.watch.input_mode(),
        InputMode::Echo,
        "read with no recv in progress"
    );
    rig.mode("mode-a", rig.server, &[2]).await;
    assert_eq!(typing.watch.input_mode(), InputMode::NoEcho);
    // refused: another server's agent, a body of another shape, an unknown value
    rig.mode("mode-a", Uuid::new_v4(), &[1]).await;
    rig.mode("mode-a", rig.server, &[1, 1]).await;
    rig.mode("mode-a", rig.server, &[]).await;
    rig.mode("mode-a", rig.server, &[3]).await;
    assert_eq!(
        typing.watch.input_mode(),
        InputMode::NoEcho,
        "none of them changed it"
    );
    // what the browser sends does not change it, and it is per session
    typing
        .tx
        .send(frame(FrameKind::TerminalData, b"hunter2\r"))
        .await
        .expect("send");
    assert_eq!(typing.watch.input_mode(), InputMode::NoEcho);
    assert_eq!(other.watch.input_mode(), InputMode::Unknown);
    // a frame of `tunnel-out` named like a mode is a frame, never a mode (the payload loop relays everything there)
    rig.agent("mode-b", "terminal-mode", &[1]).await;
    assert_eq!(other.watch.input_mode(), InputMode::Unknown);
    // a tunnel that is not a terminal has no mode subscription: a message for it changes nothing
    let vnc = rig.open("mode-v", TunnelKind::Vnc, b"").await;
    rig.mode("mode-v", rig.server, &[1]).await;
    assert_eq!(vnc.watch.input_mode(), InputMode::Unknown);
    // the mode subscription ends: what the agent said last can no longer be trusted
    rig.bus.inner.set_down(Some("the test"));
    rig.bus.inner.set_down(None);
    assert_eq!(typing.watch.input_mode(), InputMode::Unknown);
}

/// Plant C5 (the echo mode of a session the agent never saw), the relay's form: nothing can report for a tunnel that is over: after the close the
/// mode no longer follows the reports.
#[tokio::test(start_paused = true)]
async fn the_echo_mode_of_a_closed_tunnel_no_longer_follows_the_reports() {
    let rig = make_rig();
    let tunnel = rig.open("mode-closed", TunnelKind::Terminal, b"").await;
    rig.mode("mode-closed", rig.server, &[1]).await;
    assert_eq!(tunnel.watch.input_mode(), InputMode::Echo);
    let mut rx_side = tunnel.rx;
    tunnel.tx.close().await.expect("close");
    assert_eq!(rx_side.recv().await, Err(TunnelEnd::Closed));
    rig.mode("mode-closed", rig.server, &[2]).await;
    assert_eq!(
        tunnel.watch.input_mode(),
        InputMode::Echo,
        "unchanged after the close"
    );
}

/// Plants C1 / C2 / C16 / E10: a relayed tunnel is never cut for a stall, so the wake stays pending, whatever else happens to it.
#[tokio::test(start_paused = true)]
async fn the_stall_wake_of_a_relayed_tunnel_never_resolves() {
    let rig = make_rig();
    let tunnel = rig.open("stall", TunnelKind::Terminal, b"").await;
    // the consumer of the browser's loop reads all the time (a subscription nobody reads is taken again by the watchdog, and what it held is gone),
    // and the agent heartbeats (a silent minute would have the watchdog take the subscription again at an instant of the test's own timer)
    let mut rx = tunnel.rx;
    let reader = tokio::spawn(async move {
        loop {
            if let Err(end) = rx.recv().await {
                return end;
            }
        }
    });
    let heartbeats = async {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            rig.agent("stall", "terminal-data", b"beat").await;
        }
    };
    let mut wake = Box::pin(tunnel.watch.stalled());
    assert!(
        tokio::time::timeout(Duration::from_secs(60), async {
            tokio::select! {
                () = &mut wake => {}
                () = heartbeats => {}
            }
        })
        .await
        .is_err(),
        "the wake of a relayed tunnel stays pending for a minute of traffic"
    );
    drop(wake);
    rig.agent("stall", "ended", b"").await;
    assert_eq!(
        reader.await.expect("the reader"),
        TunnelEnd::AgentEndedSession
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(60), tunnel.watch.stalled())
            .await
            .is_err()
    );
}

// ---------------------------------------------------------------------------------------------------------------- the watchdog and the lost end

/// The silence watchdog (VEZHA-36 O5c: on the tokio clock, so the paused clock drives it): 25 s without a frame, checked every 5 s, takes the
/// subscription again ONCE (the mode subscription is not renewed), the frames go on, and a message the owner gate refuses is no traffic.
#[tokio::test(start_paused = true)]
async fn after_25_seconds_of_silence_the_subscription_is_taken_again_and_a_refused_message_is_no_traffic()
 {
    let rig = make_rig();
    let mut tunnel = rig.open("silence", TunnelKind::Terminal, b"").await;
    assert_eq!(rig.bus.subs("tunnel-out"), 1);
    let recv = tokio::spawn(async move {
        let first = tunnel.rx.recv().await;
        (first, tunnel)
    });
    // 24 s: nothing yet (a refused message at 20 s does not count as traffic)
    tokio::time::sleep(Duration::from_secs(20)).await;
    rig.agent("silence", "refused", b"not traffic").await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(rig.bus.subs("tunnel-out"), 1, "24 s are not 25");
    // past 25 s and a check tick: taken again, once
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(
        rig.bus.subs("tunnel-out"),
        2,
        "taken again after the silence"
    );
    assert_eq!(
        rig.bus.subs("tunnel-mode"),
        1,
        "the mode subscription is not renewed"
    );
    rig.agent("silence", "terminal-data", b"after").await;
    let (first, _tunnel) = recv.await.expect("the task");
    assert_eq!(first, Ok(frame(FrameKind::TerminalData, b"after")));
    assert!(SILENCE_THRESHOLD == Duration::from_secs(25));
}

/// The threshold is 25 s of silence SINCE THE LAST FRAME (not a tick count): a frame at 3 s leaves the 25 s tick (22 s of silence) alone and the 30 s
/// tick (27 s) takes the subscription again. The ticks are every 5 s, so a threshold between 20 and 25 s is told apart only by a frame between ticks.
#[tokio::test(start_paused = true)]
async fn the_silence_is_counted_from_the_last_frame_and_checked_at_the_ticks() {
    let rig = make_rig();
    let tunnel = rig.open("since-last", TunnelKind::Vnc, b"").await;
    let mut rx = tunnel.rx;
    let reader = tokio::spawn(async move { while rx.recv().await.is_ok() {} });
    tokio::time::sleep(Duration::from_secs(3)).await;
    rig.agent("since-last", "vnc", b"a frame").await;
    tokio::time::sleep(Duration::from_secs(24)).await; // t = 27 s: the 25 s tick has passed with 22 s of silence
    assert_eq!(
        rig.bus.subs("tunnel-out"),
        1,
        "22 s of silence at the 25 s tick are not enough"
    );
    tokio::time::sleep(Duration::from_secs(5)).await; // t = 32 s: the 30 s tick found 27 s
    assert_eq!(
        rig.bus.subs("tunnel-out"),
        2,
        "27 s of silence at the 30 s tick take the subscription again"
    );
    reader.abort();
}

/// A re-subscribe that the silence watchdog makes and the bus refuses ends the tunnel `Lost` AT ONCE (the loop of before ended there); the
/// ended-subscription path, by contrast, tries again (the six attempts of the test above).
#[tokio::test(start_paused = true)]
async fn a_resubscribe_after_silence_that_the_bus_refuses_ends_the_tunnel_lost_at_once() {
    let rig = make_rig();
    let tunnel = rig.open("silence-refused", TunnelKind::Vnc, b"").await;
    let mut rx = tunnel.rx;
    let reader = tokio::spawn(async move { rx.recv().await });
    tokio::time::sleep(Duration::from_secs(10)).await;
    rig.bus.refuse_all_subscribes.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(22)).await; // t = 32 s: the 30 s tick took the subscription again and was refused
    assert!(
        reader.is_finished(),
        "the refused re-subscribe of the watchdog ends the tunnel at once"
    );
    assert_eq!(reader.await.expect("the reader"), Err(TunnelEnd::Lost));
}

/// F-10 of the O5a QA, the ingress node refused the start (or nobody holds the agent): the six silences with their re-subscribes end the tunnel
/// `Lost` after about three minutes (virtual), never before 150 s; the stop is still published.
#[tokio::test(start_paused = true)]
async fn a_start_nobody_acted_on_ends_lost_after_about_three_minutes_and_still_stops() {
    let rig = make_rig();
    let mut tunnel = rig.open("refused-start", TunnelKind::Terminal, b"").await;
    let began = tokio::time::Instant::now();
    assert_eq!(tunnel.rx.recv().await, Err(TunnelEnd::Lost));
    let took = began.elapsed();
    assert!(
        took >= Duration::from_secs(150) && took <= Duration::from_secs(240),
        "ended after {took:?}"
    );
    assert_eq!(rig.bus.subs("tunnel-out"), 1 + RESUB_MAX_ATTEMPTS as usize);
    assert_eq!(tunnel.rx.recv().await, Err(TunnelEnd::Lost), "sticky");
    assert_eq!(rig.counts().await, (0, 0, 0));
    tunnel.tx.close().await.expect("close");
    assert_eq!(rig.bus.words("stop-terminal").len(), 1);
}

/// F-8 of the O5a QA, the lost end: the subscription ends and every new one is refused: SIX attempts with the backoff 0 / 250 ms / 500 ms / 1 s
/// / 2 s / 4 s (7.75 s), what was queued before is delivered first, then `Lost`, and the browser is told nothing more than the close.
#[tokio::test(start_paused = true)]
async fn a_subscription_that_ends_for_good_is_tried_six_times_with_the_backoff_then_the_tunnel_is_lost()
 {
    let rig = make_rig();
    let mut tunnel = rig.open("lost", TunnelKind::Vnc, b"").await;
    rig.agent("lost", "vnc", b"queued").await;
    rig.bus.refuse_all_subscribes.store(true, Ordering::SeqCst);
    rig.bus.inner.set_down(Some("the test"));
    rig.bus.inner.set_down(None);
    let attempts_before = rig.bus.subscribe_attempts.load(Ordering::SeqCst);
    // what was queued before the subscription ended is delivered first
    assert_eq!(tunnel.rx.recv().await, Ok(frame(FrameKind::Vnc, b"queued")));
    let began = tokio::time::Instant::now();
    let end = tunnel.rx.recv().await;
    assert_eq!(end, Err(TunnelEnd::Lost));
    let took = began.elapsed();
    assert!(
        took >= Duration::from_millis(7_750) && took < Duration::from_millis(8_500),
        "the six backoffs are 7.75 s, got {took:?}"
    );
    assert_eq!(
        rig.bus.subscribe_attempts.load(Ordering::SeqCst) - attempts_before,
        RESUB_MAX_ATTEMPTS as usize,
        "exactly six attempts, not more"
    );
}

/// The backoff of the attempts (the function the loop of before had): 0, 250 ms, doubling, capped at 5 s.
#[test]
fn the_backoff_starts_at_once_doubles_from_250_ms_and_stops_at_5_seconds() {
    let ms: Vec<u128> = (0..9)
        .map(|n| super::resub_backoff(n).as_millis())
        .collect();
    assert_eq!(ms, vec![0, 250, 500, 1000, 2000, 4000, 5000, 5000, 5000]);
}

/// `recv` is cancel-safe (the consumer `select!`s on it): a call dropped in the middle of a backoff, again and again, still ends the tunnel
/// after the SAME six attempts and the same 7.75 s; the browser's socket is served meanwhile (the consumer's other arms run).
#[tokio::test(start_paused = true)]
async fn a_recv_dropped_in_the_middle_of_a_backoff_resumes_it_and_loses_no_attempt() {
    let rig = make_rig();
    let mut tunnel = rig.open("cancel", TunnelKind::Vnc, b"").await;
    rig.bus.refuse_all_subscribes.store(true, Ordering::SeqCst);
    rig.bus.inner.set_down(Some("the test"));
    rig.bus.inner.set_down(None);
    let attempts_before = rig.bus.subscribe_attempts.load(Ordering::SeqCst);
    let began = tokio::time::Instant::now();
    let mut cancelled = 0;
    let end = loop {
        match tokio::time::timeout(Duration::from_millis(100), tunnel.rx.recv()).await {
            Ok(end) => break end,
            Err(_) => cancelled += 1,
        }
    };
    assert_eq!(end, Err(TunnelEnd::Lost));
    assert!(cancelled >= 50, "the call was dropped {cancelled} times");
    let took = began.elapsed();
    assert!(
        took >= Duration::from_millis(7_750) && took < Duration::from_millis(8_500),
        "{took:?}"
    );
    assert_eq!(
        rig.bus.subscribe_attempts.load(Ordering::SeqCst) - attempts_before,
        RESUB_MAX_ATTEMPTS as usize
    );
}

/// The subscription that ends is taken again at once when the bus is back; the attempts count starts again with the next frame, so a flaky
/// bus that comes back each time never loses the tunnel.
#[tokio::test(start_paused = true)]
async fn a_frame_received_starts_the_count_of_attempts_again() {
    let rig = make_rig();
    let mut tunnel = rig.open("flap", TunnelKind::Vnc, b"").await;
    for round in 0..10 {
        rig.bus.inner.set_down(Some("the test"));
        rig.bus.inner.set_down(None);
        // wait until the relay has taken the subscription again (it is waiting in `recv`)
        // (bounded: a relay that gave up never takes the subscription again, and the test must fail then, not wait for it)
        let publish = async {
            tokio::time::timeout(Duration::from_secs(60), async {
                loop {
                    if rig.bus.subs("tunnel-out") > round + 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the relay took the subscription again");
            rig.agent("flap", "vnc", b"alive").await;
        };
        let (got, ()) = tokio::join!(tunnel.rx.recv(), publish);
        assert_eq!(got, Ok(frame(FrameKind::Vnc, b"alive")), "round {round}");
    }
}
