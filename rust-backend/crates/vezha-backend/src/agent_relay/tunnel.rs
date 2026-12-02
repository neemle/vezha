//! VEZHA-36 O5c: the TUNNELS of the relay, `RelayAgentLink::open_tunnel`: a browser session (terminal, VNC, docker exec) whose socket is on THIS
//! node while the agent's stream is on ANOTHER, carried over the event bus. They lived in `http/ws.rs` and `http/ws_terminal.rs`
//! (`run_tunnel_via_nats`, `relay_nats_loop`, `run_terminal_nats_with_audit`, `AgentStopOnDrop::nats`, `track_remote_session`); the loop that
//! relays to the browser's socket is the handler's (one loop over a [`Tunnel`]), what is here is the bus's half. The subjects are the registry's
//! (`nats_calls` spells none).
//!
//! * the open: the subscription to the session's `tunnel-out` subjects, for a terminal also to its `tunnel-mode` subject (the echo mode of the
//!   PTY, VEZHA-205: it never comes on `tunnel-out`, whose payload every frame goes to the browser), BEFORE the start message is published;
//! * `recv`: every `tunnel-out` message goes through the owner gate ([`TunnelOutGate`], VEZHA-174: the hub's decision and counters), a frame
//!   of another server is skipped, the `closed` marker (the agent's stream ended, VEZHA-240) and the `ended` marker (the agent ended the
//!   session, VEZHA-147) are the two ends of the agent's side; 25 s without a frame (the bus drops non-persistent messages across a
//!   reconnect, and the agent heartbeats every 15 s) take the subscription again, and so does a subscription that ends, with the backoff
//!   0 / 250 ms / 500 ms / 1 s / 2 s / 4 s, at most six times, then the tunnel is [`TunnelEnd::Lost`] (the loop of before simply stopped);
//! * `send`: a frame over the limit is refused HERE, at the sender (VEZHA-36 O5b, decision Q7: before it the relay published it and the
//!   ingress node dropped it silently), the rest is one publish on the session's to-agent subject by the frame kind;
//! * `close`: ONE stop after EVERY end, the markers and `Lost` included (decision Q6: the behaviour of today is kept; the agent ignores a stop for
//!   a session it does not run); a tunnel dropped without a close sends it from the drop (`AgentStopOnDrop::nats`);
//! * the count: the relay counts its OWN sessions ([`RelaySessions`]), from the start to the end of the session on either side, so the hub no
//!   longer does (`track_remote_session` is gone) and the sum of the routing gateway counts each session once.
//!
//! `recv` is CANCEL-SAFE (the consumer `select!`s on it): every wait of a resubscribe is kept in the struct, so a call dropped in the middle of a
//! backoff goes on from the same point. During a backoff the browser's socket is served (before O5c the loop of the handler slept inside its
//! arm and did not read the browser for up to 4 s).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::time::{Instant, Interval};
use uuid::Uuid;
use vezha_application::{
    BusMessage, FrameKind, GatewayError, GatewayErrorKind, InputMode, LiveSessionCounts, Route,
    SessionId, TUNNEL_FRAME_MAX_BYTES, Tunnel, TunnelEnd, TunnelFrame, TunnelKind, TunnelRx,
    TunnelTx, TunnelWatch,
};

use super::client::bus_error;
use crate::nats_calls::{self, BusSubscription, SharedBus};

/// What the browser node does with one message of `vezha.tunnel-out.<session>.>` (the hub's `TunnelOutVerdict`, by another name so that this
/// module names no backend type).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutVerdict {
    /// Not the session's agent's (a foreign owner, a malformed subject, no owner where one is required): skipped, not counted as traffic.
    Refused,
    /// The marker of the agent's stream ending.
    Closed,
    /// The marker of the agent ending the session.
    Ended,
    /// A frame for the browser.
    Payload,
}

/// The owner gate of the browser node (VEZHA-174): decides, and counts and logs what it refuses. The hub implements it (`grpc_modes`): the
/// counters, the switch `VEZHA_TUNNEL_OUT_REQUIRE_OWNER` and the bounded warnings stay where `/metrics` reads them (decision Q3: shared, not
/// moved).
pub(crate) trait TunnelOutGate: Send + Sync {
    /// `subject` is a message of `tunnel-out.<session>.>` of a session opened for `expected_server`.
    fn classify(
        &self,
        subject: &str,
        session: &str,
        expected_server: Uuid,
        payload_len: usize,
    ) -> OutVerdict;
}

/// TEST ONLY: a gate that takes every message for a payload frame (the tests that look at the relay's own behaviour, not at the hub's gate).
#[cfg(test)]
pub(crate) struct AdmitEverything;

#[cfg(test)]
impl TunnelOutGate for AdmitEverything {
    fn classify(&self, _: &str, _: &str, _: Uuid, _: usize) -> OutVerdict {
        OutVerdict::Payload
    }
}

/// 25 s without a frame on `tunnel-out`: the subscription missed traffic (terminal agents heartbeat every 15 s, VNC fires ~10 frames a second).
pub(crate) const SILENCE_THRESHOLD: Duration = Duration::from_secs(25);

/// How often the silence is checked.
pub(crate) const SILENCE_CHECK_EVERY: Duration = Duration::from_secs(5);

/// How many times in a row a subscription is taken again before the tunnel is lost (a frame received starts the count again).
pub(crate) const RESUB_MAX_ATTEMPTS: u32 = 6;

/// Exponential backoff for the attempts to take the subscription again: 0 s (the first attempt is immediate), then 250 ms doubling to a 5 s cap.
/// Through six attempts about 7.75 s: long enough to bridge a typical reconnect without spinning the CPU when the connection is genuinely down.
pub(crate) fn resub_backoff(attempt: u32) -> Duration {
    if attempt == 0 {
        return Duration::ZERO;
    }
    let ms = 250u64.saturating_mul(1u64 << (attempt - 1).min(5));
    Duration::from_millis(ms.min(5_000))
}

/// The words of the start and the stop message of each kind of session (the suffixes of the to-agent subject).
fn words_of(kind: TunnelKind) -> Option<(&'static str, &'static str)> {
    match kind {
        TunnelKind::Terminal => Some(("start-terminal", "stop-terminal")),
        TunnelKind::Vnc => Some(("start-vnc", "stop-vnc")),
        TunnelKind::DockerExec => Some(("start-docker-exec", "stop-docker-exec")),
        TunnelKind::Other => None,
    }
}

/// Why a message of `vezha.tunnel-mode.*` was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModeRefusal {
    /// Not `vezha.tunnel-mode.<this session>.<a server id>`.
    Subject,
    /// The owner is another server than the one the session was opened for (or names none).
    WrongOwner,
    /// The body is not one byte of 0, 1 or 2.
    Payload,
}

/// The mode a `vezha.tunnel-mode.*` message carries, if it is the session's own agent's: the subject must be exactly
/// `<prefix><session>.<server id>` of the server the session was opened for (an owner is REQUIRED, unlike the legacy payload frames of
/// `tunnel-out`: the mode decides what is stored) and the body one byte of 0, 1 or 2.
pub(crate) fn admit_mode_message(
    subject: &str,
    session_id: &str,
    expected_server: Uuid,
    payload: &[u8],
) -> Result<InputMode, ModeRefusal> {
    // the shape is the registry's (`vezha.tunnel-mode.<session>.<server>`, the server in its one canonical spelling: no braces, no urn, no
    // simple form), the session is the one this browser node opened
    let (session, owner) = vezha_application::Subject::new(subject)
        .ok()
        .and_then(|subject| vezha_application::Subjects::parse_tunnel_mode(&subject))
        .ok_or(ModeRefusal::Subject)?;
    if session != session_id {
        return Err(ModeRefusal::Subject);
    }
    if owner != expected_server {
        return Err(ModeRefusal::WrongOwner);
    }
    match payload {
        [value @ 0..=2] => Ok(InputMode::from_byte(*value)),
        _ => Err(ModeRefusal::Payload),
    }
}

/// The sessions this relay opened and that are not over, per server and kind: what the dashboard shows of the sessions whose browser socket is
/// on this node and whose agent is on another (VEZHA-149, formerly the hub's `remote_sessions`).
#[derive(Default)]
pub(crate) struct RelaySessions {
    open: Mutex<HashMap<u64, (Uuid, TunnelKind)>>,
    next: AtomicU64,
}

impl RelaySessions {
    fn track(self: &Arc<Self>, server: Uuid, kind: TunnelKind) -> Counted {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, (server, kind));
        Counted {
            sessions: self.clone(),
            id,
        }
    }

    /// The open sessions of one server, or of every server for `None`, by kind.
    pub(crate) fn counts(&self, only: Option<Uuid>) -> LiveSessionCounts {
        let mut counts = LiveSessionCounts::default();
        for (server, kind) in self
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            if only.is_some_and(|only| only != *server) {
                continue;
            }
            match kind {
                TunnelKind::Terminal => counts.terminals += 1,
                TunnelKind::Vnc => counts.vnc += 1,
                TunnelKind::DockerExec => counts.docker_exec += 1,
                TunnelKind::Other => {}
            }
        }
        counts
    }
}

/// RAII record of one open session: it is counted until this is dropped.
struct Counted {
    sessions: Arc<RelaySessions>,
    id: u64,
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.sessions
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

/// What the three halves of one tunnel share.
struct Shared {
    bus: SharedBus,
    server: Uuid,
    session: String,
    stop_word: &'static str,
    /// This side ended the tunnel (a close, or the drop of the sending half).
    closed: AtomicBool,
    /// An end was read from the receiving half (the agent's side ended it, or the way to it was lost).
    ended: AtomicBool,
    /// The stop of a session whose future is cancelled: armed from the open until a close has published the stop.
    armed: AtomicBool,
    /// The echo mode the agent last reported (0 unknown, 1 echo, 2 no echo), written from the mode subscription only.
    mode: Arc<AtomicU8>,
    /// The echo-mode subscription (a terminal only): READ on demand, whenever the mode is asked for ([`TunnelWatch::input_mode`], so the
    /// audit sees the agent's last report without the receiving half having to be polled) and each time the receiving half wakes. A std
    /// mutex held for one synchronous poll, never across an await.
    mode_sub: Mutex<Option<BusSubscription>>,
    counted: Mutex<Option<Counted>>,
}

impl Shared {
    /// Takes every mode message that is waiting: verified like every bus message and admitted only when it names the server this session was
    /// opened for (a browser has no way to publish here); a subscription that ended means what the agent said last can no longer be trusted
    /// to be current, the mode is unknown from here on.
    fn drain_mode(&self) {
        let mut guard = self.mode_sub.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(sub) = guard.as_mut() else { return };
        loop {
            match futures_util::FutureExt::now_or_never(sub.next()) {
                Some(Some(msg)) => {
                    // (the ingress node re-publishes the CURRENT mode every few seconds, VEZHA-205 F4: a repeat stores the same value)
                    match admit_mode_message(
                        msg.subject.as_str(),
                        &self.session,
                        self.server,
                        &msg.payload,
                    ) {
                        Ok(mode) => self.mode.store(mode.as_byte(), Ordering::SeqCst),
                        Err(why) => tracing::debug!(
                            session = %self.session, ?why,
                            "tunnel-mode message refused",
                        ),
                    }
                }
                Some(None) => {
                    *guard = None;
                    self.mode.store(0, Ordering::SeqCst);
                    return;
                }
                None => return,
            }
        }
    }

    /// The session is over: it is not counted any more.
    fn uncount(&self) {
        drop(
            self.counted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }

    async fn publish_stop(&self) -> Result<(), GatewayError> {
        nats_calls::publish_to_agent(
            &*self.bus,
            self.server,
            &self.session,
            self.stop_word,
            Bytes::new(),
        )
        .await
        .map_err(|e| bus_error(&e))
    }
}

struct RelayTx {
    shared: Arc<Shared>,
}

#[async_trait]
impl TunnelTx for RelayTx {
    async fn send(&self, frame: TunnelFrame) -> Result<(), GatewayError> {
        let shared = &self.shared;
        if shared.closed.load(Ordering::SeqCst) || shared.ended.load(Ordering::SeqCst) {
            return Err(GatewayError {
                kind: GatewayErrorKind::SendFailed,
                route: Route::Relay,
                message: "Send to agent failed".to_string(),
            });
        }
        // the limit of the port, at the SENDER (the local link refuses the same frame): the ingress node would drop it without a word
        if frame.payload.len() > TUNNEL_FRAME_MAX_BYTES {
            return Err(GatewayError {
                kind: GatewayErrorKind::Other,
                route: Route::Relay,
                message: format!(
                    "Tunnel frame too large: {} bytes, at most {TUNNEL_FRAME_MAX_BYTES}",
                    frame.payload.len()
                ),
            });
        }
        nats_calls::publish_to_agent(
            &*shared.bus,
            shared.server,
            &shared.session,
            frame.kind.as_str(),
            frame.payload,
        )
        .await
        .map_err(|e| bus_error(&e))
    }

    async fn close(&self) -> Result<(), GatewayError> {
        let shared = &self.shared;
        if shared.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        // ONE stop after every end, whoever caused it (decision Q6)
        let stop = shared.publish_stop().await;
        shared.armed.store(false, Ordering::SeqCst);
        shared.uncount();
        stop
    }
}

impl Drop for RelayTx {
    fn drop(&mut self) {
        let shared = &self.shared;
        shared.closed.store(true, Ordering::SeqCst);
        shared.uncount();
        // a session whose future was cancelled (the watchdog ended it): the agent keeps the shell, the desktop capture or the exec process of a
        // revoked user unless it is told (`AgentStopOnDrop::nats`)
        if shared.armed.swap(false, Ordering::SeqCst)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let shared = shared.clone();
            runtime.spawn(async move {
                let _ = shared.publish_stop().await;
            });
        }
    }
}

/// A relayed tunnel never cuts its consumer, and its echo mode is the agent's last report read from the mode subscription on demand.
struct RelayWatch {
    shared: Arc<Shared>,
}

#[async_trait]
impl TunnelWatch for RelayWatch {
    async fn stalled(&self) {
        std::future::pending::<()>().await;
    }

    fn input_mode(&self) -> InputMode {
        self.shared.drain_mode();
        InputMode::from_byte(self.shared.mode.load(Ordering::SeqCst))
    }
}

/// A subscribe to the session's `tunnel-out` subjects that has been started and has not answered yet.
type SubscribeInFlight = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<BusSubscription, vezha_application::BusError>>
            + Send,
    >,
>;

struct RelayRx {
    shared: Arc<Shared>,
    gate: Arc<dyn TunnelOutGate>,
    /// What the agent's frames are for the browser (the subject's own kind word is not read: every payload frame goes out as before).
    kind: FrameKind,
    sub: Option<BusSubscription>,
    last_rx_at: Instant,
    refresh: Interval,
    attempts: u32,
    /// A subscription to take again: when, and whether the silence asked for it (a failure then ends the tunnel at once; after the
    /// subscription ended, the next attempt goes on).
    resubscribe: Option<(Instant, bool)>,
    /// The subscribe of that attempt while it is in flight (kept so that a dropped `recv` does not lose it).
    pending: Option<SubscribeInFlight>,
    end: Option<TunnelEnd>,
}

impl RelayRx {
    /// The tunnel is over for `end`: the first reason stays, nothing is counted or subscribed any more.
    fn finish(&mut self, end: TunnelEnd) -> TunnelEnd {
        let end = *self.end.get_or_insert(end);
        self.shared.ended.store(true, Ordering::SeqCst);
        self.shared.uncount();
        self.sub = None;
        *self
            .shared
            .mode_sub
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.resubscribe = None;
        self.pending = None;
        end
    }

    async fn next_of(sub: &mut Option<BusSubscription>) -> Option<BusMessage> {
        match sub {
            Some(sub) => sub.next().await,
            None => std::future::pending().await,
        }
    }
}

#[async_trait]
impl TunnelRx for RelayRx {
    async fn recv(&mut self) -> Result<TunnelFrame, TunnelEnd> {
        loop {
            if let Some(end) = self.end {
                return Err(end);
            }
            if self.shared.closed.load(Ordering::SeqCst) {
                return Err(self.finish(TunnelEnd::Closed));
            }
            // a subscription is being taken again: wait out the backoff, then subscribe (the wait is kept, so a dropped call resumes it)
            if let Some((at, from_silence)) = self.resubscribe {
                tokio::time::sleep_until(at).await;
                // the subscribe is started ONCE and kept in the struct (VEZHA-36 O5c QA, F-3): a call dropped while it is in flight (the consumer's
                // `select!` took another arm) goes on from the same point; before, the attempt was spent by the drop (the pending wait was cleared
                // before the await) and, after a silence, the tunnel had no subscription at all until the next check, five seconds later
                let pending = self.pending.get_or_insert_with(|| {
                    let bus = self.shared.bus.clone();
                    let session = self.shared.session.clone();
                    Box::pin(async move { nats_calls::subscribe_tunnel_out(&*bus, &session).await })
                });
                let result = pending.await;
                self.pending = None;
                self.resubscribe = None;
                match result {
                    Ok(sub) => {
                        self.sub = Some(sub);
                        self.last_rx_at = Instant::now();
                        if from_silence {
                            tracing::warn!(
                                session_id = %self.shared.session,
                                "tunnel NATS sub re-subscribed after {}s silence",
                                SILENCE_THRESHOLD.as_secs()
                            );
                        }
                    }
                    Err(error) if from_silence => {
                        tracing::warn!(
                            session_id = %self.shared.session, %error,
                            "tunnel NATS re-subscribe failed"
                        );
                        return Err(self.finish(TunnelEnd::Lost));
                    }
                    // the subscription that ended stays: it answers `None` again and the next attempt follows (or the last one ends the tunnel)
                    Err(_) => {}
                }
                continue;
            }
            // what the agent reported of the PTY's echo mode comes first: the prompt and the mode that goes with it reach the audit in that order
            self.shared.drain_mode();
            tokio::select! {
                msg = Self::next_of(&mut self.sub) => {
                    match msg {
                        Some(msg) => {
                            // only a frame of the agent this session was opened for; a refused one is no traffic for the watchdog
                            match self.gate.classify(
                                msg.subject.as_str(),
                                &self.shared.session,
                                self.shared.server,
                                msg.payload.len(),
                            ) {
                                OutVerdict::Refused => continue,
                                OutVerdict::Closed => return Err(self.finish(TunnelEnd::AgentStreamEnded)),
                                OutVerdict::Ended => return Err(self.finish(TunnelEnd::AgentEndedSession)),
                                OutVerdict::Payload => {}
                            }
                            self.last_rx_at = Instant::now();
                            self.attempts = 0;
                            return Ok(TunnelFrame { kind: self.kind, payload: msg.payload });
                        }
                        None => {
                            // the subscription ended (a shutdown, an unsubscribe): take it again with the backoff, give up after a few
                            if self.attempts >= RESUB_MAX_ATTEMPTS {
                                return Err(self.finish(TunnelEnd::Lost));
                            }
                            let delay = resub_backoff(self.attempts);
                            self.attempts += 1;
                            self.resubscribe = Some((Instant::now() + delay, false));
                        }
                    }
                }
                _ = self.refresh.tick() => {
                    // (an idle session is read here too, every few seconds, so the mode subscription never piles up)
                    self.shared.drain_mode();
                    if self.last_rx_at.elapsed() > SILENCE_THRESHOLD {
                        // silence longer than the agent's heartbeat cycle: the subscription probably missed messages across a reconnect.
                        // Drop it and take it again; any in-flight heartbeat of the agent lands on the new one.
                        if self.attempts >= RESUB_MAX_ATTEMPTS {
                            return Err(self.finish(TunnelEnd::Lost));
                        }
                        let delay = resub_backoff(self.attempts);
                        self.attempts += 1;
                        self.resubscribe = Some((Instant::now() + delay, true));
                        if let Some(mut old) = self.sub.take() {
                            let _ = old.unsubscribe().await;
                        }
                    }
                }
            }
        }
    }
}

/// TEST ONLY: the sending half of a tunnel that was NOT opened (no subscription, no start, not counted), for the tests that look at what a
/// browser's frame or a stop puts on the wire (`armed`: whether dropping it publishes the stop, as `AgentStopOnDrop` did).
#[cfg(test)]
pub(crate) fn tunnel_tx_for_tests(
    bus: &SharedBus,
    server: Uuid,
    session: &str,
    kind: TunnelKind,
    armed: bool,
) -> Box<dyn TunnelTx> {
    let (_, stop_word) = words_of(kind).expect("a kind with a stop message");
    Box::new(RelayTx {
        shared: Arc::new(Shared {
            bus: bus.clone(),
            server,
            session: session.to_string(),
            stop_word,
            closed: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            armed: AtomicBool::new(armed),
            mode: Arc::default(),
            mode_sub: Mutex::new(None),
            counted: Mutex::new(None),
        }),
    })
}

/// Opens the tunnel: the subscriptions BEFORE the start message (a frame the agent sends at once must find them), then the start, then the
/// count and the stop armed (the order of before: `run_tunnel_via_nats`, `run_terminal_nats_with_audit`).
pub(super) async fn open(
    bus: &SharedBus,
    gate: &Arc<dyn TunnelOutGate>,
    sessions: &Arc<RelaySessions>,
    server: Uuid,
    session: SessionId,
    kind: TunnelKind,
    start: Bytes,
) -> Result<Tunnel, GatewayError> {
    let Some((start_word, stop_word)) = words_of(kind) else {
        return Err(GatewayError {
            kind: GatewayErrorKind::Other,
            route: Route::Relay,
            message: "No such kind of tunnel".to_string(),
        });
    };
    let session_id = session.0.clone();
    let mut sub = nats_calls::subscribe_tunnel_out(&**bus, &session_id)
        .await
        .map_err(|e| bus_error(&e))?;
    // the echo mode of the PTY comes on its own subject family, NEVER on tunnel-out; subscribed before the start message, so the mode of the
    // first frame is heard
    let mut mode_sub = None;
    if kind == TunnelKind::Terminal {
        match nats_calls::subscribe_tunnel_mode(&**bus, &session_id).await {
            Ok(mode) => mode_sub = Some(mode),
            Err(e) => {
                let _ = sub.unsubscribe().await;
                return Err(bus_error(&e));
            }
        }
    }
    if let Err(e) =
        nats_calls::publish_to_agent(&**bus, server, &session_id, start_word, start).await
    {
        let _ = sub.unsubscribe().await;
        if let Some(mut mode) = mode_sub {
            let _ = mode.unsubscribe().await;
        }
        return Err(bus_error(&e));
    }
    let shared = Arc::new(Shared {
        bus: bus.clone(),
        server,
        session: session_id,
        stop_word,
        closed: AtomicBool::new(false),
        ended: AtomicBool::new(false),
        armed: AtomicBool::new(true),
        mode: Arc::new(AtomicU8::new(0)),
        mode_sub: Mutex::new(mode_sub),
        counted: Mutex::new(Some(sessions.track(server, kind))),
    });
    let mut refresh = tokio::time::interval(SILENCE_CHECK_EVERY);
    refresh.tick().await;
    let frame_kind = match kind {
        TunnelKind::Vnc => FrameKind::Vnc,
        _ => FrameKind::TerminalData,
    };
    Ok(Tunnel {
        session,
        tx: Box::new(RelayTx {
            shared: shared.clone(),
        }),
        rx: Box::new(RelayRx {
            shared: shared.clone(),
            gate: gate.clone(),
            kind: frame_kind,
            sub: Some(sub),
            last_rx_at: Instant::now(),
            refresh,
            attempts: 0,
            resubscribe: None,
            pending: None,
            end: None,
        }),
        watch: Arc::new(RelayWatch { shared }),
    })
}
