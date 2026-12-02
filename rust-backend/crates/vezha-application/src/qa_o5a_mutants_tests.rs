//! VEZHA-36 O5a: the broken gateways of the contract lines the inventory added (`testing::contract_gateway`), and the suites that
//! must turn red on each. Every broken gateway wraps the real double and breaks ONE line; the real double passes the suite first
//! (a suite that is red on everything proves nothing).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::testing::{
    AbsentAgent, AgentEnd, InMemoryAgents, block_on, port_contract_agent_gateway_absent,
    port_contract_agent_gateway_commands, port_contract_agent_gateway_session,
    port_contract_agent_gateway_tunnel,
};
use crate::{
    AgentGateway, Command, CommandReply, GatewayError, GatewayErrorKind, InputMode,
    LiveSessionCounts, Route, SessionId, TUNNEL_FRAME_MAX_BYTES, Tunnel, TunnelEnd, TunnelFrame,
    TunnelKind, TunnelTx, TunnelWatch,
};

const ONLINE: Uuid = Uuid::from_u128(1);
const OFFLINE: Uuid = Uuid::from_u128(2);

fn red(run: impl FnOnce()) -> String {
    let caught = catch_unwind(AssertUnwindSafe(run))
        .expect_err("the contract suite must turn red on this broken implementation");
    caught
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Break {
    /// The real double.
    None,
    /// A parameter with an empty value is dropped on the way (a transport that skips empty strings).
    DropsEmptyParams,
    /// A fire is acknowledged and never delivered.
    SwallowsTheFire,
    /// The start is opened with another kind than asked.
    OpensAnotherKind,
    /// The start payload is lost.
    LosesTheStartPayload,
    /// `close` acknowledges and does nothing (no stop, the tunnel stays open).
    CloseDoesNothing,
    /// The mode follows what the browser types.
    ModeFollowsTheBrowser,
    /// `stalled` resolves at once.
    AlwaysStalled,
    /// (O5b, Q7) A frame over the limit is acknowledged and goes nowhere (a relay that publishes it and lets the ingress node drop it).
    NoFrameLimit,
    /// (O5b, Q7) The limit is one byte too low: the largest frame is refused.
    FrameLimitOneLow,
    /// (O5b, Q7) A frame over the limit ends the tunnel instead of being refused alone.
    OversizedFrameEndsTheTunnel,
}

struct Mutant {
    inner: Arc<InMemoryAgents>,
    mode: Break,
    typed: Arc<AtomicBool>,
}

impl Mutant {
    fn new(mode: Break) -> (Mutant, Arc<InMemoryAgents>) {
        let inner = Arc::new(InMemoryAgents::new());
        inner.connect(ONLINE);
        (
            Mutant {
                inner: inner.clone(),
                mode,
                typed: Arc::new(AtomicBool::new(false)),
            },
            inner,
        )
    }
}

struct MutantTx {
    inner: Box<dyn TunnelTx>,
    mode: Break,
    typed: Arc<AtomicBool>,
}

#[async_trait]
impl TunnelTx for MutantTx {
    async fn send(&self, frame: TunnelFrame) -> Result<(), GatewayError> {
        self.typed.store(true, Ordering::SeqCst);
        match self.mode {
            Break::NoFrameLimit if frame.payload.len() > TUNNEL_FRAME_MAX_BYTES => return Ok(()),
            Break::FrameLimitOneLow if frame.payload.len() >= TUNNEL_FRAME_MAX_BYTES => {
                return Err(GatewayError {
                    kind: GatewayErrorKind::Other,
                    route: Route::Local,
                    message: "Tunnel frame too large".into(),
                });
            }
            Break::OversizedFrameEndsTheTunnel if frame.payload.len() > TUNNEL_FRAME_MAX_BYTES => {
                let _ = self.inner.close().await;
            }
            _ => {}
        }
        self.inner.send(frame).await
    }
    async fn close(&self) -> Result<(), GatewayError> {
        if self.mode == Break::CloseDoesNothing {
            return Ok(());
        }
        self.inner.close().await
    }
}

struct MutantWatch {
    inner: Arc<dyn TunnelWatch>,
    mode: Break,
    typed: Arc<AtomicBool>,
}

#[async_trait]
impl TunnelWatch for MutantWatch {
    async fn stalled(&self) {
        if self.mode == Break::AlwaysStalled {
            return;
        }
        self.inner.stalled().await;
    }
    fn input_mode(&self) -> InputMode {
        if self.mode == Break::ModeFollowsTheBrowser && self.typed.load(Ordering::SeqCst) {
            return InputMode::Echo;
        }
        self.inner.input_mode()
    }
}

#[async_trait]
impl AgentGateway for Mutant {
    async fn send_command(&self, s: Uuid, mut c: Command) -> Result<CommandReply, GatewayError> {
        if self.mode == Break::DropsEmptyParams {
            c.params.retain(|_, v| !v.is_empty());
        }
        self.inner.send_command(s, c).await
    }
    async fn fire_command(&self, s: Uuid, c: Command) -> Result<(), GatewayError> {
        if self.mode == Break::SwallowsTheFire {
            return Ok(());
        }
        self.inner.fire_command(s, c).await
    }
    async fn open_tunnel(
        &self,
        s: Uuid,
        session: SessionId,
        kind: TunnelKind,
        start: Bytes,
    ) -> Result<Tunnel, GatewayError> {
        let kind = if self.mode == Break::OpensAnotherKind {
            TunnelKind::Vnc
        } else {
            kind
        };
        let start = if self.mode == Break::LosesTheStartPayload {
            Bytes::new()
        } else {
            start
        };
        let tunnel = self.inner.open_tunnel(s, session, kind, start).await?;
        Ok(Tunnel {
            session: tunnel.session,
            tx: Box::new(MutantTx {
                inner: tunnel.tx,
                mode: self.mode,
                typed: self.typed.clone(),
            }),
            rx: tunnel.rx,
            watch: Arc::new(MutantWatch {
                inner: tunnel.watch,
                mode: self.mode,
                typed: self.typed.clone(),
            }),
        })
    }
    async fn is_online(&self, s: Uuid) -> bool {
        self.inner.is_online(s).await
    }
    async fn live_session_counts(&self, s: Option<Uuid>) -> LiveSessionCounts {
        self.inner.live_session_counts(s).await
    }
}

/// The agent side of a harness that sees every stop twice (an implementation that sends two).
struct DoubleStops(Arc<InMemoryAgents>);

#[async_trait]
impl AgentEnd for DoubleStops {
    async fn frames_received(&self, s: &SessionId) -> Vec<TunnelFrame> {
        self.0.frames_received(s).await
    }
    async fn send_to_browser(&self, s: &SessionId, f: TunnelFrame) {
        self.0.send_to_browser(s, f).await
    }
    async fn end(&self, s: &SessionId, r: TunnelEnd) {
        self.0.end(s, r).await
    }
    async fn commands_received(&self, s: Uuid) -> Vec<Command> {
        self.0.commands_received(s).await
    }
    async fn stops_received(&self, s: &SessionId) -> usize {
        self.0.stops_received(s).await * 2
    }
    async fn tunnel_started(&self, s: &SessionId) -> Option<(TunnelKind, Bytes)> {
        self.0.tunnel_started(s).await
    }
    async fn report_input_mode(&self, s: &SessionId, m: InputMode) {
        self.0.report_input_mode(s, m).await
    }
    fn supported_ends(&self) -> Vec<TunnelEnd> {
        self.0.supported_ends()
    }
    fn stop_follows_agent_side_end(&self) -> bool {
        self.0.stop_follows_agent_side_end()
    }
}

fn session_suite(mode: Break) -> Option<String> {
    let (gateway, agent) = Mutant::new(mode);
    catch_unwind(AssertUnwindSafe(|| {
        block_on(port_contract_agent_gateway_session(
            &gateway, &*agent, ONLINE, "o5a",
        ))
    }))
    .err()
    .map(|caught| {
        caught
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default()
    })
}

fn command_suite(mode: Break) -> Option<String> {
    let (gateway, agent) = Mutant::new(mode);
    catch_unwind(AssertUnwindSafe(|| {
        block_on(port_contract_agent_gateway_commands(
            &gateway, &*agent, ONLINE,
        ))
    }))
    .err()
    .map(|caught| {
        caught
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default()
    })
}

#[test]
fn o5a_a_gateway_that_mangles_or_swallows_a_command_fails_the_command_contract() {
    assert_eq!(
        command_suite(Break::None),
        None,
        "the real double passes the suite"
    );
    for mode in [Break::DropsEmptyParams, Break::SwallowsTheFire] {
        let text = command_suite(mode).expect("the broken gateway must fail the suite");
        assert!(
            text.contains("intact, once each, in the order of the calls"),
            "{text}"
        );
    }
}

#[test]
fn o5a_a_gateway_that_loses_the_start_stops_wrongly_or_follows_the_browser_fails_the_session_contract()
 {
    assert_eq!(
        session_suite(Break::None),
        None,
        "the real double passes the suite"
    );
    for (mode, needle) in [
        (
            Break::OpensAnotherKind,
            "started with the kind and the payload",
        ),
        (
            Break::LosesTheStartPayload,
            "started with the kind and the payload",
        ),
        (Break::CloseDoesNothing, "sends the agent ONE stop"),
        (
            Break::ModeFollowsTheBrowser,
            "what the browser sends does not change the mode",
        ),
        (Break::AlwaysStalled, "a consumer that reads is not stalled"),
    ] {
        let text = session_suite(mode).expect("the broken gateway must fail the suite");
        assert!(text.contains(needle), "{text}");
    }
}

#[test]
fn o5a_an_agent_that_is_sent_two_stops_fails_the_session_contract() {
    let (gateway, agent) = Mutant::new(Break::None);
    let doubled = DoubleStops(agent);
    let text = red(|| {
        block_on(port_contract_agent_gateway_session(
            &gateway, &doubled, ONLINE, "o5a",
        ))
    });
    assert!(text.contains("ONE stop"), "{text}");
}

/// (O5b, Q7) The frame-size line of the tunnel contract is red on a gateway without the limit, with the limit one byte low, and on one
/// whose refusal ends the tunnel; the real double passes it.
#[test]
fn o5b_the_frame_limit_line_of_the_tunnel_contract_is_red_on_the_three_broken_limits() {
    let run = |mode: Break| {
        let (gateway, agent) = Mutant::new(mode);
        catch_unwind(AssertUnwindSafe(|| {
            block_on(port_contract_agent_gateway_tunnel(
                &gateway, &*agent, ONLINE, "o5b",
            ))
        }))
        .err()
        .map(|caught| {
            caught
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default()
        })
    };
    assert_eq!(run(Break::None), None, "the real double passes the suite");
    for (mode, needle) in [
        (Break::NoFrameLimit, "one byte over the limit is refused"),
        (Break::FrameLimitOneLow, "the largest size is taken"),
        (
            Break::OversizedFrameEndsTheTunnel,
            "the refusal is of the frame",
        ),
    ] {
        let text = run(mode).expect("the broken limit must fail the suite");
        assert!(text.contains(needle), "{text}");
    }
}

/// (O5b, Q6) A relay harness that says a local link's stop rule, and the other way round, is red in the session contract.
#[test]
fn o5b_the_session_contract_is_red_for_the_wrong_stop_rule_of_a_shape() {
    struct WrongRule(Arc<InMemoryAgents>);
    #[async_trait]
    impl AgentEnd for WrongRule {
        async fn frames_received(&self, s: &SessionId) -> Vec<TunnelFrame> {
            self.0.frames_received(s).await
        }
        async fn send_to_browser(&self, s: &SessionId, f: TunnelFrame) {
            self.0.send_to_browser(s, f).await
        }
        async fn end(&self, s: &SessionId, r: TunnelEnd) {
            self.0.end(s, r).await
        }
        async fn commands_received(&self, s: Uuid) -> Vec<Command> {
            self.0.commands_received(s).await
        }
        async fn stops_received(&self, s: &SessionId) -> usize {
            self.0.stops_received(s).await
        }
        async fn tunnel_started(&self, s: &SessionId) -> Option<(TunnelKind, Bytes)> {
            self.0.tunnel_started(s).await
        }
        async fn report_input_mode(&self, s: &SessionId, m: InputMode) {
            self.0.report_input_mode(s, m).await
        }
        fn supported_ends(&self) -> Vec<TunnelEnd> {
            self.0.supported_ends()
        }
        fn stop_follows_agent_side_end(&self) -> bool {
            !self.0.stop_follows_agent_side_end()
        }
    }
    let (gateway, agent) = Mutant::new(Break::None);
    let text = red(|| {
        block_on(port_contract_agent_gateway_session(
            &gateway,
            &WrongRule(agent),
            ONLINE,
            "o5b",
        ))
    });
    assert!(text.contains("is sent"), "{text}");
}

#[test]
fn o5a_the_absent_agent_contract_is_red_for_the_wrong_policy() {
    // a local link that is asked to behave like a relay, and the other way round
    let text = red(|| {
        block_on(port_contract_agent_gateway_absent(
            &*Mutant::new(Break::None).1,
            OFFLINE,
            AbsentAgent::RelaysIntoTheVoid,
        ))
    });
    assert!(text.contains("a fire through a relay succeeds"), "{text}");
    let text = red(|| {
        block_on(port_contract_agent_gateway_absent(
            &InMemoryAgents::relay(),
            OFFLINE,
            AbsentAgent::Refuses,
        ))
    });
    assert!(text.contains("a fire to an agent nobody holds"), "{text}");
}
