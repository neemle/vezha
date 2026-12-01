//! VEZHA-36 O0 QA-fix batch (F7): the broken doubles of the scenarios added by the batch, and the suites that must turn red on
//! each (`testing::contract_scenarios`). Every broken double wraps the real double and breaks ONE line of the contract; the
//! real double passes the suite first (a suite that is red on everything proves nothing).

use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::testing::{
    AgentEnd, InMemoryAgents, InMemoryBus, InMemoryIdentity, ManualClock, RecordingMailer, Wait,
    block_on, port_contract_agent_gateway_tunnel, port_contract_event_bus_timeout,
    port_contract_mailer_delivery, port_contract_token_lifetime,
};
use crate::{
    AgentGateway, BusError, Command, CommandReply, EventBus, GatewayError, LiveSessionCounts, Mail,
    MailError, MailLimits, Mailer, SessionId, Subject, SubjectPattern, Subscription, Tunnel,
    TunnelEnd, TunnelFrame, TunnelKind, TunnelRx, TunnelTx,
};

fn red(run: impl FnOnce()) -> String {
    let caught = catch_unwind(AssertUnwindSafe(run))
        .expect_err("the contract suite must turn red on this broken implementation");
    caught
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_default()
}

type Waiting = Pin<Box<dyn Future<Output = ()>>>;

// ---------------------------------------------------------------------------------------------------------------------
// the verifier: a token past its expiry
// ---------------------------------------------------------------------------------------------------------------------

fn advance(clock: &Arc<ManualClock>) -> impl Fn(Duration) -> Waiting + use<> {
    let clock = clock.clone();
    move |d: Duration| {
        clock.advance_seconds(i64::try_from(d.as_secs()).unwrap());
        Box::pin(async {})
    }
}

#[test]
fn qa_f7_a_provider_that_accepts_a_token_after_its_expiry_fails_the_lifetime_contract() {
    // the real double: green
    let clock = Arc::new(ManualClock::at_unix(1_800_000_000));
    let idp = InMemoryIdentity::with_clock(clock.clone());
    let wait = advance(&clock);
    block_on(port_contract_token_lifetime(
        &idp,
        &idp,
        "ok@example.test",
        &wait as Wait<'_>,
    ));

    // the broken one: the provider reads a clock that never moves, the harness moves another (= a token that is
    // accepted after its expiry; before the batch the double had no lifetime and this mutant could not be written)
    let harness = Arc::new(ManualClock::at_unix(1_800_000_000));
    let frozen = Arc::new(ManualClock::at_unix(1_800_000_000));
    let idp = InMemoryIdentity::with_clock(frozen);
    let wait = advance(&harness);
    let text = red(|| {
        block_on(port_contract_token_lifetime(
            &idp,
            &idp,
            "frozen@example.test",
            &wait as Wait<'_>,
        ))
    });
    assert!(text.contains("after the token's expiry"), "{text}");
}

#[test]
fn qa_f7_an_admin_verdict_that_survives_the_expiry_fails_the_lifetime_contract() {
    // userinfo expires, the role check does not (the verdict is a constant `Admin`)
    let clock = Arc::new(ManualClock::at_unix(1_800_000_000));
    let idp = InMemoryIdentity::with_clock(clock.clone());
    idp.set_verdict_override(Some(crate::AdminVerdict::Admin));
    let wait = advance(&clock);
    let text = red(|| {
        block_on(port_contract_token_lifetime(
            &idp,
            &idp,
            "forever@example.test",
            &wait as Wait<'_>,
        ))
    });
    assert!(text.contains("past its expiry is NotAdmin"), "{text}");
}

#[test]
fn qa_f7_a_provider_that_has_no_valid_token_case_cannot_pass_the_suite() {
    // a token that is refused straight away (a provider whose userinfo rejects everything) fails the valid-token line
    struct Refusing(InMemoryIdentity);
    #[async_trait]
    impl crate::TokenVerifier for Refusing {
        async fn userinfo(&self, _t: &str) -> Result<crate::UserProfile, crate::IdentityError> {
            Err(crate::IdentityError::new(
                crate::IdentityStep::Userinfo,
                crate::IdentityErrorKind::Rejected,
            ))
        }
        async fn verify_admin_role(&self, t: &str) -> crate::AdminVerdict {
            self.0.verify_admin_role(t).await
        }
    }
    let clock = Arc::new(ManualClock::at_unix(1_800_000_000));
    let refusing = Refusing(InMemoryIdentity::with_clock(clock.clone()));
    let wait = advance(&clock);
    let text = red(|| {
        block_on(port_contract_token_lifetime(
            &refusing.0,
            &refusing,
            "refusing@example.test",
            &wait as Wait<'_>,
        ))
    });
    assert!(text.contains("userinfo of a valid token"), "{text}");
}

// ---------------------------------------------------------------------------------------------------------------------
// the bus: the timer of a request
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Timer {
    /// The real double.
    Exact,
    /// A request waits an hour longer than it was told to.
    TooPatient,
    /// A request gives up at once.
    TooHasty,
}

struct TimedBus {
    inner: Arc<InMemoryBus>,
    timer: Timer,
}

#[async_trait]
impl EventBus for TimedBus {
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
        self.inner.publish(subject, payload).await
    }

    async fn request(
        &self,
        subject: &Subject,
        payload: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, BusError> {
        let timeout = match self.timer {
            Timer::Exact => timeout,
            Timer::TooPatient => timeout + Duration::from_secs(3600),
            Timer::TooHasty => Duration::ZERO,
        };
        self.inner.request(subject, payload, timeout).await
    }

    async fn subscribe(&self, pattern: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError> {
        self.inner.subscribe(pattern).await
    }
}

fn timed(timer: Timer) -> (TimedBus, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::at_unix(1_800_000_000));
    (
        TimedBus {
            inner: Arc::new(InMemoryBus::with_clock(clock.clone())),
            timer,
        },
        clock,
    )
}

fn bus_wait(bus: &TimedBus, clock: &Arc<ManualClock>) -> impl Fn(Duration) -> Waiting + use<> {
    let (bus, clock) = (bus.inner.clone(), clock.clone());
    move |d: Duration| {
        clock.advance_seconds(i64::try_from(d.as_secs()).unwrap());
        bus.expire_due_requests();
        Box::pin(async {})
    }
}

#[test]
fn qa_f7_a_bus_that_times_out_too_late_or_too_early_fails_the_timeout_contract() {
    let (bus, clock) = timed(Timer::Exact);
    let wait = bus_wait(&bus, &clock);
    block_on(port_contract_event_bus_timeout(
        &bus,
        "qa.timer",
        &wait as Wait<'_>,
    ));

    let (bus, clock) = timed(Timer::TooPatient);
    let wait = bus_wait(&bus, &clock);
    let text = red(|| {
        block_on(port_contract_event_bus_timeout(
            &bus,
            "qa.timer",
            &wait as Wait<'_>,
        ))
    });
    assert!(text.contains("times out when its timeout passes"), "{text}");

    let (bus, clock) = timed(Timer::TooHasty);
    let wait = bus_wait(&bus, &clock);
    let text = red(|| {
        block_on(port_contract_event_bus_timeout(
            &bus,
            "qa.timer",
            &wait as Wait<'_>,
        ))
    });
    assert!(
        text.contains("does not time out before its timeout") || text.contains("NoResponders"),
        "{text}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// the mailer: delivery
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mailing {
    /// Says `Ok` and delivers nothing.
    Swallows,
    /// Delivers every mail twice.
    Duplicates,
    /// Delivers the mail that failed as well.
    DeliversTheFailed,
    /// Delivers the mails in the reverse order of the sends (the outbox is read backwards).
    Reverses,
}

struct BrokenMailer {
    inner: RecordingMailer,
    mode: Mailing,
    ghosts: std::sync::Mutex<Vec<Mail>>,
}

impl BrokenMailer {
    fn new(mode: Mailing) -> Self {
        BrokenMailer {
            inner: RecordingMailer::new(),
            mode,
            ghosts: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn outbox(&self) -> Vec<Mail> {
        let mut sent = self.inner.sent();
        if self.mode == Mailing::Reverses {
            sent.reverse();
        }
        sent.extend(self.ghosts.lock().unwrap().iter().cloned());
        sent
    }
}

#[async_trait]
impl Mailer for BrokenMailer {
    async fn send(&self, mail: &Mail, limits: MailLimits) -> Result<(), MailError> {
        match self.mode {
            Mailing::Swallows if !mail.to.contains(' ') => Ok(()),
            Mailing::Duplicates => {
                self.inner.send(mail, limits).await?;
                self.inner.send(mail, limits).await
            }
            Mailing::DeliversTheFailed => {
                let outcome = self.inner.send(mail, limits).await;
                if outcome.is_err() {
                    self.ghosts.lock().unwrap().push(mail.clone());
                }
                outcome
            }
            _ => self.inner.send(mail, limits).await,
        }
    }
}

#[test]
fn qa_f7_a_mailer_that_loses_repeats_reorders_or_over_delivers_fails_the_delivery_contract() {
    for (mode, needle) in [
        (Mailing::Swallows, "delivered, once"),
        (Mailing::Duplicates, "delivered, once"),
        (Mailing::DeliversTheFailed, "failed is not delivered"),
        (Mailing::Reverses, "as sent, in order"),
    ] {
        let mailer = BrokenMailer::new(mode);
        let outbox = || mailer.outbox();
        let text = red(|| {
            block_on(port_contract_mailer_delivery(
                &mailer,
                "someone@example.test",
                &outbox,
            ))
        });
        assert!(text.contains(needle), "{text}");
    }
    // the real double passes
    let mailer = RecordingMailer::new();
    block_on(port_contract_mailer_delivery(
        &mailer,
        "someone@example.test",
        &|| mailer.sent(),
    ));
}

// ---------------------------------------------------------------------------------------------------------------------
// the gateway: frames and the end reason
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum TunnelBreak {
    /// The real double.
    None,
    /// Every end is reported as a plain `Closed` (the `Option` of before the batch).
    CollapsesTheReason,
    /// The reason is told once; the next `recv` says `Closed`.
    ForgetsTheReason,
    /// The frames of the browser are accepted and never reach the agent.
    DropsTheBrowserFrames,
    /// The first frame of the agent is lost.
    DropsTheFirstAgentFrame,
}

struct BrokenTunnels {
    inner: Arc<InMemoryAgents>,
    mode: TunnelBreak,
}

struct BrokenTx {
    inner: Box<dyn TunnelTx>,
    mode: TunnelBreak,
}

#[async_trait]
impl TunnelTx for BrokenTx {
    async fn send(&self, frame: TunnelFrame) -> Result<(), GatewayError> {
        if self.mode == TunnelBreak::DropsTheBrowserFrames {
            return Ok(());
        }
        self.inner.send(frame).await
    }
    async fn close(&self) -> Result<(), GatewayError> {
        self.inner.close().await
    }
}

struct BrokenRx {
    inner: Box<dyn TunnelRx>,
    mode: TunnelBreak,
    told: bool,
    skipped: bool,
}

#[async_trait]
impl TunnelRx for BrokenRx {
    async fn recv(&mut self) -> Result<TunnelFrame, TunnelEnd> {
        loop {
            let got = self.inner.recv().await;
            match (self.mode, &got) {
                (TunnelBreak::CollapsesTheReason, Err(_)) => return Err(TunnelEnd::Closed),
                (TunnelBreak::ForgetsTheReason, Err(reason)) => {
                    let first = !self.told;
                    self.told = true;
                    return Err(if first { *reason } else { TunnelEnd::Closed });
                }
                (TunnelBreak::DropsTheFirstAgentFrame, Ok(_)) if !self.skipped => {
                    self.skipped = true;
                    continue;
                }
                _ => return got,
            }
        }
    }
}

#[async_trait]
impl AgentGateway for BrokenTunnels {
    async fn send_command(&self, s: Uuid, c: Command) -> Result<CommandReply, GatewayError> {
        self.inner.send_command(s, c).await
    }
    async fn fire_command(&self, s: Uuid, c: Command) -> Result<(), GatewayError> {
        self.inner.fire_command(s, c).await
    }
    async fn open_tunnel(
        &self,
        s: Uuid,
        session: SessionId,
        kind: TunnelKind,
        start: Bytes,
    ) -> Result<Tunnel, GatewayError> {
        let tunnel = self.inner.open_tunnel(s, session, kind, start).await?;
        Ok(Tunnel {
            session: tunnel.session,
            tx: Box::new(BrokenTx {
                inner: tunnel.tx,
                mode: self.mode,
            }),
            rx: Box::new(BrokenRx {
                inner: tunnel.rx,
                mode: self.mode,
                told: false,
                skipped: false,
            }),
            watch: tunnel.watch,
        })
    }
    async fn is_online(&self, s: Uuid) -> bool {
        self.inner.is_online(s).await
    }
    async fn live_session_counts(&self, s: Option<Uuid>) -> LiveSessionCounts {
        self.inner.live_session_counts(s).await
    }
}

fn run_tunnel_suite(mode: TunnelBreak) -> Option<String> {
    let online = Uuid::from_u128(7);
    let agents = Arc::new(InMemoryAgents::new());
    agents.connect(online);
    let gateway = BrokenTunnels {
        inner: agents.clone(),
        mode,
    };
    let end: &dyn AgentEnd = &*agents;
    catch_unwind(AssertUnwindSafe(|| {
        block_on(port_contract_agent_gateway_tunnel(
            &gateway, end, online, "qa",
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
fn qa_f4_f7_a_gateway_that_loses_the_end_reason_or_the_frames_fails_the_tunnel_contract() {
    assert_eq!(
        run_tunnel_suite(TunnelBreak::None),
        None,
        "the real double passes the suite"
    );
    for (mode, needle) in [
        (TunnelBreak::CollapsesTheReason, "for the reason it ended"),
        (TunnelBreak::ForgetsTheReason, "does not change"),
        (
            TunnelBreak::DropsTheBrowserFrames,
            "reach the agent, in order",
        ),
        (
            TunnelBreak::DropsTheFirstAgentFrame,
            "reach the browser, in order",
        ),
    ] {
        let text = run_tunnel_suite(mode).expect("the broken gateway must fail the suite");
        assert!(text.contains(needle), "{text}");
    }
}
