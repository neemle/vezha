//! The test-support code itself: the executor, the queue, the clock, and (the part that matters) proof that the contract
//! suites FAIL against an implementation that breaks a line of the contract.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::testing::queue::Queue;
use crate::testing::{
    InMemoryAgents, InMemoryBus, InMemoryCache, ManualClock, RecordingMailer, block_on, join2,
    port_contract_agent_gateway, port_contract_cache, port_contract_clock, port_contract_event_bus,
    port_contract_mailer,
};
use crate::{
    AgentGateway, BusError, CacheError, CacheStore, Clock, Command, CommandReply, EventBus,
    GatewayError, LiveSessionCounts, Mail, MailError, MailLimits, Mailer, NonceClaim, SessionId,
    Subject, SubjectPattern, Subscription, Tunnel, TunnelKind,
};

/// The message of the panic `run` caught, or `None` when it did not panic.
fn panic_text(run: impl FnOnce()) -> Option<String> {
    let caught = catch_unwind(AssertUnwindSafe(run)).err()?;
    let text = caught
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()));
    Some(text.unwrap_or_default())
}

#[test]
fn block_on_returns_the_output_and_join2_runs_both() {
    assert_eq!(block_on(async { 41 + 1 }), 42);
    let queue = Queue::<u8>::default();
    let (popped, pushed) = block_on(join2(queue.pop(), async { queue.push(7) }));
    assert_eq!(
        (popped, pushed),
        (Some(7), true),
        "the first future waits for what the second does"
    );
}

#[test]
fn the_queue_keeps_order_drains_after_close_and_refuses_pushes_after_it() {
    let queue = Queue::<u8>::default();
    assert!(queue.push(1));
    assert!(queue.push(2));
    assert_eq!(queue.try_pop(), Some(1));
    queue.close();
    assert!(queue.is_closed());
    assert!(!queue.push(3));
    block_on(async {
        assert_eq!(queue.pop().await, Some(2));
        assert_eq!(queue.pop().await, None);
    });
}

#[test]
fn the_manual_clock_stands_still_until_moved() {
    let clock = ManualClock::at_unix(100);
    let start = clock.now();
    assert_eq!(clock.now(), start);
    clock.advance_seconds(5);
    assert_eq!(
        vezha_domain::datetime::seconds_between(clock.now(), start),
        5
    );
    clock.advance_seconds(-5);
    assert_eq!(clock.now(), start);
    clock.set(vezha_domain::datetime::from_unix(7, 0).unwrap());
    assert_eq!(vezha_domain::datetime::unix_secs(clock.now()), 7);
    block_on(port_contract_clock(&clock));
}

// ---- planted breakages: each double below breaks ONE line of its contract; the suite must notice

struct PayloadMangler(InMemoryBus);

#[async_trait]
impl EventBus for PayloadMangler {
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
        let mut bytes = payload.to_vec();
        bytes.reverse();
        bytes.push(0);
        self.0.publish(subject, Bytes::from(bytes)).await
    }
    async fn request(&self, s: &Subject, p: Bytes, t: Duration) -> Result<Bytes, BusError> {
        self.0.request(s, p, t).await
    }
    async fn subscribe(&self, p: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError> {
        self.0.subscribe(p).await
    }
}

struct PatientRequester(InMemoryBus);

#[async_trait]
impl EventBus for PatientRequester {
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
        self.0.publish(subject, payload).await
    }
    async fn request(&self, _s: &Subject, _p: Bytes, _t: Duration) -> Result<Bytes, BusError> {
        Err(BusError::Timeout)
    }
    async fn subscribe(&self, p: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError> {
        self.0.subscribe(p).await
    }
}

#[test]
fn the_bus_contract_notices_a_bus_that_changes_the_payload() {
    let broken = PayloadMangler(InMemoryBus::new());
    let text = panic_text(|| block_on(port_contract_event_bus(&broken, "c.mangle")))
        .expect("the suite must fail");
    assert!(text.contains("payload"), "{text}");
}

#[test]
fn the_bus_contract_notices_a_request_that_gives_up_on_a_live_responder() {
    let broken = PatientRequester(InMemoryBus::new());
    let text = panic_text(|| block_on(port_contract_event_bus(&broken, "c.give-up")))
        .expect("the suite must fail");
    assert!(text.contains("gets the reply"), "{text}");
}

struct ForgetfulCache(InMemoryCache);

#[async_trait]
impl CacheStore for ForgetfulCache {
    async fn put_latest_telemetry(&self, s: Uuid, b: Bytes, t: Duration) -> Result<(), CacheError> {
        self.0.put_latest_telemetry(s, b, t).await
    }
    async fn latest_telemetry(&self, s: Uuid) -> Result<Option<Bytes>, CacheError> {
        self.0.latest_telemetry(s).await
    }
    async fn claim_hello_nonce(
        &self,
        _s: Uuid,
        _d: &[u8],
        _t: Duration,
    ) -> Result<NonceClaim, CacheError> {
        Ok(NonceClaim::Fresh)
    }
}

struct SharedCounter(InMemoryCache);

#[async_trait]
impl CacheStore for SharedCounter {
    async fn put_latest_telemetry(
        &self,
        _s: Uuid,
        b: Bytes,
        t: Duration,
    ) -> Result<(), CacheError> {
        // stores under ONE server id whatever the caller passes
        self.0.put_latest_telemetry(Uuid::nil(), b, t).await
    }
    async fn latest_telemetry(&self, _s: Uuid) -> Result<Option<Bytes>, CacheError> {
        self.0.latest_telemetry(Uuid::nil()).await
    }
    async fn claim_hello_nonce(
        &self,
        s: Uuid,
        d: &[u8],
        t: Duration,
    ) -> Result<NonceClaim, CacheError> {
        self.0.claim_hello_nonce(s, d, t).await
    }
}

fn cache() -> InMemoryCache {
    InMemoryCache::new(Arc::new(ManualClock::at_unix(0)))
}

#[test]
fn the_cache_contract_notices_a_cache_that_never_sees_a_replay() {
    let text = panic_text(|| block_on(port_contract_cache(&ForgetfulCache(cache()))))
        .expect("the suite must fail");
    assert!(text.contains("replay"), "{text}");
}

#[test]
fn the_cache_contract_notices_servers_that_share_a_slot() {
    let text = panic_text(|| block_on(port_contract_cache(&SharedCounter(cache()))))
        .expect("the suite must fail");
    assert!(text.contains("independent"), "{text}");
}

struct AcceptsAnything;

#[async_trait]
impl Mailer for AcceptsAnything {
    async fn send(&self, _mail: &Mail, _limits: MailLimits) -> Result<(), MailError> {
        Ok(())
    }
}

#[test]
fn the_mailer_contract_notices_a_mailer_that_accepts_an_address_that_does_not_parse() {
    let text = panic_text(|| block_on(port_contract_mailer(&AcceptsAnything, "a@example.test")))
        .expect("the suite must fail");
    assert!(text.contains("does not parse"), "{text}");
    assert_eq!(
        panic_text(|| block_on(port_contract_mailer(
            &RecordingMailer::new(),
            "a@example.test"
        ))),
        None
    );
}

struct AlwaysOnline(InMemoryAgents);

#[async_trait]
impl AgentGateway for AlwaysOnline {
    async fn send_command(&self, s: Uuid, c: Command) -> Result<CommandReply, GatewayError> {
        self.0.send_command(s, c).await
    }
    async fn fire_command(&self, s: Uuid, c: Command) -> Result<(), GatewayError> {
        self.0.fire_command(s, c).await
    }
    async fn open_tunnel(
        &self,
        s: Uuid,
        id: SessionId,
        k: TunnelKind,
        b: Bytes,
    ) -> Result<Tunnel, GatewayError> {
        self.0.open_tunnel(s, id, k, b).await
    }
    async fn is_online(&self, _s: Uuid) -> bool {
        true
    }
    async fn live_session_counts(&self, s: Option<Uuid>) -> LiveSessionCounts {
        self.0.live_session_counts(s).await
    }
}

#[test]
fn the_gateway_contract_notices_a_gateway_that_calls_every_agent_online() {
    let (online, offline) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let agents = InMemoryAgents::new();
    agents.connect(online);
    let text = panic_text(|| {
        block_on(port_contract_agent_gateway(
            &AlwaysOnline(agents),
            online,
            offline,
        ))
    })
    .expect("the suite must fail");
    assert!(text.contains("not online"), "{text}");
}
