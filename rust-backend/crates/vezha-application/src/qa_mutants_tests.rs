//! VEZHA-36 O0 QA: broken doubles of the QA's own, and the contract suites that must turn red on each. A suite that passes a broken
//! implementation is a suite with a hole; a hole found here is closed by `testing::contract_qa` (the suites the original
//! `contract.rs` does not have), and the one that cannot be closed in this crate is recorded in rust-backend/TESTING.md.
//!
//! Every broken double wraps the real double and breaks ONE line of the contract. The subscription of a broken bus answers
//! `None` instead of waiting when nothing is queued, so a broken bus makes a suite fail at once instead of waiting for the
//! 30 s stuck bound of `block_on`.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::testing::{
    InMemoryAgents, InMemoryBus, InMemoryCache, InMemoryIdentity, ManualClock, Wait, block_on,
    port_contract_agent_gateway, port_contract_cache, port_contract_cache_expiry,
    port_contract_event_bus, port_contract_event_bus_edges, port_contract_token_verifier,
};
use crate::{
    AdminVerdict, AgentGateway, BusError, BusMessage, CacheError, CacheStore, Command,
    CommandReply, EventBus, GatewayError, IdentityError, LiveSessionCounts, NonceClaim, SessionId,
    Subject, SubjectPattern, Subscription, TokenVerifier, Tunnel, TunnelKind, UserProfile,
};

fn panic_text(run: impl FnOnce()) -> Option<String> {
    let caught = catch_unwind(AssertUnwindSafe(run)).err()?;
    let text = caught
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()));
    Some(text.unwrap_or_default())
}

fn red(run: impl FnOnce()) -> String {
    panic_text(run).expect("the contract suite must turn red on this broken implementation")
}

// ---------------------------------------------------------------------------------------------------------------------
// the bus
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Break {
    /// `>` is read as `*`: one token, not the rest of the subject.
    GreaterThanIsStar,
    /// Every subscription gets every message, whatever its pattern.
    DeliversToNonSubscribers,
    /// Every message is published twice.
    DoubleDelivery,
    /// The messages of a subscription come in pairs, the second of each pair first.
    Reorders,
    /// Every third message is lost.
    LosesEveryThird,
    /// A message is delivered to a subscription made after it was published (history).
    ReplaysHistory,
}

struct BrokenBus {
    inner: InMemoryBus,
    mode: Break,
    published: AtomicU64,
    log: std::sync::Mutex<Vec<(Subject, Bytes)>>,
}

impl BrokenBus {
    fn new(mode: Break) -> Self {
        BrokenBus {
            inner: InMemoryBus::new(),
            mode,
            published: AtomicU64::new(0),
            log: std::sync::Mutex::new(Vec::new()),
        }
    }
}

/// A subscription that does not wait: `None` when nothing is queued (so a lost message ends the suite at once).
struct Eager(Box<dyn Subscription>);

async fn poll_once(sub: &mut Box<dyn Subscription>) -> Option<Option<BusMessage>> {
    std::future::poll_fn(|cx| {
        let mut next = pin!(sub.next());
        match next.as_mut().poll(cx) {
            Poll::Ready(m) => Poll::Ready(Some(m)),
            Poll::Pending => Poll::Ready(None),
        }
    })
    .await
}

#[async_trait]
impl Subscription for Eager {
    async fn next(&mut self) -> Option<BusMessage> {
        poll_once(&mut self.0).await.flatten()
    }
    async fn unsubscribe(&mut self) -> Result<(), BusError> {
        self.0.unsubscribe().await
    }
}

struct Swapping {
    inner: Box<dyn Subscription>,
    held: Option<BusMessage>,
}

#[async_trait]
impl Subscription for Swapping {
    async fn next(&mut self) -> Option<BusMessage> {
        if let Some(held) = self.held.take() {
            return Some(held);
        }
        let first = poll_once(&mut self.inner).await.flatten()?;
        match poll_once(&mut self.inner).await.flatten() {
            Some(second) => {
                self.held = Some(first);
                Some(second)
            }
            None => Some(first),
        }
    }
    async fn unsubscribe(&mut self) -> Result<(), BusError> {
        self.inner.unsubscribe().await
    }
}

#[async_trait]
impl EventBus for BrokenBus {
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
        let n = self.published.fetch_add(1, Ordering::SeqCst) + 1;
        self.log
            .lock()
            .unwrap()
            .push((subject.clone(), payload.clone()));
        match self.mode {
            Break::DoubleDelivery => {
                self.inner.publish(subject, payload.clone()).await?;
                self.inner.publish(subject, payload).await
            }
            Break::LosesEveryThird if n.is_multiple_of(3) => Ok(()),
            _ => self.inner.publish(subject, payload).await,
        }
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
        let wanted = match self.mode {
            Break::GreaterThanIsStar => {
                SubjectPattern::new(pattern.as_str().replace('>', "*")).unwrap()
            }
            Break::DeliversToNonSubscribers => SubjectPattern::new(">").unwrap(),
            _ => pattern.clone(),
        };
        let sub = self.inner.subscribe(&wanted).await?;
        if self.mode == Break::ReplaysHistory {
            // what the real bus never does: hand the new subscription the messages published before it existed
            let history: Vec<(Subject, Bytes)> = self.log.lock().unwrap().clone();
            let mut queued = Vec::new();
            for (s, b) in history {
                if pattern.matches(&s) {
                    queued.push(BusMessage {
                        subject: s,
                        payload: b,
                        reply: None,
                    });
                }
            }
            return Ok(Box::new(Replaying {
                past: queued.into(),
                inner: Eager(sub),
            }));
        }
        if self.mode == Break::Reorders {
            return Ok(Box::new(Swapping {
                inner: sub,
                held: None,
            }));
        }
        Ok(Box::new(Eager(sub)))
    }
}

struct Replaying {
    past: std::collections::VecDeque<BusMessage>,
    inner: Eager,
}

#[async_trait]
impl Subscription for Replaying {
    async fn next(&mut self) -> Option<BusMessage> {
        if let Some(m) = self.past.pop_front() {
            return Some(m);
        }
        self.inner.next().await
    }
    async fn unsubscribe(&mut self) -> Result<(), BusError> {
        self.inner.unsubscribe().await
    }
}

#[test]
fn qa_the_original_bus_contract_is_green_on_the_real_double_and_red_on_five_broken_buses() {
    block_on(port_contract_event_bus(&InMemoryBus::new(), "qa.ok"));
    block_on(port_contract_event_bus_edges(&InMemoryBus::new(), "qa.ok"));

    // 1. `>` read as `*` (the first suite fails: it publishes two tokens below the prefix)
    let text = red(|| {
        block_on(port_contract_event_bus(
            &BrokenBus::new(Break::GreaterThanIsStar),
            "qa.gt",
        ))
    });
    assert!(text.contains("subscription delivers"), "{text}");
    // 2. every subscription hears every message
    let text = red(|| {
        block_on(port_contract_event_bus(
            &BrokenBus::new(Break::DeliversToNonSubscribers),
            "qa.all",
        ))
    });
    assert!(
        text.contains("one token") || text.contains("order"),
        "{text}"
    );
    // 3. double delivery
    let text = red(|| {
        block_on(port_contract_event_bus(
            &BrokenBus::new(Break::DoubleDelivery),
            "qa.dup",
        ))
    });
    assert!(text.contains("order") || text.contains("payload"), "{text}");
    // 4. reordering
    let text = red(|| {
        block_on(port_contract_event_bus(
            &BrokenBus::new(Break::Reorders),
            "qa.order",
        ))
    });
    assert!(text.contains("order"), "{text}");
    // 5. the last message of the three is lost
    let text = red(|| {
        block_on(port_contract_event_bus(
            &BrokenBus::new(Break::LosesEveryThird),
            "qa.lost",
        ))
    });
    assert!(text.contains("subscription delivers"), "{text}");
}

/// The holes of the ORIGINAL suite, shown: a bus that replays history to a new subscription, and a bus that reads `>` as `*` for
/// the extra-token rule but not for the order test, pass `port_contract_event_bus` and fail the edges.
#[test]
fn qa_the_edge_scenarios_close_what_the_original_bus_contract_lets_through() {
    // history: the original suite never publishes before a subscription it then reads
    block_on(port_contract_event_bus(
        &BrokenBus::new(Break::ReplaysHistory),
        "qa.history",
    ));
    let text = red(|| {
        block_on(port_contract_event_bus_edges(
            &BrokenBus::new(Break::ReplaysHistory),
            "qa.history",
        ))
    });
    assert!(text.contains("before the subscription"), "{text}");

    // every one of the five breaks of the test above also fails the edges
    for (mode, name) in [
        (Break::GreaterThanIsStar, "qa.e1"),
        (Break::DeliversToNonSubscribers, "qa.e2"),
        (Break::DoubleDelivery, "qa.e3"),
        (Break::Reorders, "qa.e4"),
        (Break::LosesEveryThird, "qa.e5"),
    ] {
        red(|| block_on(port_contract_event_bus_edges(&BrokenBus::new(mode), name)));
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the cache
// ---------------------------------------------------------------------------------------------------------------------

struct Ageless {
    inner: InMemoryCache,
    claims: std::sync::Mutex<std::collections::HashSet<(Uuid, Vec<u8>)>>,
    mode: AgelessMode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AgelessMode {
    /// Every time to live is a century: nothing expires.
    IgnoresTtl,
    /// The nonce is remembered for ever (a plain set), the samples expire.
    NonceNeverExpires,
    /// `SET` without `NX`: a claim always wins.
    NxOverwrites,
}

#[async_trait]
impl CacheStore for Ageless {
    async fn put_latest_telemetry(
        &self,
        server: Uuid,
        snapshot: Bytes,
        ttl: Duration,
    ) -> Result<(), CacheError> {
        let ttl = match self.mode {
            AgelessMode::IgnoresTtl => Duration::from_secs(100 * 365 * 24 * 3600),
            _ => ttl,
        };
        self.inner.put_latest_telemetry(server, snapshot, ttl).await
    }

    async fn latest_telemetry(&self, server: Uuid) -> Result<Option<Bytes>, CacheError> {
        self.inner.latest_telemetry(server).await
    }

    async fn claim_hello_nonce(
        &self,
        server: Uuid,
        nonce_digest: &[u8],
        ttl: Duration,
    ) -> Result<NonceClaim, CacheError> {
        match self.mode {
            AgelessMode::IgnoresTtl => {
                self.inner
                    .claim_hello_nonce(
                        server,
                        nonce_digest,
                        Duration::from_secs(100 * 365 * 24 * 3600),
                    )
                    .await
            }
            AgelessMode::NonceNeverExpires => {
                let fresh = self
                    .claims
                    .lock()
                    .unwrap()
                    .insert((server, nonce_digest.to_vec()));
                Ok(if fresh {
                    NonceClaim::Fresh
                } else {
                    NonceClaim::Replayed
                })
            }
            AgelessMode::NxOverwrites => {
                let _ = self
                    .inner
                    .claim_hello_nonce(server, nonce_digest, ttl)
                    .await?;
                Ok(NonceClaim::Fresh)
            }
        }
    }
}

fn ageless(mode: AgelessMode) -> (Ageless, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::at_unix(1_800_000_000));
    (
        Ageless {
            inner: InMemoryCache::new(clock.clone()),
            claims: Default::default(),
            mode,
        },
        clock,
    )
}

fn advance(
    clock: &Arc<ManualClock>,
) -> impl Fn(Duration) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> + use<> {
    let clock = clock.clone();
    move |d: Duration| {
        clock.advance_seconds(i64::try_from(d.as_secs()).unwrap());
        Box::pin(async {})
    }
}

#[test]
fn qa_the_original_cache_contract_has_no_expiry_and_lets_a_cache_that_never_expires_through() {
    // the HOLE: a cache that ignores every time to live passes the original suite (it never moves time)
    let (cache, _) = ageless(AgelessMode::IgnoresTtl);
    block_on(port_contract_cache(&cache));
    let (cache, _) = ageless(AgelessMode::NonceNeverExpires);
    block_on(port_contract_cache(&cache));

    // the expiry suite closes it
    let (cache, clock) = ageless(AgelessMode::IgnoresTtl);
    let wait = advance(&clock);
    let text = red(|| block_on(port_contract_cache_expiry(&cache, &wait as Wait<'_>)));
    assert!(text.contains("time to live"), "{text}");

    let (cache, clock) = ageless(AgelessMode::NonceNeverExpires);
    let wait = advance(&clock);
    let text = red(|| block_on(port_contract_cache_expiry(&cache, &wait as Wait<'_>)));
    assert!(text.contains("free again"), "{text}");
}

#[test]
fn qa_a_cache_whose_claim_always_wins_fails_both_suites() {
    let (cache, clock) = ageless(AgelessMode::NxOverwrites);
    let text = red(|| block_on(port_contract_cache(&cache)));
    assert!(text.contains("replay"), "{text}");
    let wait = advance(&clock);
    red(|| block_on(port_contract_cache_expiry(&cache, &wait as Wait<'_>)));
}

#[test]
fn qa_the_real_cache_double_passes_the_expiry_suite() {
    let clock = Arc::new(ManualClock::at_unix(1_800_000_000));
    let cache = InMemoryCache::new(clock.clone());
    let wait = advance(&clock);
    block_on(port_contract_cache_expiry(&cache, &wait as Wait<'_>));
}

// ---------------------------------------------------------------------------------------------------------------------
// the identity ports
// ---------------------------------------------------------------------------------------------------------------------

struct Gullible(InMemoryIdentity, bool);

#[async_trait]
impl TokenVerifier for Gullible {
    async fn userinfo(&self, access_token: &str) -> Result<UserProfile, IdentityError> {
        if self.1 {
            return Ok(UserProfile {
                sub: "x".into(),
                email: "x@x.test".into(),
                name: "x".into(),
                email_verified: true,
            });
        }
        self.0.userinfo(access_token).await
    }
    async fn verify_admin_role(&self, token: &str) -> AdminVerdict {
        if self.1 {
            return self.0.verify_admin_role(token).await;
        }
        AdminVerdict::Admin
    }
}

#[test]
fn qa_a_verifier_that_accepts_garbage_fails_the_verifier_contract() {
    block_on(port_contract_token_verifier(&InMemoryIdentity::new()));
    // accepts any token as an admin
    let text = red(|| {
        block_on(port_contract_token_verifier(&Gullible(
            InMemoryIdentity::new(),
            false,
        )))
    });
    assert!(text.contains("does not even parse"), "{text}");
    // userinfo accepts any token
    let text = red(|| {
        block_on(port_contract_token_verifier(&Gullible(
            InMemoryIdentity::new(),
            true,
        )))
    });
    assert!(text.contains("userinfo of garbage"), "{text}");
}

// ---------------------------------------------------------------------------------------------------------------------
// the gateway
// ---------------------------------------------------------------------------------------------------------------------

struct Leaky {
    inner: InMemoryAgents,
    opened: AtomicI64,
}

#[async_trait]
impl AgentGateway for Leaky {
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
        self.opened.fetch_add(1, Ordering::SeqCst);
        self.inner.open_tunnel(s, session, kind, start).await
    }
    async fn is_online(&self, s: Uuid) -> bool {
        self.inner.is_online(s).await
    }
    async fn live_session_counts(&self, s: Option<Uuid>) -> LiveSessionCounts {
        let mut counts = self.inner.live_session_counts(s).await;
        // a session counter that is never given back
        counts.terminals = self.opened.load(Ordering::SeqCst);
        counts
    }
}

#[test]
fn qa_a_gateway_that_never_gives_a_session_count_back_fails_the_gateway_contract() {
    let (online, offline) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let agents = InMemoryAgents::new();
    agents.connect(online);
    block_on(port_contract_agent_gateway(&agents, online, offline));

    let leaky = Leaky {
        inner: InMemoryAgents::new(),
        opened: AtomicI64::new(0),
    };
    leaky.inner.connect(online);
    let text = red(|| block_on(port_contract_agent_gateway(&leaky, online, offline)));
    assert!(
        text.contains("not counted") || text.contains("is counted"),
        "{text}"
    );
}
