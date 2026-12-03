//! Helpers of the S9b QA database tests (VEZHA-208): a policy evaluator over a database of the test's own, small
//! counters over its tables, and the retry loop of a caller that meets `Busy` or a lost connection.
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_application::testing::{ManualClock, POLICY_T0};
use vezha_application::{Backoff, Jitter, Pause, PolicyError, PolicyEvaluator};
use vezha_domain::notification_policy::{
    Alert, AlertKey, Event, PolicySet, Route, Severity, Target,
};

use super::favorites_db::FavoritesDb;
use super::policy_db::{policy_store, text_of, world};

pub fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

pub fn chan(n: u128) -> Target {
    Target::Channel(id(n))
}

pub fn akey(cluster: Uuid, n: usize) -> AlertKey {
    AlertKey {
        cluster,
        server: id(2),
        rule: id(100 + n as u128),
        dim: format!("d{n}"),
    }
}

pub fn breach(key: &AlertKey) -> Event {
    Event::Breach(Alert {
        key: key.clone(),
        severity: Severity::Warning,
        labels: BTreeMap::new(),
        flapping: false,
    })
}

/// A pause that sleeps on the test's runtime: what a composition root hands the evaluator.
pub struct TokioPause;

#[async_trait]
impl Pause for TokioPause {
    async fn pause(&self, delay: Duration) {
        tokio::time::sleep(delay).await;
    }
}

/// A jitter from a xorshift64* generator that every task of a test shares (lock-free).
pub struct XorJitter(AtomicU64);

impl XorJitter {
    pub fn seeded(seed: u64) -> Self {
        XorJitter(AtomicU64::new(seed | 1))
    }
}

impl Jitter for XorJitter {
    fn below(&self, bound: u64) -> u64 {
        let step = |mut x: u64| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            Some(x)
        };
        let drawn = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, step);
        let state = drawn.unwrap_or(1);
        state.wrapping_mul(0x2545_F491_4F6C_DD1D) % bound.max(1)
    }
}

/// The backoff a production caller would use: the default bounds, a real sleep, a random draw.
pub fn real_backoff(seed: u64) -> Backoff {
    Backoff::new(Arc::new(TokioPause), Arc::new(XorJitter::seeded(seed)))
}

/// One number out of the database (`sql` is a `SELECT` of one value).
pub async fn count(db: &FavoritesDb, sql: &str) -> i64 {
    let text = text_of(db, &format!("SELECT ({sql})::text AS text")).await;
    text.parse().expect("a number")
}

/// How many outbox rows of the notice kind `kind` (`Alert`, `Escalation`, `Clear`, ...).
pub async fn outbox_of_kind(db: &FavoritesDb, kind: &str) -> i64 {
    let sql = "SELECT count(*) FROM notification_policy_outbox";
    count(
        db,
        &format!("{sql} WHERE notice->'body'->>'kind' = '{kind}'"),
    )
    .await
}

pub async fn log_rows(db: &FavoritesDb, word: &str) -> i64 {
    let sql = "SELECT count(*) FROM notification_policy_log";
    count(db, &format!("{sql} WHERE word = '{word}'")).await
}

pub async fn alert_rows(db: &FavoritesDb) -> i64 {
    let sql = "SELECT count(*) FROM notification_policy_rows";
    count(db, &format!("{sql} WHERE family = 'alert'")).await
}

/// A database of its own, a cluster in it, an evaluator on a pool of `pool` connections, and the clock it reads.
pub struct Setup {
    pub db: FavoritesDb,
    pub cluster: Uuid,
    pub clock: Arc<ManualClock>,
    pub eval: PolicyEvaluator,
    pub fixture: super::policy_db::RealPolicyFixture,
}

impl Setup {
    /// The cluster has this `route` as its policy and its full tick has run.
    pub async fn with_route(pool: usize, route: Route) -> Self {
        Self::with_backoff(pool, route, real_backoff(0x5eed)).await
    }

    /// The same, with the evaluator waiting between attempts as `backoff` says.
    pub async fn with_backoff(pool: usize, route: Route, backoff: Backoff) -> Self {
        let (db, fixture, cluster) = world().await;
        let clock = Arc::new(ManualClock::at_unix(POLICY_T0));
        let eval = PolicyEvaluator::new(policy_store(&db, pool), clock.clone(), backoff);
        eval.save_policy(cluster, &PolicySet::routed(vec![route]), 0)
            .await
            .expect("save");
        eval.tick_due(10).await.expect("the full tick");
        Setup {
            db,
            cluster,
            clock,
            eval,
            fixture,
        }
    }
}

#[derive(Default)]
pub struct Counters {
    pub busy: AtomicUsize,
    pub errors: AtomicUsize,
}

impl Counters {
    pub fn busy(&self) -> usize {
        self.busy.load(Ordering::Relaxed)
    }

    pub fn errors(&self) -> usize {
        self.errors.load(Ordering::Relaxed)
    }
}

/// Repeats `call` until it answers, counting `Busy` and errors; panics after `cap` attempts.
pub async fn until_ok<F, Fut, T>(counters: &Counters, cap: usize, call: F) -> T
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<T, PolicyError>>,
{
    for _ in 0..cap {
        match call().await {
            Ok(done) => return done,
            Err(PolicyError::Busy) => {
                counters.busy.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                counters.errors.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
        }
    }
    panic!("no answer after {cap} attempts");
}

/// Runs `make(i)` for `i` in `0..n` as tasks of their own, all at once, and waits for every one.
pub async fn race<F, Fut>(n: usize, make: F)
where
    F: Fn(usize) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let tasks: Vec<_> = (0..n).map(|i| tokio::spawn(make(i))).collect();
    for task in tasks {
        task.await.expect("a task");
    }
}

/// `event` applied to `key` of `cluster` as a routed event, until it answers.
pub async fn apply(eval: &PolicyEvaluator, counters: &Counters, cluster: Uuid, event: Event) {
    let rule = vezha_application::RulePolicy::Routed;
    until_ok(counters, 2_000, || {
        eval.on_event(cluster, &rule, event.clone())
    })
    .await;
}
