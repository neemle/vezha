//! VEZHA-29 S-RAW-12, test support: a connection of a test that is also the two ports.
//!
//! Before the slice the characterization tests of the personal channel path called the backend's helpers (`take_email_verify_attempt`,
//! `reserve_email_verify_send`, `insert_notification_channel`, ..) with a bare `tokio_postgres::Client` (or a pooled connection) of the
//! test's own, and probed the tables with the same client. The helpers take the PORTS now. [`StoreClient`] is the minimal change of those
//! tests: it DEREFS to the `tokio_postgres::Client` the test probes with (the SQL of the probes is the test's own, as before) and it IS the
//! two ports, over the REAL adapters (`PgPersonalChannels`, `PgMailGuard`) on a pool of its own on the same database, so every
//! assertion of the old tests (the exact counts under forty connections, the exact `Retry-After` of a refusal, the lock key) now runs
//! against the adapter.
//!
//! A `StoreClient` has a pool of ONE connection: forty clients racing are forty connections, as forty `tokio_postgres` clients were.

use std::ops::Deref;
use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_adapter_postgres::{PgConfig, PgMailGuard, PgPersonalChannels, PgPool};
use vezha_application::RepoError;
use vezha_application::mail_guard::{MailGuard, SendDecision, SendKey};
use vezha_application::personal_channels::{
    ChannelInsert, CreateStep, DeadLetterRecord, DeleteStep, LifetimeAttempt, NewPersonalChannel,
    PersonalChannel, PersonalChannels, StepError, VerifyAttempt, VerifyStep,
};
use vezha_domain::datetime::Timestamp;

/// The two real adapters over `size` connections of the database at `url`.
pub(crate) fn adapters(url: &str, size: usize) -> (Arc<PgPersonalChannels>, Arc<PgMailGuard>) {
    let config = PgConfig::new(url, size).expect("a usable connection string");
    let pool = PgPool::build(&config).expect("the adapter's pool");
    (
        Arc::new(PgPersonalChannels::new(pool.clone())),
        Arc::new(PgMailGuard::new(pool)),
    )
}

/// A `tokio_postgres` client of the test that is also the two ports.
pub(crate) struct StoreClient {
    client: tokio_postgres::Client,
    personal: Arc<PgPersonalChannels>,
    guard: Arc<PgMailGuard>,
}

impl StoreClient {
    pub(crate) async fn connect(url: &str, label: &str) -> StoreClient {
        let (personal, guard) = adapters(url, 1);
        StoreClient {
            client: crate::connect_postgres(url, label)
                .await
                .expect("connect to the test database"),
            personal,
            guard,
        }
    }
}

impl Deref for StoreClient {
    type Target = tokio_postgres::Client;

    fn deref(&self) -> &tokio_postgres::Client {
        &self.client
    }
}

#[async_trait]
impl PersonalChannels for StoreClient {
    async fn create_channel(
        &self,
        channel: &NewPersonalChannel,
        cap: i64,
    ) -> Result<ChannelInsert, StepError<CreateStep>> {
        self.personal.create_channel(channel, cap).await
    }

    async fn list_channels(&self, user: Uuid) -> Result<Vec<PersonalChannel>, RepoError> {
        self.personal.list_channels(user).await
    }

    async fn find_channel(&self, id: Uuid) -> Result<Option<PersonalChannel>, RepoError> {
        self.personal.find_channel(id).await
    }

    async fn channel_owner(&self, id: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.personal.channel_owner(id).await
    }

    async fn rename_channel(
        &self,
        id: Uuid,
        user: Uuid,
        display_name: Option<&str>,
    ) -> Result<Option<PersonalChannel>, RepoError> {
        self.personal.rename_channel(id, user, display_name).await
    }

    async fn delete_channel(&self, id: Uuid) -> Result<(), StepError<DeleteStep>> {
        self.personal.delete_channel(id).await
    }

    async fn resend_guard_expiry(&self, channel: Uuid) -> Result<Option<Timestamp>, RepoError> {
        self.personal.resend_guard_expiry(channel).await
    }

    async fn store_verification_code(
        &self,
        channel: Uuid,
        code: &str,
        expires_at: Timestamp,
    ) -> Result<(), RepoError> {
        self.personal
            .store_verification_code(channel, code, expires_at)
            .await
    }

    async fn take_verify_attempt(
        &self,
        channel: Uuid,
        now: Timestamp,
        max_attempts: i32,
    ) -> Result<VerifyAttempt, RepoError> {
        self.personal
            .take_verify_attempt(channel, now, max_attempts)
            .await
    }

    async fn take_lifetime_attempt(
        &self,
        channel: Uuid,
        now: Timestamp,
        locked_until: Timestamp,
        failure_cap: i32,
    ) -> Result<LifetimeAttempt, RepoError> {
        self.personal
            .take_lifetime_attempt(channel, now, locked_until, failure_cap)
            .await
    }

    async fn verify_channel(&self, channel: Uuid) -> Result<(), StepError<VerifyStep>> {
        self.personal.verify_channel(channel).await
    }

    async fn sweep_expired_telegram_links(
        &self,
        older_than_secs: i64,
        limit: i64,
    ) -> Result<u64, RepoError> {
        self.personal
            .sweep_expired_telegram_links(older_than_secs, limit)
            .await
    }

    async fn store_telegram_link(
        &self,
        id: Uuid,
        user: Uuid,
        token_hash: &str,
        expires_at: Timestamp,
    ) -> Result<(), RepoError> {
        self.personal
            .store_telegram_link(id, user, token_hash, expires_at)
            .await
    }

    async fn redeem_telegram_link(
        &self,
        spellings: &[String],
        channel_id: Uuid,
        config_json: &str,
    ) -> Result<Option<Uuid>, RepoError> {
        self.personal
            .redeem_telegram_link(spellings, channel_id, config_json)
            .await
    }

    async fn record_dead_letter(
        &self,
        user: Uuid,
        config_json: &str,
        letter: &DeadLetterRecord,
        keep: i64,
    ) -> Result<Option<Uuid>, RepoError> {
        self.personal
            .record_dead_letter(user, config_json, letter, keep)
            .await
    }
}

#[async_trait]
impl MailGuard for StoreClient {
    async fn take_day_slot(&self, day_start: Timestamp, ceiling: i64) -> Result<bool, RepoError> {
        self.guard.take_day_slot(day_start, ceiling).await
    }

    async fn purge_day_slots(&self, before: Timestamp) -> Result<u64, RepoError> {
        self.guard.purge_day_slots(before).await
    }

    async fn release_day_slot(&self, day_start: Timestamp) -> Result<(), RepoError> {
        self.guard.release_day_slot(day_start).await
    }

    async fn reserve_send(
        &self,
        key: &SendKey,
        now: Timestamp,
        per_hour: i64,
        per_day: i64,
    ) -> Result<SendDecision, RepoError> {
        self.guard.reserve_send(key, now, per_hour, per_day).await
    }

    async fn purge_sends(&self, key: &SendKey, before: Timestamp) -> Result<u64, RepoError> {
        self.guard.purge_sends(key, before).await
    }

    async fn refund_user_send(&self, user: Uuid, at: Timestamp) -> Result<(), RepoError> {
        self.guard.refund_user_send(user, at).await
    }
}

/// A pool of `size` places on the test database that is the personal-channel port over the REAL adapter and still hands out its places
/// (the storm and cancel tests count them: "no place of the pool was lost"). `with_acquire_limit` is the adapter's acquire bound.
#[derive(Clone)]
pub(crate) struct ChannelPool {
    pub(crate) store: Arc<PgPersonalChannels>,
    pool: PgPool,
    url: String,
    size: usize,
}

impl ChannelPool {
    pub(crate) fn new(url: &str, size: usize, acquire: Option<std::time::Duration>) -> ChannelPool {
        let mut config = PgConfig::new(url, size).expect("a usable connection string");
        if let Some(acquire) = acquire {
            // (the acquire bound is never raised without the connect bound: the rule of `pg2c4_bounds_tests`)
            config.acquire_timeout = acquire;
            config.connect_timeout = acquire;
        }
        let pool = PgPool::build(&config).expect("the adapter's pool");
        ChannelPool {
            store: Arc::new(PgPersonalChannels::new(pool.clone())),
            pool,
            url: url.to_string(),
            size,
        }
    }

    /// The same pool with another acquire bound (a storm of 2000 creates queues behind ten places).
    pub(crate) fn with_acquire_limit(self, limit: std::time::Duration) -> ChannelPool {
        // (the bound is part of the pool's configuration: the pool is built again, on the same URL and size)
        ChannelPool::new(&self.url, self.size, Some(limit))
    }

    /// One place of the pool, as the old in-tree pool's `get` gave one.
    pub(crate) async fn get(
        &self,
    ) -> Result<vezha_adapter_postgres::PooledConn, vezha_adapter_postgres::RepoError> {
        self.pool.get().await
    }
}
