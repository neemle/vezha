//! TEST-ONLY harness that runs the REAL alert evaluator worker (`alert_eval::run`)
//! against in-process stand-ins (VEZHA-47).
//!
//! In production the evaluator subscribes to `vezha.telemetry.accepted` on NATS,
//! keeps its sliding window in Redis, reads the rules and writes incidents in the
//! business database, copies samples to / from the metrics database, and
//! publishes `vezha.incident.*` / `vezha.notification.request` back on NATS. Here
//! `nats_stub` and `redis_stub` stand in for the two servers and the databases
//! are disposable Postgres databases, so a test can play "an agent reported
//! telemetry" ([`Pipeline::send`]) and read what the production code did: the
//! incident rows, the events, the published messages, the Redis window.
//!
//! The business database must already hold the schema and whatever rows the
//! test needs; the metrics database must hold `metric_samples` (see
//! [`create_metric_tables`]).

use std::collections::HashMap;
use std::time::Duration;

use uuid::Uuid;

use crate::nats_stub::NatsStub;
use crate::pg_test_harness::TestDb;
use crate::redis_stub::RedisStub;
use crate::{PgPool, alert_eval, connect_postgres, connect_redis_at};

/// The subject the evaluator listens on.
pub(crate) const TELEMETRY_SUBJECT: &str = "vezha.telemetry.accepted";

/// Creates the tables of the metrics database (names and columns of
/// `METRICS_SCHEMA_SQL`, without the TimescaleDB storage features).
pub(crate) async fn create_metric_tables(db: &TestDb) {
    let client = connect_postgres(db.url(), "pipeline-metrics-ddl")
        .await
        .expect("connect to the metrics stand-in");
    client
        .batch_execute(
            "CREATE TABLE metric_samples (
                 server_id TEXT NOT NULL, metric_key TEXT NOT NULL,
                 metric_value DOUBLE PRECISION NOT NULL,
                 recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                 labels_json TEXT NOT NULL DEFAULT '');",
        )
        .await
        .expect("create metric_samples");
}

/// The deadline of the two polls below, in rounds of 20 ms: a minute. It only bounds a wait for
/// an event that never comes (a failure); an event that does come ends the wait at once, however
/// slow the host is (VEZHA-228: ten seconds were not enough for the evaluator under load).
const POLL_ROUNDS: usize = 3000;

/// Polls `condition` every 20 ms for up to a minute ([`POLL_ROUNDS`]).
pub(crate) async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..POLL_ROUNDS {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Like [`wait_until`] for a condition that needs an `await`.
pub(crate) async fn wait_for<F, Fut>(what: &str, mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..POLL_ROUNDS {
        if condition().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The running evaluator and the servers it talks to.
pub(crate) struct Pipeline {
    pub(crate) nats: NatsStub,
    pub(crate) redis: RedisStub,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Pipeline {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Pipeline {
    /// Starts the stubs and spawns `alert_eval::run` on them; returns once the
    /// worker is subscribed.
    pub(crate) async fn start(business_url: &str, metrics_url: &str) -> Pipeline {
        let nats = NatsStub::start().await;
        let redis = RedisStub::start().await;
        let business = PgPool::new(business_url, "pipeline-business")
            .await
            .expect("business pool");
        let metrics = PgPool::new(metrics_url, "pipeline-metrics")
            .await
            .expect("metrics pool");
        let redis_conn = connect_redis_at(redis.url())
            .await
            .expect("connect to the Redis stub");
        let client = async_nats::connect(nats.url())
            .await
            .expect("connect to the NATS stub");
        let task = tokio::spawn(alert_eval::run(business, metrics, redis_conn, client));
        wait_until("the evaluator to subscribe", || {
            nats.subscriptions()
                .iter()
                .any(|subject| subject == TELEMETRY_SUBJECT)
        })
        .await;
        Pipeline { nats, redis, task }
    }

    /// Publishes one telemetry message as Ingress would: `metrics` are
    /// `(key, labels, value)`. `cluster_id: None` makes the evaluator look the
    /// cluster up from the server.
    pub(crate) fn send(
        &self,
        server_id: Uuid,
        cluster_id: Option<Uuid>,
        session: &str,
        seq: u64,
        metrics: &[(&str, &[(&str, &str)], f64)],
    ) {
        let metrics: Vec<serde_json::Value> = metrics
            .iter()
            .map(|(key, labels, value)| {
                let labels: HashMap<&str, &str> = labels.iter().copied().collect();
                serde_json::json!({"metric_key": key, "labels": labels, "value": value})
            })
            .collect();
        let mut message = serde_json::json!({
            "server_id": server_id,
            "session_id": session,
            "seq": seq,
            "metrics": metrics,
        });
        if let Some(cluster_id) = cluster_id {
            message["cluster_id"] = serde_json::json!(cluster_id);
        }
        self.nats
            .inject(TELEMETRY_SUBJECT, message.to_string().as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_wait_helpers_return_when_the_condition_holds() {
        let mut calls = 0;
        wait_until("a counter", || {
            calls += 1;
            calls >= 3
        })
        .await;
        assert_eq!(calls, 3);
    }
}
