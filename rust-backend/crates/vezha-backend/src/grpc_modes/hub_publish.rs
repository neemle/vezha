use super::*;

impl AgentHub {
    /// Runs one NATS publish of an agent's inbound loop with the bound and the pause of
    /// [`PublishGate::run`] (VEZHA-171): `publish` resolves to whether the client took the message
    /// (the client's send is cancel safe, a cancelled one queues nothing).
    pub(super) async fn publish_to_nats_bounded(
        &self,
        what: &'static str,
        publish: impl Future<Output = bool>,
    ) -> bool {
        self.nats_publish_gate
            .run(&self.tunnel_relay.nats_publish_dropped, what, publish)
            .await
    }

    /// The `SET` of a telemetry sample into Redis, bounded the same way (VEZHA-171).
    pub(super) async fn publish_to_redis_bounded(
        &self,
        publish: impl Future<Output = bool>,
    ) -> bool {
        self.redis_publish_gate
            .run(
                &self.tunnel_relay.redis_publish_dropped,
                "telemetry to Redis",
                publish,
            )
            .await
    }

    /// TEST ONLY (VEZHA-171): the bound of one NATS publish of an agent's inbound loop.
    #[cfg(test)]
    pub(crate) fn set_nats_publish_bound(&self, bound: StdDuration) {
        let millis = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
        self.nats_publish_gate
            .bound_ms
            .store(millis, Ordering::Relaxed);
    }

    /// TEST ONLY (VEZHA-171): the bound of one telemetry `SET` into Redis.
    #[cfg(test)]
    pub(crate) fn set_redis_publish_bound(&self, bound: StdDuration) {
        let millis = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
        self.redis_publish_gate
            .bound_ms
            .store(millis, Ordering::Relaxed);
    }
}
