use super::*;

impl AgentHub {
    pub fn new() -> Arc<Self> {
        Self::with_flap_limit(EVICTION_FLAP_MAX)
    }

    /// A hub whose flap breaker allows `max_evictions` evictions per server per window.
    fn with_flap_limit(max_evictions: usize) -> Arc<Self> {
        Arc::new(Self {
            connections: RwLock::new(HashMap::new()),
            next_generation: AtomicU64::new(0),
            latest_telemetry: RwLock::new(HashMap::new()),
            command_waiters: Arc::new(RwLock::new(HashMap::new())),
            tunnel_senders: Arc::new(RwLock::new(HashMap::new())),
            nats_sessions: RwLock::new(HashMap::new()),
            tunnel_relay: TunnelRelayCounters::default(),
            telemetry_ingest: TelemetryIngestCounters::default(),
            ingest_mode_drops: Default::default(),
            ingest_gates: std::sync::Mutex::new(HashMap::new()),
            agent_frames: Arc::new(AgentFrameCounters::default()),
            tunnel_out_requires_owner: AtomicBool::new(tunnel_out_requires_owner_from_env()),
            nats_relays: RwLock::new(HashMap::new()),
            license_days: RwLock::new(HashMap::new()),
            viewer_counts: RwLock::new(HashMap::new()),
            stop_debounce: RwLock::new(HashMap::new()),
            nats_for_config: RwLock::new(None),
            cluster_collectors: RwLock::new(HashMap::new()),
            remote_on_demand: RwLock::new(HashMap::new()),
            eviction_log: Mutex::new(EvictionLog::new(max_evictions)),
            tunnel_send_timeout_ms: AtomicU64::new(
                u64::try_from(TUNNEL_SEND_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
            ),
            agent_send_timeout_ms: AtomicU64::new(
                u64::try_from(AGENT_SEND_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
            ),
            nats_publish_gate: PublishGate::new(NATS_PUBLISH_BOUND),
            redis_publish_gate: PublishGate::new(REDIS_PUBLISH_BOUND),
            redis_publish_failed_log: nats_dispatch::redis_failed_log_gate(),
            #[cfg(test)]
            stream_cleanups: AtomicU64::new(0),
            #[cfg(test)]
            panic_on_telemetry: AtomicBool::new(false),
            #[cfg(test)]
            store_gate: Mutex::new(None),
            #[cfg(test)]
            tunnel_gates: Mutex::new(Vec::new()),
        })
    }

    /// Get or create viewer counts for a server.
    async fn get_viewer_counts(&self, server_id: Uuid) -> Arc<ViewerCounts> {
        {
            let map = self.viewer_counts.read().await;
            if let Some(counts) = map.get(&server_id) {
                return counts.clone();
            }
        }
        let mut map = self.viewer_counts.write().await;
        map.entry(server_id)
            .or_insert_with(|| Arc::new(ViewerCounts::new()))
            .clone()
    }

    /// Increment viewer count for a feature (`processes`, `containers`, `services` or
    /// `web_stats`; any other name registers nothing and returns 0). Returns the new count.
    pub async fn increment_viewers(
        self: &Arc<Self>,
        server_id: Uuid,
        feature: &'static str,
    ) -> u32 {
        let counts = self.get_viewer_counts(server_id).await;
        let counter = match feature {
            "processes" => &counts.processes,
            "containers" => &counts.containers,
            "services" => &counts.services,
            "web_stats" => &counts.web_stats,
            _ => return 0,
        };
        let new_val = counter.fetch_add(1, Ordering::Relaxed) + 1;
        // The count is taken and the waits below can be dropped (a caller that left, a timeout, a panic): from here until the count
        // is handed to the caller the guard gives it back (VEZHA-36 O6b, F-1: a join dropped in the push of a stuck agent kept its
        // count, no leave ever reached zero and the collector ran until the restart).
        let undo = ViewerJoinGuard::arm(self, server_id, feature);

        // Cancel any pending stop debounce for this feature
        {
            let mut debounce = self.stop_debounce.write().await;
            if let Some(token) = debounce.remove(&(server_id, feature)) {
                token.cancel();
            }
        }

        // If this is the first viewer (0→1), send ConfigUpdate immediately
        if new_val == 1 {
            self.push_collection_config(server_id).await;
        }
        undo.disarm();
        new_val
    }

    /// Decrement viewer count for a feature. If count reaches 0,
    /// debounce for 5 seconds before sending ConfigUpdate to stop collector.
    pub async fn decrement_viewers(self: &Arc<Self>, server_id: Uuid, feature: &'static str) {
        let counts = self.get_viewer_counts(server_id).await;
        let counter = match feature {
            "processes" => &counts.processes,
            "containers" => &counts.containers,
            "services" => &counts.services,
            "web_stats" => &counts.web_stats,
            _ => return,
        };
        let prev = counter.fetch_sub(1, Ordering::Relaxed);
        if prev <= 1 {
            // Went to 0 — debounce before stopping
            counter.store(0, Ordering::Relaxed); // clamp to 0
            let hub = self.clone();
            let cancel = tokio_util::sync::CancellationToken::new();
            {
                let mut debounce = self.stop_debounce.write().await;
                if let Some(old) = debounce.insert((server_id, feature), cancel.clone()) {
                    old.cancel();
                }
            }
            let cancel_clone = cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::time::sleep(StdDuration::from_secs(5)) => {
                        // No new viewer in 5s — send config update to stop collector
                        hub.push_collection_config(server_id).await;
                        hub.stop_debounce.write().await.remove(&(server_id, feature));
                    }
                    _ = cancel_clone.cancelled() => {
                        // Cancelled — a new viewer connected, don't stop
                    }
                }
            });
        }
    }

    /// Build and send a ConfigUpdate to the agent with current active collectors
    /// based on cluster config + viewer counts.
    pub(super) async fn push_collection_config(&self, server_id: Uuid) {
        let counts = self.get_viewer_counts(server_id).await;

        // Start with cluster-level enabled system metrics
        // (cloned out: the read guard must NOT live to the send at the end of this function, which
        // waits for room for up to the bound of `send_bounded` when the agent is stuck, and a
        // waiting writer (`set_cluster_collectors`, run by every server's policy loop) would hold
        // up every later reader behind it: VEZHA-200 QA)
        let cluster_collectors = self
            .cluster_collectors
            .read()
            .await
            .get(&server_id)
            .cloned();

        let mut active: Vec<i32> = Vec::new();

        // Map string collector names to proto enum values
        let name_to_feature = |name: &str| -> Option<i32> {
            match name {
                "cpu" => Some(grpc::CollectionFeature::Cpu as i32),
                "memory" => Some(grpc::CollectionFeature::Memory as i32),
                "disk_io" => Some(grpc::CollectionFeature::DiskIo as i32),
                "network" => Some(grpc::CollectionFeature::Network as i32),
                "filesystem" => Some(grpc::CollectionFeature::Filesystem as i32),
                "ssl" => Some(grpc::CollectionFeature::Ssl as i32),
                "web_stats" => Some(grpc::CollectionFeature::WebStats as i32),
                _ => None,
            }
        };

        if let Some(collectors) = cluster_collectors.filter(|c| !c.is_empty()) {
            // Use cluster-configured metrics only
            for name in collectors {
                if let Some(f) = name_to_feature(&name) {
                    active.push(f);
                }
            }
        } else {
            // No cluster config = enable all system metrics
            active.push(grpc::CollectionFeature::Cpu as i32);
            active.push(grpc::CollectionFeature::Memory as i32);
            active.push(grpc::CollectionFeature::DiskIo as i32);
            active.push(grpc::CollectionFeature::Network as i32);
            active.push(grpc::CollectionFeature::Filesystem as i32);
            active.push(grpc::CollectionFeature::Ssl as i32);
            active.push(grpc::CollectionFeature::WebStats as i32);
        }

        // On-demand features: merge local viewer presence + remote (NATS) on-demand
        let remote = self.remote_on_demand.read().await;
        let remote_cfg = remote.get(&server_id).cloned().unwrap_or_default();
        drop(remote);

        if counts.processes.load(Ordering::Relaxed) > 0
            || remote_cfg
                .active_features
                .contains(&(grpc::CollectionFeature::Processes as i32))
        {
            active.push(grpc::CollectionFeature::Processes as i32);
        }
        if counts.containers.load(Ordering::Relaxed) > 0
            || remote_cfg
                .active_features
                .contains(&(grpc::CollectionFeature::Containers as i32))
        {
            active.push(grpc::CollectionFeature::Containers as i32);
        }
        if counts.services.load(Ordering::Relaxed) > 0
            || remote_cfg
                .active_features
                .contains(&(grpc::CollectionFeature::Services as i32))
        {
            active.push(grpc::CollectionFeature::Services as i32);
        }
        // The web collectors (access-log tailer + Stream Web) are a system collector the cluster
        // policy may list, and also follow the viewers of `includeWebStats` / `includeStreamWeb`
        // (VEZHA-155): on while a viewer holds them, off after the last one, unless the cluster
        // runs them anyway (then they are already in the list: never twice).
        let web_stats = grpc::CollectionFeature::WebStats as i32;
        let web_viewers = counts.web_stats.load(Ordering::Relaxed) > 0
            || remote_cfg.active_features.contains(&web_stats);
        if web_viewers && !active.contains(&web_stats) {
            active.push(web_stats);
        }

        let local_proc = counts.processes.load(Ordering::Relaxed) > 0;
        let proc_limit = if local_proc {
            200
        } else {
            remote_cfg.process_entry_limit
        };
        let config_update = grpc::ServerToAgent {
            payload: Some(grpc::server_to_agent::Payload::ConfigUpdate(
                grpc::ConfigUpdate {
                    metric_config: Some(grpc::MetricConfig {
                        active_collectors: active.clone(),
                        process_entry_limit: proc_limit,
                        ..Default::default()
                    }),
                },
            )),
        };

        // Send via direct gRPC connection (ingress mode)
        // (the sender is cloned out of the lock first: see `sender_of`)
        // (the wait for room is bounded: a stuck agent loses its registration, VEZHA-200; the
        // error is the caller's to ignore, as it always was: the agent gets the next push)
        if let Some((generation, tx)) = self.sender_of(server_id).await {
            let _ = self
                .send_bounded(server_id, generation, &tx, Ok(config_update))
                .await;
        } else {
            // No direct connection — relay via NATS (business-api mode)
            let nats_guard = self.nats_for_config.read().await;
            if let Some(ref nats) = *nats_guard {
                // The ingress node ignores the system collectors of this message (it has the
                // cluster policy itself) and reads only the on-demand ones. This node has no
                // cluster policy, so its default list always names the web collectors: they
                // travel in a field of their own, true only while a viewer of THIS node holds
                // them (VEZHA-155). A node without the field (an older one) reads as no viewer.
                let payload = serde_json::json!({
                    "active_collectors": active,
                    "web_stats_viewers": counts.web_stats.load(Ordering::Relaxed) > 0,
                    "process_entry_limit": proc_limit,
                });
                let _ = crate::nats_calls::publish_config(
                    &**nats,
                    server_id,
                    serde_json::to_vec(&payload).unwrap_or_default(),
                )
                .await;
            }
        }
    }

    /// Store cluster-level enabled collectors for a server.
    pub async fn set_cluster_collectors(&self, server_id: Uuid, collectors: Vec<String>) {
        self.cluster_collectors
            .write()
            .await
            .insert(server_id, collectors);
    }

    /// Set the NATS client for config relay (called during init).
    pub async fn set_nats_for_config(&self, nats: crate::SharedBus) {
        *self.nats_for_config.write().await = Some(nats);
    }

    pub async fn set_license_days(&self, server_id: Uuid, days: f64) {
        self.license_days.write().await.insert(server_id, days);
    }

    pub async fn get_license_days(&self, server_id: Uuid) -> Option<f64> {
        self.license_days.read().await.get(&server_id).copied()
    }

    /// Start a NATS relay for this server if one isn't already running.
    pub async fn ensure_nats_relay(
        self: &Arc<Self>,
        server_id: Uuid,
        nats: Option<crate::SharedBus>,
    ) {
        let mut relays = self.nats_relays.write().await;
        if relays.contains_key(&server_id) {
            return; // already running
        }
        let cancel = tokio_util::sync::CancellationToken::new();
        relays.insert(server_id, cancel.clone());
        drop(relays);

        let hub = self.clone();
        tokio::spawn(async move {
            run_nats_command_listener(nats, hub.clone(), server_id, cancel).await;
            hub.nats_relays.write().await.remove(&server_id);
            info!(%server_id, "NATS relay fully removed");
        });
    }

    /// Stop the NATS relay for a server (only when truly removing).
    #[allow(dead_code)] // kept for future server-delete cleanup path
    pub async fn stop_nats_relay(&self, server_id: Uuid) {
        if let Some(cancel) = self.nats_relays.write().await.remove(&server_id) {
            cancel.cancel();
        }
    }
}

impl AgentHub {
    /// TEST ONLY (VEZHA-175): a hub whose flap breaker allows `max` evictions per window
    /// (`usize::MAX`: the breaker is off).
    #[cfg(test)]
    pub(crate) fn new_with_flap_limit(max: usize) -> Arc<Self> {
        Self::with_flap_limit(max)
    }
}
