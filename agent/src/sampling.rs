//! The 1 Hz sampling loop of a stream (VEZHA-208 S0): what `run_stream` spawned inline, as a function
//! of its own.
//!
//! Every second it reads the ingest mode the backend set. In `Active` mode it takes one telemetry
//! sample (the sampler is a closure the caller gives: today `metrics::collect_telemetry_sample`) and
//! sends it; in any other mode it sends a heartbeat every tenth second. It ends when the outbound
//! channel is closed. The knobs are shared cells that the message loop updates (`PolicyUpdate`,
//! `ConfigUpdate`) and this loop reads on every tick.

use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::wire::{
    agent_to_server, AgentToServer, HeartbeatEvent, IngestMode, ProcessWatch, TelemetrySample,
};

/// The cells the message loop writes and this loop reads.
#[derive(Clone)]
pub struct LoopKnobs {
    pub topn: Arc<AtomicU32>,
    pub ingest: Arc<AtomicI32>,
    pub watches: Arc<Mutex<Vec<ProcessWatch>>>,
    pub entry_limit: Arc<AtomicU32>,
    pub favorites: Arc<Mutex<Vec<String>>>,
    pub features: Arc<Mutex<Vec<i32>>>,
}

/// What one sample is taken with: the identity of the stream, the tick, and a snapshot of the knobs.
pub struct SampleRequest<'a> {
    pub server_id: &'a str,
    pub session_id: &'a str,
    pub seq: u64,
    pub topn: usize,
    pub watches: &'a [ProcessWatch],
    pub entry_limit: usize,
    pub favorites: &'a [String],
    pub features: &'a [i32],
}

/// Run the loop until the channel is closed.
pub async fn run(
    tx: mpsc::Sender<AgentToServer>,
    server_id: String,
    session_id: String,
    knobs: LoopKnobs,
    mut sample: impl FnMut(&SampleRequest<'_>) -> TelemetrySample,
) {
    let mut seq: u64 = 0;
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        interval.tick().await;
        seq += 1;

        let mode = IngestMode::try_from(knobs.ingest.load(Ordering::Relaxed))
            .unwrap_or(IngestMode::Ignore);

        if mode == IngestMode::Active {
            let topn = knobs.topn.load(Ordering::Relaxed) as usize;
            let entry_limit = knobs.entry_limit.load(Ordering::Relaxed) as usize;
            let active_watches = {
                let guard = knobs.watches.lock().unwrap_or_else(|e| e.into_inner());
                guard.clone()
            };
            let active_favorites = {
                let guard = knobs.favorites.lock().unwrap_or_else(|e| e.into_inner());
                guard.clone()
            };
            let active_features = {
                let guard = knobs.features.lock().unwrap_or_else(|e| e.into_inner());
                guard.clone()
            };
            let sample = sample(&SampleRequest {
                server_id: &server_id,
                session_id: &session_id,
                seq,
                topn,
                watches: &active_watches,
                entry_limit,
                favorites: &active_favorites,
                features: &active_features,
            });

            if tx
                .send(AgentToServer {
                    payload: Some(agent_to_server::Payload::Telemetry(sample)),
                })
                .await
                .is_err()
            {
                break;
            }
        } else if seq.is_multiple_of(10) {
            // Heartbeat every 10 seconds in IGNORE mode
            if tx
                .send(AgentToServer {
                    payload: Some(agent_to_server::Payload::Heartbeat(HeartbeatEvent {
                        server_id: server_id.clone(),
                        session_id: session_id.clone(),
                        seq,
                        timestamp: Some(prost_types::Timestamp::from(std::time::SystemTime::now())),
                    })),
                })
                .await
                .is_err()
            {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests;
