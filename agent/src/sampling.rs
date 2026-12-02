//! The 1 Hz sampling loop of a stream (VEZHA-208 S0, S1): what `run_stream` spawned inline, as a
//! function of its own, writing to the `MetricSink` port.
//!
//! Every second it reads the ingest mode the backend set. In `Active` mode it asks the scheduler for
//! what is due (S1: the collectors of the registry, each at its own interval; the sampler closure of
//! S0 is gone), assembles one telemetry sample from their output and publishes it; in any other mode
//! it publishes a heartbeat every tenth second. It ends when the sink is closed. The knobs are shared
//! cells that the message loop updates (`PolicyUpdate`, `ConfigUpdate`) and this loop reads on every
//! tick; which collectors are switched on is the registry's state, which the message loop updates
//! through `ConfigUpdate` as well.

use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::ports::collector::{CollectCtx, Samples};
use crate::ports::metric::{MetricFrame, MetricSink};
use crate::ports::scheduler::Scheduler;
use crate::wire::{HeartbeatEvent, IngestMode, ProcessWatch, TelemetrySample};

/// The cells the message loop writes and this loop reads.
#[derive(Clone)]
pub struct LoopKnobs {
    pub topn: Arc<AtomicU32>,
    pub ingest: Arc<AtomicI32>,
    pub watches: Arc<Mutex<Vec<ProcessWatch>>>,
    pub entry_limit: Arc<AtomicU32>,
    pub favorites: Arc<Mutex<Vec<String>>>,
}

/// One telemetry sample of a stream out of what the collectors returned: the identity of the
/// stream and the tick, the time it was assembled, and the outputs in the order the registry listed
/// the collectors.
pub fn assemble(server_id: &str, session_id: &str, seq: u64, samples: Samples) -> TelemetrySample {
    TelemetrySample {
        server_id: server_id.to_string(),
        session_id: session_id.to_string(),
        seq,
        timestamp: Some(prost_types::Timestamp::from(std::time::SystemTime::now())),
        metrics: samples.metrics,
        process_groups: samples.process_groups,
        process_entries: samples.process_entries,
        services: samples.services,
        containers: samples.containers,
        web_stats: samples.web_stats,
        stream_web: samples.stream_web,
        web_discovery: samples.web_discovery,
    }
}

/// Run the loop until the sink is closed.
pub async fn run(
    sink: Arc<dyn MetricSink>,
    server_id: String,
    session_id: String,
    knobs: LoopKnobs,
    mut scheduler: Scheduler,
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
            let (samples, _report) = scheduler
                .collect(CollectCtx {
                    seq,
                    topn,
                    entry_limit,
                    watches: active_watches,
                    favorites: active_favorites,
                })
                .await;
            let sample = assemble(&server_id, &session_id, seq, samples);

            if sink
                .publish(MetricFrame::Telemetry(Box::new(sample)))
                .await
                .is_err()
            {
                break;
            }
        } else if seq.is_multiple_of(10) {
            // Heartbeat every 10 seconds in IGNORE mode
            let beat = HeartbeatEvent {
                server_id: server_id.clone(),
                session_id: session_id.clone(),
                seq,
                timestamp: Some(prost_types::Timestamp::from(std::time::SystemTime::now())),
            };
            if sink.publish(MetricFrame::Heartbeat(beat)).await.is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod qa_tests;
