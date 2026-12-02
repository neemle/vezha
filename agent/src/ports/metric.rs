//! The metric port: where the 1 Hz sampling loop puts what it produces (VEZHA-208 S0).
//!
//! The loop (`sampling`) knows nothing of the outbound channel of the gRPC stream: it publishes
//! frames to a [`MetricSink`] and stops when the sink is closed. The adapter of the stream
//! (`adapters::sink::ChannelSink`) wraps them into `AgentToServer` messages; a test gives a sink of
//! its own and reads what the loop produced. S1 puts the collectors and their scheduler behind the
//! same sink.

use crate::ports::command::BoxFuture;
use crate::wire::{HeartbeatEvent, TelemetrySample};

/// What the loop emits.
#[derive(Debug, Clone)]
pub enum MetricFrame {
    /// One telemetry sample (ingest mode `Active`).
    Telemetry(Box<TelemetrySample>),
    /// A liveness beat (every 10 s while the ingest mode is not `Active`).
    Heartbeat(HeartbeatEvent),
}

/// The sink does not take frames any more (the stream is gone): the loop ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkClosed;

pub trait MetricSink: Send + Sync {
    /// Hand one frame over. Waits while the sink is full (the backpressure of the stream is the
    /// pace of the loop, as it was); `Err` once the sink is closed.
    fn publish(&self, frame: MetricFrame) -> BoxFuture<'_, Result<(), SinkClosed>>;
}
