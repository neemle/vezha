//! The `MetricSink` adapter of the gRPC stream: frames go out as `AgentToServer` messages on the
//! outbound channel of the stream.

use tokio::sync::mpsc;

use crate::ports::command::BoxFuture;
use crate::ports::metric::{MetricFrame, MetricSink, SinkClosed};
use crate::wire::{agent_to_server, AgentToServer};

/// The outbound channel of one stream as a [`MetricSink`].
pub struct ChannelSink {
    tx: mpsc::Sender<AgentToServer>,
}

impl ChannelSink {
    pub fn new(tx: mpsc::Sender<AgentToServer>) -> Self {
        Self { tx }
    }
}

impl MetricSink for ChannelSink {
    fn publish(&self, frame: MetricFrame) -> BoxFuture<'_, Result<(), SinkClosed>> {
        let payload = match frame {
            MetricFrame::Telemetry(sample) => agent_to_server::Payload::Telemetry(*sample),
            MetricFrame::Heartbeat(beat) => agent_to_server::Payload::Heartbeat(beat),
        };
        Box::pin(async move {
            self.tx
                .send(AgentToServer {
                    payload: Some(payload),
                })
                .await
                .map_err(|_| SinkClosed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{HeartbeatEvent, TelemetrySample};

    /// A telemetry frame and a heartbeat frame come out as the matching payload, in order; once
    /// the receiver is gone the sink says it is closed.
    #[tokio::test]
    async fn frames_become_the_matching_payloads_and_a_closed_channel_is_reported() {
        let (tx, mut rx) = mpsc::channel(4);
        let sink = ChannelSink::new(tx);
        let sample = TelemetrySample {
            seq: 7,
            ..Default::default()
        };
        let beat = HeartbeatEvent {
            seq: 10,
            ..Default::default()
        };
        assert_eq!(
            sink.publish(MetricFrame::Telemetry(Box::new(sample))).await,
            Ok(())
        );
        assert_eq!(sink.publish(MetricFrame::Heartbeat(beat)).await, Ok(()));
        match rx.recv().await.and_then(|m| m.payload) {
            Some(agent_to_server::Payload::Telemetry(s)) => assert_eq!(s.seq, 7),
            other => panic!("{other:?}"),
        }
        match rx.recv().await.and_then(|m| m.payload) {
            Some(agent_to_server::Payload::Heartbeat(h)) => assert_eq!(h.seq, 10),
            other => panic!("{other:?}"),
        }
        drop(rx);
        assert_eq!(
            sink.publish(MetricFrame::Telemetry(Box::default())).await,
            Err(SinkClosed)
        );
    }
}
