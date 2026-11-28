//! The NATS watch for a second evaluator (VEZHA-34 D3b-W): each process publishes a random instance id every
//! [`PRESENCE_INTERVAL`] on [`PRESENCE_SUBJECT`] and logs an error when it hears another id. The pure part (the tracker that
//! decides when to say so, the beat text and its reader) is `vezha_domain::alerting_window`; what is here is the I/O: the NATS
//! client, the subscription, the timer and the task. It moved out of `alert_window.rs` (the in-memory window runner, layer
//! `application`) into its own file so that the NATS client has a file in layer `adapters` (`ci/arch/architecture.toml`).
//!
//! The error line keeps the target it always had, `vezha_backend::alert_window` (the module this code was in), so a log filter
//! written for it still matches; the characterization pins the whole line (`alert_window/tests/d34b.rs`).

use super::AbortOnDrop;
use std::time::{Duration, Instant};
use tracing::error;
use uuid::Uuid;
use vezha_domain::alerting_window::{PresenceTracker, parse_presence_beat, presence_beat};

/// The NATS subject the evaluators announce themselves on.
pub(crate) const PRESENCE_SUBJECT: &str = "vezha.alert-evaluator.presence";

/// How often an evaluator announces itself.
pub(crate) const PRESENCE_INTERVAL: Duration = Duration::from_secs(10);

/// Announces this evaluator on NATS and listens for others: logs an error when another one is
/// alive. Runs until the returned handle is dropped (it aborts the task, as the rule-change
/// watcher's does: the beat ends with the evaluator). Best effort: a NATS error only skips a beat.
pub(crate) fn spawn_presence_watch(nats: async_nats::Client) -> AbortOnDrop {
    use futures_util::StreamExt;
    let own = Uuid::new_v4();
    AbortOnDrop(tokio::spawn(async move {
        let started = Instant::now();
        let mut tracker = PresenceTracker::new(own);
        let mut sub = nats.subscribe(PRESENCE_SUBJECT).await.ok();
        let mut beat = tokio::time::interval(PRESENCE_INTERVAL);
        loop {
            tokio::select! {
                _ = beat.tick() => {
                    let _ = nats.publish(PRESENCE_SUBJECT, presence_beat(own).into()).await;
                }
                msg = async {
                    match sub.as_mut() {
                        Some(s) => s.next().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let Some(msg) = msg else {
                        sub = None;
                        continue;
                    };
                    let Some(instance) = parse_presence_beat(&msg.payload) else { continue };
                    let now_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
                    if let Some(others) = tracker.heard(instance, now_ms) {
                        error!(
                            target: "vezha_backend::alert_window",
                            others,
                            "alert_eval: another alert-evaluator is running; the sliding windows are per process, so this is only correct while every evaluator receives every sample (no NATS queue group); with a queue group alerts would silently stop firing. Run ONE alert-evaluator"
                        );
                    }
                }
            }
        }
    }))
}
