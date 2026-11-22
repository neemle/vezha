//! Reconnect pacing of the agent stream (VEZHA-250, step 0: the tip's behaviour behind a seam).
//!
//! `run_agent_loop` used to sleep a literal 5 s after EVERY end of the stream, whatever the end
//! was. This module holds the decision "how long to wait" as a small pure type and the loop around
//! it with the clock, the sleeper and the random source injected, so the pacing is testable
//! without a server and without real waiting. In this step the policy is still the tip's: a fixed
//! 5 s for everything (the step 0 test pins that).

use std::convert::Infallible;
use std::future::Future;
use std::time::Duration;
use tokio::time::Instant;

/// The wait after an ordinary end of the stream (closed by the server, a transport error, a
/// refused connection).
pub const RECONNECT_DELAY: Duration = Duration::from_secs(5);

/// Why a stream ended, as far as the pacing is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
    /// The stream closed without a `SessionEvicted`.
    Closed,
    /// The server sent `SessionEvicted` (another stream of this server id replaced this one).
    Evicted,
}

/// The pacing state of the reconnect loop.
#[derive(Debug, Default)]
pub struct ReconnectBackoff {
    consecutive_evictions: u32,
}

impl ReconnectBackoff {
    pub const fn new() -> Self {
        Self { consecutive_evictions: 0 }
    }

    /// How long to wait before the next connection attempt.
    pub fn next_delay(&mut self, end: StreamEnd, connected_for: Duration, jitter_unit: f64) -> Duration {
        let _ = (end, connected_for, jitter_unit);
        self.consecutive_evictions = 0;
        RECONNECT_DELAY
    }
}

/// Connect, wait, connect again, for ever. `attempt` runs one connection to its end; `jitter` gives
/// a number in `[0, 1)` per decision.
pub async fn reconnect_loop<A, Fut, E, J>(mut attempt: A, mut jitter: J) -> Infallible
where
    A: FnMut() -> Fut,
    Fut: Future<Output = Result<StreamEnd, E>>,
    E: std::fmt::Display,
    J: FnMut() -> f64,
{
    let mut backoff = ReconnectBackoff::new();
    loop {
        let started = Instant::now();
        let result = attempt().await;
        let connected_for = started.elapsed();
        let (end, delay) = match &result {
            Ok(end) => (*end, backoff.next_delay(*end, connected_for, jitter())),
            Err(_) => (
                StreamEnd::Closed,
                backoff.next_delay(StreamEnd::Closed, connected_for, jitter()),
            ),
        };
        match (&result, end) {
            (Ok(_), StreamEnd::Closed) => {
                tracing::info!("Stream ended, reconnecting in {} seconds...", delay.as_secs());
            }
            (Ok(_), StreamEnd::Evicted) => {
                tracing::info!("Stream ended, reconnecting in {} seconds...", delay.as_secs());
            }
            (Err(e), _) => {
                tracing::error!("Stream error: {}, reconnecting in {} seconds...", e, delay.as_secs());
            }
        }
        tokio::time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Runs the loop on a paused clock (no real waiting) with an `attempt` that returns `ends` in
    /// turn (`None` = a transport error) and takes `up_for` of virtual time per connection;
    /// returns the gaps between the start of consecutive attempts minus the connection time.
    async fn waits(ends: Vec<Option<StreamEnd>>, up_for: Duration, jitter: f64) -> Vec<Duration> {
        let starts = Arc::new(Mutex::new(Vec::<Instant>::new()));
        let ends = Arc::new(Mutex::new(ends.into_iter().collect::<std::collections::VecDeque<_>>()));
        let (s, e) = (starts.clone(), ends.clone());
        let attempt = move || {
            let (s, e) = (s.clone(), e.clone());
            async move {
                s.lock().unwrap().push(Instant::now());
                tokio::time::sleep(up_for).await;
                let next = e.lock().unwrap().pop_front();
                match next {
                    Some(Some(end)) => Ok(end),
                    Some(None) => Err("boom"),
                    None => std::future::pending().await,
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(100_000), reconnect_loop(attempt, move || jitter)).await;
        let starts = starts.lock().unwrap().clone();
        starts.windows(2).map(|w| w[1] - w[0] - up_for).collect()
    }

    /// STEP 0 (VEZHA-250): on the tip, consecutive evictions reconnect every 5 s: no growth, and
    /// the wait does not depend on the random source (two different jitter values, same gaps).
    #[tokio::test(start_paused = true)]
    async fn step0_tip_consecutive_evictions_reconnect_every_five_seconds_no_growth_no_jitter() {
        let ends = vec![Some(StreamEnd::Evicted); 8];
        let low = waits(ends.clone(), Duration::ZERO, 0.0).await;
        let high = waits(ends, Duration::ZERO, 0.999).await;
        assert_eq!(low, vec![RECONNECT_DELAY; 8]);
        assert_eq!(high, low);
    }
}
