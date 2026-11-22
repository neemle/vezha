//! Reconnect pacing of the agent stream (VEZHA-250).
//!
//! `run_agent_loop` used to sleep a literal 5 s after EVERY end of the stream, a `SessionEvicted`
//! included. An eviction means the server holds ANOTHER live stream for this server id (a second
//! agent process, a cloned host image, an old and a new process during an upgrade); reconnecting
//! after 5 s evicts that other stream in turn, and the two agents then replace each other for ever
//! (VEZHA-175 measured 18 evictions in 90 s without the server's breaker). Fielded agents cannot be
//! changed, so the server breaker stays as the safety net; this is the agent side of the same
//! problem.
//!
//! The decision "how long to wait" is a small pure type, [`ReconnectBackoff`]; [`reconnect_loop`]
//! is the loop around it with the clock, the sleeper and the random source injected, so the pacing
//! is tested without a server and without real waiting (paused tokio clock).
//!
//! Policy:
//! - an ordinary end of the stream (closed by the server, a transport error, a refused
//!   connection) waits [`RECONNECT_DELAY`] (5 s), exactly as before, always;
//! - an eviction waits [`EVICTION_BASE_DELAY`] (30 s) for the first one, doubling for every
//!   further CONSECUTIVE eviction up to [`EVICTION_MAX_DELAY`] (5 min), each wait spread by
//!   [`EVICTION_JITTER_PERCENT`] (+/- 20 %) so two agents that evict each other do not stay in
//!   step; the jittered wait is never below [`EVICTION_MIN_DELAY`] and never above
//!   [`EVICTION_MAX_JITTERED_DELAY`];
//! - "consecutive" means: no connection has stayed up for [`STABLE_CONNECTION`] (10 min) since the
//!   series began. Only such a connection resets the counter. A short connection that ends some
//!   other way (a transport error, a refused connect) does NOT reset it: the flapping continues
//!   after it, so the series keeps its growth.

use std::convert::Infallible;
use std::future::Future;
use std::time::Duration;
use tokio::time::Instant;

/// The wait after an ordinary end of the stream (not an eviction): unchanged from before VEZHA-250.
pub const RECONNECT_DELAY: Duration = Duration::from_secs(5);

/// The nominal wait after the FIRST eviction of a series; every further consecutive eviction
/// doubles it.
pub const EVICTION_BASE_DELAY: Duration = Duration::from_secs(30);

/// The cap of the NOMINAL eviction wait (5 min). The jitter is applied on top of it, so the
/// absolute ceiling is [`EVICTION_MAX_JITTERED_DELAY`].
pub const EVICTION_MAX_DELAY: Duration = Duration::from_secs(300);

/// The jitter of an eviction wait, in percent of the nominal wait, symmetric: the wait is drawn
/// from `[nominal * (1 - 20 %), nominal * (1 + 20 %)]`.
pub const EVICTION_JITTER_PERCENT: u64 = 20;

/// The floor of an eviction wait: the base less the full jitter (24 s). The jitter alone cannot go
/// below it; it is also enforced, so no input can produce a shorter wait.
pub const EVICTION_MIN_DELAY: Duration =
    Duration::from_secs(EVICTION_BASE_DELAY.as_secs() * (100 - EVICTION_JITTER_PERCENT) / 100);

/// The ceiling of an eviction wait: the cap plus the full jitter (360 s).
pub const EVICTION_MAX_JITTERED_DELAY: Duration =
    Duration::from_secs(EVICTION_MAX_DELAY.as_secs() * (100 + EVICTION_JITTER_PERCENT) / 100);

/// A connection that stayed up this long (10 min) ends the series of consecutive evictions: the
/// next eviction counts as the first again.
pub const STABLE_CONNECTION: Duration = Duration::from_secs(600);

/// Doublings beyond this are not computed (2^16 * 30 s is far above the cap; the shift must not
/// overflow however long the series runs).
const MAX_DOUBLINGS: u32 = 16;

/// Why a stream ended, as far as the pacing is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
    /// The stream closed without a `SessionEvicted` (also what a transport error counts as).
    Closed,
    /// The server sent `SessionEvicted` (another stream of this server id replaced this one).
    Evicted,
}

/// The pacing state of the reconnect loop: the length of the current series of consecutive
/// evictions. Pure: no clock and no random source inside; both come in as arguments.
#[derive(Debug, Default)]
pub struct ReconnectBackoff {
    consecutive_evictions: u32,
}

impl ReconnectBackoff {
    pub const fn new() -> Self {
        Self {
            consecutive_evictions: 0,
        }
    }

    /// The evictions counted in the current series (0 = none, or reset).
    pub const fn consecutive_evictions(&self) -> u32 {
        self.consecutive_evictions
    }

    /// How long to wait before the next connection attempt.
    ///
    /// `connected_for` is how long the attempt that just ended ran (a refused connect is about
    /// zero). `jitter_unit` is a number in `[0, 1)` from the random source; anything else (NaN,
    /// negative, 1 or more) is clamped into the range, so a broken source cannot break the bounds.
    pub fn next_delay(
        &mut self,
        end: StreamEnd,
        connected_for: Duration,
        jitter_unit: f64,
    ) -> Duration {
        if connected_for >= STABLE_CONNECTION {
            self.consecutive_evictions = 0;
        }
        match end {
            StreamEnd::Closed => RECONNECT_DELAY,
            StreamEnd::Evicted => {
                self.consecutive_evictions = self.consecutive_evictions.saturating_add(1);
                eviction_delay(self.consecutive_evictions, jitter_unit)
            }
        }
    }
}

/// The wait after the `n`th (1-based) consecutive eviction.
fn eviction_delay(n: u32, jitter_unit: f64) -> Duration {
    let doublings = n.saturating_sub(1).min(MAX_DOUBLINGS);
    let nominal = EVICTION_BASE_DELAY
        .saturating_mul(1u32 << doublings)
        .min(EVICTION_MAX_DELAY);
    let unit = if jitter_unit.is_nan() {
        0.5
    } else {
        jitter_unit.clamp(0.0, 1.0)
    };
    // [0, 1] -> [-J, +J]
    let spread = (unit * 2.0 - 1.0) * (EVICTION_JITTER_PERCENT as f64 / 100.0);
    nominal
        .mul_f64(1.0 + spread)
        .clamp(EVICTION_MIN_DELAY, EVICTION_MAX_JITTERED_DELAY)
}

/// Connect, wait, connect again, for ever. `attempt` runs one connection to its end (its
/// duration is measured here, on the tokio clock); `jitter` gives a number in `[0, 1)` per
/// decision.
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
        let end = match &result {
            Ok(end) => *end,
            Err(_) => StreamEnd::Closed,
        };
        let delay = backoff.next_delay(end, connected_for, jitter());
        match (&result, end) {
            // The two ordinary messages keep their text (the delay is still 5 s).
            (Ok(_), StreamEnd::Closed) => {
                tracing::info!(
                    "Stream ended, reconnecting in {} seconds...",
                    delay.as_secs()
                );
            }
            (Err(e), _) => {
                tracing::error!(
                    "Stream error: {}, reconnecting in {} seconds...",
                    e,
                    delay.as_secs()
                );
            }
            (Ok(_), StreamEnd::Evicted) => {
                tracing::warn!(
                    "Stream ended by eviction (#{} in a row), reconnecting in {:.1} seconds...",
                    backoff.consecutive_evictions(),
                    delay.as_secs_f64()
                );
            }
        }
        tokio::time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    const S: fn(u64) -> Duration = Duration::from_secs;

    /// The waits of a fresh backoff for `ends`, every connection lasting `up_for`, jitter `unit`.
    fn run(ends: &[StreamEnd], up_for: Duration, unit: f64) -> Vec<Duration> {
        let mut b = ReconnectBackoff::new();
        ends.iter()
            .map(|e| b.next_delay(*e, up_for, unit))
            .collect()
    }

    // ---- pure policy

    /// The first eviction waits about 30 s (exactly 30 s at the middle of the jitter range).
    #[test]
    fn first_eviction_waits_about_thirty_seconds() {
        assert_eq!(run(&[StreamEnd::Evicted], Duration::ZERO, 0.5), vec![S(30)]);
        for unit in [0.0, 0.25, 0.5, 0.75, 0.999_999] {
            let d = run(&[StreamEnd::Evicted], Duration::ZERO, unit)[0];
            assert!(d >= S(24) && d <= S(36), "{d:?} at jitter {unit}");
        }
    }

    /// Consecutive evictions double, up to the 5 min cap, and stay at it.
    #[test]
    fn consecutive_evictions_double_up_to_five_minutes_and_stay() {
        let got = run(&[StreamEnd::Evicted; 9], Duration::ZERO, 0.5);
        let want: Vec<Duration> = [30, 60, 120, 240, 300, 300, 300, 300, 300].map(S).to_vec();
        assert_eq!(got, want);
    }

    /// The jitter stays within +/- 20 % of the nominal wait, never below the 24 s floor and never
    /// above the 360 s ceiling, over the whole series and the whole range of the random source.
    #[test]
    fn jitter_is_bounded_never_below_the_floor() {
        let nominals = [30u64, 60, 120, 240, 300, 300];
        for step in 0..=1000 {
            let unit = step as f64 / 1000.0 * 0.999_999;
            let got = run(&[StreamEnd::Evicted; 6], Duration::ZERO, unit);
            for (d, nominal) in got.iter().zip(nominals) {
                assert!(*d >= EVICTION_MIN_DELAY, "{d:?} under the floor at {unit}");
                assert!(
                    *d <= EVICTION_MAX_JITTERED_DELAY,
                    "{d:?} over the ceiling at {unit}"
                );
                let (lo, hi) = (S(nominal).mul_f64(0.8), S(nominal).mul_f64(1.2));
                assert!(
                    *d >= lo && *d <= hi,
                    "{d:?} outside +/-20% of {nominal} s at {unit}"
                );
            }
        }
        // the extremes are used, not just allowed
        assert_eq!(run(&[StreamEnd::Evicted], Duration::ZERO, 0.0), vec![S(24)]);
        assert!(
            run(&[StreamEnd::Evicted], Duration::ZERO, 0.999_999)[0]
                > Duration::from_millis(35_990)
        );
    }

    /// The jitter really spreads: different random draws give different waits (a constant would
    /// leave two agents that evict each other in step).
    #[test]
    fn different_random_draws_give_different_waits() {
        let a = run(&[StreamEnd::Evicted], Duration::ZERO, 0.1)[0];
        let b = run(&[StreamEnd::Evicted], Duration::ZERO, 0.9)[0];
        assert_ne!(a, b);
    }

    /// A broken random source (NaN, negative, huge, infinite) cannot leave the bounds.
    #[test]
    fn a_broken_random_source_cannot_break_the_bounds() {
        for unit in [
            f64::NAN,
            -1.0,
            -1e300,
            2.0,
            1e300,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            let got = run(&[StreamEnd::Evicted; 20], Duration::ZERO, unit);
            for d in got {
                assert!(
                    d >= EVICTION_MIN_DELAY && d <= EVICTION_MAX_JITTERED_DELAY,
                    "{d:?} at {unit}"
                );
            }
        }
    }

    /// A very long series neither overflows nor leaves the cap.
    #[test]
    fn a_very_long_series_does_not_overflow() {
        let mut b = ReconnectBackoff::new();
        for _ in 0..5_000 {
            let d = b.next_delay(StreamEnd::Evicted, Duration::ZERO, 0.5);
            assert!(d <= EVICTION_MAX_DELAY);
        }
        b.consecutive_evictions = u32::MAX;
        assert_eq!(
            b.next_delay(StreamEnd::Evicted, Duration::ZERO, 0.5),
            EVICTION_MAX_DELAY
        );
    }

    /// A connection that stayed up 10 min ends the series: the next eviction waits the base again.
    #[test]
    fn a_stable_connection_resets_the_series() {
        let mut b = ReconnectBackoff::new();
        for _ in 0..4 {
            b.next_delay(StreamEnd::Evicted, Duration::from_secs(1), 0.5);
        }
        assert_eq!(b.consecutive_evictions(), 4);
        // exactly 10 min counts as stable
        assert_eq!(
            b.next_delay(StreamEnd::Evicted, STABLE_CONNECTION, 0.5),
            S(30)
        );
        assert_eq!(b.consecutive_evictions(), 1);
        assert_eq!(
            b.next_delay(StreamEnd::Evicted, Duration::from_secs(1), 0.5),
            S(60)
        );
    }

    /// A connection a moment short of 10 min does NOT reset the series.
    #[test]
    fn a_short_connection_does_not_reset_the_series() {
        let almost = STABLE_CONNECTION - Duration::from_millis(1);
        let got = run(&[StreamEnd::Evicted; 4], almost, 0.5);
        assert_eq!(got, [30, 60, 120, 240].map(S).to_vec());
    }

    /// An ordinary end of the stream waits 5 s whatever the counter, the jitter or the connection
    /// time was: the non-eviction path is the old fixed wait.
    #[test]
    fn an_ordinary_end_waits_five_seconds_always() {
        let mut b = ReconnectBackoff::new();
        for _ in 0..6 {
            b.next_delay(StreamEnd::Evicted, Duration::from_secs(1), 0.5);
        }
        for up in [Duration::ZERO, S(1), S(599), STABLE_CONNECTION, S(100_000)] {
            for unit in [0.0, 0.5, 0.999, f64::NAN] {
                assert_eq!(b.next_delay(StreamEnd::Closed, up, unit), RECONNECT_DELAY);
            }
        }
    }

    /// A short ordinary end inside a series does not end the series (the flapping goes on after
    /// a transport error); a stable one does.
    #[test]
    fn an_ordinary_end_keeps_a_series_unless_it_was_stable() {
        let mut b = ReconnectBackoff::new();
        b.next_delay(StreamEnd::Evicted, S(1), 0.5);
        b.next_delay(StreamEnd::Evicted, S(1), 0.5);
        b.next_delay(StreamEnd::Closed, S(1), 0.5);
        assert_eq!(b.consecutive_evictions(), 2);
        assert_eq!(b.next_delay(StreamEnd::Evicted, S(1), 0.5), S(120));
        b.next_delay(StreamEnd::Closed, STABLE_CONNECTION, 0.5);
        assert_eq!(b.consecutive_evictions(), 0);
    }

    // ---- the loop, on a paused clock (no real waiting)

    /// The start times of the attempts, and how long each one ran.
    struct Trace {
        starts: Vec<Instant>,
        up_for: Duration,
    }

    impl Trace {
        /// The waits between the end of an attempt and the start of the next.
        fn waits(&self) -> Vec<Duration> {
            self.starts
                .windows(2)
                .map(|w| w[1] - w[0] - self.up_for)
                .collect()
        }
    }

    /// Runs `reconnect_loop` on the paused clock: the `n`th attempt takes `up_for` and ends with
    /// `ends[n]` (`None` = a transport error); after the last one the attempt never ends.
    async fn drive(ends: Vec<Option<StreamEnd>>, up_for: Duration, jitter: f64) -> Trace {
        let starts = Arc::new(Mutex::new(Vec::<Instant>::new()));
        let queue = Arc::new(Mutex::new(ends.into_iter().collect::<VecDeque<_>>()));
        let (s, q) = (starts.clone(), queue.clone());
        let attempt = move || {
            let (s, q) = (s.clone(), q.clone());
            async move {
                s.lock().unwrap().push(Instant::now());
                tokio::time::sleep(up_for).await;
                let next = q.lock().unwrap().pop_front();
                match next {
                    Some(Some(end)) => Ok(end),
                    Some(None) => Err("boom"),
                    None => std::future::pending().await,
                }
            }
        };
        let _ = tokio::time::timeout(S(1_000_000), reconnect_loop(attempt, move || jitter)).await;
        let starts = starts.lock().unwrap().clone();
        Trace { starts, up_for }
    }

    /// STEP 0 (VEZHA-250), kept as the regression of the fixed bug: on the tip consecutive
    /// evictions reconnected every 5 s, with no growth and no jitter. Now they must not.
    #[tokio::test(start_paused = true)]
    async fn step0_consecutive_evictions_no_longer_reconnect_every_five_seconds() {
        let ends = vec![Some(StreamEnd::Evicted); 8];
        let low = drive(ends.clone(), Duration::ZERO, 0.0).await.waits();
        let high = drive(ends, Duration::ZERO, 0.999).await.waits();
        assert_eq!(low.len(), 8);
        assert!(low.iter().all(|d| *d > RECONNECT_DELAY), "{low:?}");
        assert!(low.windows(2).all(|w| w[1] >= w[0]), "no growth: {low:?}");
        assert_ne!(
            low, high,
            "the wait does not depend on the random source: no jitter"
        );
    }

    /// The eviction path of the loop uses the backoff: 30, 60, 120, 240, 300, 300 s.
    #[tokio::test(start_paused = true)]
    async fn the_loop_paces_consecutive_evictions_with_the_backoff() {
        let waits = drive(vec![Some(StreamEnd::Evicted); 6], Duration::ZERO, 0.5)
            .await
            .waits();
        assert_eq!(waits, [30, 60, 120, 240, 300, 300].map(S).to_vec());
    }

    /// Normal ends (closed, error) reconnect every 5 s in the loop, also after many of them.
    #[tokio::test(start_paused = true)]
    async fn the_loop_keeps_five_seconds_for_ordinary_ends() {
        let ends = vec![
            Some(StreamEnd::Closed),
            None,
            Some(StreamEnd::Closed),
            None,
            None,
            Some(StreamEnd::Closed),
        ];
        let waits = drive(ends, Duration::ZERO, 0.123).await.waits();
        assert_eq!(waits, vec![RECONNECT_DELAY; 6]);
    }

    /// An error in the middle of a series does not end it; the next eviction goes on doubling.
    #[tokio::test(start_paused = true)]
    async fn the_loop_keeps_the_series_across_a_short_error() {
        let ends = vec![
            Some(StreamEnd::Evicted),
            Some(StreamEnd::Evicted),
            None,
            Some(StreamEnd::Evicted),
        ];
        let waits = drive(ends, Duration::ZERO, 0.5).await.waits();
        assert_eq!(waits, [30, 60, 5, 120].map(S).to_vec());
    }

    /// The loop measures the connection on its clock: a connection that stayed up 10 min before
    /// its eviction ends the series, a connection up 9 min 59 s does not.
    #[tokio::test(start_paused = true)]
    async fn the_loop_resets_after_ten_minutes_of_stable_connection_only() {
        let ends = vec![Some(StreamEnd::Evicted); 4];
        let stable = drive(ends.clone(), STABLE_CONNECTION, 0.5).await.waits();
        assert_eq!(stable, vec![S(30); 4]);
        let short = drive(ends, STABLE_CONNECTION - S(1), 0.5).await.waits();
        assert_eq!(short, [30, 60, 120, 240].map(S).to_vec());
    }
}
