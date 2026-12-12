//! How often the simulated capture loop of an interactive Windows agent sends a raw frame
//! (VEZHA-26 E-VIEW-3, QA F-QA-4).
//!
//! The simulator used to send one frame every 500 ms for ever. The real loop (`agent/src/vnc/
//! capture.rs`) hashes every grab and skips the send when the screen did not change, except for
//! one KEEP-FRAME every 5 s so that proxies and the viewer see a live stream. On a desktop that
//! does not change that is a gap of 5 s (5.0 to 5.5 s measured on the real loop, natively, also
//! after a restart) between two frames. The viewer reconnects a desktop stream that is silent for
//! 15 s (`DESKTOP_STALL_RECONNECT_MS`), so a 500 ms simulator could never tell the right viewer from
//! one with a deadline that is too short. `--static-desktop` selects the real cadence.
//!
//! Pure on purpose: the driver (`rdp_sim.rs`) asks it at every poll with its own clock.

use std::time::Duration;

/// How often the driver polls the cadence (and the old, busy-desktop rate: one frame per poll).
pub const POLL_EVERY: Duration = Duration::from_millis(500);

/// The agent's `KEEPALIVE_FRAME_INTERVAL` (`capture.rs`): the longest the real loop stays silent on
/// a desktop that does not change.
pub const KEEP_FRAME_EVERY: Duration = Duration::from_secs(5);

/// When the next raw frame of a running capture loop is due.
#[derive(Debug)]
pub struct FrameCadence {
    /// `None`: a frame at every poll (a desktop that keeps changing). `Some`: the keep-frame
    /// period of a desktop that does not.
    keep_frame: Option<Duration>,
    last_sent: Option<Duration>,
}

impl FrameCadence {
    /// `static_desktop`: nothing on the screen changes, so only the keep-frame is sent.
    pub fn new(static_desktop: bool) -> Self {
        Self {
            keep_frame: static_desktop.then_some(KEEP_FRAME_EVERY),
            last_sent: None,
        }
    }

    /// Whether a frame is due at `now` (the driver's clock), noting it as sent when it is. The
    /// first frame of a loop is due at once (the real loop starts with its keep-frame timer
    /// expired), every later one when the keep-frame period has passed.
    pub fn due(&mut self, now: Duration) -> bool {
        let due = match (self.keep_frame, self.last_sent) {
            (None, _) | (Some(_), None) => true,
            (Some(every), Some(last)) => now.saturating_sub(last) >= every,
        };
        if due {
            self.last_sent = Some(now);
        }
        due
    }

    /// The capture loop stopped (a sign-in took the session over): the next loop starts afresh,
    /// with its first frame due at once.
    pub fn stopped(&mut self) {
        self.last_sent = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The frames a loop sends over `secs` seconds when polled every `POLL_EVERY`.
    fn frames_over(c: &mut FrameCadence, from: Duration, secs: u64) -> Vec<Duration> {
        let mut out = Vec::new();
        let mut t = from;
        while t < from + Duration::from_secs(secs) {
            if c.due(t) {
                out.push(t);
            }
            t += POLL_EVERY;
        }
        out
    }

    fn gaps(frames: &[Duration]) -> Vec<Duration> {
        frames.windows(2).map(|w| w[1] - w[0]).collect()
    }

    #[test]
    fn a_busy_desktop_sends_a_frame_at_every_poll() {
        let mut c = FrameCadence::new(false);
        let frames = frames_over(&mut c, Duration::ZERO, 10);
        assert_eq!(frames.len(), 20);
        assert!(gaps(&frames).iter().all(|g| *g == POLL_EVERY));
    }

    #[test]
    fn a_static_desktop_sends_the_first_frame_at_once_and_then_one_keep_frame_every_five_seconds() {
        let mut c = FrameCadence::new(true);
        let frames = frames_over(&mut c, Duration::ZERO, 60);
        assert_eq!(frames[0], Duration::ZERO, "the first frame is not delayed");
        assert_eq!(frames.len(), 12, "60 s / 5 s");
        assert!(
            gaps(&frames).iter().all(|g| *g == KEEP_FRAME_EVERY),
            "{:?}",
            gaps(&frames)
        );
    }

    #[test]
    fn the_longest_silence_of_a_static_desktop_is_a_third_of_the_viewers_deadline() {
        // `DESKTOP_STALL_RECONNECT_MS` of the viewer (frontend/.../vnc.component.ts): the
        // `vnc.eview3.spec.ts` spec of the viewer pins the same two numbers
        const VIEWER_DEADLINE: Duration = Duration::from_secs(15);
        let mut c = FrameCadence::new(true);
        let frames = frames_over(&mut c, Duration::ZERO, 600);
        let longest = gaps(&frames).into_iter().max().unwrap();
        assert!(longest * 3 <= VIEWER_DEADLINE, "{longest:?}");
        assert!(
            longest >= Duration::from_secs(5),
            "it is the real cadence, not a busy one"
        );
    }

    #[test]
    fn a_loop_that_comes_back_starts_with_a_frame_at_once() {
        let mut c = FrameCadence::new(true);
        assert!(c.due(Duration::from_secs(100)));
        assert!(!c.due(Duration::from_secs(101)));
        // a sign-in stopped the loop two seconds after its last frame; the bridge ended soon after
        c.stopped();
        assert!(
            c.due(Duration::from_secs(103)),
            "not another 5 s after the old loop's frame"
        );
        assert!(!c.due(Duration::from_secs(104)));
        assert!(c.due(Duration::from_secs(108)));
    }

    #[test]
    fn a_loop_that_was_never_stopped_keeps_its_phase() {
        let mut c = FrameCadence::new(true);
        let frames = frames_over(&mut c, Duration::from_secs(7), 12);
        assert_eq!(
            frames,
            [7, 12, 17].map(Duration::from_secs),
            "7 s (first), then every 5 s"
        );
    }
}
