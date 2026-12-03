//! Per-second rates of SNMP counters (VEZHA-208 S4b), with the 32-bit wrap and the 64-bit reset.
//!
//! The semantics are those of the S1b helper (`adapters/collectors/rate.rs`: a reading closer than
//! 100 ms to the last is no new reading; a counter that went BACKWARDS is a reset, not a number of
//! events, and becomes the new baseline with no rate), written again here because the helper is private
//! to `adapters/collectors` and the guard (rule 3f) keeps the declarative engine from naming it. What
//! SNMP adds is the width: a Counter32 WRAPS at 2^32 by design (RFC 2578 section 7.1.6), and the same
//! drop is what a reset looks like. The rule (serial-number arithmetic, RFC 1982): a 32-bit counter
//! that dropped by at least HALF its range went forward through the wrap; a smaller drop, and every
//! drop of a Counter64 (which does not wrap in the life of a machine), is a reset. A reset from the
//! upper half of the range therefore reads as one wrapped interval: the profiles read the 64-bit
//! counters (ifHCInOctets and the like) wherever the MIB has them, which is why they exist.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Two readings closer than this are one reading (as `rate.rs`).
pub const MIN_SPAN: Duration = Duration::from_millis(100);
const HALF_RANGE_32: u64 = 1 << 31;

/// How much a counter of `bits` (32 or 64) grew from `before` to `now`; `None` for a reset.
pub fn growth(before: u64, now: u64, bits: u8) -> Option<u64> {
    if now >= before {
        return Some(now - before);
    }
    if bits == 32 && before - now >= HALF_RANGE_32 {
        return Some((1u64 << 32) - before + now);
    }
    None
}

pub struct CounterTracker {
    previous: HashMap<String, (u64, u8, Instant)>,
    touched: HashMap<String, (u64, u8, Instant)>,
    cap: usize,
}

impl CounterTracker {
    pub fn new(cap: usize) -> Self {
        Self {
            previous: HashMap::new(),
            touched: HashMap::new(),
            cap,
        }
    }

    /// The rate of the series `series` read as `raw` (a counter of `bits`) at `at`.
    pub fn rate(&mut self, series: String, raw: u64, bits: u8, at: Instant) -> Option<f64> {
        let mut rate = None;
        let mut keep_baseline = false;
        if let Some(&(before, before_bits, then)) = self.previous.get(&series) {
            let span = at.saturating_duration_since(then);
            if span < MIN_SPAN {
                // not a new reading: the older one stays the baseline
                keep_baseline = true;
            } else if before_bits == bits {
                rate = growth(before, raw, bits).map(|g| g as f64 / span.as_secs_f64());
            }
        }
        if keep_baseline {
            if let Some(old) = self.previous.get(&series).copied() {
                self.touched.insert(series, old);
            }
        } else if self.touched.len() < self.cap || self.touched.contains_key(&series) {
            self.touched.insert(series, (raw, bits, at));
        }
        rate
    }

    /// The end of a run: only the series seen in it are remembered.
    pub fn finish_run(&mut self) {
        self.previous = std::mem::take(&mut self.touched);
    }

    #[cfg(test)]
    pub fn tracked(&self) -> usize {
        self.previous.len()
    }

    pub fn clear(&mut self) {
        self.previous.clear();
        self.touched.clear();
    }
}
