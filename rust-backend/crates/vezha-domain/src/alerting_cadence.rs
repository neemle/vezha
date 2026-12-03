//! The cadence of a series (VEZHA-208 S11a, F-1 of the S1c QA): how many ticks of the agent lie between two
//! samples of one key.
//!
//! The protocol numbers the ticks of an agent session (`TelemetrySample.seq`, one per second). A key the agent sends
//! every tick arrives at seq steps of 1; a `slow` key of the S1c classification arrives at steps of 10. The window of
//! a series continues only when the next sample is the successor of the stored one; with the successor fixed at "+ 1"
//! a ten-second key restarted its ring on every push and never produced an average, whatever the window length.
//!
//! # Who learns: the policy
//!
//! A series learns only when its caller says so ([`CadencePolicy::Learn`]). The default, [`CadencePolicy::Fixed`], is
//! the rule of before this slice, verbatim: the successor of a sample is `seq + 1`, nothing is observed, nothing is
//! kept. It is what [`crate::alerting_window::Series::push`] and `Shard::push` do, so every series, test and caller
//! that does not opt in behaves bit for bit as it did on every stream there is. The runner opts in per KEY, from
//! the catalog (`alerting_catalog::cadence_policy_for`): a key the catalog lists as `slow` or `opt-in` learns,
//! starting from the
//! interval its class has (10 ticks); every other key (the one-second keys, and the keys the catalog does not know) is
//! `Fixed`. That is what keeps the one-second behaviour byte-identical (the first design learned for every key and a
//! stream of a one-second key with scattered holes could flip it to cadence 2 and make it restart on its steps of 1:
//! the existing differentials of the window found that on their first run).
//!
//! # How a series learns
//!
//! The successor of a sample is "+ cadence", and the cadence is LEARNED from what the series did:
//!
//! * a series starts at the cadence its policy names (1 for a key with no hint); a key that arrives at steps of its
//!   cadence never leaves it;
//! * every forward step inside one session (the seq went up, the session is the stored one, the seq is not the
//!   restart marker 0) is kept in a history of the last [`STEP_HISTORY`] steps;
//! * once [`LEARN_MIN_STEPS`] steps are known the cadence becomes their MEDIAN, but only when the median is one of
//!   [`CADENCES`]; any other value (a hostile or broken agent: steps of 7, then 1000, then 3) changes nothing and the
//!   window simply restarts on each such step, as it did;
//! * a step that is not the cadence restarts the window (the average of samples with a hole in them is not the
//!   average of the key), exactly as a hole did before;
//! * a step that is longer than [`GAP_FACTOR`] cadences and is not itself a possible cadence is a long absence (a
//!   step of 10 is no absence of a key that is learning its rhythm, a step of 40 is): the evidence is dropped (the
//!   history) and the step itself is not kept (it is no sample of a rhythm); the learned cadence is kept until new
//!   steps replace it, so a key that comes back at the same rhythm needs no relearning;
//! * a new session keeps the cadence (the configuration did not change by itself) and drops the history.
//!
//! Memory: one `Cadence` is 14 bytes inside a `Series`; nothing here grows with what an agent sends. The cap of
//! series per cluster is untouched.

/// The cadences a series may learn, in ticks (seconds). The set of intervals the agent's classification uses
/// (1 and 10) and the ones an application collector is likely to ask for. A step that is not a member is never a
/// cadence.
pub const CADENCES: [u16; 7] = [1, 2, 5, 10, 15, 30, 60];

/// How many of the latest forward steps are kept.
pub const STEP_HISTORY: usize = 5;

/// How many steps must be known before the cadence may change.
pub const LEARN_MIN_STEPS: usize = 3;

/// A forward step longer than this many cadences is a long absence of the key.
pub const GAP_FACTOR: u64 = 3;

/// Whether a series learns its cadence (see the module text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CadencePolicy {
    /// The successor of a sample is `seq + 1`, as it always was; nothing is observed.
    Fixed,
    /// The successor is `seq + cadence`; a new series starts at `start` ticks (when that is one of [`CADENCES`],
    /// else 1) and the cadence follows what the steps show.
    Learn { start: u16 },
}

/// The learned cadence of one series and the steps it was learned from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cadence {
    current: u16,
    steps: [u16; STEP_HISTORY],
    known: u8,
    next: u8,
}

impl Default for Cadence {
    fn default() -> Self {
        Self::new()
    }
}

impl Cadence {
    /// A series that has learned nothing: cadence 1, the rule that was always there.
    pub const fn new() -> Self {
        Cadence {
            current: 1,
            steps: [0; STEP_HISTORY],
            known: 0,
            next: 0,
        }
    }

    /// A series that has learned nothing and expects `start` ticks between samples: `start` when it is one of
    /// [`CADENCES`], else 1.
    pub fn starting_at(start: u16) -> Self {
        let mut cadence = Self::new();
        if CADENCES.contains(&start) {
            cadence.current = start;
        }
        cadence
    }

    /// The cadence now, in ticks.
    pub fn current(&self) -> u64 {
        u64::from(self.current)
    }

    /// How many steps the cadence is learned from (at most [`STEP_HISTORY`]).
    pub fn known_steps(&self) -> usize {
        usize::from(self.known)
    }

    /// A new session of the agent: the steps of the old one say nothing about the new one, the cadence stays.
    pub fn new_session(&mut self) {
        self.forget_steps();
    }

    fn forget_steps(&mut self) {
        self.steps = [0; STEP_HISTORY];
        self.known = 0;
        self.next = 0;
    }

    fn remember(&mut self, step: u64) {
        self.steps[usize::from(self.next)] = u16::try_from(step).unwrap_or(u16::MAX);
        self.next = (self.next + 1) % STEP_HISTORY as u8;
        self.known = (self.known + 1).min(STEP_HISTORY as u8);
    }

    /// The median of the known steps (the upper one when their number is even), `None` below
    /// [`LEARN_MIN_STEPS`].
    fn median(&self) -> Option<u16> {
        let known = usize::from(self.known);
        if known < LEARN_MIN_STEPS {
            return None;
        }
        let mut sorted = self.steps;
        sorted[..known].sort_unstable();
        Some(sorted[known / 2])
    }

    /// A forward step to the next sample of the series, inside one session (the caller checked the session, that the
    /// seq went up and that it is not 0): `step` ticks. Returns whether the window continues, that is whether the
    /// step is the cadence AFTER this step was taken into account.
    pub fn observe(&mut self, step: u64) -> bool {
        if !is_cadence(step) && step > GAP_FACTOR.saturating_mul(self.current()) {
            // a long absence is no sample of a rhythm: it is not kept, and what was kept before it is dropped
            self.forget_steps();
            return false;
        }
        self.remember(step);
        if let Some(median) = self.median()
            && CADENCES.contains(&median)
        {
            self.current = median;
        }
        step == self.current()
    }
}

/// Whether `step` is one of [`CADENCES`].
pub fn is_cadence(step: u64) -> bool {
    CADENCES.iter().any(|c| u64::from(*c) == step)
}

/// The step a sample makes from the stored one, when it is a forward step of the same session that the cadence may
/// look at: the same session, a seq that is not the restart marker 0 and is greater than the stored one. `None` for
/// everything else (another session, a repeat, a step back, a restart): those restart the window and are no evidence
/// of a rhythm.
pub fn forward_step(
    stored_session: &str,
    stored_seq: u64,
    session_id: &str,
    seq: u64,
) -> Option<u64> {
    (stored_session == session_id && seq != 0 && seq > stored_seq).then(|| seq - stored_seq)
}
