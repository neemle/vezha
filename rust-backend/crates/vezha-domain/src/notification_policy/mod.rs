//! The notification policy engine (VEZHA-208 S9a): routing, escalation, repeat, acknowledgement, silencing and
//! grouping as pure functions over plain data. See `rust-backend/TESTING.md`, `## VEZHA-208 S9a`, for the design, the
//! decision tables and the handover to S9b (the persistence port and the wiring into the worker).
//!
//! The one entry point is [`evaluate`]: `(policy, state, event, now) -> (outcome, new state)`. Time is an argument,
//! there is no clock, no I/O and no randomness, and every duration is computed with saturating arithmetic.
mod dispatch;
mod engine;
mod flap;
mod identity;
mod legacy;
mod routing;
mod sanitize;
mod silence;
mod state;
mod types;
mod validate;
mod wake;

#[cfg(test)]
mod engine_tests;
#[cfg(test)]
mod fixtures_tests;
#[cfg(test)]
mod flap_tests;
#[cfg(test)]
mod held_clear_tests;
#[cfg(test)]
mod legacy_tests;
#[cfg(test)]
mod nul_tests;
#[cfg(test)]
mod props_tests;
#[cfg(test)]
mod qa_extreme_tests;
#[cfg(test)]
mod qa_legacy_tests;
#[cfg(test)]
mod qa_props_tests;
#[cfg(test)]
mod qa_s9b2_tests;
#[cfg(test)]
mod qa_s9b_tests;
#[cfg(test)]
mod qa_scenario_tests;
#[cfg(test)]
mod robust_tests;
#[cfg(test)]
mod routing_tests;
#[cfg(test)]
mod sanitize_tests;
#[cfg(test)]
mod silence_tests;
#[cfg(test)]
mod store_tests;

pub use dispatch::MAX_GROUP_KEY_VALUES_BYTES;
pub use engine::{evaluate, evaluate_owned};
pub use flap::{FlapConfig, MAX_HISTORY, flapping_ends_at, is_flapping};
pub use identity::{kind_word, notice_identity, role_word, severity_word, target_text};
pub use legacy::{LegacyCooldown, LegacyIncident};
pub use routing::{
    ClearMode, EscalationStep, Grouping, LabelMatcher, LabelOp, LevelSet, Repeat, Route, Scope,
    select_routes,
};
pub use sanitize::{
    HASHED_DIM_PREFIX, MAX_DIM_BYTES, clean_alert, clean_dim, clean_event, clean_key, clean_text,
};
pub use silence::{
    Coverage, DAY_SECS, MAX_UTC_OFFSET_SECS, Recurrence, Silence, WEEK_SECS, WeeklyWindow, coverage,
};
pub use state::{
    Ack, AlertState, Chain, GroupState, HeldClear, Mode, Notified, PolicySet, PolicyState,
};
pub use types::{
    AckSource, Alert, AlertKey, Decision, Event, MIN_REPEAT_SECS, NEVER, Notice, NoticeKind,
    Outcome, Recorded, Role, Scheduled, ScheduledKind, Secs, Severity, SuppressReason, Suppressed,
    Target,
};
pub use validate::{
    MAX_DELAY_SECS, MAX_REPEATS, MAX_ROUTES, MAX_SILENCES, MAX_STEPS, MAX_WINDOW_MINUTES,
    PolicyIssue, validate_policy,
};
pub use wake::{alert_wakeup, group_wakeup, held_clear_wakeup, next_wakeup};
