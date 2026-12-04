//! The once-per-rule-id log line of a malformed dimension filter, moved out of `alert_eval.rs` unchanged apart from
//! visibility (VEZHA-208 E-INC: that file is at the 2000-line size limit of the architecture gate).
use tracing::warn;
use uuid::Uuid;

/// The most rule ids remembered as already logged. A cap, not a policy: a rule table does not
/// hold this many rules whose filters are all broken, so reaching it means something else is
/// wrong, and it keeps the set from growing without bound.
pub(super) const MAX_REPORTED_MALFORMED_FILTERS: usize = 1024;

/// What [`note_malformed_filter`] decided for one call.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum MalformedFilterReport {
    /// First time this process sees this rule id: log it.
    First,
    /// Already logged.
    Seen,
    /// The set is full and this id is new: logged once as an overflow, silent afterwards.
    Overflow,
    OverflowSeen,
}

/// Pure bookkeeping of the once-per-rule-id rule, over a caller-supplied set.
pub(super) fn track_malformed_filter(
    reported: &mut std::collections::HashSet<Uuid>,
    overflowed: &mut bool,
    rule_id: Uuid,
) -> MalformedFilterReport {
    if reported.contains(&rule_id) {
        return MalformedFilterReport::Seen;
    }
    if reported.len() >= MAX_REPORTED_MALFORMED_FILTERS {
        return if std::mem::replace(overflowed, true) {
            MalformedFilterReport::OverflowSeen
        } else {
            MalformedFilterReport::Overflow
        };
    }
    reported.insert(rule_id);
    MalformedFilterReport::First
}

/// Log, once per rule id for the life of the process, that a rule's filter does not parse and
/// so selects nothing. Neither the filter text nor any label value is logged (they are user
/// data); the rule id is enough to find the rule.
pub(super) fn note_malformed_filter(rule_id: Uuid) {
    static REPORTED: std::sync::Mutex<Option<(std::collections::HashSet<Uuid>, bool)>> =
        std::sync::Mutex::new(None);
    let verdict = {
        let mut guard = REPORTED.lock().unwrap_or_else(|e| e.into_inner());
        let (reported, overflowed) = guard.get_or_insert_with(Default::default);
        track_malformed_filter(reported, overflowed, rule_id)
    };
    match verdict {
        MalformedFilterReport::First => warn!(
            target: "vezha_backend::alert_eval",
            rule_id = %rule_id,
            "alert rule has a malformed dimension filter: it matches no label set and cannot fire until the filter is fixed"
        ),
        MalformedFilterReport::Overflow => warn!(
            target: "vezha_backend::alert_eval",
            limit = MAX_REPORTED_MALFORMED_FILTERS,
            "more alert rules with malformed dimension filters than are tracked: further ones are not logged"
        ),
        MalformedFilterReport::Seen | MalformedFilterReport::OverflowSeen => {}
    }
}
