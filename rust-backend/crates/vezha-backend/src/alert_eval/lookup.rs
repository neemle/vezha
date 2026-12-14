//! The pure parts of the open-incident lookup (VEZHA-208 E-INC-4, F-1 of the E-INC-3 QA review), moved out of
//! `alert_eval.rs` by behaviour (the file is at the 2000-line size limit of the architecture gate): the answer to
//! "can an adoption still be needed" (`LegacyAdoption`), which key can have a legacy incident, the bound of the legacy
//! lookup and the row the lookup answers. The keyed statement and `find_open` that sends it stay in `alert_eval.rs`;
//! the legacy lookup is the adapter's typed query (E-INC-8, `vezha_adapter_postgres::incident_reads`). No database, no
//! clock.
//!
//! E-INC-6 (F-QA5-1, the `default` residual of the dimension filter): `default` is the dimension of a rule whose series
//! carry no label, the commonest, and the dimension text filter exempts it. The pile that hid it was not other
//! dimensions of the rule but the open duplicates of an AND-group that LISTS the rule in `rule_ids` (520 of them filled
//! the cut of 500 and the rule's own incident was found only at 701). The judge (the second statement of the adapter's
//! lookup) takes no row with a uuid `group_id` for a rule key, so the candidate set of a RULE key leaves
//! out every row whose text holds `"group_id": "<uuid>"` (a text match, before any row is parsed); a group key is
//! unaffected. Residual, unreachable from the writers (a rule's metadata carries no `group_id`): a row that spells the
//! quoted pair NESTED, or twice with the last one not a uuid, is not a candidate for a rule key although the judge
//! would take it.
//!
//! E-INC-7 (F-QA6-1): the match of the exclusion is case-SENSITIVE over the key name (`!~`, the hex digits spelled in
//! both cases): the judge reads the jsonb key `group_id` and a jsonb key is case-sensitive, so a rule row whose key is
//! `GROUP_ID` (no writer produces one: `IncidentMetadata` writes five lower-case keys) is one the judge takes, and it
//! stays a candidate. The same literal as before, no new one.
use uuid::Uuid;
use vezha_application::LegacyIncident;

/// Can an open incident of the release before the keys still be waiting to be adopted? The composition root answers
/// ONCE per evaluator process, at its start (`alert_eval::run` is given it; the answer is read from the start-up
/// check of the unique index, `bootstrap::utility::adoption_of`): `Settled` when the one-open index is
/// built (the start-up block or the owner-run script keyed or collapsed every incident a key can name before it), then
/// the second statement of the lookup is never sent for the life of the process. `Possible` when the index is absent
/// (the start-up refused to build it above 2 000 open incidents, or failed) or the check could not be read. A fresh
/// process asks again, so the owner-run script followed by a restart is what ends the lookups; an evaluator step that
/// is outside an evaluation (a test that calls the steps directly) also reads `Possible`, the answer that cannot lose
/// an adoption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LegacyAdoption {
    Possible,
    Settled,
}

tokio::task_local! {
    /// The answer given to `run`, for the steps that run inside its evaluation of a message. A task-local and not a
    /// static: the process of the service has one evaluator, but a test process runs many evaluators on many
    /// databases, and one's answer must not decide another's lookups.
    pub(super) static LEGACY_ADOPTION: LegacyAdoption;
}

/// The answer in force: the one `run` was given, `Possible` outside it.
pub(super) fn legacy_adoption() -> LegacyAdoption {
    LEGACY_ADOPTION
        .try_with(|answer| *answer)
        .unwrap_or(LegacyAdoption::Possible)
}

/// Can a key have a legacy incident at all? Only a rule's or a group's does; the offline key never does.
pub(super) fn may_hold_a_legacy_incident(key: &str) -> bool {
    matches!(key.split(':').next(), Some("rule" | "group"))
}

/// How many keyless rows of one server the legacy lookup takes into account at most (`$4` of the legacy statement):
/// the oldest ones that hold the condition's id. A real server has a handful of keyless open incidents (one per rule
/// and dimension); the E-INC-3 QA lab's 1 556 conditions have at most a few dozen per server and rule. A server
/// beyond this number of rows of ONE rule has its younger conditions left alone (a new incident opens for them,
/// announced and keyed, as for any condition with no incident), never adopted wrongly.
pub(super) const LEGACY_CANDIDATES_MAX: i64 = 500;

/// The open incident of a condition as the lookup reads it: its id and severity, whether it is acknowledged, whether it
/// is a legacy (keyless) one to be adopted, and how long ago it last notified (the database's clock).
pub(super) struct OpenIncident {
    pub(super) id: Uuid,
    pub(super) severity: String,
    pub(super) acked: bool,
    pub(super) legacy: bool,
    pub(super) since_notice: f64,
}

impl OpenIncident {
    /// A legacy (keyless) incident as the adapter's typed lookup answers it (E-INC-8): it has not notified under the
    /// keys, so there is no age to read (`0.0`, as the statement it replaced answered) and it is adopted, whatever
    /// the cooldown says.
    pub(super) fn legacy(found: LegacyIncident) -> Self {
        Self {
            id: found.id,
            severity: found.severity,
            acked: found.acked,
            legacy: true,
            since_notice: 0.0,
        }
    }
}
