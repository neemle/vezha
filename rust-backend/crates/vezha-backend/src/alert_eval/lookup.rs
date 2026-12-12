//! The lookup of the open incident of a condition (VEZHA-208 E-INC-4, F-1 of the E-INC-3 QA review), moved out of
//! `alert_eval.rs` (which is at the 2000-line size limit of the architecture gate). The KEYED statement alone is the
//! hot path of every breaching message; the LEGACY statement, for the incidents of the release before the keys, is a
//! second statement, bounded, sent only when no keyed incident exists and the evaluator's start-up probe found keyless
//! incidents (`LegacyAdoption`). Nothing here has a clock; the database's `NOW()` is read in the statements.
use super::{DbPool, GenericClient, step_conn};
use tracing::{info, warn};
use uuid::Uuid;
use vezha_domain::alerting_incident::describe_db_failure;

/// The open incident of a key (`$1` cluster, `$2` server, `$3` key) and how long ago it last notified, by the
/// database's clock (the age is read, so the rule that decides on it, `is_renotify_due`, has no clock). This is the HOT
/// path, on every breaching message, and it is this statement ALONE (E-INC-4, F-1 of the E-INC-3 QA review): it holds
/// no arm for the incidents of the release before the keys, because a statement that names one is planned (and, on a
/// server with a long history, launched on parallel workers) whether or not its arm is ever executed.
pub(super) const KEYED_INCIDENT_SQL: &str = "SELECT id, severity, acknowledged_at IS NOT NULL AS acked, \
     false AS legacy, \
     EXTRACT(EPOCH FROM (NOW() - COALESCE(last_notified_at, started_at, created_at)))::DOUBLE PRECISION \
     AS since_notice FROM incidents \
     WHERE cluster_id = $1 AND server_id = $2 AND alert_key = $3 AND ended_at IS NULL LIMIT 1";

/// The oldest open `MetricAlert` of the condition `$3` that the release before the keys stored WITHOUT a key
/// (`legacy`: the rule, or the group, and the dimension of its metadata; `legacy_alert_key` reads the same), to be
/// ADOPTED (E-INC-3, QF-1). The SECOND statement of the lookup: it is sent only when [`KEYED_INCIDENT_SQL`] found
/// nothing, the key is a rule's or a group's (`may_hold_a_legacy_incident`) and an adoption can still be needed
/// ([`LegacyAdoption::Possible`]). It is bounded (E-INC-4): the rows that can hold the id (a text match on the id,
/// before any row is parsed: a table of 250 000 old keyless incidents on one server answered in 27 s without the
/// filter, `qa110`) are taken OLDEST FIRST and at most `$4` of them are parsed and judged, so the cost of the parse
/// does not grow with the number of keyless incidents of the server. The cut is a prefix in the order that picks the
/// survivor, so what is found is always the condition's oldest incident, or nothing when it is not among the first
/// `$4`.
pub(super) const LEGACY_INCIDENT_SQL: &str = "WITH cand AS MATERIALIZED (SELECT id, severity, acknowledged_at, \
         metadata_json, COALESCE(started_at, created_at) AS t FROM incidents \
         WHERE cluster_id = $1 AND server_id = $2 AND ended_at IS NULL AND alert_key IS NULL \
           AND type = 'MetricAlert' AND split_part($3, ':', 1) IN ('rule', 'group') \
           AND metadata_json ILIKE '%' || split_part($3, ':', 2) || '%' \
         ORDER BY t, id LIMIT $4) \
     SELECT c.id, c.severity, c.acknowledged_at IS NOT NULL AS acked, true AS legacy, \
         0::DOUBLE PRECISION AS since_notice \
     FROM cand c CROSS JOIN LATERAL (SELECT CASE WHEN pg_input_is_valid(c.metadata_json, 'jsonb') \
          THEN c.metadata_json::JSONB END AS meta) m \
     WHERE CASE split_part($3, ':', 1) \
         WHEN 'group' THEN lower(m.meta ->> 'group_id') = split_part($3, ':', 2) \
         WHEN 'rule' THEN lower(m.meta ->> 'rule_id') = split_part($3, ':', 2) \
              AND COALESCE(m.meta ->> 'group_id', '') !~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' \
              AND CASE WHEN jsonb_typeof(m.meta -> 'dim_hash') = 'string' THEN m.meta ->> 'dim_hash' \
                       ELSE 'default' END = split_part($3, ':', 3) AND char_length(split_part($3, ':', 3)) <= 64 \
         ELSE false END \
     ORDER BY c.t, c.id LIMIT 1";

/// How many keyless rows of one server the legacy lookup takes into account at most (`$4` of
/// [`LEGACY_INCIDENT_SQL`]): the oldest ones that hold the condition's id. A real server has a handful of keyless open
/// incidents (one per rule and dimension); the E-INC-3 QA lab's 1 556 conditions have at most a few dozen per server
/// and rule. A server beyond this number of rows of ONE rule has its younger conditions left alone (a new incident
/// opens for them, announced and keyed, as for any condition with no incident), never adopted wrongly.
pub(super) const LEGACY_CANDIDATES_MAX: i64 = 500;

/// The open keyless incidents an adoption can still be needed for: a `MetricAlert` that is open, has no key, and whose
/// metadata names a rule or a group by a canonical id, the rows the migration keys (`legacy_alert_key` reads the same,
/// and a row that no key can name, such as damaged metadata, can never be adopted, so it does not count). One row is
/// enough to answer, and the read stops at the first.
pub(super) const LEGACY_PROBE_SQL: &str = "SELECT EXISTS (SELECT 1 FROM incidents i CROSS JOIN LATERAL \
         (SELECT CASE WHEN pg_input_is_valid(i.metadata_json, 'jsonb') THEN i.metadata_json::JSONB END AS meta) m \
     WHERE i.ended_at IS NULL AND i.alert_key IS NULL AND i.type = 'MetricAlert' \
       AND i.server_id IS NOT NULL AND jsonb_typeof(m.meta) = 'object' \
       AND (lower(m.meta ->> 'group_id') ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' \
            OR lower(m.meta ->> 'rule_id') ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'))";

/// Can an open incident of the release before the keys still be waiting to be adopted? Learned ONCE per evaluator
/// process, at its start ([`probe_legacy_adoption`]), and read by the lookup of every condition. It is `Possible`
/// unless the start-up found no open keyless incident that a key could name: then there is nothing to adopt and the
/// second statement of the lookup is never sent. A fresh process asks again, so the owner-run script (which keys or
/// collapses them) followed by a restart is what ends the lookups; an evaluator that has not been given an answer (a
/// test that calls the steps directly) and a failed probe both read `Possible`, the answer that cannot lose an
/// adoption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LegacyAdoption {
    Possible,
    Settled,
}

tokio::task_local! {
    /// The answer of the start-up probe, for the steps that run inside `run`'s evaluation of a message. A
    /// task-local and not a static: the process of the service has one evaluator, but a test process runs many
    /// evaluators on many databases, and one's answer must not decide another's lookups.
    pub(super) static LEGACY_ADOPTION: LegacyAdoption;
}

/// The answer in force: the one the evaluator was given at its start, `Possible` outside it.
pub(super) fn legacy_adoption() -> LegacyAdoption {
    LEGACY_ADOPTION
        .try_with(|answer| *answer)
        .unwrap_or(LegacyAdoption::Possible)
}

/// Asks the business database whether an adoption can still be needed (`LEGACY_PROBE_SQL`). A failed read is
/// `Possible`.
pub(super) async fn probe_legacy_adoption(db: &DbPool) -> LegacyAdoption {
    let Some(conn) = step_conn(db, "the adoption probe").await else {
        return LegacyAdoption::Possible;
    };
    match conn.query_one(LEGACY_PROBE_SQL, &[]).await {
        Ok(row) if !row.get::<_, bool>(0) => {
            info!(
                "alert_eval: no open incident of the release before the keys is waiting, adoption is off"
            );
            LegacyAdoption::Settled
        }
        Ok(_) => LegacyAdoption::Possible,
        Err(e) => {
            warn!(failure = %sql_failure!(e), "alert_eval: could not probe for keyless incidents");
            LegacyAdoption::Possible
        }
    }
}

/// Can a key have a legacy incident at all? Only a rule's or a group's does; the offline key never does.
pub(super) fn may_hold_a_legacy_incident(key: &str) -> bool {
    matches!(key.split(':').next(), Some("rule" | "group"))
}

/// One read of the lookup: the row, or the failure logged (the SQLSTATE, the constraint and a bounded message) and
/// `return Err(())` from the caller: the caller keeps the incident quiet, a missed repeat is repaired by the next
/// message, a second incident never is. The error type is inferred, so no driver type is named here.
macro_rules! read_open {
    ($call:expr) => {
        match $call.await {
            Ok(row) => row,
            Err(e) => {
                warn!(failure = %sql_failure!(e), "alert_eval: could not read the open incident");
                return Err(());
            }
        }
    };
}

/// The open incident of the condition `key` of a server: the keyed one, and only when there is none, an adoption can
/// still be needed (`adoption`) and the key can have a legacy incident, the oldest legacy one of the same condition
/// (`candidates` bounds how many keyless rows the second statement judges). `Err(())`: the read failed (logged).
#[allow(clippy::result_unit_err)]
pub(super) async fn find_open(
    db: &impl GenericClient,
    (cluster_id, server_id, key): (Uuid, Uuid, &str),
    adoption: LegacyAdoption,
    candidates: i64,
) -> Result<Option<OpenIncident>, ()> {
    let keyed = read_open!(db.query_opt(KEYED_INCIDENT_SQL, &[&cluster_id, &server_id, &key]));
    let found = if keyed.is_some()
        || adoption == LegacyAdoption::Settled
        || !may_hold_a_legacy_incident(key)
    {
        keyed
    } else {
        let sql = LEGACY_INCIDENT_SQL;
        read_open!(db.query_opt(sql, &[&cluster_id, &server_id, &key, &candidates]))
    };
    Ok(found.map(|row| OpenIncident {
        id: row.get("id"),
        severity: row.get("severity"),
        acked: row.get("acked"),
        legacy: row.get("legacy"),
        since_notice: row.get("since_notice"),
    }))
}

/// The open incident of a condition as the lookup reads it: its id and severity, whether it is acknowledged, whether it
/// is a legacy (keyless) one to be adopted, and how long ago it last notified (the database's clock).
pub(super) struct OpenIncident {
    pub(super) id: Uuid,
    pub(super) severity: String,
    pub(super) acked: bool,
    pub(super) legacy: bool,
    pub(super) since_notice: f64,
}
