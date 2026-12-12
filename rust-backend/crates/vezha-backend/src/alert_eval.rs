//! Alert evaluation worker.
//!
//! Subscribes to `vezha.telemetry.accepted` on NATS, evaluates alert rules against windowed metric averages (the
//! in-memory `alert_window`, VEZHA-21: ONE evaluator process only, see there), and fires incidents when thresholds are
//! breached.
//!
//! One open incident per condition (VEZHA-208 E-INC; VEZHA-110 for the key). The condition is `(cluster, server, rule
//! id, dimension hash)` for a standalone rule (`compute_dim_hash` of the label set that breached, stored in the
//! incident's `metadata_json`), `(cluster, server, group id)` for an AND-group and `(cluster, server)` for an offline
//! agent: its `alert_key` (see `vezha_domain::alerting_incident`). A breach that persists does NOT open another
//! incident: once the cooldown of the rule or group has passed since the incident's last notice (`last_notified_at`, at
//! least 60 s, `effective_cooldown_secs`, VEZHA-113: the ONE definition, used by firing, the metric snapshots and
//! auto-resolve alike), the same incident notifies again (`repeat_count`, an `AlertRepeated` event) and stays open
//! until it is positively clear. An incident with no rule to ask (a deleted rule, a group incident) closes after
//! `ORPHAN_GRACE_SECS`, 300 s. A server with several breaching rules still opens one incident per rule (and per
//! dimension). The state is the `incidents` table itself (there is no in-memory map, so a restart changes nothing), and
//! a partial unique index (`idx_incidents_one_open_per_alert`) makes a second open incident of one key impossible
//! whatever the replicas do; the check and the write of one key are also serialised by an advisory lock named after it
//! (`lock_cooldown`). An agent that has not been seen for its cluster's offline threshold has its own incident
//! (`offline_pass`, below), judged at the DATABASE's clock (`offline_tick`, E-INC-3). An open incident that the release
//! before the keys stored without a key is ADOPTED at the first evaluation of its condition (`LEGACY_INCIDENT_SQL`,
//! `Touch::adopt`): keyed, given a last notice of now, and not announced again. Two statements (E-INC-4): the keyed one
//! alone is the hot path; the legacy one is bounded and sent only while an adoption is possible (`LegacyAdoption`).
//!
//! The database (VEZHA-33, the pooled connections of `pg_pool`): the evaluator takes a connection for ONE step and
//! gives it back before the next, and never holds one across a NATS publish or another wait that is not the database's:
//! the business and the metrics connection are never held together (the metrics pool is small, and a step that held a
//! business connection while it waited for a metrics one could starve both). The state changes are transactions on one
//! business connection: an incident, its first event and the cooldown lock (a transaction lock, released by the commit
//! or the rollback and never left behind on a pooled connection) are one unit, and so are the closing of an incident
//! and its `AutoResolved` event. Everything that goes out (the `vezha.incident.*` events and the notification requests)
//! is sent AFTER the commit, so a stored incident is announced and an announced one is stored. A step that is cancelled
//! (the task is dropped) rolls back and closes its connection (`pg_pool::Tx`). Per message only one dimension of a rule
//! fires (`triggers` is keyed by rule id). When several label sets of one rule breach in the same message, the WORST
//! breach decides the incident's level, value and dimension (VEZHA-112), never the iteration order: see
//! `is_worse_breach` (highest severity, then the largest breach distance, then the smallest dimension hash).
//!
//! Auto-resolve (VEZHA-133) closes an incident only when this message POSITIVELY established that its condition does
//! not breach: the series was evaluated (a window average exists, the rule's metric and dimension filter matched) and
//! the average is clear of the thresholds. A message that could not evaluate the series (the window of a new agent
//! session reports nothing for its first two samples, the message carries no sample of the metric or dimension, ingest
//! dropped the sample) is INDETERMINATE and resolves nothing: see `Verdicts`.

use crate::datetime::{self, Timestamp};
use std::collections::HashMap;
use tokio_postgres::Client as PgClient;
use tokio_postgres::GenericClient;
use tracing::{error, info, warn};
use uuid::Uuid;
// the pure alerting rules live in the domain crate (VEZHA-34 D3a); named here directly, not through `compat`
use vezha_domain::alerting::{
    CooldownKey, EvaluatorRule, ORPHAN_GRACE_SECS, RuleTrigger, Severity, cooldown_lock_name,
    effective_cooldown_secs,
};
// the message judgement, the verdicts and the readers of an incident's metadata (VEZHA-34 D3a2)
use vezha_domain::alerting_incident::{
    METRIC_ALERT_TYPE, MIN_OFFLINE_SECS, MetricClose, OFFLINE_REPEAT_SECS,
    OFFLINE_START_DELAY_SECS, describe_db_failure, group_close_reason, is_renotify_due,
    offline_event_message, raises_severity, repeat_label, rule_alert_key, touch_event,
};
use vezha_domain::alerting_judge::{
    GroupIncidentRef, MetricPoint, TelemetryAccepted, Verdicts, judge_message,
};
use vezha_domain::alerting_offline::{OfflineWatch, offline_close_reason};
// (no test-only import here: the source scans of the tests read this file up to the first cfg-test attribute as "the
// production part", so the names only the tests use are imported in `alert_eval/tests.rs`)

use crate::alert_window::presence_watch::spawn_presence_watch;
use crate::alert_window::{AbortOnDrop, ClusterWindows, IdleSweeper};
use crate::{PgConn, PgPool};
/// The pool the incident steps (opening, closing, the offline pass) take, named once: the evaluator reaches the data
/// through the pool, and the cut of this worker onto a port (VEZHA-37) replaces this one name.
type DbPool = PgPool;
use vezha_domain::alerting_window::{DEFAULT_WINDOW_SAMPLES, Sample, SeriesRef};

/// What a failed statement says, for the log: the SQLSTATE, the constraint and a bounded message of the database
/// (`describe_db_failure`; the driver's own `Display` is only "db error", VEZHA-208 finding 13). The type of the error
/// is inferred, so the macro names no driver type.
macro_rules! sql_failure {
    ($e:expr) => {{
        let e = &$e;
        let db = e.as_db_error();
        describe_db_failure(
            e.code().map(|c| c.code()),
            Some(
                db.map_or_else(|| e.to_string(), |d| d.message().to_string())
                    .as_str(),
            ),
            db.and_then(|d| d.constraint()),
        )
    }};
}

/// The open incident of a key (`$1` cluster, `$2` server, `$3` key) and how long ago it last notified, by the
/// database's clock (the age is read, so the rule that decides on it, `is_renotify_due`, has no clock). The HOT path
/// and this statement ALONE (E-INC-4, F-1): an arm for legacy rows is planned, on a long history on parallel workers.
const KEYED_INCIDENT_SQL: &str = "SELECT id, severity, acknowledged_at IS NOT NULL AS acked, \
     false AS legacy, \
     EXTRACT(EPOCH FROM (NOW() - COALESCE(last_notified_at, started_at, created_at)))::DOUBLE PRECISION \
     AS since_notice FROM incidents \
     WHERE cluster_id = $1 AND server_id = $2 AND alert_key = $3 AND ended_at IS NULL LIMIT 1";

/// The oldest open `MetricAlert` of the condition `$3` that the release before the keys stored WITHOUT a key (the
/// rule or group and the dimension of its metadata, as `legacy_alert_key` reads them), to be ADOPTED (E-INC-3, QF-1):
/// the SECOND statement, sent only when the keyed one found nothing, the key is a rule's or a group's and an adoption
/// can still be needed. Bounded (E-INC-4): the rows that hold the id (a text match, before any row is parsed: `qa110`,
/// 27 s without it) and, E-INC-5 F-1, the dimension as a quoted JSON string (`"hash"`, so `d1` is not found in `d10`;
/// `default`, a group key and a token JSON could spell differently filter nothing) are taken OLDEST FIRST, at most `$4`
/// are parsed and judged (a prefix of the survivor's order); a rule key skips quoted-uuid `group_id` rows (E-INC-6).
const LEGACY_INCIDENT_SQL: &str = "WITH cand AS MATERIALIZED (SELECT id, severity, acknowledged_at, \
         metadata_json, COALESCE(started_at, created_at) AS t FROM incidents \
         WHERE cluster_id = $1 AND server_id = $2 AND ended_at IS NULL AND alert_key IS NULL \
           AND type = 'MetricAlert' AND split_part($3, ':', 1) IN ('rule', 'group') \
           AND metadata_json ILIKE '%' || split_part($3, ':', 2) || '%' \
           AND (split_part($3, ':', 3) IN ('', 'default') OR split_part($3, ':', 3) !~ '^[ -~]+$' \
                OR translate(split_part($3, ':', 3), '\"' || chr(92), '') <> split_part($3, ':', 3) \
                OR metadata_json ILIKE '%\"' || split_part($3, ':', 3) || '\"%') \
           AND (split_part($3, ':', 1) <> 'rule' \
                OR metadata_json !~ '\"group_id\"\\s*:\\s*\"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\"') \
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

/// One read of the lookup: the row, or the failure logged and `return Err(())` (the caller keeps the incident quiet).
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

/// The driver's parameter type, named once (the lookup and the batch insert of the metric samples).
type Param<'a> = &'a (dyn tokio_postgres::types::ToSql + Sync);

/// The open incident of the condition `key`: the keyed one, and only when there is none, an adoption can still be
/// needed and the key can have a legacy incident, the oldest legacy one (`cap` bounds the rows judged). ONE call site.
async fn find_open(
    db: &impl GenericClient,
    (cluster_id, server_id, key): (Uuid, Uuid, &str),
    adoption: LegacyAdoption,
    cap: i64,
) -> Result<Option<OpenIncident>, ()> {
    let keyed: [Param; 3] = [&cluster_id, &server_id, &key];
    let legacy: [Param; 4] = [&cluster_id, &server_id, &key, &cap];
    let mut found = None;
    for (sql, params) in [
        (KEYED_INCIDENT_SQL, &keyed[..]),
        (LEGACY_INCIDENT_SQL, &legacy[..]),
    ] {
        found = read_open!(db.query_opt(sql, params));
        if found.is_some()
            || adoption == LegacyAdoption::Settled
            || !may_hold_a_legacy_incident(key)
        {
            break;
        }
    }
    Ok(found.map(|row| OpenIncident {
        id: row.get("id"),
        severity: row.get("severity"),
        acked: row.get("acked"),
        legacy: row.get("legacy"),
        since_notice: row.get("since_notice"),
    }))
}

/// A NEW incident: it has just notified (`last_notified_at`). `ON CONFLICT DO NOTHING` is the unique index of the key
/// saying that another evaluator opened it first: no row, no event, no notice.
const INSERT_INCIDENT_SQL: &str = "INSERT INTO incidents \
     (id, cluster_id, server_id, title, type, severity, is_global, started_at, metadata_json, alert_key, \
      last_notified_at) VALUES ($1, $2, $3, $4, $5, $6, $9, NOW(), $7, $8, NOW()) ON CONFLICT DO NOTHING";

/// A notice of an incident that is still open, again: the cooldown passed, or (`$4`) its severity is raised (`$2` the
/// severity, `$3` the title). A raise clears the acknowledgement and is a notice at once, as the policy engine's
/// escalation is; either way the notice counts as a repeat. A raise also makes the metadata's `threshold` the one of
/// the NEW severity (`$6`, a rule incident's; the closing words compare it with the rule's threshold of the stored
/// severity, QF-5). `$5` is the key an ADOPTED legacy incident gets (QF-1): its `last_notified_at` is NOW (it is not
/// told again as new) and, unless it is also a raise, it is not a repeat. Returns the counter and the STORED severity.
const TOUCH_INCIDENT_SQL: &str = "UPDATE incidents SET \
     severity = CASE WHEN $4 THEN $2 ELSE severity END, title = CASE WHEN $4 THEN $3 ELSE title END, \
     acknowledged_at = CASE WHEN $4 THEN NULL ELSE acknowledged_at END, \
     acknowledged_by = CASE WHEN $4 THEN NULL ELSE acknowledged_by END, \
     metadata_json = CASE WHEN $4 AND $6::INT IS NOT NULL AND jsonb_typeof(CASE WHEN \
         pg_input_is_valid(metadata_json, 'jsonb') THEN metadata_json::JSONB END) = 'object' \
         THEN (metadata_json::JSONB || jsonb_build_object('threshold', $6::INT))::TEXT ELSE metadata_json END, \
     alert_key = COALESCE(alert_key, $5::TEXT), last_notified_at = NOW(), \
     repeat_count = repeat_count + CASE WHEN $5::TEXT IS NOT NULL AND NOT $4 THEN 0 ELSE 1 END \
     WHERE id = $1 AND ended_at IS NULL RETURNING repeat_count, severity";

/// The event an adopted incident gets: it was keyed, not announced.
const ADOPTED_EVENT: &str = "Adopted: this incident was open before the one-open-incident-per-alert release; it was \
     keyed at the first evaluation of its condition and was not announced again (VEZHA-208 E-INC-3)";

/// What the open incident of the condition needs now. A failed read keeps the incident quiet: a missed repeat is
/// repaired by the next message, a second incident never is.
async fn existing(db: &impl GenericClient, c: &Condition<'_>) -> Existing {
    let condition = (c.cluster_id, c.server_id, c.key);
    match find_open(db, condition, legacy_adoption(), LEGACY_CANDIDATES_MAX).await {
        Ok(None) => Existing::Missing,
        Ok(Some(open)) => {
            let due = is_renotify_due(open.since_notice, c.cooldown_secs, open.acked);
            let raise = raises_severity(&open.severity, c.severity);
            match (open.legacy, due || raise) {
                (true, _) => Existing::Adopt { id: open.id, raise },
                (false, true) => Existing::Needs { id: open.id, raise },
                (false, false) => Existing::Quiet,
            }
        }
        Err(()) => Existing::Quiet,
    }
}

/// Stores one event of an incident; `false` (logged) when it could not be.
async fn add_event(db: &impl GenericClient, incident_id: Uuid, kind: &str, message: &str) -> bool {
    let stored = db
        .execute(
            "INSERT INTO incident_events (id, incident_id, event_type, message) VALUES ($1, $2, $3, $4)",
            &[&Uuid::new_v4(), &incident_id, &kind, &message],
        )
        .await;
    if let Err(e) = &stored {
        error!(failure = %sql_failure!(e), %incident_id, "[0x00050002] failed to store an incident event");
    }
    stored.is_ok()
}

/// The incident and its first event (inside the transaction of the caller); `None` when it could not be stored or
/// another evaluator holds the key's open incident.
async fn insert_incident(tx: &impl GenericClient, c: &Condition<'_>) -> Option<Uuid> {
    let id = Uuid::new_v4();
    let severity = c.severity.to_string();
    let stored = tx
        .execute(
            INSERT_INCIDENT_SQL,
            &[
                &id,
                &c.cluster_id,
                &c.server_id,
                &c.title,
                &c.kind,
                &severity,
                &c.metadata,
                &c.key,
                &c.is_global,
            ],
        )
        .await;
    match stored {
        Ok(1) => add_event(tx, id, c.opened.0, c.opened.1)
            .await
            .then_some(id),
        Ok(_) => None,
        Err(e) => {
            error!(failure = %sql_failure!(e), "[0x00050002] failed to create incident");
            None
        }
    }
}

/// A notice of the open incident `id` again, and a raise of its severity when `how.raise`, with the event that says so;
/// or its ADOPTION (`how.adopt`: a legacy incident gets its key and a last notice of now, an `Adopted` event, and no
/// notice at all unless this breach also raises its severity).
async fn touch_incident(
    tx: &impl GenericClient,
    c: &Condition<'_>,
    id: Uuid,
    how: Touch,
) -> Option<Opened> {
    let args = (id, c.severity.to_string(), how.adopt.then_some(c.key));
    let touched = tx
        .query_opt(
            TOUCH_INCIDENT_SQL,
            &[
                &args.0,
                &args.1,
                &c.title,
                &how.raise,
                &args.2,
                &c.threshold,
            ],
        )
        .await;
    let (repeat, severity): (i32, String) = match touched {
        Ok(Some(row)) => (row.get("repeat_count"), row.get("severity")),
        Ok(None) => return None,
        Err(e) => {
            error!(failure = %sql_failure!(e), %id, "[0x00050002] failed to update the incident");
            return None;
        }
    };
    touch_events(tx, c, how, Renotice::of(id, repeat, severity, how)).await
}

/// The events of a touch, after its update: `Adopted` for an adoption, and the event of the notice (`touch_event`)
/// unless the touch only adopted (nothing is announced then).
async fn touch_events(
    tx: &impl GenericClient,
    c: &Condition<'_>,
    how: Touch,
    notice: Renotice,
) -> Option<Opened> {
    if how.adopt && !add_event(tx, notice.id, "Adopted", ADOPTED_EVENT).await {
        return None;
    }
    if how.adopt && !how.raise {
        return Some(Opened::Held);
    }
    let (kind, message) = touch_event(how.raise, c.detail, notice.repeat, &notice.severity);
    let stored = add_event(tx, notice.id, kind, &message).await;
    stored.then_some(Opened::Repeat(notice))
}

/// What the open incident of the condition needs, done inside the transaction of the caller (`None`: nothing to
/// commit).
async fn decide(tx: &impl GenericClient, c: &Condition<'_>) -> Option<Opened> {
    match existing(tx, c).await {
        Existing::Quiet => None,
        Existing::Missing => insert_incident(tx, c).await.map(Opened::New),
        Existing::Needs { id, raise } => touch_incident(tx, c, id, Touch::repeat(raise)).await,
        Existing::Adopt { id, raise } => touch_incident(tx, c, id, Touch::adopt(raise)).await,
    }
}

/// Opens the incident of a condition, or notifies about the open one again, or does nothing (`Opened`). The check, the
/// write and its event are ONE transaction under the advisory lock of the key (VEZHA-33: the incident is never stored
/// without its event, and a stored one is announced only after the commit); the unique index of the key is what makes a
/// second open incident impossible even when the lock could not be had (`lock_cooldown`).
async fn open_or_renotify(db: &DbPool, c: &Condition<'_>) -> Opened {
    let Some(mut conn) = step_conn(db, "the incident").await else {
        return Opened::Held;
    };
    // The common case, a breach that goes on inside the window, is answered without a transaction: the check under the
    // lock below is the one that decides, and this one only spares the transaction its round trips.
    if matches!(existing(&*conn, c).await, Existing::Quiet) {
        return Opened::Held;
    }
    let tx = match conn.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            error!(failure = %sql_failure!(e), "[0x00050002] failed to create incident");
            return Opened::Held;
        }
    };
    let _locked = lock_cooldown(&*tx, c.lock_name).await;
    let Some(done) = decide(&*tx, c).await else {
        let _ = tx.rollback().await;
        return Opened::Held;
    };
    match tx.commit().await {
        Ok(()) => done,
        Err(e) => {
            error!(failure = %sql_failure!(e), "[0x00050002] failed to create incident");
            Opened::Held
        }
    }
}

/// Closes an open incident and records why (an `AutoResolved` event), in ONE transaction. `false` when it could not be
/// closed or was not open any more (another evaluator closed it first: nothing is announced twice).
async fn close_incident(db: &DbPool, incident_id: Uuid, message: &str) -> bool {
    let Some(mut conn) = step_conn(db, "the auto-resolve").await else {
        return false;
    };
    let tx = match conn.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            warn!(failure = %sql_failure!(e), %incident_id, "failed to close an incident");
            return false;
        }
    };
    if !close_in(&*tx, incident_id, message).await {
        let _ = tx.rollback().await;
        return false;
    }
    match tx.commit().await {
        Ok(()) => true,
        Err(e) => {
            warn!(failure = %sql_failure!(e), %incident_id, "failed to close an incident");
            false
        }
    }
}

/// The closing and its event inside the transaction of the caller; `false` (nothing to commit) when the incident was
/// not open any more or a statement failed.
async fn close_in(tx: &impl GenericClient, incident_id: Uuid, message: &str) -> bool {
    let closed = tx
        .execute(
            "UPDATE incidents SET ended_at = NOW() WHERE id = $1 AND ended_at IS NULL",
            &[&incident_id],
        )
        .await;
    match closed {
        Ok(1) => add_event(tx, incident_id, "AutoResolved", message).await,
        Ok(_) => false,
        Err(e) => {
            warn!(failure = %sql_failure!(e), %incident_id, "failed to close an incident");
            false
        }
    }
}

/// The servers that need the offline pass's attention at `$1`: no open offline incident and offline, or an open one and
/// back online (or paused), or an open one still offline whose last notice is `$3` seconds old. The prefilter of the
/// rule `is_agent_offline` decides (the cluster's own threshold, at least `$2`; `last_seen_at` is the column the
/// online count of the cluster reads, VEZHA-75), which re-judges every row, so the database never decides alone. Each
/// row also carries what the guards of `OfflineWatch` judge by (E-INC-2): the servers of its cluster that can be judged
/// (seen once, not paused) and the newest `last_seen_at` of the whole installation, in the same statement.
const OFFLINE_SCAN_SQL: &str = "WITH facts AS (SELECT cluster_id, \
       COUNT(*) FILTER (WHERE NOT platform_paused) AS total, \
       FLOOR(EXTRACT(EPOCH FROM MAX(last_seen_at)))::BIGINT AS newest \
       FROM servers WHERE last_seen_at IS NOT NULL GROUP BY cluster_id) \
     SELECT s.id AS server_id, s.cluster_id, c.owner_id, \
     c.offline_threshold_seconds AS threshold, s.platform_paused AS paused, \
     FLOOR(EXTRACT(EPOCH FROM s.last_seen_at))::BIGINT AS seen_secs, i.id AS incident_id, \
     FLOOR(EXTRACT(EPOCH FROM COALESCE(i.started_at, i.created_at)))::BIGINT AS opened_secs, \
     f.total AS cluster_total, (SELECT MAX(newest) FROM facts) AS newest_all, \
     (SELECT COALESCE(SUM(total), 0) FROM facts)::BIGINT AS all_total \
     FROM servers s JOIN clusters c ON c.id = s.cluster_id JOIN facts f ON f.cluster_id = s.cluster_id \
     LEFT JOIN incidents i ON i.cluster_id = s.cluster_id AND i.server_id = s.id \
       AND i.type = 'Connectivity' AND i.alert_key = 'agent-offline' AND i.ended_at IS NULL \
     WHERE s.last_seen_at IS NOT NULL AND CASE \
       WHEN i.id IS NULL THEN NOT s.platform_paused \
         AND s.last_seen_at <= $1::timestamptz - make_interval(secs => GREATEST(c.offline_threshold_seconds, $2::int)) \
       ELSE s.platform_paused \
         OR s.last_seen_at > $1::timestamptz - make_interval(secs => GREATEST(c.offline_threshold_seconds, $2::int)) \
         OR (i.acknowledged_at IS NULL AND COALESCE(i.last_notified_at, i.started_at, i.created_at) \
             <= $1::timestamptz - make_interval(secs => $3::int)) END";

/// The scan of a pass at `now`; `None` (logged) when it failed.
async fn scan_offline(db: &DbPool, now: Timestamp) -> Option<OfflineScan> {
    let conn = step_conn(db, "the offline scan").await?;
    let args = (now, MIN_OFFLINE_SECS, OFFLINE_REPEAT_SECS);
    match conn
        .query(OFFLINE_SCAN_SQL, &[&args.0, &args.1, &args.2])
        .await
    {
        Ok(rows) => Some(OfflineScan::of(
            rows.iter().map(|r| offline_row!(r)).collect(),
        )),
        Err(e) => {
            warn!(failure = %sql_failure!(e), "alert_eval: the offline scan failed");
            None
        }
    }
}

/// One pass of the offline condition at `now` (the clock is an argument): opens ONE incident for every server whose
/// agent has been silent for its cluster's threshold AND that [`OfflineWatch`] lets through (two sightings, no pass
/// before some presence is fresh, no mass flip: F-3 of the E-INC QA review), notifies again about one that stays
/// offline (hourly), and closes the incident of a server that is back, paused or no longer silent for the threshold
/// (with the words of the reason). The evaluator runs it every [`OFFLINE_PASS_INTERVAL`]. The condition is judged on
/// `servers.last_seen_at`, the column the agent hello and the presence refresh of a live stream write and the online
/// count of the cluster reads: there is no second clock.
async fn offline_pass(
    db: &DbPool,
    nats: &crate::nats_calls::SharedBus,
    now: Timestamp,
    watch: &mut OfflineWatch,
) {
    let Some(scan) = scan_offline(db, now).await else {
        watch.scan_failed();
        return;
    };
    if scan.rows.is_empty() {
        return watch.nothing_stale();
    }
    let now_secs = datetime::unix_secs(now);
    let stale = scan.stale(now_secs);
    let plan = watch.plan_for(now_secs, scan.newest_seen, scan.census(), &stale);
    log_offline_plan(&plan);
    for row in &scan.rows {
        match (row.incident, row.is_offline(now_secs)) {
            (Some(incident_id), false) => agent_is_back(db, nats, row, incident_id).await,
            (Some(_), true) if !plan.warming_up => {
                agent_is_offline(db, nats, &row.server, now_secs).await;
            }
            (None, true) if plan.open.contains(&row.server.server_id) => {
                agent_is_offline(db, nats, &row.server, now_secs).await;
            }
            _ => {}
        }
    }
}

/// An agent that is offline: its ONE incident opens, or notifies again after its reminder period.
async fn agent_is_offline(
    db: &DbPool,
    nats: &crate::nats_calls::SharedBus,
    server: &OfflineServer,
    now_secs: i64,
) {
    let message = offline_event_message(now_secs - server.seen_secs, server.threshold_secs);
    let (lock_name, metadata) = (server.lock_name(), server.metadata());
    let condition = server.condition(&lock_name, &metadata, &message);
    let (incident_id, subject) = match open_or_renotify(db, &condition).await {
        Opened::Held => return,
        Opened::New(id) => {
            publish_incident_started(nats, &server.started(id, now_secs)).await;
            (id, "Alert: agent offline".to_string())
        }
        Opened::Repeat(n) => (
            n.id,
            format!(
                "Alert: agent offline ({})",
                repeat_label(n.repeat, n.raised)
            ),
        ),
    };
    info!(%incident_id, server = %server.server_id, "agent offline incident");
    let name = server_display_name(db, server.server_id).await;
    let text = format!("Server {name}: {message}");
    let body = notice_body(&text, server.cluster_id, incident_id);
    send_notification_requests(db, nats, &server.recipient(), &subject, &body).await;
}

/// The open incident of an agent that is no longer offline closes, and the owner is told WHY it closes: the agent spoke
/// again, the platform paused the server, or the cluster's threshold is now longer than the silence (F-7).
async fn agent_is_back(
    db: &DbPool,
    nats: &crate::nats_calls::SharedBus,
    row: &OfflineRow,
    incident_id: Uuid,
) {
    let server = &row.server;
    let opened = row.opened_secs.unwrap_or(0);
    let reason = offline_close_reason(row.paused, server.seen_secs, opened);
    if !close_incident(db, incident_id, reason.event_message()).await {
        return;
    }
    info!(%incident_id, server = %server.server_id, ?reason, "agent offline incident resolved");
    publish_resolved(nats, server.cluster_id, server.server_id, incident_id).await;
    let name = server_display_name(db, server.server_id).await;
    let text = format!("Server {name}: {}", reason.notice_text());
    let body = notice_body(&text, server.cluster_id, incident_id);
    let subject = "Resolved: agent offline";
    send_notification_requests(db, nats, &server.recipient(), subject, &body).await;
}

/// Publish `vezha.incident.resolved` for an incident that was closed (a failed publish is not retried, as before).
async fn publish_resolved(
    nats: &crate::nats_calls::SharedBus,
    cluster_id: Uuid,
    server_id: Uuid,
    incident_id: Uuid,
) {
    let event = serde_json::json!({
        "incident_id": incident_id,
        "cluster_id": cluster_id,
        "server_id": server_id,
    });
    let _ = crate::nats_calls::publish_incident_resolved(
        &**nats,
        serde_json::to_vec(&event).unwrap_or_default(),
    )
    .await;
}

/// How often the offline pass runs.
const OFFLINE_PASS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

/// Runs [`offline_pass`] every [`OFFLINE_PASS_INTERVAL`], the first one `OFFLINE_START_DELAY_SECS` after the start
/// (the agents of a stack that restarted as a whole need that long to reconnect). Ends with the evaluator (the handle
/// aborts the task, as the other watchers' do).
fn spawn_offline_watch(db: DbPool, nats: crate::nats_calls::SharedBus) -> AbortOnDrop {
    AbortOnDrop(tokio::spawn(async move {
        let booted = tokio::time::Instant::now();
        let first = booted + std::time::Duration::from_secs(OFFLINE_START_DELAY_SECS);
        let mut pass = tokio::time::interval_at(first, OFFLINE_PASS_INTERVAL);
        pass.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut watch = None;
        loop {
            pass.tick().await;
            offline_tick(&db, &nats, &mut watch, booted.elapsed().as_secs() as i64).await;
        }
    }))
}

/// The database's clock, `NOW()`: the ONE clock the offline pass reads (E-INC-3, QF-6). `servers.last_seen_at` is
/// stamped by it (the hello and the presence refresh), so the silence of an agent, the sightings, the holds and the
/// warm-up gate all compare readings of ONE clock, whatever the clock of this process says.
async fn database_clock(db: &DbPool) -> Option<Timestamp> {
    let conn = step_conn(db, "the database clock").await?;
    match conn.query_one("SELECT NOW()", &[]).await {
        Ok(row) => Some(row.get(0)),
        Err(e) => {
            warn!(failure = %sql_failure!(e), "alert_eval: could not read the database clock");
            None
        }
    }
}

/// One tick of the offline loop: the pass at the DATABASE's clock. `age_secs` is how long ago the evaluator started (a
/// duration of this process's monotonic clock, which a wrong wall clock cannot change): the first tick gives the watch
/// its start on the database's clock, `now` minus that age. A clock that cannot be read is a failed scan (what was
/// seen is forgotten).
async fn offline_tick(
    db: &DbPool,
    nats: &crate::nats_calls::SharedBus,
    watch: &mut Option<OfflineWatch>,
    age_secs: i64,
) {
    let Some(now) = database_clock(db).await else {
        watch.iter_mut().for_each(OfflineWatch::scan_failed);
        return;
    };
    offline_tick_at(db, nats, watch, (now, age_secs)).await;
}

/// [`offline_tick`] at a reading of the database's clock that the caller made (`at`: the reading and the age of the
/// evaluator at it): the watch of the first tick starts `age` before it, on the same clock.
async fn offline_tick_at(
    db: &DbPool,
    nats: &crate::nats_calls::SharedBus,
    watch: &mut Option<OfflineWatch>,
    (now, age_secs): (Timestamp, i64),
) {
    let started = || OfflineWatch::started_ago(datetime::unix_secs(now), age_secs);
    offline_pass(db, nats, now, watch.get_or_insert_with(started)).await;
}

/// How long `lock_cooldown` waits for a holder: tries 20 ms apart, five seconds at most (a holder
/// keeps the lock for two statements, so a longer wait means a stalled connection or a database
/// that is very slow; one second was too short for the latter in a loaded test run).
const COOLDOWN_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
const COOLDOWN_LOCK_RETRY: std::time::Duration = std::time::Duration::from_millis(20);

/// Takes the advisory lock of a cooldown key INSIDE the transaction `db` belongs to, so that the
/// cooldown check and the incident insert of two replicas (two connections) cannot both pass the
/// check for the same rule and dimension (VEZHA-110 TL review: without it the same rule fired
/// twice in 30 of 30 concurrent rounds).
///
/// It is a TRANSACTION lock (`pg_try_advisory_xact_lock`, VEZHA-33): the commit or the rollback of
/// the transaction releases it, so no path can leave it behind on a connection that goes back to
/// the pool (the session lock this replaces was correct only while lock and unlock ran on the same
/// connection, and a step cancelled between the two left it held). The key is the same
/// `hashtextextended(name, 0)` as before, so a holder that takes the lock the other way still
/// excludes this one. It never blocks the evaluator for long: a holder that does not let go within
/// five seconds (a stalled connection) or a failed query returns `false` (each with its own `warn`
/// line, TL review finding 1) and the caller goes on without the LOCK, not without the firing, as
/// before (a duplicate is possible, never a missed alert).
async fn lock_cooldown(db: &impl GenericClient, name: &str) -> bool {
    let give_up_at = std::time::Instant::now() + COOLDOWN_LOCK_WAIT;
    loop {
        match db
            .query_one(
                "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))",
                &[&name],
            )
            .await
        {
            Ok(row) if row.get::<_, bool>(0) => return true,
            Ok(_) if std::time::Instant::now() < give_up_at => {
                tokio::time::sleep(COOLDOWN_LOCK_RETRY).await;
            }
            Ok(_) => {
                warn!(
                    lock = name,
                    waited_secs = COOLDOWN_LOCK_WAIT.as_secs(),
                    "alert_eval: cooldown lock not obtained in time, opening without it (a duplicate incident is possible)"
                );
                return false;
            }
            Err(e) => {
                warn!(%e, lock = name, "alert_eval: cooldown lock query failed, going on without it");
                return false;
            }
        }
    }
}

/// A connection of `pool` for ONE step of the evaluator. A pool that cannot give one (the database
/// is down, or the pool is exhausted and the acquire bound ran out) is logged and answers `None`:
/// the step is skipped, as a failed statement of it was. The caller drops the connection at the end
/// of the step, before anything that is not the database's (a NATS publish, the other pool).
async fn step_conn(pool: &DbPool, step: &str) -> Option<PgConn> {
    match pool.get().await {
        Ok(conn) => Some(conn),
        Err(e) => {
            warn!(?e, step, "alert_eval: database unavailable, step skipped");
            None
        }
    }
}

// The cluster lookup cache of `run`: the most servers it remembers, and how often it is flushed.
const SERVER_CACHE_MAX: usize = 10_000;
const SERVER_CACHE_SWEEP: std::time::Duration = std::time::Duration::from_secs(3600);
type Bus = crate::nats_calls::SharedBus;

/// Main entry point — runs forever, processing telemetry from NATS.
pub async fn run(business_pool: PgPool, metrics_pool: PgPool, nats: Bus, adoption: LegacyAdoption) {
    info!("AlertEvaluator worker starting");

    // The sliding windows live in this process (VEZHA-21); see `alert_window` for why exactly one
    // evaluator may run, and the presence beat that logs when a second one is alive.
    let windows = ClusterWindows::new();
    let _presence = spawn_presence_watch(nats.clone());
    // The offline condition of the agents (VEZHA-208 E-INC): a pass of its own, on the database, not on a message.
    let _offline = spawn_offline_watch(business_pool.clone(), nats.clone());
    let mut window_sweeper = IdleSweeper::new();

    // Another process (the API) announces its rule/group writes on NATS: drop that cluster's
    // cached rules at once (VEZHA-114). Ends with this function.
    let _rule_changes = watch_rule_changes(nats.clone(), rule_cache::invalidate_cluster);

    // Retention is handled by TimescaleDB's native chunk-drop policy
    // configured in METRICS_SCHEMA_SQL (`add_retention_policy`). A
    // previous row-by-row DELETE here failed every hour with
    // "error serializing parameter 0" (String → INTERVAL coercion)
    // and was redundant with the policy anyway — removed in TASK-042-E.

    // Subscribe in a retry loop. async-nats auto-reconnects the
    // underlying client and replays subscribes on reconnect, so
    // `sub.next()` should keep yielding messages indefinitely; this
    // outer retry covers the rare case where the subscriber stream
    // ends entirely (e.g. NATS server taken offline + restored).
    let make_subscription = || {
        let nats = nats.clone();
        async move {
            for backoff_secs in [1_u64, 2, 5, 10, 30] {
                match crate::nats_calls::subscribe_telemetry(&*nats).await {
                    Ok(s) => return Some(s),
                    Err(e) => {
                        warn!(%e, backoff_secs, "alert_eval: NATS subscribe failed, retrying");
                        tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
                    }
                }
            }
            error!("[0x00050001] alert_eval: NATS subscribe exhausted retries");
            None
        }
    };
    let sub = match make_subscription().await {
        Some(s) => s,
        None => return,
    };

    let mut sub = sub;
    // Cluster lookup cache. Capped + cleared periodically so it can't
    // grow unbounded under server churn. The bound is generous (10k
    // entries fits roughly 10k *distinct* servers seen since the last
    // sweep) and the periodic full-flush is cheap because the cache
    // refills from telemetry within seconds.
    let mut server_cluster_cache: HashMap<Uuid, Uuid> = HashMap::new();
    let mut last_cache_sweep = std::time::Instant::now();

    // Outer loop: if the subscription stream ends for any reason,
    // re-subscribe and keep going. Without this, a NATS server
    // restart could permanently silence the alert evaluator until
    // the orchestrator restarts the binary.
    'outer: loop {
        while let Some(msg) = sub.next().await {
            let mut telemetry: TelemetryAccepted = match serde_json::from_slice(&msg.payload) {
                Ok(t) => t,
                Err(e) => {
                    warn!(%e, "failed to deserialize telemetry");
                    continue;
                }
            };

            // The business connection of the first steps (the cluster lookup and the licence
            // metric) is given back BEFORE the metrics connection is asked for, and neither is
            // held across anything else: the two are never held together (VEZHA-33).
            let business_db = match business_pool.get().await {
                Ok(g) => g,
                Err(e) => {
                    warn!(?e, "alert_eval: business DB unavailable, skipping");
                    continue;
                }
            };

            // Resolve cluster_id from server_id if not provided
            if telemetry.cluster_id.is_none() {
                let cid = if let Some(cached) = server_cluster_cache.get(&telemetry.server_id) {
                    Some(*cached)
                } else {
                    resolve_server_cluster(&business_db, telemetry.server_id).await
                };
                if let Some(cid) = cid {
                    // Bound the cache so churning servers (autoscaling,
                    // re-enrollments) can't slowly OOM the evaluator.
                    // Hourly sweep also prunes entries for servers that
                    // no longer report telemetry.
                    if last_cache_sweep.elapsed() > SERVER_CACHE_SWEEP {
                        server_cluster_cache.clear();
                        last_cache_sweep = std::time::Instant::now();
                    }
                    if server_cluster_cache.len() >= SERVER_CACHE_MAX {
                        // Drop a single arbitrary entry to make room.
                        if let Some(k) = server_cluster_cache.keys().next().copied() {
                            server_cluster_cache.remove(&k);
                        }
                    }
                    server_cluster_cache.insert(telemetry.server_id, cid);
                    telemetry.cluster_id = Some(cid);
                } else {
                    continue;
                }
            }
            let cluster_id = telemetry.cluster_id.unwrap();

            // Inject synthetic license metric (computed server-side)
            inject_license_metric(&business_db, &mut telemetry).await;
            drop(business_db);

            // Write metrics to metrics DB (including synthetic ones)
            let metrics_db = match metrics_pool.get().await {
                Ok(g) => g,
                Err(e) => {
                    warn!(?e, "alert_eval: metrics DB unavailable, skipping");
                    continue;
                }
            };
            if let Err(e) = write_metrics(&metrics_db, &telemetry).await {
                warn!(%e, "failed to write metrics");
            }
            drop(metrics_db);

            // Idle series of silent servers age out of the windows (also swept by pushes per shard)
            window_sweeper.tick(&windows);

            // Load alert rules (per-cluster cache: invalidated by the rule/group writers of
            // this process, 30 s TTL as the upper bound; VEZHA-114). A hit takes no connection.
            let rules = load_rules_cached(&business_pool, cluster_id).await;

            if rules.is_empty() {
                continue;
            }

            // Evaluate: every step of it takes a connection of its own (see `evaluate`)
            let evaluation = evaluate(
                &business_pool,
                &metrics_pool,
                &windows,
                &nats,
                &telemetry,
                &rules,
            );
            if let Err(e) = LEGACY_ADOPTION.scope(adoption, evaluation).await {
                warn!(%e, "alert evaluation failed");
            }
        }

        // Inner stream ended — re-subscribe and try again. If the
        // re-subscribe itself can't find a healthy NATS for a long
        // stretch, give up and exit the loop so the orchestrator
        // restarts us.
        warn!("alert_eval: NATS subscription ended; re-subscribing");
        match make_subscription().await {
            Some(s) => sub = s,
            None => {
                error!("alert_eval: re-subscribe exhausted, exiting");
                break 'outer;
            }
        }
    }

    info!("AlertEvaluator main loop exited");
}

/// Inject a synthetic `license.days_until_expiry` metric into telemetry.
/// Computes the days remaining of the licence the server holds, by the same loader and resolver
/// as the handshake (VEZHA-162: a paused, not-yet-active, deleted or unknown-level licence is
/// not counted; the metric counts to the nearest end date). The days are counted from the
/// database's own `CURRENT_DATE`, the date every licence check uses (VEZHA-180): counting from
/// the application's UTC date was a day off whenever the database's time zone is not UTC.
/// -1: no active license.
///
/// Any `license.*` metric already in the message is removed first (VEZHA-172): the hub adds its
/// own cached `license.days_until_expiry` to each message, so without this a stored sample had
/// two identical rows; and the NATS subject has no authentication yet (VEZHA-210), so a publisher
/// there must not be able to leave its own licence state in the rows or the rule windows. The
/// value computed here, from the database, is the only one that is stored and evaluated.
async fn inject_license_metric(db: &PgClient, telemetry: &mut TelemetryAccepted) {
    telemetry
        .metrics
        .retain(|m| !crate::telemetry_ingest::is_reserved_metric_key(&m.metric_key));
    let days = match crate::grpc_modes::load_licence_of_server(db, telemetry.server_id).await {
        Ok(held) => held.days_for_metric(),
        Err(_) => -1.0,
    };

    telemetry.metrics.push(MetricPoint {
        metric_key: "license.days_until_expiry".to_string(),
        labels: HashMap::new(),
        value: days,
    });
}

async fn resolve_server_cluster(db: &PgClient, server_id: Uuid) -> Option<Uuid> {
    let row = db
        .query_opt(
            "SELECT cluster_id FROM servers WHERE id = $1",
            &[&server_id],
        )
        .await
        .ok()??;
    Some(row.get("cluster_id"))
}

async fn write_metrics(
    db: &PgClient,
    telemetry: &TelemetryAccepted,
) -> Result<(), tokio_postgres::Error> {
    if telemetry.metrics.is_empty() {
        return Ok(());
    }

    // Single multi-row INSERT per telemetry message (TASK-042-D).
    // Previously did one round-trip per metric — at 1 Hz × ~30 metrics
    // per server this pegged alert-evaluator at ~31% CPU baseline. The
    // batch form keeps INSERTs atomic per message and removes ~95% of
    // per-row protocol overhead.
    //
    // ATOMICITY NOTE (BUG-004 audit): a single failing row aborts the
    // whole message's batch. This is safe ONLY because metric_samples
    // has no per-row constraints beyond NOT NULL and the call path
    // guarantees non-null values. If a CHECK/UNIQUE/FK is ever added to
    // metric_samples, one bad row would silently drop an entire
    // telemetry message — switch to per-row or COPY-with-skip then.
    let server_id = telemetry.server_id.to_string();
    let labels_jsons: Vec<String> = telemetry
        .metrics
        .iter()
        .map(|m| {
            if m.labels.is_empty() {
                String::new()
            } else {
                serde_json::to_string(&m.labels).unwrap_or_default()
            }
        })
        .collect();

    // tokio-postgres caps statement params at u16::MAX (65535). Four
    // params per row → 16383 rows per statement upper bound. Real
    // messages carry ~30 rows, but we batch defensively in case an
    // agent ships a huge accumulated message after reconnect.
    const MAX_ROWS_PER_BATCH: usize = 8000;

    for chunk_start in (0..telemetry.metrics.len()).step_by(MAX_ROWS_PER_BATCH) {
        let chunk_end = (chunk_start + MAX_ROWS_PER_BATCH).min(telemetry.metrics.len());
        let rows = &telemetry.metrics[chunk_start..chunk_end];
        let labels = &labels_jsons[chunk_start..chunk_end];

        let mut placeholders: Vec<String> = Vec::with_capacity(rows.len());
        let mut params: Vec<Param> = Vec::with_capacity(rows.len() * 4);
        for (i, m) in rows.iter().enumerate() {
            let base = i * 4;
            placeholders.push(format!(
                "(${},${},${},${})",
                base + 1,
                base + 2,
                base + 3,
                base + 4,
            ));
            params.push(&server_id);
            params.push(&m.metric_key);
            params.push(&m.value);
            params.push(&labels[i]);
        }

        let stmt = format!(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, labels_json) \
             VALUES {}",
            placeholders.join(","),
        );
        db.execute(stmt.as_str(), &params).await?;
    }
    Ok(())
}

/// The rules of a cluster through the cache of this process (see `rule_cache`).
/// A cache hit takes no connection; a miss takes one for the one statement and gives it back.
async fn load_rules_cached(pool: &PgPool, cluster_id: Uuid) -> Vec<EvaluatorRule> {
    load_rules_cached_through(rule_cache::global(), pool, cluster_id).await
}

/// [`load_rules_cached`] on a given cache, the connection taken only when the cache misses.
async fn load_rules_cached_through(
    cache: &rule_cache::RuleCache,
    pool: &PgPool,
    cluster_id: Uuid,
) -> Vec<EvaluatorRule> {
    match rule_cache::rules_through(cache, cluster_id, datetime::now, || async {
        let db = pool.get().await.map_err(|e| format!("{e:?}"))?;
        load_rules(&db, cluster_id).await.map_err(|e| e.to_string())
    })
    .await
    {
        Ok(rules) => rules,
        Err(e) => {
            warn!(%e, "failed to load alert rules");
            Vec::new()
        }
    }
}

/// Drops the cached rules of `cluster_id` on this node. The write handlers of alert rules and
/// groups call it after the write; other nodes keep their entry until the TTL.
pub(crate) fn invalidate_cached_rules(cluster_id: Uuid) {
    rule_cache::invalidate_cluster(cluster_id);
}

/// What the write handlers call after the write: drops the cache entry of this process
/// ([`invalidate_cached_rules`]) and tells the other processes through NATS. A failed publish is
/// logged and never fails the write (the TTL covers it); `None` (in-memory runs, no `NATS_URL`)
/// is a no-op beyond the local invalidation. The announcement (VEZHA-114) is on `Subjects::alert_rules_changed`, its payload is
/// the cluster id as text: the evaluator subscribes and drops the cached rules of that cluster, so an evaluator that runs as its
/// own process (`MODE=alert-evaluator`) sees the write at once too. Best effort: without NATS nothing is published, and the TTL
/// stays the bound.
pub(crate) async fn announce_rules_changed(
    nats: Option<&crate::nats_calls::SharedBus>,
    cluster_id: Uuid,
) {
    invalidate_cached_rules(cluster_id);
    if let Some(nats) = nats {
        // bounded: publish waits for room in the client's queue while NATS is down, and a
        // handler must not hang on that (the TTL covers a lost announcement)
        let publish = crate::nats_calls::publish_rules_changed(&**nats, cluster_id.to_string());
        match tokio::time::timeout(std::time::Duration::from_secs(2), publish).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!(%e, "alert_eval: could not announce the rule change over NATS"),
            Err(_) => warn!("alert_eval: announcing the rule change over NATS timed out"),
        }
    }
}

/// Runs `on_change` with the cluster id of every rule-change announcement (`Subjects::alert_rules_changed`; a payload that
/// is not a cluster id is ignored). async-nats resubscribes on reconnect; a stream that ends is
/// subscribed again, and when every attempt fails the watcher ends (the TTL is the bound).
fn watch_rule_changes(
    nats: crate::nats_calls::SharedBus,
    on_change: impl Fn(Uuid) + Send + 'static,
) -> AbortOnDrop {
    AbortOnDrop(tokio::spawn(async move {
        loop {
            let mut subscribed = None;
            for backoff_secs in [1_u64, 2, 5, 10, 30] {
                match crate::nats_calls::subscribe_rules_changed(&*nats).await {
                    Ok(s) => {
                        subscribed = Some(s);
                        break;
                    }
                    Err(e) => {
                        warn!(%e, backoff_secs, "alert_eval: rule-change subscribe failed, retrying");
                        tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
                    }
                }
            }
            let Some(mut sub) = subscribed else {
                warn!("alert_eval: rule-change subscribe exhausted retries, the TTL is the bound");
                return;
            };
            while let Some(msg) = sub.next().await {
                if let Some(cluster) = std::str::from_utf8(&msg.payload)
                    .ok()
                    .and_then(|text| Uuid::parse_str(text.trim()).ok())
                {
                    on_change(cluster);
                }
            }
        }
    }))
}

async fn load_rules(
    db: &PgClient,
    cluster_id: Uuid,
) -> Result<Vec<EvaluatorRule>, tokio_postgres::Error> {
    let rows = db
        .query(
            "SELECT id, user_id, cluster_id, metric_key, \
                    dimension_filter_json, comparator, \
                    warn_enabled, warn_threshold, \
                    crit_enabled, crit_threshold, \
                    cooldown_seconds, channels_json, target_user_id, \
                    group_id \
             FROM alert_rules WHERE cluster_id = $1",
            &[&cluster_id],
        )
        .await?;

    Ok(rows
        .iter()
        .map(|r| EvaluatorRule {
            id: r.get("id"),
            user_id: r.get("user_id"),
            cluster_id: r.get("cluster_id"),
            metric_key: r.get("metric_key"),
            dimension_filter_json: r.try_get("dimension_filter_json").ok().flatten(),
            comparator: r.get("comparator"),
            warn_enabled: r.get("warn_enabled"),
            warn_threshold: r.get("warn_threshold"),
            crit_enabled: r.get("crit_enabled"),
            crit_threshold: r.get("crit_threshold"),
            cooldown_seconds: r.try_get("cooldown_seconds").unwrap_or(300),
            channels_json: r.try_get("channels_json").ok().flatten(),
            target_user_id: r.try_get("target_user_id").ok().flatten(),
            group_id: r.try_get("group_id").ok().flatten(),
        })
        .collect())
}

/// Judges one message and acts on the verdict. It takes the POOLS, not connections: each step
/// (the cooldown check and the incident transaction, the notification lookup, the sample copy, the
/// closing of an incident) takes a connection for its own statements and gives it back before the
/// next step or any NATS publish, so a stalled publish holds no connection and the small metrics
/// pool is never waited on while a business connection is held.
async fn evaluate(
    db: &PgPool,
    metrics_db: &PgPool,
    windows: &ClusterWindows,
    nats: &crate::nats_calls::SharedBus,
    telemetry: &TelemetryAccepted,
    rules: &[EvaluatorRule],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cluster_id = telemetry.cluster_id.unwrap_or_default();
    // only the metrics that a rule of the cluster names get a window (see `judge_message`)
    // (the rule is the domain's, `vezha_domain::alerting_judge`; the evaluator passes it the window and the logger of a
    // filter that does not parse, `note_malformed_filter`: once per rule id per process, as before the move)
    let (triggers, verdicts) = judge_message(
        rules,
        &telemetry.metrics,
        |metric, dim_hash| {
            windows.push(
                cluster_id,
                &SeriesRef {
                    server_id: telemetry.server_id,
                    metric_key: &metric.metric_key,
                    dim_hash,
                },
                &Sample {
                    value: metric.value,
                    session_id: &telemetry.session_id,
                    seq: telemetry.seq,
                },
                DEFAULT_WINDOW_SAMPLES,
            )
        },
        note_malformed_filter,
    );

    // Fire standalone rule incidents
    for trigger in triggers.values() {
        if trigger.rule.group_id.is_some() {
            continue;
        }
        let cid = telemetry.cluster_id.unwrap_or_default();
        fire_incident(
            db,
            metrics_db,
            nats,
            &trigger.rule,
            telemetry.server_id,
            cid,
            trigger.severity,
            trigger.avg_value,
            &trigger.dim_hash,
        )
        .await;
    }

    // AND-group logic
    evaluate_groups(db, metrics_db, nats, rules, &triggers, telemetry).await;

    // Auto-resolve incidents past cooldown whose condition this message found clear (VEZHA-133:
    // an indeterminate evaluation resolves nothing)
    resolve_stale_incidents(db, metrics_db, nats, telemetry, &verdicts).await;

    Ok(())
}

/// Publish the event to NATS for notification dispatch (a failed publish is not retried, as
/// before).
async fn publish_incident_started(
    nats: &crate::nats_calls::SharedBus,
    started: &IncidentStarted<'_>,
) {
    let event = serde_json::json!({
        "incident_id": started.incident_id,
        "cluster_id": started.cluster_id,
        "server_id": started.server_id,
        "user_id": started.user_id,
        "metric_key": started.metric_key,
        "severity": started.severity,
        "avg_value": started.avg_value,
        "threshold": started.threshold,
    });
    let _ = crate::nats_calls::publish_incident_started(
        &**nats,
        serde_json::to_vec(&event).unwrap_or_default(),
    )
    .await;
}

/// The body of a notice: its `text`, then the incident id and the link to it, in the form the dead-letter reader
/// (`notify::retry::incident_id_of`) takes the id from. The ONE place that builds the link (the host is written in one
/// place, `notify::incident_link`).
fn notice_body(text: &str, cluster_id: Uuid, incident_id: Uuid) -> String {
    let url = crate::notify::incident_link::incident_url(cluster_id, incident_id);
    format!("{text}\nIncident ID: {incident_id}\n\nView incident: {url}")
}

/// How the evaluator names a server in what it sends: the alias, else the name, else (the server
/// row is gone) the id. The same canonical name as the incident DTO's `serverName`
/// (`INCIDENT_WITH_SERVER_NAME_SQL`, VEZHA-120). One function for the alert, the group alert and
/// the resolved notice (VEZHA-111: the group alert named the server by id).
async fn server_display_name(pool: &PgPool, server_id: Uuid) -> String {
    let Some(db) = step_conn(pool, "the server name").await else {
        return server_id.to_string();
    };
    db.query_opt(
        "SELECT COALESCE(NULLIF(alias, ''), name) AS display_name \
         FROM servers WHERE id = $1",
        &[&server_id],
    )
    .await
    .ok()
    .flatten()
    .map(|r| r.get::<_, String>("display_name"))
    .unwrap_or_else(|| server_id.to_string())
}

async fn fire_incident(
    db: &PgPool,
    metrics_db: &PgPool,
    nats: &crate::nats_calls::SharedBus,
    rule: &EvaluatorRule,
    server_id: Uuid,
    cluster_id: Uuid,
    severity: Severity,
    avg_value: f64,
    dim_hash: &str,
) {
    // One open incident per (server, rule, dimension), not per server (VEZHA-110, VEZHA-208 E-INC); a breach that
    // goes on notifies again after the cooldown of the rule, at least 60 s (`effective_cooldown_secs`).
    let threshold = threshold_of(rule, severity);
    let severity_str = severity.to_string();
    let detail = format!("avg={avg_value:.2}, threshold={threshold}");
    let opened = format!(
        "Metric {} {severity_str} threshold breached: {detail}",
        rule.metric_key
    );
    let metadata = IncidentMetadata::text(rule, severity, avg_value, dim_hash);
    let key = rule_alert_key(rule.id, dim_hash);
    let lock_name = cooldown_lock_name(
        cluster_id,
        server_id,
        &CooldownKey::Rule {
            rule_id: rule.id,
            dim_hash,
        },
    );
    let title = format!("{} {severity_str} threshold breached", rule.metric_key);
    let condition = Condition {
        cluster_id,
        server_id,
        key: &key,
        kind: METRIC_ALERT_TYPE,
        is_global: false,
        lock_name: &lock_name,
        title: &title,
        severity,
        metadata: &metadata,
        threshold: Some(threshold),
        opened: ("AlertTriggered", &opened),
        detail: &detail,
        cooldown_secs: rule.cooldown_seconds,
    };
    let incident_id = match open_or_renotify(db, &condition).await {
        Opened::Held => return,
        Opened::Repeat(notice) => {
            // the STORED severity (the highest the incident has had), not the one this breach observes
            let (stored, label) = (&notice.severity, repeat_label(notice.repeat, notice.raised));
            let server_display = server_display_name(db, server_id).await;
            let text = format!(
                "Server {server_display}: {} still breaching, {detail} ({label})",
                rule.metric_key
            );
            let subject = format!("Alert: {} {stored} threshold ({label})", rule.metric_key);
            let body = notice_body(&text, cluster_id, notice.id);
            send_notification_requests(db, nats, &NotifyTo::rule(rule), &subject, &body).await;
            return;
        }
        Opened::New(incident_id) => incident_id,
    };

    info!(
        %incident_id, %cluster_id, %server_id,
        metric = %rule.metric_key, %severity_str, %avg_value,
        "incident created"
    );

    publish_incident_started(
        nats,
        &IncidentStarted {
            incident_id,
            cluster_id,
            server_id,
            user_id: rule.user_id,
            metric_key: &rule.metric_key,
            severity: &severity_str,
            avg_value,
            threshold,
        },
    )
    .await;

    let server_display = server_display_name(db, server_id).await;

    // Request notifications for the rule's recipient and channel selection (VEZHA-132)
    let text = format!(
        "Server {}: {} avg={:.2}, threshold={}",
        server_display, rule.metric_key, avg_value, threshold
    );
    send_notification_requests(
        db,
        nats,
        &NotifyTo::rule(rule),
        &format!("Alert: {} {} threshold", rule.metric_key, severity_str),
        &notice_body(&text, cluster_id, incident_id),
    )
    .await;

    // Copy recent metric samples to business DB for incident context
    copy_metric_snapshots(
        db,
        metrics_db,
        incident_id,
        server_id,
        &rule.metric_key,
        rule.cooldown_seconds,
    )
    .await;
}

/// The samples of the metric go from the metrics database to the business one in two steps, the
/// metrics connection given back BEFORE the business one is asked for: the two are never held
/// together (a pool of four metrics connections is shared by every sample copy and the ingest).
async fn copy_metric_snapshots(
    biz_db: &PgPool,
    metrics_db: &PgPool,
    incident_id: Uuid,
    server_id: Uuid,
    metric_key: &str,
    cooldown_seconds: i32,
) {
    // Copy cooldown worth of data (covers before + after incident)
    let secs = f64::from(effective_cooldown_secs(cooldown_seconds));
    let sid = server_id.to_string();
    let Some(metrics_conn) = step_conn(metrics_db, "the metric snapshots").await else {
        return;
    };
    let rows = metrics_conn
        .query(
            "SELECT server_id, metric_key, labels_json, \
                    metric_value, recorded_at \
             FROM metric_samples \
             WHERE server_id = $1 AND metric_key = $2 \
             AND recorded_at > NOW() - make_interval(secs => $3) \
             ORDER BY recorded_at",
            &[&sid, &metric_key, &secs],
        )
        .await;
    drop(metrics_conn);
    let rows = match rows {
        Ok(r) => r,
        Err(e) => {
            warn!(%e, "failed to read metric snapshots");
            return;
        }
    };
    if rows.is_empty() {
        return;
    }
    let Some(biz_conn) = step_conn(biz_db, "the metric snapshots").await else {
        return;
    };
    for row in &rows {
        let labels: String = row.try_get("labels_json").unwrap_or_default();
        let value: f64 = row.get("metric_value");
        let recorded: Timestamp = row.get("recorded_at");
        let _ = biz_conn
            .execute(
                "INSERT INTO incident_metric_snapshots \
                 (incident_id, server_id, metric_key, \
                  labels_json, metric_value, recorded_at) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (incident_id, metric_key, \
                  COALESCE(labels_json, ''), recorded_at) DO NOTHING",
                &[
                    &incident_id,
                    &server_id,
                    &metric_key,
                    &labels,
                    &value,
                    &recorded,
                ],
            )
            .await;
    }
}

async fn evaluate_groups(
    db: &PgPool,
    metrics_db: &PgPool,
    nats: &crate::nats_calls::SharedBus,
    all_rules: &[EvaluatorRule],
    triggers: &HashMap<Uuid, RuleTrigger>,
    telemetry: &TelemetryAccepted,
) {
    // Group rules by group_id
    let mut groups: HashMap<Uuid, Vec<&EvaluatorRule>> = HashMap::new();
    for rule in all_rules {
        if let Some(gid) = rule.group_id {
            groups.entry(gid).or_default().push(rule);
        }
    }

    for (group_id, rules_in_group) in &groups {
        // ALL rules must have triggered
        let all_triggered = rules_in_group.iter().all(|r| triggers.contains_key(&r.id));
        if !all_triggered {
            continue;
        }

        // Load group entity
        let group = match load_rule_group(db, *group_id).await {
            Some(g) => g,
            None => continue,
        };

        let breaching: Vec<&RuleTrigger> = rules_in_group
            .iter()
            .filter_map(|r| triggers.get(&r.id))
            .collect();

        let cid = telemetry.cluster_id.unwrap_or_default();
        fire_group_incident(
            db,
            metrics_db,
            nats,
            &group,
            &breaching,
            telemetry.server_id,
            cid,
        )
        .await;
    }
}

async fn load_rule_group(pool: &PgPool, group_id: Uuid) -> Option<AlertRuleGroup> {
    let db = step_conn(pool, "the rule group").await?;
    let row = db
        .query_opt(
            "SELECT id, user_id, name, cooldown_seconds, channels_json \
             FROM alert_rule_groups WHERE id = $1",
            &[&group_id],
        )
        .await
        .ok()??;
    Some(AlertRuleGroup {
        id: row.get("id"),
        user_id: row.get("user_id"),
        name: row.get("name"),
        cooldown_seconds: row.get("cooldown_seconds"),
        channels_json: row.try_get("channels_json").ok().flatten(),
    })
}

/// Copy the samples of the metrics of a group incident to the business database, one metric after
/// the other, through the same function as a rule incident (`copy_metric_snapshots`, VEZHA-111:
/// the metrics route reads them; before, a group incident had none and the route answered `[]`).
async fn copy_group_snapshots(
    biz_db: &PgPool,
    metrics_db: &PgPool,
    incident_id: Uuid,
    server_id: Uuid,
    metric_keys: &[String],
    cooldown_seconds: i32,
) {
    for metric_key in metric_keys {
        copy_metric_snapshots(
            biz_db,
            metrics_db,
            incident_id,
            server_id,
            metric_key,
            cooldown_seconds,
        )
        .await;
    }
}

/// Fire the incident of an AND-group whose rules all breach (`breaching`: their triggers on this
/// message). It is written like a rule incident (`fire_incident`): the same insert, event,
/// `vezha.incident.started`, server name and metric snapshots; the severity, and the metric,
/// average and threshold of the event, are those of the worst breach (`is_worse_breach`). The facts of the incident
/// are made by `GroupBreach`, the two announcements are `group_repeat_notice` and `announce_group_incident`.
async fn fire_group_incident(
    db: &PgPool,
    metrics_db: &PgPool,
    nats: &crate::nats_calls::SharedBus,
    group: &AlertRuleGroup,
    breaching: &[&RuleTrigger],
    server_id: Uuid,
    cluster_id: Uuid,
) {
    // One open incident per (server, group) (VEZHA-110, VEZHA-208 E-INC); the window of a repeat is the group's
    // cooldown, at least 60 s (`effective_cooldown_secs`).
    let at = (cluster_id, server_id);
    let Some(breach) = GroupBreach::of(group, breaching, at) else {
        return;
    };
    // As a rule incident (`fire_incident`): no event, notice or `incident.started` goes out for an incident that was
    // not stored (VEZHA-111; the group path used to go on).
    let incident_id = match open_or_renotify(db, &breach.condition(group, at)).await {
        Opened::Held => return,
        Opened::Repeat(notice) => return group_repeat_notice(db, nats, group, &notice, at).await,
        Opened::New(incident_id) => incident_id,
    };
    announce_group_incident(db, nats, group, &breach, (at, incident_id)).await;
    let keys = &breach.metric_keys;
    copy_group_snapshots(
        db,
        metrics_db,
        incident_id,
        server_id,
        keys,
        group.cooldown_seconds,
    )
    .await;
}

/// The notice of a group incident that notifies again (the cooldown passed, or its severity was raised): the STORED
/// severity, not the one this breach observes.
async fn group_repeat_notice(
    db: &DbPool,
    nats: &crate::nats_calls::SharedBus,
    group: &AlertRuleGroup,
    notice: &Renotice,
    (cluster_id, server_id): (Uuid, Uuid),
) {
    let (stored, label) = (&notice.severity, repeat_label(notice.repeat, notice.raised));
    let server_display = server_display_name(db, server_id).await;
    let text = format!(
        "Server {server_display}: all conditions in '{}' still met ({stored}), {label}",
        group.name
    );
    let subject = format!("Alert Group: {} ({label})", group.name);
    let body = notice_body(&text, cluster_id, notice.id);
    let to = NotifyTo::group(group, cluster_id);
    send_notification_requests(db, nats, &to, &subject, &body).await;
}

/// The announcement of a NEW group incident: `vezha.incident.started`, then the notice.
async fn announce_group_incident(
    db: &DbPool,
    nats: &crate::nats_calls::SharedBus,
    group: &AlertRuleGroup,
    breach: &GroupBreach<'_>,
    ((cluster_id, server_id), incident_id): ((Uuid, Uuid), Uuid),
) {
    info!(%incident_id, group = %group.name, "group incident created");
    let severity = breach.worst.severity.to_string();
    let started = breach.started(group, (cluster_id, server_id), incident_id, &severity);
    publish_incident_started(nats, &started).await;
    let server_display = server_display_name(db, server_id).await;
    let text = format!(
        "Server {server_display}: all conditions in '{}' met ({severity})",
        group.name
    );
    let body = notice_body(&text, cluster_id, incident_id);
    let to = NotifyTo::group(group, cluster_id);
    send_notification_requests(
        db,
        nats,
        &to,
        &format!("Alert Group: {}", group.name),
        &body,
    )
    .await;
}

/// What the AND-condition of a group incident (VEZHA-111) is on this message, so whether it may close. The condition
/// is its `rule_ids` that still belong to its group:
///
/// * none left (the rules were deleted or taken out of the group, or the group itself was
///   deleted, which detaches its rules): there is no condition to be indeterminate about, and
///   the incident closes once past its window, as an incident whose rule was deleted does
///   ([`GroupState::RulesGone`]);
/// * otherwise: when one of them is positively clear on this message (`Verdicts::group_is_clear`)
///   it is [`GroupState::Cleared`]. All of them breaching (the group still triggers) or no verdict
///   (indeterminate) keeps it open ([`GroupState::StillMet`]).
///
/// A failed query keeps it open.
async fn group_condition_state(
    pool: &DbPool,
    group: &GroupIncidentRef,
    verdicts: &Verdicts,
) -> GroupState {
    // no connection: nothing is established, so it stays open (as a failed query does)
    let Some(db) = step_conn(pool, "the rules of a group incident").await else {
        return GroupState::StillMet;
    };
    let members = db
        .query(
            "SELECT id FROM alert_rules WHERE group_id = $1 AND id = ANY($2)",
            &[&group.group_id, &group.rule_ids],
        )
        .await;
    match members {
        Ok(rows) if rows.is_empty() => GroupState::RulesGone,
        Ok(rows) => {
            let rules: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();
            if verdicts.group_is_clear(&rules) {
                GroupState::Cleared
            } else {
                GroupState::StillMet
            }
        }
        Err(e) => {
            warn!(%e, "failed to read the rules of a group incident for auto-resolve");
            GroupState::StillMet
        }
    }
}

/// The open metric incidents of one server. The metadata text is cast to JSONB only when it is valid JSON (VEZHA-111
/// TL, as `incident_visibility` does). `metadata_json` is TEXT and an incident made through the API can carry any
/// text; a bare cast failed the whole query, so ONE such row stopped the auto-resolve of every incident of the server.
/// An unreadable row joins nothing: it is an orphan (`ORPHAN_GRACE_SECS`).
const ACTIVE_INCIDENTS_SQL: &str = "SELECT i.id, i.metadata_json, i.started_at, i.severity, \
            ar.cooldown_seconds AS rule_cooldown_seconds, \
            ag.cooldown_seconds AS group_cooldown_seconds, \
            EXTRACT(EPOCH FROM (NOW() - i.started_at))::DOUBLE PRECISION AS age_secs, \
            ar.id AS rule_id, m.meta ->> 'threshold' AS breached_threshold, \
            ar.warn_enabled, ar.warn_threshold, ar.crit_enabled, ar.crit_threshold \
     FROM incidents i \
     CROSS JOIN LATERAL ( \
         SELECT CASE WHEN pg_input_is_valid(i.metadata_json, 'jsonb') \
                     THEN i.metadata_json::JSONB END AS meta) m \
     LEFT JOIN alert_rules ar \
       ON ar.id::TEXT = (m.meta ->> 'rule_id') \
     LEFT JOIN alert_rule_groups ag \
       ON ag.id::TEXT = (m.meta ->> 'group_id') \
      AND ag.cluster_id = i.cluster_id \
     WHERE i.cluster_id = $1 AND i.server_id = $2 \
     AND i.ended_at IS NULL \
     AND i.type = 'MetricAlert'";

async fn active_incidents(
    db: &DbPool,
    cluster_id: Uuid,
    server_id: Uuid,
) -> Option<Vec<ActiveIncident>> {
    let conn = step_conn(db, "the auto-resolve").await?;
    match conn
        .query(ACTIVE_INCIDENTS_SQL, &[&cluster_id, &server_id])
        .await
    {
        Ok(rows) => Some(rows.iter().map(|r| active_incident!(r)).collect()),
        Err(e) => {
            warn!(%e, "failed to query active incidents for auto-resolve");
            None
        }
    }
}

/// Closes the incidents of the server that this message found clear. Each closing is ONE
/// transaction (the `ended_at` and the `AutoResolved` event, VEZHA-33), and the samples, the
/// `vezha.incident.resolved` event and the notification are sent after its commit, every step on a
/// connection of its own that is given back before the next (see `evaluate`).
async fn resolve_stale_incidents(
    db: &PgPool,
    metrics_db: &PgPool,
    nats: &crate::nats_calls::SharedBus,
    telemetry: &TelemetryAccepted,
    verdicts: &Verdicts,
) {
    let Some(cluster_id) = telemetry.cluster_id else {
        return;
    };
    let server_id = telemetry.server_id;
    let Some(active) = active_incidents(db, cluster_id, server_id).await else {
        return;
    };
    for incident in &active {
        // Not before the window of the incident (VEZHA-113, VEZHA-111), and only for a reason this message gives
        if !incident.past_window() {
            continue;
        }
        let Some(reason) = resolution(db, incident, verdicts).await else {
            continue;
        };
        // The closing and its event are one transaction: an incident is never closed without the event that says so,
        // and one that could not be closed stays open for the next message.
        if close_incident(db, incident.id, &reason.event_message()).await {
            info!(incident_id = %incident.id, "incident auto-resolved");
            let closed = (incident, &reason);
            after_resolve(db, metrics_db, nats, (cluster_id, server_id), closed).await;
        }
    }
}

/// Why the incident closes on this message, or `None` when it stays open: only a series this message found clear is
/// resolved (VEZHA-133), a breaching or an indeterminate one stays open; a group incident closes only when its
/// AND-condition is false. The reason is in words that are true (F-7, QF-5): the series is clear, but when the rule was
/// edited, switched off or deleted the metric has not necessarily moved.
async fn resolution(
    db: &DbPool,
    incident: &ActiveIncident,
    verdicts: &Verdicts,
) -> Option<MetricClose> {
    if let Some(group) = &incident.group {
        return match group_condition_state(db, group, verdicts).await {
            GroupState::StillMet => None,
            state => Some(group_close_reason(state == GroupState::Cleared)),
        };
    }
    let clear = verdicts.may_resolve(incident.rule_id, incident.metadata_json.as_deref());
    let breached = incident.breached.as_deref();
    clear.then(|| closing_reason(&incident.severity, breached, incident.limits))
}

/// What follows the closing of an incident, every step on a connection of its own: the post-incident samples,
/// `vezha.incident.resolved`, and the resolved notice of a rule incident.
async fn after_resolve(
    db: &DbPool,
    metrics_db: &DbPool,
    nats: &crate::nats_calls::SharedBus,
    (cluster_id, server_id): (Uuid, Uuid),
    (incident, reason): (&ActiveIncident, &MetricClose),
) {
    let rule = match incident.rule_id {
        Some(rule_id) => closed_rule(db, rule_id).await,
        None => None,
    };
    copy_resolved_snapshots(db, metrics_db, incident, (rule.as_ref(), server_id)).await;
    publish_resolved(nats, cluster_id, server_id, incident.id).await;
    if let Some(rule) = &rule {
        let server_display = server_display_name(db, server_id).await;
        let text = format!(
            "Server {server_display}: {} {}",
            rule.metric_key,
            reason.notice_text()
        );
        let body = notice_body(&text, cluster_id, incident.id);
        let subject = format!("Resolved: {}", rule.metric_key);
        send_notification_requests(db, nats, &rule.notify_to(cluster_id), &subject, &body).await;
    }
}

/// The post-incident samples: a group incident's, of each metric of its rules (the group's window), and a rule
/// incident's, of its metric (COOLDOWN/2 after resolution).
async fn copy_resolved_snapshots(
    db: &DbPool,
    metrics_db: &DbPool,
    incident: &ActiveIncident,
    (rule, server_id): (Option<&ClosedRule>, Uuid),
) {
    if let Some(group) = &incident.group {
        let cooldown = incident.group_cooldown.unwrap_or(ORPHAN_GRACE_SECS);
        let keys = &group.metric_keys;
        copy_group_snapshots(db, metrics_db, incident.id, server_id, keys, cooldown).await;
    }
    if let Some(rule) = rule {
        let (id, key) = (incident.id, &rule.metric_key);
        copy_metric_snapshots(db, metrics_db, id, server_id, key, rule.cooldown_secs).await;
    }
}

/// The rule of a closed incident, read once (`None`: it is gone, or the read failed).
async fn closed_rule(db: &DbPool, rule_id: Uuid) -> Option<ClosedRule> {
    let conn = step_conn(db, "the rule of a closed incident").await?;
    let row = conn
        .query_opt(
            "SELECT user_id, metric_key, cooldown_seconds, channels_json, target_user_id \
             FROM alert_rules WHERE id = $1",
            &[&rule_id],
        )
        .await
        .ok()??;
    Some(ClosedRule {
        id: rule_id,
        user_id: row.get("user_id"),
        metric_key: row.get("metric_key"),
        cooldown_secs: row.try_get("cooldown_seconds").unwrap_or(300),
        channels_json: row.try_get("channels_json").ok().flatten(),
        target_user_id: row.try_get("target_user_id").ok().flatten(),
    })
}

/// The channels of the recipient (`$1`) and the rows of the listed ids (`$2`). `config_json`, the
/// address, is returned for the recipient's own rows only, so a stranger's configuration never
/// leaves the database (pinned by a test that runs this very text).
const RECIPIENT_CHANNELS_SQL: &str = "SELECT id, user_id, type, verified, \
            CASE WHEN user_id = $1 THEN config_json END AS config_json \
     FROM notification_channels WHERE (user_id = $1 OR id = ANY($2)) AND kind IS NULL";

/// Whether the cluster is visible to `user` under the owner's standing (VEZHA-81): a cluster
/// whose owner is DELETED is hidden from everyone but a platform admin, the owner and the
/// members and grant holders included, exactly as the HTTP routes answer them
/// (`owner_standing::cluster_hidden_from_caller`, the one rule; nothing is re-implemented here).
/// An alert or incident notice carries the cluster's data out through a push channel, so it
/// must not reach a person the API itself would refuse. A user that has no row counts as an
/// ordinary user (not an admin).
pub(crate) async fn recipient_sees_cluster(
    db: &PgClient,
    cluster: Uuid,
    user: Uuid,
) -> Result<bool, tokio_postgres::Error> {
    let standing = crate::owner_standing::read_user(db, &user).await?;
    Ok(!crate::owner_standing::cluster_hidden_from_caller(db, cluster, standing.is_admin).await?)
}

/// Whether `user` still belongs to `cluster` and may be told about it: its owner, a member, a
/// holder of an access grant (that table is optional in the schema) or a platform admin, the
/// people `has_cluster_access_db` lets in, and only while the cluster's owner is not deleted
/// (VEZHA-81: then only a platform admin, [`recipient_sees_cluster`]).
pub(crate) async fn target_may_be_notified(
    db: &PgClient,
    cluster: Uuid,
    user: Uuid,
) -> Result<bool, tokio_postgres::Error> {
    if !recipient_sees_cluster(db, cluster, user).await? {
        return Ok(false);
    }
    let row = db
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM clusters WHERE id = $1 AND owner_id = $2) \
                 OR EXISTS (SELECT 1 FROM cluster_members WHERE cluster_id = $1 AND user_id = $2) \
                 OR EXISTS (SELECT 1 FROM app_users WHERE id = $2 AND is_admin) AS allowed",
            &[&cluster, &user],
        )
        .await?;
    if row.get::<_, bool>("allowed") {
        return Ok(true);
    }
    match db
        .query_opt(
            "SELECT 1 FROM cluster_access_grants WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster, &user],
        )
        .await
    {
        Ok(grant) => Ok(grant.is_some()),
        Err(e) if e.code() == Some(&tokio_postgres::error::SqlState::UNDEFINED_TABLE) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The lookups (the recipient's standing and channels) run on one connection that is given back
/// BEFORE the first publish: a publish that waits for room in the NATS client's queue holds no
/// connection (VEZHA-33).
async fn send_notification_requests(
    pool: &PgPool,
    nats: &crate::nats_calls::SharedBus,
    to: &NotifyTo<'_>,
    subject: &str,
    body: &str,
) {
    let Some(conn) = step_conn(pool, "the notification lookup").await else {
        return;
    };
    let db: &PgClient = &conn;
    let recipient = to.recipient();
    // An explicit target must still be of the cluster (the routes check it when a rule is written,
    // VEZHA-108, with this same function; a member removed since, and a rule stored before that
    // check, still need it here): a removed member's channels get nothing, and the creator's do
    // not get it instead.
    // A cluster of a deleted owner (VEZHA-81) is hidden from its members: neither an explicit
    // target nor the creator (who is told when there is no target; the creator's own membership
    // is not asked, as before) is notified about it unless a platform admin. Evaluation and the
    // incident itself are untouched: only the recipient is filtered.
    let allowed = match to.target {
        Some(target) => target_may_be_notified(db, to.cluster, target).await,
        None => recipient_sees_cluster(db, to.cluster, to.creator).await,
    };
    let allowed = match allowed {
        Ok(allowed) => allowed,
        Err(e) => {
            warn!(%e, source = %to.source, "failed to check the recipient's cluster membership");
            return;
        }
    };
    if !allowed {
        let skips = DispatchSkips {
            non_member: true,
            ..DispatchSkips::default()
        };
        DISPATCH_SKIPS.add(&skips, false);
        warn!(
            source = %to.source, kind = to.what, recipient = %recipient, cluster = %to.cluster,
            skipped_total = DISPATCH_SKIPS.total(),
            "the recipient is not a member of the cluster or its owner is deleted, nothing was sent"
        );
        return;
    }
    let selection = parse_channel_selection(to.channels_json);
    let listed: Vec<Uuid> = match &selection {
        ChannelSelection::Listed { ids, .. } => ids.clone(),
        _ => Vec::new(),
    };
    // The recipient's channels and the rows of the listed ids; the address is read for the
    // recipient's own rows only, so a stranger's configuration never leaves the database.
    let rows = db
        .query(RECIPIENT_CHANNELS_SQL, &[&recipient, &listed])
        .await;
    drop(conn);

    let rows = match rows {
        Ok(rows) => rows,
        Err(e) => {
            warn!(%e, source = %to.source, "failed to read the notification channels");
            return;
        }
    };
    let rows: Vec<ChannelRow> = rows
        .iter()
        .map(|row| ChannelRow {
            id: row.get("id"),
            owner: row.get("user_id"),
            verified: row.try_get("verified").unwrap_or(false),
            kind: row.get("type"),
            config_json: row.try_get("config_json").ok().flatten(),
        })
        .collect();

    let (channels, skips) = resolve_recipient_channels(recipient, &selection, &rows);
    let channels: Vec<(&ChannelRow, &str)> = channels
        .into_iter()
        .filter_map(|row| row.config_json.as_deref().map(|config| (row, config)))
        .collect();
    let no_channel = channels.is_empty();
    if no_channel || skips != DispatchSkips::default() {
        DISPATCH_SKIPS.add(&skips, no_channel);
        // Counts and ids of users and of the rule or group; never an address or a chat id.
        warn!(
            source = %to.source, kind = to.what, recipient = %recipient,
            used = channels.len(),
            unknown = skips.unknown, foreign = skips.foreign, unverified = skips.unverified,
            invalid_entries = skips.invalid_entries,
            invalid_selection = skips.invalid_selection,
            skipped_total = DISPATCH_SKIPS.total(),
            "{}",
            if no_channel {
                "no usable notification channel for the incident"
            } else {
                "some notification channels were skipped or the channel selection was unusable"
            }
        );
    }

    for (row, config_json) in channels {
        let request = serde_json::json!({
            "user_id": recipient,
            "channel_type": row.kind,
            "config_json": config_json,
            "subject": subject,
            "body": body,
        });

        let _ = crate::nats_calls::publish_notification_request(
            &**nats,
            serde_json::to_vec(&request).unwrap_or_default(),
        )
        .await;
    }
}

mod channel_selection;
mod lookup;
mod malformed_filter;
mod rule_cache;
mod stored;

use channel_selection::*;
pub(crate) use lookup::*;
use malformed_filter::*;
use stored::*;

#[cfg(test)]
mod tests;
