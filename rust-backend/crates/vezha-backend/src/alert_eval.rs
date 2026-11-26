//! Alert evaluation worker.
//!
//! Subscribes to `vezha.telemetry.accepted` on NATS, evaluates alert rules
//! against windowed metric averages (the in-memory `alert_window`, VEZHA-21: ONE evaluator
//! process only, see there), and fires incidents when thresholds
//! are breached.
//!
//! Cooldown (VEZHA-110): an incident silences only the SAME thing for the cooldown, never the
//! other rules of its server. The key is `(cluster, server, rule id, dimension hash)` for a
//! standalone rule (`compute_dim_hash` of the label set that breached, stored in the incident's
//! `metadata_json`) and `(cluster, server, group id)` for an AND-group. The state is the
//! `incidents` table itself (there is no in-memory map, so a restart changes nothing); the
//! window stays the cooldown of the rule or group about to fire, at least 60 s
//! (`effective_cooldown_secs`, VEZHA-113: the ONE definition, used by firing, the metric snapshots
//! and auto-resolve alike; an incident with no rule to ask, a deleted rule or a group incident,
//! closes after `ORPHAN_GRACE_SECS`, 300 s). Consequence,
//! intended: a server with several breaching rules now opens one incident per rule (and, over
//! several messages, per dimension), so the alert volume for such servers rises.
//! The check and the insert of one key are serialised across connections (replicas) by an
//! advisory lock named after the key (`lock_cooldown`), so two replicas that evaluate the same
//! telemetry open one incident, not two; a lock that cannot be had within five seconds is skipped
//! (a duplicate is then possible, a missed alert never).
//!
//! The database (VEZHA-33, the pooled connections of `pg_pool`): the evaluator takes a connection
//! for ONE step and gives it back before the next, and never holds one across a NATS publish or
//! another wait that is not the database's: the business and the metrics connection are never held
//! together (the metrics pool is small, and a step that held a business connection while it waited
//! for a metrics one could starve both). The state changes are transactions on one business
//! connection: an incident, its first event and the cooldown lock (a transaction lock, released by
//! the commit or the rollback and never left behind on a pooled connection) are one unit, and so
//! are the closing of an incident and its `AutoResolved` event. Everything that goes out (the
//! `vezha.incident.*` events and the notification requests) is sent AFTER the commit, so a stored
//! incident is announced and an announced one is stored. A step that is cancelled (the task is
//! dropped) rolls back and closes its connection (`pg_pool::Tx`).
//! Per message only one dimension of a rule fires (`triggers` is keyed by rule id). When several
//! label sets of one rule breach in the same message, the WORST breach decides the incident's
//! level, value and dimension (VEZHA-112), never the iteration order: see `is_worse_breach`
//! (highest severity, then the largest breach distance, then the smallest dimension hash).
//!
//! Auto-resolve (VEZHA-133) closes an incident only when this message POSITIVELY established
//! that its condition does not breach: the series was evaluated (a window average exists, the
//! rule's metric and dimension filter matched) and the average is clear of the thresholds. A
//! message that could not evaluate the series (the window of a new agent session reports nothing
//! for its first two samples, the message carries no sample of the metric or dimension, ingest
//! dropped the sample) is INDETERMINATE and resolves nothing: see `Verdicts`.

use crate::datetime::{self, Timestamp};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use tokio_postgres::Client as PgClient;
use tokio_postgres::GenericClient;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::alert_window::{
    AbortOnDrop, ClusterWindows, DEFAULT_WINDOW_SAMPLES, IdleSweeper, Sample, SeriesRef,
    spawn_presence_watch,
};
use crate::{PgConn, PgPool};

/// Telemetry payload published by Ingress after accepting agent data.
#[derive(Deserialize, Clone)]
pub struct TelemetryAccepted {
    pub server_id: Uuid,
    #[serde(default)]
    pub cluster_id: Option<Uuid>,
    pub session_id: String,
    pub seq: u64,
    pub metrics: Vec<MetricPoint>,
}

#[derive(Deserialize, Clone)]
pub struct MetricPoint {
    pub metric_key: String,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    pub value: f64,
}

#[derive(Clone)]
#[allow(dead_code)] // cluster_id reserved for group-join
struct AlertRule {
    id: Uuid,
    user_id: Uuid,
    cluster_id: Uuid,
    metric_key: String,
    dimension_filter_json: Option<String>,
    comparator: String,
    warn_enabled: bool,
    warn_threshold: i32,
    crit_enabled: bool,
    crit_threshold: i32,
    cooldown_seconds: i32,
    /// The channel selection of the rule, read by [`parse_channel_selection`] (VEZHA-132).
    channels_json: Option<String>,
    /// The member the rule is for; the recipient of its notifications (VEZHA-132).
    target_user_id: Option<Uuid>,
    group_id: Option<Uuid>,
}

#[derive(Clone)]
struct AlertRuleGroup {
    id: Uuid,
    user_id: Uuid,
    name: String,
    cooldown_seconds: i32,
    channels_json: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Severity {
    Warn,
    Crit,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Warn => write!(f, "Warning"),
            Severity::Crit => write!(f, "Critical"),
        }
    }
}

struct RuleTrigger {
    rule: AlertRule,
    severity: Severity,
    avg_value: f64,
    /// `compute_dim_hash` of the label set that breached (the worst breaching one when
    /// several label sets of the same rule breach in one message, VEZHA-112).
    dim_hash: String,
}

impl Severity {
    /// Critical outranks warning.
    fn rank(self) -> u8 {
        match self {
            Severity::Warn => 0,
            Severity::Crit => 1,
        }
    }
}

impl RuleTrigger {
    /// How far the average is past the threshold of the level it reached.
    fn breach_distance(&self) -> f64 {
        let threshold = match self.severity {
            Severity::Crit => self.rule.crit_threshold,
            Severity::Warn => self.rule.warn_threshold,
        };
        (self.avg_value - f64::from(threshold)).abs()
    }
}

/// Whether `candidate` is a strictly worse breach of its rule than `held` (VEZHA-112). The
/// order does not depend on which label set was evaluated first:
///
/// 1. the higher severity (critical over warning);
/// 2. the larger breach distance (the average's distance past the threshold of its level);
/// 3. the smaller dimension hash, so two label sets that tie on both still give one answer.
fn is_worse_breach(candidate: &RuleTrigger, held: &RuleTrigger) -> bool {
    candidate
        .severity
        .rank()
        .cmp(&held.severity.rank())
        .then_with(|| {
            candidate
                .breach_distance()
                .total_cmp(&held.breach_distance())
        })
        .then_with(|| held.dim_hash.cmp(&candidate.dim_hash))
        .is_gt()
}

/// Record the breach of a rule, keeping the worst one when the rule already has one.
fn keep_worst_breach(triggers: &mut HashMap<Uuid, RuleTrigger>, candidate: RuleTrigger) {
    match triggers.entry(candidate.rule.id) {
        std::collections::hash_map::Entry::Occupied(mut held) => {
            if is_worse_breach(&candidate, held.get()) {
                held.insert(candidate);
            }
        }
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(candidate);
        }
    }
}

/// What one message established about the conditions of the rules (VEZHA-133): the input of
/// auto-resolve. `triggers` only says which rules breached; a rule that is absent from it may be
/// clear or may simply not have been evaluated (the window of a new agent session reports no
/// average for its first two samples, `alert_window::ClusterWindows::push`), and auto-resolve must tell
/// the two apart.
///
/// A series (rule, dimension) is
///
/// * clear: evaluated on this message (the average exists and the rule's metric and dimension
///   filter matched) and under every enabled threshold;
/// * breaching: evaluated and at or past a threshold;
/// * indeterminate: everything else; it has no entry at all.
#[derive(Default)]
struct Verdicts {
    rules: HashMap<Uuid, RuleVerdict>,
}

#[derive(Default)]
struct RuleVerdict {
    /// Dimension hashes evaluated and breaching.
    breaching: HashSet<String>,
    /// Dimension hashes evaluated and not breaching.
    clear: HashSet<String>,
}

impl Verdicts {
    /// The rule's condition was evaluated for this dimension on this message.
    fn record(&mut self, rule_id: Uuid, dim_hash: &str, breached: bool) {
        let verdict = self.rules.entry(rule_id).or_default();
        let side = if breached {
            &mut verdict.breaching
        } else {
            &mut verdict.clear
        };
        side.insert(dim_hash.to_string());
    }

    /// This dimension of the rule was evaluated and does not breach.
    fn dimension_is_clear(&self, rule_id: Uuid, dim_hash: &str) -> bool {
        self.rules
            .get(&rule_id)
            .is_some_and(|v| v.clear.contains(dim_hash) && !v.breaching.contains(dim_hash))
    }

    /// The rule was evaluated on at least one dimension and none of them breaches.
    fn rule_is_clear(&self, rule_id: Uuid) -> bool {
        self.rules
            .get(&rule_id)
            .is_some_and(|v| v.breaching.is_empty() && !v.clear.is_empty())
    }

    /// The AND-group condition of a group incident is false on this message: at least one of its
    /// `rules` (still members of the group) was evaluated and does not breach. A group whose rules
    /// all breach is still triggering; one with a rule this message could not evaluate and no
    /// rule found clear is indeterminate: either way it stays open (VEZHA-111, as VEZHA-133 for a
    /// rule). An empty `rules` is decided by the caller (`group_condition_is_clear`).
    fn group_is_clear(&self, rules: &[Uuid]) -> bool {
        rules.iter().any(|rule_id| self.rule_is_clear(*rule_id))
    }

    /// May the incident described by `metadata_json` (of the rule `rule_id`, when the rule still
    /// exists) be auto-resolved on this message?
    ///
    /// * a rule incident: when its dimension (the `dim_hash` of its metadata) is clear; an
    ///   incident from before VEZHA-110 has no dimension and needs the whole rule clear;
    /// * an incident with no rule to evaluate (a deleted rule, VEZHA-113; no readable metadata;
    ///   a group incident stored before VEZHA-111, which carries no rule id): there is no
    ///   condition to be indeterminate about, so it is resolved once it is past
    ///   `ORPHAN_GRACE_SECS`. (A group incident of VEZHA-111 or later is decided by
    ///   `group_is_clear` instead, in `resolve_stale_incidents`.)
    fn may_resolve(&self, rule_id: Option<Uuid>, metadata_json: Option<&str>) -> bool {
        let Some(rule_id) = rule_id else {
            return true;
        };
        let dim_hash = metadata_json
            .and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok())
            .and_then(|m| {
                m.get("dim_hash")
                    .and_then(|d| d.as_str())
                    .map(str::to_owned)
            });
        match dim_hash {
            Some(dim_hash) => self.dimension_is_clear(rule_id, &dim_hash),
            None => self.rule_is_clear(rule_id),
        }
    }
}

#[derive(Serialize)]
struct IncidentMetadata {
    rule_id: String,
    metric_key: String,
    avg_value: f64,
    threshold: i32,
    /// The dimension of the breach (VEZHA-110): part of the cooldown key.
    dim_hash: String,
}

/// Stored on a group incident: the counterpart of [`IncidentMetadata`] for an AND-group, whose
/// incident has no single rule and no single metric.
///
/// * `group_id` (VEZHA-110): the cooldown key, and what auto-resolve joins `alert_rule_groups`
///   on to read the group's own cooldown (VEZHA-111);
/// * `rule_ids` (VEZHA-111): the rules whose breach opened the incident, its condition. A group
///   incident is resolved only when one of them is positively clear (`Verdicts::group_is_clear`),
///   as a rule incident is resolved only when its rule is. Their presence is also what marks an
///   incident as written by VEZHA-111 or later: an incident stored before it carries the group id
///   alone, and keeps the orphan grace (`ORPHAN_GRACE_SECS`) it always had (`GroupIncidentRef`);
/// * `metric_keys` (VEZHA-111): the distinct metrics of those rules, the series whose samples are
///   copied for the incident (`copy_group_snapshots`), so its metrics route is not empty.
#[derive(Serialize)]
struct GroupIncidentMetadata {
    group_id: String,
    rule_ids: Vec<String>,
    metric_keys: Vec<String>,
}

/// What auto-resolve reads of the metadata of a group incident written by VEZHA-111 or later.
#[derive(Debug, PartialEq)]
struct GroupIncidentRef {
    group_id: Uuid,
    rule_ids: Vec<Uuid>,
    metric_keys: Vec<String>,
}

impl GroupIncidentRef {
    /// `None` for anything that is not a VEZHA-111 group incident: no metadata, metadata that is
    /// not JSON, a rule incident (it has a `rule_id`; whatever else it carries), an incident that
    /// stores the group id alone (stored before VEZHA-111: no backfill, it keeps the orphan
    /// grace), or a group id or rule id that is not a UUID.
    fn parse(metadata_json: Option<&str>) -> Option<Self> {
        let meta = serde_json::from_str::<serde_json::Value>(metadata_json?).ok()?;
        if meta.get("rule_id").is_some() {
            return None;
        }
        let group_id = meta.get("group_id")?.as_str()?.parse().ok()?;
        let rule_ids = meta
            .get("rule_ids")?
            .as_array()?
            .iter()
            .map(|v| v.as_str()?.parse().ok())
            .collect::<Option<Vec<Uuid>>>()?;
        if rule_ids.is_empty() {
            return None;
        }
        let metric_keys = meta
            .get("metric_keys")
            .and_then(|v| v.as_array())
            .map(|keys| {
                keys.iter()
                    .filter_map(|k| k.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            group_id,
            rule_ids,
            metric_keys,
        })
    }
}

/// What an incident's cooldown is kept per (VEZHA-110). Always within one (cluster, server).
///
/// * a standalone rule: the rule and the dimension (label set) that breached;
/// * a group: the group (its incident has no single rule, and the group is evaluated per
///   rule trigger, not per dimension).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CooldownKey<'a> {
    Rule { rule_id: Uuid, dim_hash: &'a str },
    Group { group_id: Uuid },
}

/// Whether an existing incident, by its `metadata_json`, holds the cooldown of `key`.
///
/// * a rule incident holds it for the same rule and the same dimension; an incident written
///   before VEZHA-110 has no `dim_hash` and holds it for every dimension of its rule (it was
///   per server before, so this never fires more than the old guard did);
/// * a group incident holds it for its group only;
/// * an incident with no metadata, or metadata that is not JSON, of another rule or another
///   group, holds nothing.
fn incident_holds_cooldown(metadata_json: Option<&str>, key: &CooldownKey<'_>) -> bool {
    let Some(meta) = metadata_json.and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok())
    else {
        return false;
    };
    let text = |field: &str| meta.get(field).and_then(|v| v.as_str());
    match key {
        CooldownKey::Rule { rule_id, dim_hash } => {
            text("rule_id") == Some(rule_id.to_string().as_str())
                && text("dim_hash").is_none_or(|d| d == *dim_hash)
        }
        CooldownKey::Group { group_id } => text("group_id") == Some(group_id.to_string().as_str()),
    }
}

/// The shortest cooldown window the evaluator uses, in seconds (VEZHA-113: the one constant).
pub(crate) const MIN_COOLDOWN_SECS: i32 = 60;

/// How long an incident that has NO RULE to ask stays open before auto-resolve may close it, in
/// seconds (VEZHA-113: the orphan grace, kept at the 300 s that was a literal in two places of the
/// resolve query). No rule means: the rule was deleted, the incident is a group incident (its
/// metadata carries only the group id, VEZHA-111, so the join finds no rule), or its metadata is
/// missing or unreadable. It is kept, and not replaced by "close at the next evaluation", because
/// a group incident takes the same road and closing those at once would shorten the life of every
/// group incident from 300 s to one message; telling a deleted rule from a group incident would
/// mean reading the group metadata, which VEZHA-111 owns. The grace is at least
/// `MIN_COOLDOWN_SECS`, so it is never shorter than any rule's window.
const ORPHAN_GRACE_SECS: i32 = 300;
const _: () = assert!(ORPHAN_GRACE_SECS >= MIN_COOLDOWN_SECS);

/// THE effective cooldown of a rule or group, in seconds: what it is configured with, at least
/// `MIN_COOLDOWN_SECS`. Firing (`fire_incident`, `fire_group_incident`), the window of the metric
/// snapshots (`copy_metric_snapshots`) and auto-resolve (`resolve_window_secs`) all go through
/// this function, so an incident closes no earlier than the rule could fire again (VEZHA-113: it
/// used to close after the RAW value, 10 s for a 10 s cooldown, while firing waited 60 s).
fn effective_cooldown_secs(configured: i32) -> i32 {
    configured.max(MIN_COOLDOWN_SECS)
}

/// How long an open incident must have been running before auto-resolve may close it:
/// `rule_cooldown` is the cooldown of the incident's rule as stored (`None`: there is no rule,
/// see `ORPHAN_GRACE_SECS`).
fn resolve_window_secs(rule_cooldown: Option<i32>) -> i32 {
    rule_cooldown.map_or(ORPHAN_GRACE_SECS, effective_cooldown_secs)
}

/// Is an incident that started `age_secs` ago (by the database clock) past its resolve window?
/// Strictly past, as the `started_at < NOW() - window` of the query it replaces was.
fn is_past_resolve_window(age_secs: f64, rule_cooldown: Option<i32>) -> bool {
    age_secs > f64::from(resolve_window_secs(rule_cooldown))
}

/// Is there a MetricAlert incident of this (cluster, server) started inside the last
/// `cooldown_secs` that holds the cooldown of `key`? A failed query counts as "no" (as before).
async fn in_cooldown(
    db: &impl GenericClient,
    cluster_id: Uuid,
    server_id: Uuid,
    cooldown_secs: i32,
    key: &CooldownKey<'_>,
) -> bool {
    let recent = db
        .query(
            "SELECT metadata_json FROM incidents \
             WHERE cluster_id = $1 AND server_id = $2 \
             AND type = 'MetricAlert' \
             AND started_at > NOW() - ($3 || ' seconds')::INTERVAL",
            &[&cluster_id, &server_id, &cooldown_secs.to_string()],
        )
        .await;
    match recent {
        Ok(rows) => rows.iter().any(|row| {
            let meta: Option<String> = row.try_get("metadata_json").ok().flatten();
            incident_holds_cooldown(meta.as_deref(), key)
        }),
        Err(_) => false,
    }
}

/// The name of the advisory lock that serialises the check-then-insert of one cooldown key
/// (VEZHA-110 TL review): the same cluster, server and key on two connections get the same name.
fn cooldown_lock_name(cluster_id: Uuid, server_id: Uuid, key: &CooldownKey<'_>) -> String {
    match key {
        CooldownKey::Rule { rule_id, dim_hash } => {
            format!("vezha:alert-cooldown:{cluster_id}:{server_id}:rule:{rule_id}:{dim_hash}")
        }
        CooldownKey::Group { group_id } => {
            format!("vezha:alert-cooldown:{cluster_id}:{server_id}:group:{group_id}")
        }
    }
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
async fn step_conn(pool: &PgPool, step: &str) -> Option<PgConn> {
    match pool.get().await {
        Ok(conn) => Some(conn),
        Err(e) => {
            warn!(?e, step, "alert_eval: database unavailable, step skipped");
            None
        }
    }
}

/// Main entry point — runs forever, processing telemetry from NATS.
pub async fn run(business_pool: PgPool, metrics_pool: PgPool, nats: async_nats::Client) {
    info!("AlertEvaluator worker starting");

    // The sliding windows live in this process (VEZHA-21); see `alert_window` for why exactly one
    // evaluator may run, and the presence beat that logs when a second one is alive.
    let windows = ClusterWindows::new();
    let _presence = spawn_presence_watch(nats.clone());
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
                match nats.subscribe("vezha.telemetry.accepted").await {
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
    const SERVER_CACHE_MAX: usize = 10_000;
    let mut last_cache_sweep = std::time::Instant::now();
    let cache_sweep_interval = std::time::Duration::from_secs(3600);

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
                    if last_cache_sweep.elapsed() > cache_sweep_interval {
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
            if let Err(e) = evaluate(
                &business_pool,
                &metrics_pool,
                &windows,
                &nats,
                &telemetry,
                &rules,
            )
            .await
            {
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
        let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            Vec::with_capacity(rows.len() * 4);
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
async fn load_rules_cached(pool: &PgPool, cluster_id: Uuid) -> Vec<AlertRule> {
    load_rules_cached_through(rule_cache::global(), pool, cluster_id).await
}

/// [`load_rules_cached`] on a given cache, the connection taken only when the cache misses.
async fn load_rules_cached_through(
    cache: &rule_cache::RuleCache,
    pool: &PgPool,
    cluster_id: Uuid,
) -> Vec<AlertRule> {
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

/// The NATS subject on which a node that wrote an alert rule or group announces it (VEZHA-114).
/// The payload is the cluster id as text. The evaluator subscribes and drops the cached rules of
/// that cluster, so an evaluator that runs as its own process (`MODE=alert-evaluator`) sees the
/// write at once too. Best effort: without NATS nothing is published, and the TTL stays the bound.
pub(crate) const RULES_CHANGED_SUBJECT: &str = "vezha.alert_rules.changed";

/// What the write handlers call after the write: drops the cache entry of this process
/// ([`invalidate_cached_rules`]) and tells the other processes through NATS. A failed publish is
/// logged and never fails the write (the TTL covers it); `None` (in-memory runs, no `NATS_URL`)
/// is a no-op beyond the local invalidation.
pub(crate) async fn announce_rules_changed(nats: Option<&async_nats::Client>, cluster_id: Uuid) {
    invalidate_cached_rules(cluster_id);
    if let Some(nats) = nats {
        // bounded: publish waits for room in the client's queue while NATS is down, and a
        // handler must not hang on that (the TTL covers a lost announcement)
        let publish = nats.publish(RULES_CHANGED_SUBJECT, cluster_id.to_string().into());
        match tokio::time::timeout(std::time::Duration::from_secs(2), publish).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!(%e, "alert_eval: could not announce the rule change over NATS"),
            Err(_) => warn!("alert_eval: announcing the rule change over NATS timed out"),
        }
    }
}

/// Runs `on_change` with the cluster id of every [`RULES_CHANGED_SUBJECT`] message (a payload that
/// is not a cluster id is ignored). async-nats resubscribes on reconnect; a stream that ends is
/// subscribed again, and when every attempt fails the watcher ends (the TTL is the bound).
fn watch_rule_changes(
    nats: async_nats::Client,
    on_change: impl Fn(Uuid) + Send + 'static,
) -> AbortOnDrop {
    AbortOnDrop(tokio::spawn(async move {
        loop {
            let mut subscribed = None;
            for backoff_secs in [1_u64, 2, 5, 10, 30] {
                match nats.subscribe(RULES_CHANGED_SUBJECT).await {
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
) -> Result<Vec<AlertRule>, tokio_postgres::Error> {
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
        .map(|r| AlertRule {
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
    nats: &async_nats::Client,
    telemetry: &TelemetryAccepted,
    rules: &[AlertRule],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cluster_id = telemetry.cluster_id.unwrap_or_default();
    // only the metrics that a rule of the cluster names get a window (see `judge_message`)
    let (triggers, verdicts) = judge_message(rules, telemetry, |metric, dim_hash| {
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
    });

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

/// What one telemetry message establishes about the rules, given the windowed average of each
/// of its metrics: the breaches (`triggers`, the worst per rule) and the verdicts (breaching or
/// clear, for auto-resolve). `average` is the window: it stores the sample of the metric and
/// answers its average (`None` while warming up). Everything that follows (firing, cooldown, the
/// groups, auto-resolve) works from these two values only, so two windows that answer alike
/// decide alike (`alert_window/tests.rs` replays this function over both).
///
/// `average` is called ONLY for a metric that some rule of `rules` names (`metric_key`): a metric
/// no rule names is never judged, so its window would be computed and thrown away, and an agent
/// that sends thousands of such metrics or label sets must not be able to fill the memory cap of
/// the cluster (VEZHA-21 review, `alert_window`: "Which series get a window").
fn judge_message(
    rules: &[AlertRule],
    telemetry: &TelemetryAccepted,
    mut average: impl FnMut(&MetricPoint, &str) -> Option<f64>,
) -> (HashMap<Uuid, RuleTrigger>, Verdicts) {
    let mut triggers: HashMap<Uuid, RuleTrigger> = HashMap::new();
    let mut verdicts = Verdicts::default();
    // the metric keys some rule names, built once per message: a message carries tens of metrics
    // and a cluster tens of rules, so asking `rules.iter().any(..)` per metric is a scan each
    let referenced: HashSet<&str> = rules.iter().map(|r| r.metric_key.as_str()).collect();

    for metric in &telemetry.metrics {
        if !referenced.contains(metric.metric_key.as_str()) {
            continue;
        }
        let dim_hash = compute_dim_hash(&metric.labels);
        let Some(avg) = average(metric, &dim_hash) else {
            continue;
        };

        for rule in rules {
            if rule.metric_key != metric.metric_key {
                continue;
            }
            if !matches_dimension_filter(
                rule.id,
                rule.dimension_filter_json.as_deref(),
                &metric.labels,
            ) {
                continue;
            }
            let breach = evaluate_threshold(rule, avg);
            verdicts.record(rule.id, &dim_hash, breach.is_some());
            if let Some(severity) = breach {
                keep_worst_breach(
                    &mut triggers,
                    RuleTrigger {
                        rule: rule.clone(),
                        severity,
                        avg_value: avg,
                        dim_hash: dim_hash.clone(),
                    },
                );
            }
        }
    }
    (triggers, verdicts)
}

/// The spellings of the comparator that mean "fire when the average is at or above the
/// threshold" (VEZHA-107). This and [`BELOW_SPELLINGS`] are the ONE list of comparators the
/// evaluator understands: [`evaluate_threshold`] reads them through [`Comparator::parse`], and
/// the alert-rule create / update validators (`validate_alert_rule_input` in main.rs) read the
/// same constants, so a spelling can not be accepted by the API and ignored here, or the other
/// way round.
pub(crate) const ABOVE_SPELLINGS: [&str; 2] = ["Above", "above"];
/// The spellings of the comparator that mean "at or below the threshold" (see
/// [`ABOVE_SPELLINGS`]).
pub(crate) const BELOW_SPELLINGS: [&str; 2] = ["Below", "below"];

/// The direction of an alert rule's comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Comparator {
    Above,
    Below,
}

impl Comparator {
    /// The comparator a stored or submitted text means; `None` for every other text (matching
    /// is exact and case sensitive: `ABOVE`, `>` and ` Above` mean nothing).
    pub(crate) fn parse(text: &str) -> Option<Self> {
        if ABOVE_SPELLINGS.contains(&text) {
            Some(Self::Above)
        } else if BELOW_SPELLINGS.contains(&text) {
            Some(Self::Below)
        } else {
            None
        }
    }

    /// Every accepted spelling, for error messages.
    pub(crate) fn spellings() -> String {
        ABOVE_SPELLINGS
            .iter()
            .chain(BELOW_SPELLINGS.iter())
            .copied()
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn evaluate_threshold(rule: &AlertRule, avg: f64) -> Option<Severity> {
    match Comparator::parse(rule.comparator.as_str()) {
        Some(Comparator::Above) => {
            if rule.crit_enabled && avg >= rule.crit_threshold as f64 {
                Some(Severity::Crit)
            } else if rule.warn_enabled && avg >= rule.warn_threshold as f64 {
                Some(Severity::Warn)
            } else {
                None
            }
        }
        Some(Comparator::Below) => {
            if rule.crit_enabled && avg <= rule.crit_threshold as f64 {
                Some(Severity::Crit)
            } else if rule.warn_enabled && avg <= rule.warn_threshold as f64 {
                Some(Severity::Warn)
            } else {
                None
            }
        }
        None => None,
    }
}

/// The `vezha.incident.started` event of an incident, rule or group alike (VEZHA-111: one
/// publisher, so a group incident cannot drift from a rule incident). For a group incident
/// `metric_key`, `avg_value` and `threshold` are those of its worst breaching rule.
struct IncidentStarted<'a> {
    incident_id: Uuid,
    cluster_id: Uuid,
    server_id: Uuid,
    user_id: Uuid,
    metric_key: &'a str,
    severity: &'a str,
    avg_value: f64,
    threshold: i32,
}

/// Publish the event to NATS for notification dispatch (a failed publish is not retried, as
/// before).
async fn publish_incident_started(nats: &async_nats::Client, started: &IncidentStarted<'_>) {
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
    let _ = nats
        .publish(
            "vezha.incident.started",
            serde_json::to_vec(&event).unwrap_or_default().into(),
        )
        .await;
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
    nats: &async_nats::Client,
    rule: &AlertRule,
    server_id: Uuid,
    cluster_id: Uuid,
    severity: Severity,
    avg_value: f64,
    dim_hash: &str,
) {
    // Cooldown check: per (server, rule, dimension), not per server (VEZHA-110). The window is
    // the cooldown of the rule about to fire, at least 60 s (`effective_cooldown_secs`).
    let cooldown_secs = effective_cooldown_secs(rule.cooldown_seconds);
    let key = CooldownKey::Rule {
        rule_id: rule.id,
        dim_hash,
    };
    // The lock covers the check and the insert, so two replicas cannot both open the incident
    // of one rule and dimension (VEZHA-110 TL review).
    let lock_name = cooldown_lock_name(cluster_id, server_id, &key);
    let Some(mut conn) = step_conn(db, "the incident").await else {
        return;
    };
    // The common case, a breach inside the cooldown, is answered without a transaction: an incident
    // that holds the cooldown still holds it when the lock is taken (time only runs out its
    // window), so the check under the lock below is the one that decides, and this one only spares
    // the transaction its round trips.
    if in_cooldown(&*conn, cluster_id, server_id, cooldown_secs, &key).await {
        return;
    }

    let incident_id = Uuid::new_v4();
    let threshold = threshold_of(rule, severity);

    let metadata = serde_json::to_string(&IncidentMetadata {
        rule_id: rule.id.to_string(),
        metric_key: rule.metric_key.clone(),
        avg_value,
        threshold,
        dim_hash: dim_hash.to_string(),
    })
    .unwrap_or_default();

    let severity_str = severity.to_string();
    let title = format!("{} {} threshold breached", rule.metric_key, severity_str);
    let event_id = Uuid::new_v4();
    let event_msg = format!(
        "Metric {} {} threshold breached: avg={:.2}, threshold={}",
        rule.metric_key, severity_str, avg_value, threshold
    );
    // The check, the incident and its first event are ONE transaction (VEZHA-33): the incident is
    // never stored without its event, a failed event leaves no incident and no cooldown behind, and
    // the next message fires again. The lock of the key is held to the commit.
    {
        let tx = match conn.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                error!(%e, "[0x00050002] failed to create incident");
                return;
            }
        };
        let _locked = lock_cooldown(&*tx, &lock_name).await;
        if in_cooldown(&*tx, cluster_id, server_id, cooldown_secs, &key).await {
            let _ = tx.rollback().await;
            return;
        }
        let result = tx
            .execute(
                "INSERT INTO incidents \
                 (id, cluster_id, server_id, title, type, severity, \
                  is_global, started_at, metadata_json) \
                 VALUES ($1, $2, $3, $4, 'MetricAlert', $5, false, NOW(), $6)",
                &[
                    &incident_id,
                    &cluster_id,
                    &server_id,
                    &title,
                    &severity_str,
                    &metadata,
                ],
            )
            .await;
        if let Err(e) = result {
            error!(%e, "[0x00050002] failed to create incident");
            let _ = tx.rollback().await;
            return;
        }

        // Create incident event
        let result = tx
            .execute(
                "INSERT INTO incident_events (id, incident_id, event_type, message) \
                 VALUES ($1, $2, 'AlertTriggered', $3)",
                &[&event_id, &incident_id, &event_msg],
            )
            .await;
        if let Err(e) = result {
            error!(%e, "[0x00050002] failed to create incident");
            let _ = tx.rollback().await;
            return;
        }
        if let Err(e) = tx.commit().await {
            error!(%e, "[0x00050002] failed to create incident");
            return;
        }
    }
    // stored: nothing below holds a connection while it publishes (each step takes its own)
    drop(conn);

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
    let incident_url = crate::notify::incident_link::incident_url(cluster_id, incident_id);
    send_notification_requests(
        db,
        nats,
        &NotifyTo::rule(rule),
        &format!("Alert: {} {} threshold", rule.metric_key, severity_str),
        &format!(
            "Server {}: {} avg={:.2}, threshold={}\nIncident ID: {}\n\nView incident: {}",
            server_display, rule.metric_key, avg_value, threshold, incident_id, incident_url
        ),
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
    nats: &async_nats::Client,
    all_rules: &[AlertRule],
    triggers: &HashMap<Uuid, RuleTrigger>,
    telemetry: &TelemetryAccepted,
) {
    // Group rules by group_id
    let mut groups: HashMap<Uuid, Vec<&AlertRule>> = HashMap::new();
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

/// The threshold a rule's breach of `severity` was measured against (the one the incident records).
fn threshold_of(rule: &AlertRule, severity: Severity) -> i32 {
    if severity == Severity::Crit {
        rule.crit_threshold
    } else {
        rule.warn_threshold
    }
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
/// average and threshold of the event, are those of the worst breach (`is_worse_breach`).
async fn fire_group_incident(
    db: &PgPool,
    metrics_db: &PgPool,
    nats: &async_nats::Client,
    group: &AlertRuleGroup,
    breaching: &[&RuleTrigger],
    server_id: Uuid,
    cluster_id: Uuid,
) {
    let Some(worst) = breaching.iter().copied().reduce(|held, candidate| {
        if is_worse_breach(candidate, held) {
            candidate
        } else {
            held
        }
    }) else {
        return;
    };
    let severity = worst.severity;
    // Cooldown check per (server, group) (VEZHA-110); the window is the group's cooldown, at
    // least 60 s (`effective_cooldown_secs`).
    let cooldown_secs = effective_cooldown_secs(group.cooldown_seconds);
    let key = CooldownKey::Group { group_id: group.id };
    let lock_name = cooldown_lock_name(cluster_id, server_id, &key);
    let Some(mut conn) = step_conn(db, "the group incident").await else {
        return;
    };
    // answered without a transaction when the group is inside its cooldown (see `fire_incident`)
    if in_cooldown(&*conn, cluster_id, server_id, cooldown_secs, &key).await {
        return;
    }

    let incident_id = Uuid::new_v4();
    let severity_str = severity.to_string();
    let title = format!("Alert group '{}' triggered", group.name);
    let mut rule_ids: Vec<String> = breaching.iter().map(|t| t.rule.id.to_string()).collect();
    rule_ids.sort();
    let mut metric_keys: Vec<String> = breaching
        .iter()
        .map(|t| t.rule.metric_key.clone())
        .collect();
    metric_keys.sort();
    metric_keys.dedup();
    let metadata = serde_json::to_string(&GroupIncidentMetadata {
        group_id: group.id.to_string(),
        rule_ids,
        metric_keys: metric_keys.clone(),
    })
    .unwrap_or_default();

    let event_id = Uuid::new_v4();
    // As a rule incident (`fire_incident`): the check under the lock, the incident and its event
    // are one transaction, and no event, notice or `incident.started` goes out for an incident
    // that was not stored (VEZHA-111; the group path used to go on).
    {
        let tx = match conn.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                error!(%e, "[0x00050002] failed to create incident");
                return;
            }
        };
        let _locked = lock_cooldown(&*tx, &lock_name).await;
        if in_cooldown(&*tx, cluster_id, server_id, cooldown_secs, &key).await {
            let _ = tx.rollback().await;
            return;
        }
        let result = tx
            .execute(
                "INSERT INTO incidents \
                 (id, cluster_id, server_id, title, type, severity, \
                  is_global, started_at, metadata_json) \
                 VALUES ($1, $2, $3, $4, 'MetricAlert', $5, false, NOW(), $6)",
                &[
                    &incident_id,
                    &cluster_id,
                    &server_id,
                    &title,
                    &severity_str,
                    &metadata,
                ],
            )
            .await;
        if let Err(e) = result {
            error!(%e, "[0x00050002] failed to create incident");
            let _ = tx.rollback().await;
            return;
        }
        let result = tx
            .execute(
                "INSERT INTO incident_events (id, incident_id, event_type, message) \
                 VALUES ($1, $2, 'GroupAlertTriggered', $3)",
                &[&event_id, &incident_id, &title],
            )
            .await;
        if let Err(e) = result {
            error!(%e, "[0x00050002] failed to create incident");
            let _ = tx.rollback().await;
            return;
        }
        if let Err(e) = tx.commit().await {
            error!(%e, "[0x00050002] failed to create incident");
            return;
        }
    }
    drop(conn);

    info!(%incident_id, group = %group.name, "group incident created");

    publish_incident_started(
        nats,
        &IncidentStarted {
            incident_id,
            cluster_id,
            server_id,
            user_id: group.user_id,
            metric_key: &worst.rule.metric_key,
            severity: &severity_str,
            avg_value: worst.avg_value,
            threshold: threshold_of(&worst.rule, severity),
        },
    )
    .await;

    let server_display = server_display_name(db, server_id).await;

    let incident_url = crate::notify::incident_link::incident_url(cluster_id, incident_id);
    send_notification_requests(
        db,
        nats,
        &NotifyTo::group(group, cluster_id),
        &format!("Alert Group: {}", group.name),
        &format!(
            "Server {}: all conditions in '{}' met ({})\nIncident ID: {}\n\nView incident: {}",
            server_display, group.name, severity_str, incident_id, incident_url
        ),
    )
    .await;

    copy_group_snapshots(
        db,
        metrics_db,
        incident_id,
        server_id,
        &metric_keys,
        group.cooldown_seconds,
    )
    .await;
}

/// Is the AND-condition of a group incident (VEZHA-111) known to be false on this message, so it
/// may close? The condition is its `rule_ids` that still belong to its group:
///
/// * none left (the rules were deleted or taken out of the group, or the group itself was
///   deleted, which detaches its rules): there is no condition to be indeterminate about, and
///   the incident closes once past its window, as an incident whose rule was deleted does;
/// * otherwise: when one of them is positively clear on this message (`Verdicts::group_is_clear`).
///   All of them breaching (the group still triggers) or no verdict (indeterminate) keeps it open.
///
/// A failed query keeps it open.
async fn group_condition_is_clear(
    pool: &PgPool,
    group: &GroupIncidentRef,
    verdicts: &Verdicts,
) -> bool {
    // no connection: nothing is established, so it stays open (as a failed query does)
    let Some(db) = step_conn(pool, "the rules of a group incident").await else {
        return false;
    };
    let members = db
        .query(
            "SELECT id FROM alert_rules WHERE group_id = $1 AND id = ANY($2)",
            &[&group.group_id, &group.rule_ids],
        )
        .await;
    match members {
        Ok(rows) if rows.is_empty() => true,
        Ok(rows) => {
            let rules: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();
            verdicts.group_is_clear(&rules)
        }
        Err(e) => {
            warn!(%e, "failed to read the rules of a group incident for auto-resolve");
            false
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
    nats: &async_nats::Client,
    telemetry: &TelemetryAccepted,
    verdicts: &Verdicts,
) {
    let cluster_id = match telemetry.cluster_id {
        Some(id) => id,
        None => return,
    };

    // The metadata text is cast to JSONB only when it is valid JSON (VEZHA-111 TL, as
    // `incident_visibility` does). `metadata_json` is TEXT and an incident made through the API
    // can carry any text; a bare cast failed the whole query, so ONE such row stopped the
    // auto-resolve of every incident of the server. An unreadable row joins nothing: it is an
    // orphan (`ORPHAN_GRACE_SECS`).
    let Some(conn) = step_conn(db, "the auto-resolve").await else {
        return;
    };
    let active = conn
        .query(
            "SELECT i.id, i.metadata_json, i.started_at, \
                    ar.cooldown_seconds AS rule_cooldown_seconds, \
                    ag.cooldown_seconds AS group_cooldown_seconds, \
                    EXTRACT(EPOCH FROM (NOW() - i.started_at))::DOUBLE PRECISION AS age_secs, \
                    ar.id AS rule_id \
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
             AND i.type = 'MetricAlert'",
            &[&cluster_id, &telemetry.server_id],
        )
        .await;
    drop(conn);

    let active = match active {
        Ok(rows) => rows,
        Err(e) => {
            warn!(%e, "failed to query active incidents for auto-resolve");
            return;
        }
    };

    for row in &active {
        let incident_id: Uuid = row.get("id");
        let rule_id: Option<Uuid> = row.try_get("rule_id").ok().flatten();

        // A group incident written by VEZHA-111 or later (rule ids in its metadata); an older one,
        // a rule incident and anything without readable metadata is `None` and keeps its road.
        let metadata_json: Option<String> = row.try_get("metadata_json").ok().flatten();
        let group = GroupIncidentRef::parse(metadata_json.as_deref());

        // Not before the window of the incident's rule or group (`resolve_window_secs`: the same
        // effective cooldown as firing; the orphan grace when there is neither, or when the group
        // row is gone), VEZHA-113, VEZHA-111.
        let rule_cooldown: Option<i32> = row.try_get("rule_cooldown_seconds").ok().flatten();
        let group_cooldown: Option<i32> = group
            .as_ref()
            .and_then(|_| row.try_get("group_cooldown_seconds").ok().flatten());
        let age_secs: f64 = row.try_get("age_secs").unwrap_or(0.0);
        if !is_past_resolve_window(age_secs, rule_cooldown.or(group_cooldown)) {
            continue;
        }

        // Only a series this message found clear is resolved (VEZHA-133); a breaching or an
        // indeterminate one stays open. A group incident: only when its AND-condition is false.
        let resolvable = match &group {
            Some(group) => group_condition_is_clear(db, group, verdicts).await,
            None => verdicts.may_resolve(rule_id, metadata_json.as_deref()),
        };
        if !resolvable {
            continue;
        }

        // The closing and its event are one transaction: an incident is never closed without the
        // event that says so, and one that could not be closed stays open for the next message.
        let event_id = Uuid::new_v4();
        {
            let Some(mut conn) = step_conn(db, "the auto-resolve").await else {
                return;
            };
            let tx = match conn.begin().await {
                Ok(tx) => tx,
                Err(e) => {
                    warn!(%e, %incident_id, "failed to close an incident");
                    continue;
                }
            };
            let closed = tx
                .execute(
                    "UPDATE incidents SET ended_at = NOW() WHERE id = $1",
                    &[&incident_id],
                )
                .await;
            if let Err(e) = closed {
                warn!(%e, %incident_id, "failed to close an incident");
                let _ = tx.rollback().await;
                continue;
            }
            let event = tx
                .execute(
                    "INSERT INTO incident_events \
                     (id, incident_id, event_type, message) \
                     VALUES ($1, $2, 'AutoResolved', \
                     'Metric returned to normal range')",
                    &[&event_id, &incident_id],
                )
                .await;
            if let Err(e) = event {
                warn!(%e, %incident_id, "failed to close an incident");
                let _ = tx.rollback().await;
                continue;
            }
            if let Err(e) = tx.commit().await {
                warn!(%e, %incident_id, "failed to close an incident");
                continue;
            }
        }

        info!(%incident_id, "incident auto-resolved");

        // A group incident: the same post-incident samples, of each metric of its rules
        if let Some(group) = &group {
            copy_group_snapshots(
                db,
                metrics_db,
                incident_id,
                telemetry.server_id,
                &group.metric_keys,
                group_cooldown.unwrap_or(ORPHAN_GRACE_SECS),
            )
            .await;
        }

        // Copy post-incident metric snapshots (COOLDOWN/2 after resolution)
        if let Some(rule_id) = rule_id {
            let rule_snapshot = match step_conn(db, "the rule of a closed incident").await {
                Some(conn) => {
                    conn.query_opt(
                        "SELECT metric_key, cooldown_seconds FROM alert_rules WHERE id = $1",
                        &[&rule_id],
                    )
                    .await
                }
                None => Ok(None),
            };
            if let Ok(Some(rr)) = rule_snapshot {
                let mk: String = rr.get("metric_key");
                let cd: i32 = rr.try_get("cooldown_seconds").unwrap_or(300);
                copy_metric_snapshots(db, metrics_db, incident_id, telemetry.server_id, &mk, cd)
                    .await;
            }
        }

        let event = serde_json::json!({
            "incident_id": incident_id,
            "cluster_id": cluster_id,
            "server_id": telemetry.server_id,
        });
        let _ = nats
            .publish(
                "vezha.incident.resolved",
                serde_json::to_vec(&event).unwrap_or_default().into(),
            )
            .await;

        if let Some(rule_id) = rule_id {
            let rule_notice = match step_conn(db, "the rule of a closed incident").await {
                Some(conn) => {
                    conn.query_opt(
                        "SELECT user_id, metric_key, channels_json, target_user_id \
                         FROM alert_rules WHERE id = $1",
                        &[&rule_id],
                    )
                    .await
                }
                None => Ok(None),
            };
            if let Ok(Some(rule_row)) = rule_notice {
                let user_id: Uuid = rule_row.get("user_id");
                let metric_key: String = rule_row.get("metric_key");
                // The resolved notice goes where the alert went (VEZHA-132).
                let channels_json: Option<String> =
                    rule_row.try_get("channels_json").ok().flatten();
                let target_user_id: Option<Uuid> =
                    rule_row.try_get("target_user_id").ok().flatten();
                let server_display = server_display_name(db, telemetry.server_id).await;

                let incident_url =
                    crate::notify::incident_link::incident_url(cluster_id, incident_id);
                send_notification_requests(
                    db,
                    nats,
                    &NotifyTo {
                        source: rule_id,
                        cluster: cluster_id,
                        what: "rule",
                        creator: user_id,
                        target: target_user_id,
                        channels_json: channels_json.as_deref(),
                    },
                    &format!("Resolved: {}", metric_key),
                    &format!(
                        "Server {}: {} returned to normal range\nIncident ID: {}\n\nView incident: {}",
                        server_display, metric_key, incident_id, incident_url
                    ),
                )
                .await;
            }
        }
    }
}

/// Who a rule's or group's notifications are for (VEZHA-132): the creator, the member the rule
/// targets and the channel selection, with the id of the rule or group for the log lines.
struct NotifyTo<'a> {
    source: Uuid,
    /// The cluster of the incident: an explicit target must still belong to it.
    cluster: Uuid,
    /// "rule" or "group", for the log lines.
    what: &'static str,
    creator: Uuid,
    target: Option<Uuid>,
    channels_json: Option<&'a str>,
}

impl<'a> NotifyTo<'a> {
    fn rule(rule: &'a AlertRule) -> Self {
        NotifyTo {
            source: rule.id,
            cluster: rule.cluster_id,
            what: "rule",
            creator: rule.user_id,
            target: rule.target_user_id,
            channels_json: rule.channels_json.as_deref(),
        }
    }

    /// A group has no target: it notifies its creator, through its own selection.
    fn group(group: &'a AlertRuleGroup, cluster: Uuid) -> Self {
        NotifyTo {
            source: group.id,
            cluster,
            what: "group",
            creator: group.user_id,
            target: None,
            channels_json: group.channels_json.as_deref(),
        }
    }

    /// The target when the rule has one, else the creator.
    fn recipient(&self) -> Uuid {
        self.target.unwrap_or(self.creator)
    }
}

/// What a `channels_json` asks for (VEZHA-132; the rules are in `TESTING.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ChannelSelection {
    /// No selection: every verified channel of the recipient.
    All,
    /// Distinct channel ids in the order listed, and how many entries were ignored (not a uuid,
    /// or past [`MAX_LISTED_CHANNELS`]).
    Listed {
        ids: Vec<Uuid>,
        invalid_entries: usize,
    },
    /// Cannot be a list of channel ids (malformed, not an array, a non-string element, no uuid at
    /// all). Acts as [`ChannelSelection::All`], counted and logged: it still reaches only the
    /// recipient's own verified channels.
    Unusable,
}

/// The most channel ids of one selection that are looked up; the rest count as ignored entries.
/// A user holds a handful of channels, so this is a cap on a hostile value, not a policy.
const MAX_LISTED_CHANNELS: usize = 256;

/// The longest `channels_json` text that is parsed at all (bytes). 256 quoted uuids with
/// separators are about 10 KB; the routes store the text unchecked, so a longer value is not
/// parsed (it would be built into a tree first) and is [`ChannelSelection::Unusable`].
const MAX_SELECTION_BYTES: usize = 64 * 1024;

fn parse_channel_selection(raw: Option<&str>) -> ChannelSelection {
    let Some(raw) = raw.map(str::trim).filter(|text| !text.is_empty()) else {
        return ChannelSelection::All;
    };
    if raw.len() > MAX_SELECTION_BYTES {
        return ChannelSelection::Unusable;
    }
    let list = match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Null) => return ChannelSelection::All,
        Ok(serde_json::Value::Array(list)) => list,
        _ => return ChannelSelection::Unusable,
    };
    if list.is_empty() {
        return ChannelSelection::All;
    }
    let mut ids: Vec<Uuid> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut invalid_entries = 0;
    for entry in &list {
        let Some(text) = entry.as_str() else {
            return ChannelSelection::Unusable;
        };
        match Uuid::parse_str(text.trim()) {
            Ok(id) if seen.contains(&id) => {}
            Ok(id) if ids.len() < MAX_LISTED_CHANNELS => {
                seen.insert(id);
                ids.push(id);
            }
            _ => invalid_entries += 1,
        }
    }
    if ids.is_empty() {
        ChannelSelection::Unusable
    } else {
        ChannelSelection::Listed {
            ids,
            invalid_entries,
        }
    }
}

/// A notification channel as the dispatcher reads it. `config_json` (the address) is only ever
/// read for the recipient's own rows.
#[derive(Debug, Clone)]
struct ChannelRow {
    id: Uuid,
    owner: Uuid,
    verified: bool,
    kind: String,
    config_json: Option<String>,
}

/// What a dispatch did not use, and why (no addresses, only counts).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct DispatchSkips {
    /// Listed ids of no channel.
    unknown: usize,
    /// Listed ids of a channel that belongs to someone else than the recipient.
    foreign: usize,
    /// Listed ids of an unverified channel of the recipient.
    unverified: usize,
    /// Entries of the list that were not channel ids.
    invalid_entries: usize,
    /// The whole value could not be a list of channel ids.
    invalid_selection: bool,
    /// The rule's target is no longer a member of the cluster: nothing is read or sent.
    non_member: bool,
}

/// Process-wide totals of what the dispatcher skipped, for the log line and the tests.
pub(crate) struct DispatchCounters {
    pub(crate) unknown: std::sync::atomic::AtomicU64,
    pub(crate) foreign: std::sync::atomic::AtomicU64,
    pub(crate) unverified: std::sync::atomic::AtomicU64,
    pub(crate) invalid_entries: std::sync::atomic::AtomicU64,
    pub(crate) invalid_selection: std::sync::atomic::AtomicU64,
    /// Dispatches refused because the rule's target is not a member of the cluster any more.
    pub(crate) non_member: std::sync::atomic::AtomicU64,
    /// Dispatches that ended with no channel to use.
    pub(crate) no_channel: std::sync::atomic::AtomicU64,
}

pub(crate) static DISPATCH_SKIPS: DispatchCounters = DispatchCounters {
    unknown: std::sync::atomic::AtomicU64::new(0),
    foreign: std::sync::atomic::AtomicU64::new(0),
    unverified: std::sync::atomic::AtomicU64::new(0),
    invalid_entries: std::sync::atomic::AtomicU64::new(0),
    invalid_selection: std::sync::atomic::AtomicU64::new(0),
    non_member: std::sync::atomic::AtomicU64::new(0),
    no_channel: std::sync::atomic::AtomicU64::new(0),
};

impl DispatchCounters {
    fn add(&self, skips: &DispatchSkips, no_channel: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        self.unknown.fetch_add(skips.unknown as u64, Relaxed);
        self.foreign.fetch_add(skips.foreign as u64, Relaxed);
        self.unverified.fetch_add(skips.unverified as u64, Relaxed);
        self.invalid_entries
            .fetch_add(skips.invalid_entries as u64, Relaxed);
        self.invalid_selection
            .fetch_add(u64::from(skips.invalid_selection), Relaxed);
        self.non_member
            .fetch_add(u64::from(skips.non_member), Relaxed);
        self.no_channel.fetch_add(u64::from(no_channel), Relaxed);
    }

    fn total(&self) -> u64 {
        use std::sync::atomic::Ordering::Relaxed;
        self.unknown.load(Relaxed)
            + self.foreign.load(Relaxed)
            + self.unverified.load(Relaxed)
            + self.invalid_entries.load(Relaxed)
            + self.invalid_selection.load(Relaxed)
            + self.non_member.load(Relaxed)
            + self.no_channel.load(Relaxed)
    }
}

/// The channels a dispatch may use, and what it skipped (pure; VEZHA-132).
///
/// `rows` holds the recipient's channels and the rows of the listed ids, whoever owns them.
/// A channel is used only when the recipient owns it and it is verified: an id listed for a
/// channel of someone else is `foreign` and never used, whatever the selection says. A selection
/// never falls back to other channels of the recipient: a list that matches nothing uses
/// nothing (only `All`, and `Unusable`, which is not a selection, give the full set).
fn resolve_recipient_channels<'a>(
    recipient: Uuid,
    selection: &ChannelSelection,
    rows: &'a [ChannelRow],
) -> (Vec<&'a ChannelRow>, DispatchSkips) {
    let mut skips = DispatchSkips::default();
    let used = match selection {
        ChannelSelection::All | ChannelSelection::Unusable => {
            skips.invalid_selection = matches!(selection, ChannelSelection::Unusable);
            rows.iter()
                .filter(|row| row.owner == recipient && row.verified)
                .collect()
        }
        ChannelSelection::Listed {
            ids,
            invalid_entries,
        } => {
            skips.invalid_entries = *invalid_entries;
            let mut used = Vec::new();
            for id in ids {
                match rows.iter().find(|row| row.id == *id) {
                    None => skips.unknown += 1,
                    Some(row) if row.owner != recipient => skips.foreign += 1,
                    Some(row) if !row.verified => skips.unverified += 1,
                    Some(row) => used.push(row),
                }
            }
            used
        }
    };
    (used, skips)
}

/// The channels of the recipient (`$1`) and the rows of the listed ids (`$2`). `config_json`, the
/// address, is returned for the recipient's own rows only, so a stranger's configuration never
/// leaves the database (pinned by a test that runs this very text).
const RECIPIENT_CHANNELS_SQL: &str = "SELECT id, user_id, type, verified, \
            CASE WHEN user_id = $1 THEN config_json END AS config_json \
     FROM notification_channels WHERE user_id = $1 OR id = ANY($2)";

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
    nats: &async_nats::Client,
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

        let _ = nats
            .publish(
                "vezha.notification.request",
                serde_json::to_vec(&request).unwrap_or_default().into(),
            )
            .await;
    }
}

fn compute_dim_hash(labels: &HashMap<String, String>) -> String {
    if labels.is_empty() {
        return "default".to_string();
    }
    use sha2::{Digest, Sha256};
    let mut sorted: Vec<_> = labels.iter().collect();
    sorted.sort_by_key(|(k, _)| *k);
    let input: String = sorted
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");
    let hash = Sha256::digest(input.as_bytes());
    hex::encode(&hash[..8])
}

/// Whether a metric's label set is selected by a rule's dimension filter.
///
/// No filter and `{}` select everything. A filter that does not parse as a JSON object of
/// string keys to string values selects NOTHING (VEZHA-109: it used to select everything,
/// so a rule meant for one mount or interface alerted on all of them). The create and
/// update routes reject such a filter ([`validate_dimension_filter`]); one that was stored
/// before that stays in the table, and its rule goes quiet with a single log line per rule
/// id per process ([`note_malformed_filter`]).
fn matches_dimension_filter(
    rule_id: Uuid,
    filter_json: Option<&str>,
    labels: &HashMap<String, String>,
) -> bool {
    let Some(json) = filter_json else {
        return true;
    };
    let filter: HashMap<String, String> = match serde_json::from_str(json) {
        Ok(f) => f,
        Err(_) => {
            note_malformed_filter(rule_id);
            return false;
        }
    };
    filter
        .iter()
        .all(|(k, v)| labels.get(k).map(|lv| lv == v).unwrap_or(false))
}

/// The most rule ids remembered as already logged. A cap, not a policy: a rule table does not
/// hold this many rules whose filters are all broken, so reaching it means something else is
/// wrong, and it keeps the set from growing without bound.
const MAX_REPORTED_MALFORMED_FILTERS: usize = 1024;

/// What [`note_malformed_filter`] decided for one call.
#[derive(Debug, PartialEq, Eq)]
enum MalformedFilterReport {
    /// First time this process sees this rule id: log it.
    First,
    /// Already logged.
    Seen,
    /// The set is full and this id is new: logged once as an overflow, silent afterwards.
    Overflow,
    OverflowSeen,
}

/// Pure bookkeeping of the once-per-rule-id rule, over a caller-supplied set.
fn track_malformed_filter(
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
fn note_malformed_filter(rule_id: Uuid) {
    static REPORTED: std::sync::Mutex<Option<(std::collections::HashSet<Uuid>, bool)>> =
        std::sync::Mutex::new(None);
    let verdict = {
        let mut guard = REPORTED.lock().unwrap_or_else(|e| e.into_inner());
        let (reported, overflowed) = guard.get_or_insert_with(Default::default);
        track_malformed_filter(reported, overflowed, rule_id)
    };
    match verdict {
        MalformedFilterReport::First => warn!(
            rule_id = %rule_id,
            "alert rule has a malformed dimension filter: it matches no label set and cannot fire until the filter is fixed"
        ),
        MalformedFilterReport::Overflow => warn!(
            limit = MAX_REPORTED_MALFORMED_FILTERS,
            "more alert rules with malformed dimension filters than are tracked: further ones are not logged"
        ),
        MalformedFilterReport::Seen | MalformedFilterReport::OverflowSeen => {}
    }
}

/// The largest filter text, key and value (bytes) and the most keys the routes accept. The
/// evaluator itself accepts any size; these bound what a client can store.
const MAX_FILTER_JSON_BYTES: usize = 4096;
const MAX_FILTER_KEYS: usize = 16;
const MAX_FILTER_KEY_BYTES: usize = 128;
const MAX_FILTER_VALUE_BYTES: usize = 1024;

/// The key/value pairs of a filter in document order, so that a repeated key is visible (a
/// `HashMap` keeps the last one silently).
struct FilterPairs(Vec<(String, String)>);

impl<'de> Deserialize<'de> for FilterPairs {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PairsVisitor;
        impl<'de> serde::de::Visitor<'de> for PairsVisitor {
            type Value = FilterPairs;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object of string keys to string values")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut pairs = Vec::new();
                while let Some(pair) = map.next_entry::<String, String>()? {
                    pairs.push(pair);
                }
                Ok(FilterPairs(pairs))
            }
        }
        deserializer.deserialize_map(PairsVisitor)
    }
}

/// Check a `dimensionFilterJson` before it is stored (VEZHA-109). `Ok` means the evaluator
/// will parse it (it is stricter than the evaluator, never looser); `Err` is a fixed reason
/// that does not echo the input.
///
/// Valid: a JSON object of string keys to string values; `{}` (no restriction) is valid.
/// Rejected: anything the evaluator would not parse (not JSON, not an object, a non-string
/// value, trailing text, blank text); a repeated key; an empty or whitespace-padded key; an
/// empty or whitespace-only value; a control character (NUL among them) in a key or value;
/// and a filter over the size limits.
pub(crate) fn validate_dimension_filter(filter_json: &str) -> Result<(), &'static str> {
    if filter_json.len() > MAX_FILTER_JSON_BYTES {
        return Err("is too long");
    }
    // the evaluator's own parse first: whatever it rejects is rejected here
    if serde_json::from_str::<HashMap<String, String>>(filter_json).is_err() {
        return Err("must be a JSON object of string keys to string values");
    }
    let FilterPairs(pairs) = serde_json::from_str(filter_json)
        .map_err(|_| "must be a JSON object of string keys to string values")?;
    if pairs.len() > MAX_FILTER_KEYS {
        return Err("has too many keys");
    }
    let mut seen = std::collections::HashSet::new();
    for (key, value) in &pairs {
        if key.trim().is_empty() {
            return Err("has an empty key");
        }
        if key.trim() != key {
            return Err("has a key with leading or trailing whitespace");
        }
        if value.trim().is_empty() {
            return Err("has an empty value");
        }
        if key.chars().chain(value.chars()).any(char::is_control) {
            return Err("has a control character in a key or value");
        }
        if key.len() > MAX_FILTER_KEY_BYTES || value.len() > MAX_FILTER_VALUE_BYTES {
            return Err("has a key or value that is too long");
        }
        if !seen.insert(key.as_str()) {
            return Err("repeats a key");
        }
    }
    Ok(())
}

mod rule_cache;

#[cfg(test)]
mod tests;

// hex encoding helper (avoid adding hex crate dependency)
mod hex {
    pub fn encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }
}
